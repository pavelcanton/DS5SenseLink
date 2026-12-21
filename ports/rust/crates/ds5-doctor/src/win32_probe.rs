//! Strictly read-only Win32 probes: Toolhelp32 + EnumWindows/GetWindowTextLengthW (0 OpenProcess,
//! 0 GetWindowTextW), IPHelper GetExtendedTcpTable (0 TCP connect to port 3240), HKLM RO reads,
//! and strictly allowlisted `ms-settings:` URI launch (NEVER `steam://`, NEVER shell commands).

use ds5_core::ProcessWindowProbe;

/// Read-only Win32 process & window visibility probe injected into `ds5-core::GameDetector`.
/// Strictly adheres to anti-cheat & Zero-PII invariants: NEVER calls `OpenProcess` or `GetWindowTextW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessWindowProbe;

impl ProcessWindowProbe for Win32ProcessWindowProbe {
    fn list_running_exes(&self) -> Vec<(u32, String)> {
        #[cfg(windows)]
        {
            win32_impl::list_toolhelp_processes()
        }
        #[cfg(not(windows))]
        {
            Vec::new()
        }
    }

    fn foreground_pid(&self) -> Option<u32> {
        #[cfg(windows)]
        {
            win32_impl::foreground_window_pid()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    fn has_visible_window(&self, pid: u32) -> bool {
        #[cfg(windows)]
        {
            win32_impl::pid_has_visible_titled_window(pid)
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            false
        }
    }
}

/// Read-only kernel TCP listener port scan via `GetExtendedTcpTable` (never connects to port 3240).
pub fn query_tcp_listener_ports() -> Vec<u16> {
    let mut ports: Vec<u16> = query_tcp_listener_owners()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Read-only kernel TCP listener `(port, owning_pid)` scan via `GetExtendedTcpTable` (QW-UI-05).
pub fn query_tcp_listener_owners() -> Vec<(u16, u32)> {
    #[cfg(windows)]
    {
        win32_impl::query_tcp_owners_win32()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Read-only Windows OS build number from HKLM CurrentVersion registry key.
pub fn query_windows_build_number() -> u32 {
    #[cfg(windows)]
    {
        win32_impl::query_os_build_win32()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Read-only check whether a Windows service/driver key exists under HKLM\SYSTEM\CurrentControlSet\Services.
pub fn is_service_registered_ro(service_name: &str) -> bool {
    #[cfg(windows)]
    {
        win32_impl::service_key_exists_win32(service_name)
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        false
    }
}

/// Opens strictly hardcoded Windows `ms-settings:` URIs only (R-05: NEVER `steam://` or paths).
pub fn open_ms_settings_uri(uri: &str) -> Result<(), String> {
    if !matches!(
        uri,
        "ms-settings:sound" | "ms-settings:bluetooth" | "ms-settings:startupapps"
    ) {
        return Err("Refused non-allowlisted URI (only hardcoded ms-settings: permitted).".into());
    }
    #[cfg(windows)]
    {
        win32_impl::shell_open_ms_settings_win32(uri)
    }
    #[cfg(not(windows))]
    {
        Err("Windows settings launch is only supported on Windows.".into())
    }
}

#[cfg(windows)]
mod win32_impl {
    use std::ffi::OsString;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStringExt;

    use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW, RegOpenKeyExW,
    };
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowTextLengthW, GetWindowThreadProcessId,
        IsWindowVisible, SW_SHOWNORMAL,
    };
    use windows::core::{BOOL, HSTRING, PCWSTR, w};

    const MAX_TOOLHELP_ENTRIES: usize = 4096;

    pub(crate) fn list_toolhelp_processes() -> Vec<(u32, String)> {
        let mut out = Vec::new();
        // SAFETY: Read-only Toolhelp32 process snapshot; never opens target process handles (WAIVER-005).
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return out;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: Valid PROCESSENTRY32W buffer with dwSize set (WAIVER-005).
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            for _ in 0..MAX_TOOLHELP_ENTRIES {
                let nul = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = OsString::from_wide(&entry.szExeFile[..nul])
                    .to_string_lossy()
                    .into_owned();
                if entry.th32ProcessID > 0 && !exe.is_empty() {
                    out.push((entry.th32ProcessID, exe));
                }
                // SAFETY: Iterating Toolhelp32 snapshot with valid entry struct (WAIVER-005).
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        // SAFETY: Closing snapshot handle acquired above (WAIVER-005).
        let _ = unsafe { CloseHandle(snap) };
        out
    }

    pub(crate) fn foreground_window_pid() -> Option<u32> {
        // SAFETY: Querying foreground HWND without reading window title text (WAIVER-005).
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        // SAFETY: Valid pointer to stack u32 (WAIVER-005).
        let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        (pid > 0).then_some(pid)
    }

    struct EnumCtx {
        target_pid: u32,
        found: bool,
    }

    // SAFETY: Win32 EnumWindows callback signature matching WNDENUMPROC; lparam is valid stack EnumCtx (WAIVER-005).
    unsafe extern "system" fn enum_window_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to live stack `EnumCtx` for the synchronous duration of EnumWindows (WAIVER-005).
        let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx) };
        let mut pid = 0u32;
        // SAFETY: Querying window owning PID (WAIVER-005).
        let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        if pid != ctx.target_pid {
            return BOOL(1);
        }
        // SAFETY: Checking window visibility without reading title text (WAIVER-005).
        let visible = unsafe { IsWindowVisible(hwnd) }.as_bool();
        if !visible {
            return BOOL(1);
        }
        // SAFETY: Checking non-empty title length without calling GetWindowTextW (WAIVER-005).
        let title_len = unsafe { GetWindowTextLengthW(hwnd) };
        if title_len > 0 {
            ctx.found = true;
            return BOOL(0);
        }
        BOOL(1)
    }

    pub(crate) fn pid_has_visible_titled_window(target_pid: u32) -> bool {
        let mut ctx = EnumCtx {
            target_pid,
            found: false,
        };
        // SAFETY: `ctx` remains valid on stack during synchronous EnumWindows callback execution (WAIVER-005).
        let _ = unsafe { EnumWindows(Some(enum_window_cb), LPARAM((&raw mut ctx) as isize)) };
        ctx.found
    }

    pub(crate) fn query_tcp_owners_win32() -> Vec<(u16, u32)> {
        let mut size = 0u32;
        // SAFETY: First call queries required buffer size in bytes (WAIVER-005).
        let _ = unsafe {
            GetExtendedTcpTable(
                None,
                &mut size,
                false,
                u32::from(AF_INET.0),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if size == 0 || size > 4 * 1024 * 1024 {
            return Vec::new();
        }
        let word_count = (size as usize).div_ceil(size_of::<u32>());
        let mut buf = vec![0u32; word_count];
        let buf_bytes = buf.len() * size_of::<u32>();
        let mut out_size = buf_bytes as u32;
        // SAFETY: Writing MIB_TCPTABLE_OWNER_PID into 4-byte-aligned sized buffer (WAIVER-005).
        let rc = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut out_size,
                false,
                u32::from(AF_INET.0),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc != NO_ERROR.0 || buf_bytes < size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return Vec::new();
        }
        let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        // SAFETY: `buf` is 4-byte aligned and filled with valid MIB_TCPTABLE_OWNER_PID header (WAIVER-005).
        let count = unsafe { (*table_ptr).dwNumEntries } as usize;
        let max_fit =
            (buf_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_TCPROW_OWNER_PID>();
        let n = count.min(max_fit);
        // SAFETY: Computing pointer to inline `table` array inside MIB_TCPTABLE_OWNER_PID (WAIVER-005).
        let rows_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>() };
        let mut owners = Vec::with_capacity(n);
        for i in 0..n {
            // SAFETY: `i < n <= max_fit`, strictly within allocated `buf` (WAIVER-005).
            let row = unsafe { &*rows_ptr.add(i) };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            let pair = (port, row.dwOwningPid);
            if !owners.contains(&pair) {
                owners.push(pair);
            }
        }
        // Also query IPv6 TCP listeners (AF_INET6) so IPv6-only port 3240 bindings are detected.
        let mut size6 = 0u32;
        // SAFETY: First call queries required IPv6 buffer size in bytes (WAIVER-005).
        let _ = unsafe {
            GetExtendedTcpTable(
                None,
                &mut size6,
                false,
                u32::from(AF_INET6.0),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if size6 > 0 && size6 <= 4 * 1024 * 1024 {
            let words6 = (size6 as usize).div_ceil(size_of::<u32>());
            let mut buf6 = vec![0u32; words6];
            let buf6_bytes = buf6.len() * size_of::<u32>();
            let mut out6 = buf6_bytes as u32;
            // SAFETY: Writing MIB_TCP6TABLE_OWNER_PID into 4-byte-aligned sized buffer (WAIVER-005).
            let rc6 = unsafe {
                GetExtendedTcpTable(
                    Some(buf6.as_mut_ptr().cast()),
                    &mut out6,
                    false,
                    u32::from(AF_INET6.0),
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if rc6 == NO_ERROR.0 && buf6_bytes >= size_of::<MIB_TCP6TABLE_OWNER_PID>() {
                let tbl6 = buf6.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
                // SAFETY: `buf6` holds valid MIB_TCP6TABLE_OWNER_PID header (WAIVER-005).
                let cnt6 = unsafe { (*tbl6).dwNumEntries } as usize;
                let max6 = (buf6_bytes.saturating_sub(size_of::<u32>()))
                    / size_of::<MIB_TCP6ROW_OWNER_PID>();
                let n6 = cnt6.min(max6);
                // SAFETY: Pointer to inline IPv6 row array inside MIB_TCP6TABLE_OWNER_PID (WAIVER-005).
                let rows6 =
                    unsafe { std::ptr::addr_of!((*tbl6).table).cast::<MIB_TCP6ROW_OWNER_PID>() };
                for i in 0..n6 {
                    // SAFETY: `i < n6 <= max6`, strictly within allocated `buf6` (WAIVER-005).
                    let row = unsafe { &*rows6.add(i) };
                    let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                    let pair = (port, row.dwOwningPid);
                    if !owners.contains(&pair) {
                        owners.push(pair);
                    }
                }
            }
        }
        owners.sort_unstable();
        owners
    }

    pub(crate) fn query_os_build_win32() -> u32 {
        let mut buf = [0u16; 32];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: Read-only registry value query into stack UTF-16 buffer (WAIVER-005).
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
                w!("CurrentBuildNumber"),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut bytes),
            )
        };
        if status.is_err() {
            return 0;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..nul])
            .to_string_lossy()
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
    }

    pub(crate) fn service_key_exists_win32(service_name: &str) -> bool {
        if service_name.is_empty()
            || !service_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return false;
        }
        let subkey = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{service_name}"));
        let mut key = HKEY::default();
        // SAFETY: Strictly read-only registry open; closed immediately if present (WAIVER-005).
        let ok = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, Some(0), KEY_READ, &mut key) }
            .is_ok();
        if ok {
            // SAFETY: Closing opened registry key handle acquired above (WAIVER-005).
            let _ = unsafe { RegCloseKey(key) };
        }
        ok
    }

    pub(crate) fn shell_open_ms_settings_win32(uri: &str) -> Result<(), String> {
        let wide = HSTRING::from(uri);
        // SAFETY: ShellExecuteW invoked strictly with hardcoded allowlisted `ms-settings:` URI,
        // never a shell command, executable path, or `steam://` URI (WAIVER-005).
        let res = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res.0 as isize) > 32 {
            Ok(())
        } else {
            Err(format!("ShellExecuteW failed with code {}", res.0 as isize))
        }
    }
}
