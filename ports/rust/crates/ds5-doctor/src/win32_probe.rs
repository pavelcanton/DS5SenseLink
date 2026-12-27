//! Strictly read-only Win32 probes: Toolhelp32 + EnumWindows/GetWindowTextLengthW (0 OpenProcess,
//! 0 GetWindowTextW), IPHelper GetExtendedTcpTable (0 TCP connect to port 3240), HKLM RO reads,
//! CoreAudio render/capture DualSense endpoint inspection, and allowlisted `ms-settings:` launch.

use std::fmt::Display;

use ds5_audio::{
    enumerate_wasapi_render_endpoints, list_active_audio_sessions,
    unmute_and_set_dualsense_haptics_volume,
};
use ds5_core::ProcessWindowProbe;
use ds5_safety::pii::scrub_pii;
use ds5_transport::{DeviceInfo, DongleProbeStatus, enumerate_dualsense_devices};

use crate::models::DoctorAudioEndpoint;

const MAX_SERVICE_NAME_LEN: usize = 256;
pub(crate) const MAX_TCP_TABLE_RETRIES: usize = 4;
const MAX_TCP_TABLE_BYTES: u32 = 4 * 1024 * 1024;
const WIN32_NO_ERROR: u32 = 0;
const WIN32_ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn scrub_err<E: Display>(err: E) -> String {
    scrub_pii(&err.to_string())
}

/// Injectable system diagnostic probe seam (`BUG-023`, `TEST-001`, `TEST-010`).
pub trait DiagnosticEnv {
    fn is_windows_host(&self) -> bool {
        cfg!(windows)
    }
    fn os_build_number(&self) -> u32;
    fn tcp_listener_owners(&self) -> Vec<(u16, u32)>;
    fn running_processes(&self) -> Vec<(u32, String)>;
    fn enumerate_hid_devices(&self) -> Result<Vec<DeviceInfo>, String>;
    fn probe_dongle_status(&self, cached_hid: &[DeviceInfo]) -> DongleProbeStatus;
    fn wasapi_render_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String>;
    fn dualsense_capture_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String>;
    fn active_audio_session_count(&self) -> usize;
    fn is_service_registered(&self, service_name: &str) -> bool;
}

/// Injectable allowlisted repair action backend seam (`BUG-023`, `TEST-010`).
pub trait DoctorActionBackend {
    fn open_settings_uri(&self, uri: &str) -> Result<(), String>;
    fn fix_dualsense_haptics_volume(&self, scalar: f32) -> Result<String, String>;
    fn fix_dualsense_mic_gain(&self, scalar: f32) -> Result<String, String>;
}

/// Production read-only Win32 diagnostic environment (`Win32ProcessWindowProbe` + Win32 probes).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32DiagnosticEnv;

impl DiagnosticEnv for Win32DiagnosticEnv {
    fn os_build_number(&self) -> u32 {
        query_windows_build_number()
    }

    fn tcp_listener_owners(&self) -> Vec<(u16, u32)> {
        query_tcp_listener_owners()
    }

    fn running_processes(&self) -> Vec<(u32, String)> {
        Win32ProcessWindowProbe.list_running_exes()
    }

    fn enumerate_hid_devices(&self) -> Result<Vec<DeviceInfo>, String> {
        enumerate_dualsense_devices().map_err(scrub_err)
    }

    fn probe_dongle_status(&self, cached_hid: &[DeviceInfo]) -> DongleProbeStatus {
        probe_dongle_status_from_cached_hid(cached_hid)
    }

    fn wasapi_render_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String> {
        query_wasapi_render_endpoints_detailed()
    }

    fn dualsense_capture_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String> {
        query_dualsense_capture_endpoints_detailed()
    }

    fn active_audio_session_count(&self) -> usize {
        list_active_audio_sessions(0.0).len()
    }

    fn is_service_registered(&self, service_name: &str) -> bool {
        is_service_registered_ro(service_name)
    }
}

pub(crate) struct ProbeBackedDiagnosticEnv<'a> {
    pub(crate) probe: &'a dyn ProcessWindowProbe,
}

impl DiagnosticEnv for ProbeBackedDiagnosticEnv<'_> {
    fn os_build_number(&self) -> u32 {
        Win32DiagnosticEnv.os_build_number()
    }

    fn tcp_listener_owners(&self) -> Vec<(u16, u32)> {
        Win32DiagnosticEnv.tcp_listener_owners()
    }

    fn running_processes(&self) -> Vec<(u32, String)> {
        self.probe.list_running_exes()
    }

    fn enumerate_hid_devices(&self) -> Result<Vec<DeviceInfo>, String> {
        Win32DiagnosticEnv.enumerate_hid_devices()
    }

    fn probe_dongle_status(&self, cached_hid: &[DeviceInfo]) -> DongleProbeStatus {
        Win32DiagnosticEnv.probe_dongle_status(cached_hid)
    }

    fn wasapi_render_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String> {
        Win32DiagnosticEnv.wasapi_render_endpoints()
    }

    fn dualsense_capture_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String> {
        Win32DiagnosticEnv.dualsense_capture_endpoints()
    }

    fn active_audio_session_count(&self) -> usize {
        Win32DiagnosticEnv.active_audio_session_count()
    }

    fn is_service_registered(&self, service_name: &str) -> bool {
        Win32DiagnosticEnv.is_service_registered(service_name)
    }
}

/// Production allowlisted repair action executor (`ms-settings:` + DualSense CoreAudio endpoints).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32DoctorActionBackend;

impl DoctorActionBackend for Win32DoctorActionBackend {
    fn open_settings_uri(&self, uri: &str) -> Result<(), String> {
        open_ms_settings_uri(uri)
    }

    fn fix_dualsense_haptics_volume(&self, scalar: f32) -> Result<String, String> {
        unmute_and_set_dualsense_haptics_volume(scalar).map_err(scrub_err)
    }

    fn fix_dualsense_mic_gain(&self, scalar: f32) -> Result<String, String> {
        unmute_and_set_dualsense_mic_gain(scalar)
    }
}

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
        if pid == 0 {
            return false;
        }
        #[cfg(windows)]
        {
            win32_impl::pid_has_visible_titled_window(pid)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// Pure, bounded `GetExtendedTcpTable` buffer-growth retry driver (`BUG-024`, `PERF-016`).
/// Loops up to `max_retries` times when `ERROR_INSUFFICIENT_BUFFER` (`122`) reports growth.
pub fn fetch_tcp_table_words_with<F>(max_retries: usize, mut call_api: F) -> Option<Vec<u32>>
where
    F: FnMut(Option<&mut [u32]>, &mut u32) -> u32,
{
    let mut size = 0u32;
    let first_rc = call_api(None, &mut size);
    if (first_rc != WIN32_NO_ERROR && first_rc != WIN32_ERROR_INSUFFICIENT_BUFFER)
        || size == 0
        || size > MAX_TCP_TABLE_BYTES
    {
        return None;
    }

    for _ in 0..max_retries.max(1) {
        if size == 0 || size > MAX_TCP_TABLE_BYTES {
            return None;
        }
        let word_count = (size as usize).div_ceil(std::mem::size_of::<u32>());
        let mut buf = vec![0u32; word_count];
        let mut out_size = (buf.len() * std::mem::size_of::<u32>()) as u32;
        let rc = call_api(Some(buf.as_mut_slice()), &mut out_size);
        if rc == WIN32_NO_ERROR {
            return Some(buf);
        }
        if rc == WIN32_ERROR_INSUFFICIENT_BUFFER {
            size = out_size.max(size.saturating_add(256));
            continue;
        }
        return None;
    }
    None
}

pub fn is_valid_service_query_name(service_name: &str) -> bool {
    !service_name.is_empty()
        && service_name.len() <= MAX_SERVICE_NAME_LEN
        && service_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn is_allowlisted_ms_settings_uri(uri: &str) -> bool {
    matches!(
        uri,
        "ms-settings:sound" | "ms-settings:bluetooth" | "ms-settings:startupapps"
    )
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

/// Read-only kernel TCP listener `(port, owning_pid)` scan via `GetExtendedTcpTable` (`BUG-024`, `PERF-016`).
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
    if !is_valid_service_query_name(service_name) {
        return false;
    }
    #[cfg(windows)]
    {
        win32_impl::service_key_exists_win32(service_name)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Opens strictly hardcoded Windows `ms-settings:` URIs only (R-05: NEVER `steam://` or paths).
pub fn open_ms_settings_uri(uri: &str) -> Result<(), String> {
    if !is_allowlisted_ms_settings_uri(uri) {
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

fn probe_dongle_status_from_cached_hid(cached_hid: &[DeviceInfo]) -> DongleProbeStatus {
    #[cfg(windows)]
    {
        use ds5_transport::win32_enum::{
            SetupApiBackend, Win32SetupApiBackend, classify_dongle_probe,
        };
        let usb_paths = Win32SetupApiBackend
            .list_interface_paths(true)
            .unwrap_or_default();
        let markers: Vec<String> = usb_paths
            .into_iter()
            .map(|p| p.to_ascii_lowercase())
            .filter(|low| {
                low.contains("vid_2e8a") || low.contains("rp2350") || low.contains("rpi-rp2")
            })
            .collect();
        let refs: Vec<&str> = markers.iter().map(String::as_str).collect();
        let bootsel = Win32SetupApiBackend
            .removable_volume_labels()
            .into_iter()
            .any(|lbl| {
                let up = lbl.trim().to_ascii_uppercase();
                up == "RPI-RP2" || up == "RP2350"
            });
        classify_dongle_probe(cached_hid, &refs, bootsel)
    }
    #[cfg(not(windows))]
    {
        ds5_transport::win32_enum::classify_dongle_probe(cached_hid, &[], false)
    }
}

/// Reuses `ds5_audio::enumerate_wasapi_render_endpoints()` for PnP-verified DualSense render
/// discovery, enriching DualSense endpoints with sample rate, mute state, and volume (`QW-FEAT-04`).
pub fn query_wasapi_render_endpoints_detailed() -> Result<Vec<DoctorAudioEndpoint>, String> {
    let base = enumerate_wasapi_render_endpoints().map_err(scrub_err)?;
    let mut out = Vec::with_capacity(base.len());
    for ep in base {
        let (sample_rate_hz, muted, volume_scalar) = if ep.is_dualsense {
            #[cfg(windows)]
            {
                win32_impl::query_endpoint_rate_mute_volume_by_id(&ep.id)
            }
            #[cfg(not(windows))]
            {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
        out.push(DoctorAudioEndpoint {
            id: ep.id,
            friendly_name: ep.friendly_name,
            is_dualsense: ep.is_dualsense,
            is_default: ep.is_default,
            channels: ep.channels,
            sample_rate_hz,
            muted,
            volume_scalar,
        });
    }
    Ok(out)
}

pub fn query_dualsense_capture_endpoints_detailed() -> Result<Vec<DoctorAudioEndpoint>, String> {
    #[cfg(windows)]
    {
        win32_impl::dualsense_capture_op_win32(None).map(|(list, _)| list)
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

pub fn unmute_and_set_dualsense_mic_gain(scalar: f32) -> Result<String, String> {
    if !scalar.is_finite() {
        return Err("microphone gain scalar must be finite".into());
    }
    let clamped = scalar.clamp(0.0, 1.0);
    #[cfg(windows)]
    {
        let (_, adjusted) = win32_impl::dualsense_capture_op_win32(Some(clamped))?;
        adjusted.ok_or_else(|| {
            "No Sony DualSense USB microphone capture endpoint found (other microphones untouched)."
                .to_string()
        })
    }
    #[cfg(not(windows))]
    {
        let _ = clamped;
        Err("Win32 CoreAudio capture is only supported on Windows.".into())
    }
}

#[cfg(windows)]
mod win32_impl {
    use std::collections::HashSet;
    use std::ffi::OsString;
    use std::marker::PhantomData;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStringExt;

    use ds5_audio::wasapi_win32::is_dualsense_pnp_hardware;
    use ds5_safety::pii::scrub_pii;
    use windows::Win32::Devices::FunctionDiscovery::{
        PKEY_Device_FriendlyName, PKEY_Device_HardwareIds, PKEY_Device_InstanceId,
    };
    use windows::Win32::Foundation::{
        CloseHandle, HANDLE, HWND, LPARAM, PROPERTYKEY, RPC_E_CHANGED_MODE,
    };
    use windows::Win32::Media::Audio::Endpoints::IAudioEndpointVolume;
    use windows::Win32::Media::Audio::{
        DEVICE_STATE_ACTIVE, IAudioClient, IMMDevice, IMMDeviceEnumerator, MMDeviceEnumerator,
        eCapture,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, COINIT_MULTITHREADED,
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, STGM_READ,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW, RegOpenKeyExW,
    };
    use windows::Win32::System::Variant::{VT_LPWSTR, VT_VECTOR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowTextLengthW, GetWindowThreadProcessId,
        IsWindowVisible, SW_SHOWNORMAL,
    };
    use windows::core::{BOOL, GUID, HSTRING, PCWSTR, w};

    use super::{DoctorAudioEndpoint, MAX_TCP_TABLE_RETRIES, fetch_tcp_table_words_with, scrub_err};

    const MAX_TOOLHELP_ENTRIES: usize = 4096;
    const MAX_COM_WSTR_UNITS: usize = 4096;

    const PKEY_DEVNODE_PARENT: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0x4340a6c5_93fa_4706_972c_7b648008a5a7),
        pid: 8,
    };

    pub(super) struct ScopedHandle(pub(super) HANDLE);

    impl Drop for ScopedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Owned valid Win32 HANDLE acquired in this module and closed exactly once (WAIVER-005).
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(super) struct ScopedRegKey(pub(super) HKEY);

    impl Drop for ScopedRegKey {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Owned registry HKEY opened via RegOpenKeyExW and closed exactly once (WAIVER-005).
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    pub(super) struct CoTaskMemGuard<T>(pub(super) *mut T);

    impl<T> Drop for CoTaskMemGuard<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Non-null pointer allocated by COM task allocator freed once via CoTaskMemFree (WAIVER-005).
                unsafe { CoTaskMemFree(Some(self.0.cast())) };
            }
        }
    }

    pub(super) struct ScopedComGuard {
        should_uninit: bool,
        _not_send: PhantomData<*const ()>,
    }

    impl ScopedComGuard {
        pub(super) fn enter_sta() -> Self {
            // SAFETY: Thread-local COM STA init before ShellExecuteW; balanced by Drop on same thread (WAIVER-005).
            let hr = unsafe {
                CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
            };
            Self {
                should_uninit: hr.is_ok(),
                _not_send: PhantomData,
            }
        }

        pub(super) fn enter_mta() -> Result<Self, String> {
            // SAFETY: Thread-local COM MTA init for CoreAudio; balanced by Drop on same thread (WAIVER-005).
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                    _not_send: PhantomData,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Ok(Self {
                    should_uninit: false,
                    _not_send: PhantomData,
                })
            } else {
                Err(scrub_pii(&format!("CoInitializeEx failed: {hr}")))
            }
        }
    }

    impl Drop for ScopedComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Paired CoUninitialize on originating thread where CoInitializeEx succeeded (WAIVER-005).
                unsafe { CoUninitialize() };
            }
        }
    }

    pub(crate) fn list_toolhelp_processes() -> Vec<(u32, String)> {
        let mut out = Vec::new();
        // SAFETY: Read-only Toolhelp32 process snapshot; never calls OpenProcess on external PIDs (WAIVER-005).
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return out;
        };
        if snap.is_invalid() || snap.0.is_null() {
            return out;
        }
        let _snap_guard = ScopedHandle(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: `snap` is a live snapshot handle and `entry.dwSize` matches PROCESSENTRY32W (WAIVER-005).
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
                // SAFETY: `snap` is live inside `_snap_guard` and `entry` is valid writable storage (WAIVER-005).
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        out
    }

    pub(crate) fn foreground_window_pid() -> Option<u32> {
        // SAFETY: Read-only query of foreground HWND without reading window title text (WAIVER-005).
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        // SAFETY: `hwnd` is non-null and `&mut pid` points to valid stack u32 (WAIVER-005).
        let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        (tid > 0 && pid > 0).then_some(pid)
    }

    struct EnumCtx {
        target_pid: u32,
        found: bool,
    }

    // SAFETY: Win32 EnumWindows callback matching WNDENUMPROC ABI; checks null HWND/LPARAM before deref (WAIVER-005).
    pub(super) unsafe extern "system" fn enum_window_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if hwnd.0.is_null() || lparam.0 == 0 {
            return BOOL(1);
        }
        // SAFETY: `lparam.0` verified non-zero and points to stack `EnumCtx` alive across synchronous EnumWindows (WAIVER-005).
        let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx) };
        let mut pid = 0u32;
        // SAFETY: Querying window owning thread/PID into valid stack `pid` (WAIVER-005).
        let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        if tid == 0 || pid == 0 || pid != ctx.target_pid {
            return BOOL(1);
        }
        // SAFETY: Checking window visibility flag without reading window text (WAIVER-005).
        let visible = unsafe { IsWindowVisible(hwnd) }.as_bool();
        if !visible {
            return BOOL(1);
        }
        // SAFETY: Checking title length > 0 via GetWindowTextLengthW; never calls GetWindowTextW (WAIVER-005).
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
        // SAFETY: `ctx` remains live and exclusively borrowed on stack for synchronous EnumWindows call (WAIVER-005).
        let _ = unsafe { EnumWindows(Some(enum_window_cb), LPARAM((&raw mut ctx) as isize)) };
        ctx.found
    }

    fn fetch_win32_tcp_listener_buf(af: u32) -> Option<Vec<u32>> {
        fetch_tcp_table_words_with(MAX_TCP_TABLE_RETRIES, |opt_slice, size_ptr| match opt_slice {
            None => {
                // SAFETY: Null buffer probe queries required byte length into valid `size_ptr` (WAIVER-005).
                unsafe {
                    GetExtendedTcpTable(
                        None,
                        size_ptr,
                        false,
                        af,
                        TCP_TABLE_OWNER_PID_LISTENER,
                        0,
                    )
                }
            }
            Some(words) => {
                // SAFETY: `words` is 4-byte aligned and `size_ptr` holds exact byte length `words.len() * 4` (WAIVER-005).
                unsafe {
                    GetExtendedTcpTable(
                        Some(words.as_mut_ptr().cast()),
                        size_ptr,
                        false,
                        af,
                        TCP_TABLE_OWNER_PID_LISTENER,
                        0,
                    )
                }
            }
        })
    }

    fn collect_ipv4_tcp_owners(owners: &mut HashSet<(u16, u32)>) {
        let Some(buf) = fetch_win32_tcp_listener_buf(u32::from(AF_INET.0)) else {
            return;
        };
        let buf_bytes = buf.len() * size_of::<u32>();
        if buf_bytes < size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return;
        }
        let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        // SAFETY: `buf` is 4-byte aligned and `buf_bytes >= size_of::<MIB_TCPTABLE_OWNER_PID>()` (WAIVER-005).
        let count = unsafe { (*table_ptr).dwNumEntries } as usize;
        let max_fit =
            (buf_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_TCPROW_OWNER_PID>();
        let n = count.min(max_fit);
        // SAFETY: Computing pointer to inline `table` row array within `buf` (WAIVER-005).
        let rows_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>() };
        for i in 0..n {
            // SAFETY: `i < n <= max_fit`, strictly within `buf` allocation bounds (WAIVER-005).
            let row = unsafe { &*rows_ptr.add(i) };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 && row.dwOwningPid > 0 {
                owners.insert((port, row.dwOwningPid));
            }
        }
    }

    fn collect_ipv6_tcp_owners(owners: &mut HashSet<(u16, u32)>) {
        let Some(buf6) = fetch_win32_tcp_listener_buf(u32::from(AF_INET6.0)) else {
            return;
        };
        let buf6_bytes = buf6.len() * size_of::<u32>();
        if buf6_bytes < size_of::<MIB_TCP6TABLE_OWNER_PID>() {
            return;
        }
        let tbl6 = buf6.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        // SAFETY: `buf6` is 4-byte aligned and `buf6_bytes >= size_of::<MIB_TCP6TABLE_OWNER_PID>()` (WAIVER-005).
        let cnt6 = unsafe { (*tbl6).dwNumEntries } as usize;
        let max6 =
            (buf6_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_TCP6ROW_OWNER_PID>();
        let n6 = cnt6.min(max6);
        // SAFETY: Computing pointer to inline IPv6 `table` row array within `buf6` (WAIVER-005).
        let rows6 =
            unsafe { std::ptr::addr_of!((*tbl6).table).cast::<MIB_TCP6ROW_OWNER_PID>() };
        for i in 0..n6 {
            // SAFETY: `i < n6 <= max6`, strictly within `buf6` allocation bounds (WAIVER-005).
            let row = unsafe { &*rows6.add(i) };
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port > 0 && row.dwOwningPid > 0 {
                owners.insert((port, row.dwOwningPid));
            }
        }
    }

    pub(crate) fn query_tcp_owners_win32() -> Vec<(u16, u32)> {
        let mut owners = HashSet::new();
        collect_ipv4_tcp_owners(&mut owners);
        collect_ipv6_tcp_owners(&mut owners);
        let mut sorted: Vec<(u16, u32)> = owners.into_iter().collect();
        sorted.sort_unstable();
        sorted
    }

    pub(crate) fn query_os_build_win32() -> u32 {
        let mut buf = [0u16; 32];
        let mut bytes = (buf.len() * size_of::<u16>()) as u32;
        // SAFETY: Read-only HKLM RegGetValueW into sized 32-u16 stack buffer (WAIVER-005).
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
        let subkey = HSTRING::from(format!(r"SYSTEM\CurrentControlSet\Services\{service_name}"));
        let mut key = HKEY::default();
        // SAFETY: Strictly read-only HKLM open; handle wrapped immediately in ScopedRegKey Drop guard (WAIVER-005).
        let ok = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, Some(0), KEY_READ, &mut key) }
            .is_ok();
        if ok {
            let _guard = ScopedRegKey(key);
        }
        ok
    }

    pub(crate) fn shell_open_ms_settings_win32(uri: &str) -> Result<(), String> {
        let _com = ScopedComGuard::enter_sta();
        let wide = HSTRING::from(uri);
        // SAFETY: ShellExecuteW invoked strictly with hardcoded allowlisted ms-settings: URI after COM STA init (WAIVER-005).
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
        let code = res.0 as isize;
        if code > 32 {
            Ok(())
        } else {
            Err(format!("ShellExecuteW failed with code {code}"))
        }
    }

    pub(super) fn read_wide_ptr_bounded(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut units = Vec::new();
        for idx in 0..MAX_COM_WSTR_UNITS {
            // SAFETY: Reading bounded NUL-terminated UTF-16 string from live COM buffer via read_unaligned (WAIVER-005).
            let ch = unsafe { ptr.add(idx).read_unaligned() };
            if ch == 0 {
                break;
            }
            units.push(ch);
        }
        Some(String::from_utf16_lossy(&units))
    }

    pub(super) fn extract_pv_strings(pv: &PROPVARIANT, out: &mut Vec<String>) {
        // SAFETY: Reading initialized `vt` discriminant from PROPVARIANT union (WAIVER-005).
        let vt = unsafe { pv.Anonymous.Anonymous.vt };
        if vt == (VT_VECTOR | VT_LPWSTR) {
            // SAFETY: `vt == VT_VECTOR | VT_LPWSTR` guarantees active `calpwstr` vector arm (WAIVER-005).
            let vec_raw = unsafe { &pv.Anonymous.Anonymous.Anonymous.calpwstr };
            let count = (vec_raw.cElems as usize).min(64);
            if !vec_raw.pElems.is_null() {
                for idx in 0..count {
                    // SAFETY: `idx < count <= cElems` on non-null `pElems` owned by `pv` (WAIVER-005).
                    let elem = unsafe { vec_raw.pElems.add(idx).read_unaligned() };
                    if let Some(s) = read_wide_ptr_bounded(elem.0.cast_const())
                        && !s.is_empty()
                    {
                        out.push(s);
                    }
                }
            }
            return;
        }
        let s = pv.to_string();
        if !s.is_empty() {
            out.push(s);
        }
    }

    fn inspect_device_audio_state(dev: &IMMDevice) -> (u16, Option<u32>, Option<bool>, Option<f32>) {
        let mut ch = 0u16;
        let mut rate_opt = None;
        // SAFETY: Activating read-only IAudioClient on active IMMDevice (WAIVER-005).
        if let Ok(client) = unsafe { dev.Activate::<IAudioClient>(CLSCTX_ALL, None) }
            // SAFETY: Querying mix format pointer freed immediately via CoTaskMemGuard (WAIVER-005).
            && let Ok(mix_ptr) = unsafe { client.GetMixFormat() }
        {
            let _guard = CoTaskMemGuard(mix_ptr);
            if !mix_ptr.is_null() {
                // SAFETY: `mix_ptr` verified non-null; reading `nChannels` & `nSamplesPerSec` unaligned (WAIVER-005).
                ch = unsafe { std::ptr::addr_of!((*mix_ptr).nChannels).read_unaligned() };
                // SAFETY: `mix_ptr` verified non-null; reading `nSamplesPerSec` unaligned (WAIVER-005).
                let rate = unsafe { std::ptr::addr_of!((*mix_ptr).nSamplesPerSec).read_unaligned() };
                if rate > 0 {
                    rate_opt = Some(rate);
                }
            }
        }
        // SAFETY: Activating IAudioEndpointVolume on live IMMDevice for read-only mute/level query (WAIVER-005).
        let (muted, level) = match unsafe { dev.Activate::<IAudioEndpointVolume>(CLSCTX_ALL, None) }
        {
            Ok(vol) => {
                // SAFETY: Valid COM GetMute call on live IAudioEndpointVolume (WAIVER-005).
                let m = unsafe { vol.GetMute() }.ok().map(|b| b.as_bool());
                // SAFETY: Valid COM GetMasterVolumeLevelScalar call on live IAudioEndpointVolume (WAIVER-005).
                let v = unsafe { vol.GetMasterVolumeLevelScalar() }
                    .ok()
                    .filter(|x| x.is_finite());
                (m, v)
            }
            Err(_) => (None, None),
        };
        (ch, rate_opt, muted, level)
    }

    pub(crate) fn query_endpoint_rate_mute_volume_by_id(
        endpoint_id: &str,
    ) -> (Option<u32>, Option<bool>, Option<f32>) {
        if endpoint_id.is_empty() {
            return (None, None, None);
        }
        let Ok(_com) = ScopedComGuard::enter_mta() else {
            return (None, None, None);
        };
        // SAFETY: Instantiating standard Windows MMDeviceEnumerator COM class (WAIVER-005).
        let Ok(enumerator): Result<IMMDeviceEnumerator, _> =
            (unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) })
        else {
            return (None, None, None);
        };
        let wide = HSTRING::from(endpoint_id);
        // SAFETY: Resolving live IMMDevice by endpoint ID string (WAIVER-005).
        let Ok(dev) = (unsafe { enumerator.GetDevice(&wide) }) else {
            return (None, None, None);
        };
        let (_, rate, muted, vol) = inspect_device_audio_state(&dev);
        (rate, muted, vol)
    }

    pub(super) trait CaptureProbeBackend {
        fn count(&self) -> Result<u32, String>;
        fn device_pnp_and_name(&self, idx: u32) -> Option<(Vec<String>, String)>;
        fn inspect_state(&self, idx: u32) -> (u16, Option<u32>, Option<bool>, Option<f32>);
        fn apply_unmute_and_gain(&self, idx: u32, level: f32) -> Result<(), String>;
    }

    pub(super) fn run_dualsense_capture_op(
        backend: &dyn CaptureProbeBackend,
        apply_gain: Option<f32>,
    ) -> Result<(Vec<DoctorAudioEndpoint>, Option<String>), String> {
        let count = backend.count()?;
        let mut ds_list = Vec::new();
        let mut adjusted_name = None;
        for idx in 0..count {
            let Some((hw_ids, friendly_name)) = backend.device_pnp_and_name(idx) else {
                continue;
            };
            if !is_dualsense_pnp_hardware(&hw_ids) {
                continue;
            }
            if let Some(level) = apply_gain {
                backend.apply_unmute_and_gain(idx, level)?;
                adjusted_name = Some(scrub_pii(&friendly_name));
                break;
            }
            let (channels, sample_rate_hz, muted, volume_scalar) = backend.inspect_state(idx);
            ds_list.push(DoctorAudioEndpoint {
                id: String::new(),
                friendly_name,
                is_dualsense: true,
                is_default: false,
                channels,
                sample_rate_hz,
                muted,
                volume_scalar,
            });
        }
        Ok((ds_list, adjusted_name))
    }

    struct Win32CaptureCollectionBackend {
        collection: windows::Win32::Media::Audio::IMMDeviceCollection,
    }

    impl CaptureProbeBackend for Win32CaptureCollectionBackend {
        fn count(&self) -> Result<u32, String> {
            // SAFETY: Querying capture endpoint count on live IMMDeviceCollection (WAIVER-005).
            unsafe { self.collection.GetCount() }.map_err(scrub_err)
        }

        fn device_pnp_and_name(&self, idx: u32) -> Option<(Vec<String>, String)> {
            // SAFETY: `idx < count` on live capture IMMDeviceCollection (WAIVER-005).
            let dev = unsafe { self.collection.Item(idx) }.ok()?;
            // SAFETY: Opening read-only IPropertyStore on live IMMDevice (WAIVER-005).
            let store = unsafe { dev.OpenPropertyStore(STGM_READ) }.ok()?;
            let mut hw_ids = Vec::new();
            for key in [
                PKEY_Device_InstanceId,
                PKEY_Device_HardwareIds,
                PKEY_DEVNODE_PARENT,
            ] {
                // SAFETY: Querying read-only PROPERTYKEY from live IPropertyStore (WAIVER-005).
                if let Ok(pv) = unsafe { store.GetValue(&key) } {
                    extract_pv_strings(&pv, &mut hw_ids);
                }
            }
            // SAFETY: Reading PKEY_Device_FriendlyName from live IPropertyStore (WAIVER-005).
            let friendly_name = unsafe { store.GetValue(&PKEY_Device_FriendlyName) }
                .ok()
                .map(|pv| pv.to_string())
                .unwrap_or_else(|| "DualSense Microphone".to_string());
            Some((hw_ids, friendly_name))
        }

        fn inspect_state(&self, idx: u32) -> (u16, Option<u32>, Option<bool>, Option<f32>) {
            // SAFETY: `idx < count` on live capture IMMDeviceCollection (WAIVER-005).
            match unsafe { self.collection.Item(idx) } {
                Ok(dev) => inspect_device_audio_state(&dev),
                Err(_) => (0, None, None, None),
            }
        }

        fn apply_unmute_and_gain(&self, idx: u32, level: f32) -> Result<(), String> {
            // SAFETY: `idx < count` on live capture IMMDeviceCollection (WAIVER-005).
            let dev = unsafe { self.collection.Item(idx) }.map_err(scrub_err)?;
            // SAFETY: Activating IAudioEndpointVolume strictly on Sony DualSense capture endpoint (WAIVER-005).
            let vol: IAudioEndpointVolume =
                unsafe { dev.Activate(CLSCTX_ALL, None) }.map_err(scrub_err)?;
            // SAFETY: Unmuting verified Sony DualSense capture endpoint (WAIVER-005).
            unsafe { vol.SetMute(false, std::ptr::null()) }.map_err(scrub_err)?;
            // SAFETY: Setting capture gain scalar strictly on verified Sony DualSense microphone (WAIVER-005).
            unsafe { vol.SetMasterVolumeLevelScalar(level, std::ptr::null()) }.map_err(scrub_err)
        }
    }

    pub(crate) fn dualsense_capture_op_win32(
        apply_gain: Option<f32>,
    ) -> Result<(Vec<DoctorAudioEndpoint>, Option<String>), String> {
        let _com = ScopedComGuard::enter_mta()?;
        // SAFETY: Instantiating standard Windows MMDeviceEnumerator COM class (WAIVER-005).
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }.map_err(scrub_err)?;
        // SAFETY: Enumerating active capture endpoints (WAIVER-005).
        let collection = unsafe { enumerator.EnumAudioEndpoints(eCapture, DEVICE_STATE_ACTIVE) }
            .map_err(scrub_err)?;
        let backend = Win32CaptureCollectionBackend { collection };
        run_dualsense_capture_op(&backend, apply_gain)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use windows::Win32::Foundation::{HANDLE, HWND, LPARAM};
    use windows::Win32::System::Com::CoTaskMemAlloc;
    use windows::Win32::System::Com::StructuredStorage::{
        CALPWSTR, PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0,
    };
    use windows::Win32::System::Variant::{VT_LPWSTR, VT_VECTOR};
    use windows::core::PWSTR;

    use ds5_core::ProcessWindowProbe;

    use super::win32_impl::{
        CaptureProbeBackend, CoTaskMemGuard, ScopedComGuard, ScopedHandle, enum_window_cb,
        extract_pv_strings, query_endpoint_rate_mute_volume_by_id, read_wide_ptr_bounded,
        run_dualsense_capture_op,
    };
    use super::{Win32ProcessWindowProbe, fetch_tcp_table_words_with};

    struct StubCaptureBackend;
    impl CaptureProbeBackend for StubCaptureBackend {
        fn count(&self) -> Result<u32, String> {
            Ok(3)
        }
        fn device_pnp_and_name(&self, idx: u32) -> Option<(Vec<String>, String)> {
            match idx {
                0 => None,
                1 => Some((vec!["USB\\VID_1234&PID_5678".into()], "Other Mic".into())),
                _ => Some((
                    vec!["USB\\VID_054C&PID_0CE6&MI_00".into()],
                    "Microphone (Wireless Controller)".into(),
                )),
            }
        }
        fn inspect_state(&self, _idx: u32) -> (u16, Option<u32>, Option<bool>, Option<f32>) {
            (2, Some(48_000), Some(true), Some(0.15))
        }
        fn apply_unmute_and_gain(&self, _idx: u32, level: f32) -> Result<(), String> {
            assert!((level - 0.75).abs() < 1e-6);
            Ok(())
        }
    }

    #[test]
    fn win32_raii_guards_com_sta_mta_and_propvariant_helpers_are_sound() {
        assert!(fetch_tcp_table_words_with(4, |_, size| { *size = 0; 0 }).is_none());
        if let Some(fg_pid) = Win32ProcessWindowProbe.foreground_pid() {
            let _ = Win32ProcessWindowProbe.has_visible_window(fg_pid);
        }

        // Exercise both enumeration and gain-adjustment branches of run_dualsense_capture_op
        let (caps, adj_none) = run_dualsense_capture_op(&StubCaptureBackend, None)
            .unwrap_or_else(|_| (Vec::new(), None));
        assert_eq!(caps.len(), 1);
        assert!(adj_none.is_none());
        let (_, adj_some) = run_dualsense_capture_op(&StubCaptureBackend, Some(0.75))
            .unwrap_or_else(|_| (Vec::new(), None));
        assert_eq!(adj_some.as_deref(), Some("Microphone (Wireless Controller)"));
        // Null/invalid handle guards & callback null guard
        drop(ScopedHandle(HANDLE::default()));
        // SAFETY: Exercising null HWND/LPARAM guard branch in enum_window_cb (WAIVER-005).
        let cb_res = unsafe { enum_window_cb(HWND::default(), LPARAM(0)) };
        assert!(cb_res.as_bool());

        // ScopedComGuard STA -> nested MTA (`RPC_E_CHANGED_MODE`) roundtrip on dedicated thread
        let ok = std::thread::spawn(|| {
            let _sta = ScopedComGuard::enter_sta();
            ScopedComGuard::enter_mta().is_ok()
        })
        .join()
        .unwrap_or(false);
        assert!(ok);

        // CoTaskMemGuard + read_wide_ptr_bounded
        assert!(read_wide_ptr_bounded(std::ptr::null()).is_none());
        // SAFETY: Allocating 16 bytes of COM task memory freed by CoTaskMemGuard (WAIVER-005).
        let raw = unsafe { CoTaskMemAlloc(16) }.cast::<u16>();
        assert!(!raw.is_null());
        let _guard = CoTaskMemGuard(raw);
        let text = [b'O' as u16, b'K' as u16, 0];
        // SAFETY: Copying 3 u16s (6 bytes) into 16-byte allocation `raw` (WAIVER-005).
        unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), raw, text.len()) };
        assert_eq!(read_wide_ptr_bounded(raw.cast_const()).as_deref(), Some("OK"));

        // VT_VECTOR | VT_LPWSTR extraction
        let mut hwid: Vec<u16> = "USB\\VID_054C&PID_0CE6\0".encode_utf16().collect();
        let mut elems = [PWSTR(hwid.as_mut_ptr()), PWSTR::null()];
        let pv = std::mem::ManuallyDrop::new(PROPVARIANT {
            Anonymous: PROPVARIANT_0 {
                Anonymous: std::mem::ManuallyDrop::new(PROPVARIANT_0_0 {
                    vt: VT_VECTOR | VT_LPWSTR,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: PROPVARIANT_0_0_0 {
                        calpwstr: CALPWSTR {
                            cElems: elems.len() as u32,
                            pElems: elems.as_mut_ptr(),
                        },
                    },
                }),
            },
        });
        let mut out = Vec::new();
        extract_pv_strings(&pv, &mut out);
        extract_pv_strings(&PROPVARIANT::default(), &mut out);
        assert_eq!(out, vec!["USB\\VID_054C&PID_0CE6"]);

        assert_eq!(query_endpoint_rate_mute_volume_by_id(""), (None, None, None));
        assert_eq!(
            query_endpoint_rate_mute_volume_by_id("nonexistent-endpoint-id"),
            (None, None, None)
        );
        if let Ok(eps) = ds5_audio::enumerate_wasapi_render_endpoints()
            && let Some(first) = eps.first()
        {
            let _ = query_endpoint_rate_mute_volume_by_id(&first.id);
        }
    }
}
