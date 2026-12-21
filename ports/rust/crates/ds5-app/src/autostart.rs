//! Windows HKCU Run autostart manager (strictly blocks forbidden port 3240).

use std::path::Path;

use ds5_safety::net::validate_port;

pub fn format_autostart_command(
    exe_path: &Path,
    overlay: bool,
    overlay_port: u16,
) -> Result<String, String> {
    validate_port(overlay_port, false).map_err(|e| e.to_string())?;
    let exe_str = exe_path.to_string_lossy();
    if exe_str.contains('"') || exe_str.contains('\n') || exe_str.contains('\r') {
        return Err("invalid executable path characters".into());
    }
    if overlay {
        Ok(format!(
            "\"{exe_str}\" serve --tray --minimized --overlay --overlay-port {overlay_port}"
        ))
    } else {
        Ok(format!("\"{exe_str}\" serve --tray --minimized"))
    }
}

pub fn set_autostart(enabled: bool, overlay: bool, overlay_port: u16) -> Result<String, String> {
    #[cfg(windows)]
    {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format_autostart_command(&exe, overlay, overlay_port)?;
            win32_reg::write_run_value(&cmd)?;
            Ok(cmd)
        } else {
            win32_reg::delete_run_value()?;
            Ok("Autostart disabled".into())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (enabled, overlay, overlay_port);
        Err("Windows autostart is only available on Windows".into())
    }
}

pub fn read_autostart_status() -> Option<String> {
    #[cfg(windows)]
    {
        win32_reg::read_run_value()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win32_reg {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
        RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
    };
    use windows::core::w;

    const RUN_KEY: windows::core::PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
    const VAL_NAME: windows::core::PCWSTR = w!("DualSenseBridge");

    pub(crate) fn write_run_value(command: &str) -> Result<(), String> {
        let mut hkey = HKEY::default();
        // SAFETY: Opening HKCU Run key for write (WAIVER-006).
        unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                RUN_KEY,
                Some(0),
                KEY_SET_VALUE,
                &mut hkey,
            )
        }
        .ok()
        .map_err(|e| format!("RegOpenKeyExW failed: {e}"))?;
        let wide: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: Casting UTF-16 slice to byte slice of exact length `wide.len() * 2` (WAIVER-006).
        let bytes =
            unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), wide.len() * 2) };
        // SAFETY: Writing REG_SZ value to opened HKCU key (WAIVER-006).
        let res = unsafe { RegSetValueExW(hkey, VAL_NAME, Some(0), REG_SZ, Some(bytes)) };
        // SAFETY: Closing opened registry key (WAIVER-006).
        let _ = unsafe { RegCloseKey(hkey) };
        res.ok().map_err(|e| format!("RegSetValueExW failed: {e}"))
    }

    pub(crate) fn delete_run_value() -> Result<(), String> {
        let mut hkey = HKEY::default();
        // SAFETY: Opening HKCU Run key for delete (WAIVER-006).
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                RUN_KEY,
                Some(0),
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if opened.is_err() {
            return Ok(());
        }
        // SAFETY: Deleting autostart value if present (WAIVER-006).
        let _ = unsafe { RegDeleteValueW(hkey, VAL_NAME) };
        // SAFETY: Closing opened registry key (WAIVER-006).
        let _ = unsafe { RegCloseKey(hkey) };
        Ok(())
    }

    pub(crate) fn read_run_value() -> Option<String> {
        let mut hkey = HKEY::default();
        // SAFETY: Read-only HKCU Run key open (WAIVER-006).
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY, Some(0), KEY_READ, &mut hkey) }
            .ok()
            .ok()?;
        let mut buf = [0u16; 1024];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: Querying REG_SZ value into stack UTF-16 buffer (WAIVER-006).
        let res = unsafe {
            RegGetValueW(
                hkey,
                windows::core::PCWSTR::null(),
                VAL_NAME,
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut bytes),
            )
        };
        // SAFETY: Closing opened registry key (WAIVER-006).
        let _ = unsafe { RegCloseKey(hkey) };
        if res.is_err() {
            return None;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(
            OsString::from_wide(&buf[..nul])
                .to_string_lossy()
                .into_owned(),
        )
    }
}
