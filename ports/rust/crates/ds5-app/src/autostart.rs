//! Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart manager
//! (`SEC-025`, `TEST-001`, `TEST-012`: strict path & reparse validation, `RegCreateKeyExW`,
//! propagated `RegDeleteValueW` errors, dynamic `RegQueryValueExW` sizing, injectable backend).

use std::path::{Path, PathBuf};

use ds5_gui::AutostartController;
use ds5_safety::net::validate_port;
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::refuse_symlink_or_reparse;

pub const DEFAULT_HKCU_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const DEFAULT_AUTOSTART_VALUE_NAME: &str = "DualSenseBridge";

/// Injectable registry backend seam for deterministic `autostart` unit & error-path tests (`TEST-012`).
pub trait AutostartRegistryBackend {
    fn write_run_command(&self, command: &str) -> Result<(), String>;
    fn delete_run_command(&self) -> Result<(), String>;
    fn read_run_command(&self) -> Result<Option<String>, String>;
}

/// Production Win32 `HKCU` registry adapter (defaults to `Software\Microsoft\Windows\CurrentVersion\Run`,
/// and supports isolated HKCU test subkeys so live Win32 registry tests never touch user autostart).
#[derive(Debug, Clone)]
pub struct Win32AutostartRegistry {
    subkey: String,
    value_name: String,
}

impl Default for Win32AutostartRegistry {
    fn default() -> Self {
        Self::production()
    }
}

impl Win32AutostartRegistry {
    pub fn production() -> Self {
        Self {
            subkey: DEFAULT_HKCU_RUN_SUBKEY.to_string(),
            value_name: DEFAULT_AUTOSTART_VALUE_NAME.to_string(),
        }
    }

    pub fn with_hkcu_target(subkey: impl Into<String>, value_name: impl Into<String>) -> Self {
        Self {
            subkey: subkey.into(),
            value_name: value_name.into(),
        }
    }

    /// Removes an isolated test subkey under `HKCU` (refuses touching production `Run` key).
    pub fn remove_isolated_test_subkey(&self) -> Result<(), String> {
        if self.subkey.eq_ignore_ascii_case(DEFAULT_HKCU_RUN_SUBKEY) {
            return Err("refusing to delete production HKCU Run subkey".into());
        }
        #[cfg(windows)]
        {
            win32_reg::delete_hkcu_subkey(&self.subkey)
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }
}

impl AutostartRegistryBackend for Win32AutostartRegistry {
    fn write_run_command(&self, command: &str) -> Result<(), String> {
        #[cfg(windows)]
        {
            win32_reg::write_run_value(&self.subkey, &self.value_name, command)
        }
        #[cfg(not(windows))]
        {
            let _ = command;
            Err("Windows autostart is only available on Windows".into())
        }
    }

    fn delete_run_command(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            win32_reg::delete_run_value(&self.subkey, &self.value_name)
        }
        #[cfg(not(windows))]
        {
            Err("Windows autostart is only available on Windows".into())
        }
    }

    fn read_run_command(&self) -> Result<Option<String>, String> {
        #[cfg(windows)]
        {
            win32_reg::read_run_value(&self.subkey, &self.value_name)
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }
}

/// Strictly validates an executable path for `HKCU\...\Run` command formatting (`SEC-025`):
/// rejects empty/relative paths, interior NUL or control characters, double quotes, trailing
/// slashes/backslashes (which escape closing `"` in `CommandLineToArgvW`), and symlinks/reparse points.
pub fn validate_autostart_exe_path(exe_path: &Path) -> Result<String, String> {
    let Some(exe_str) = exe_path.to_str() else {
        return Err("executable path is not valid UTF-8".into());
    };
    let trimmed = exe_str.trim();
    if trimmed.is_empty() || trimmed != exe_str {
        return Err(
            "executable path must be non-empty and free of leading/trailing whitespace".into(),
        );
    }
    if !exe_path.is_absolute() {
        return Err("executable path must be an absolute path".into());
    }
    if exe_str.ends_with('\\') || exe_str.ends_with('/') {
        return Err("executable path must not end with a trailing path separator".into());
    }
    if exe_str
        .chars()
        .any(|c| c == '"' || c == '\0' || c.is_control())
    {
        return Err("invalid executable path characters (quotes or control chars refused)".into());
    }
    refuse_symlink_or_reparse(exe_path).map_err(|e| scrub_pii(&e.to_string()))?;
    let meta = std::fs::symlink_metadata(exe_path)
        .map_err(|e| scrub_pii(&format!("executable path is inaccessible: {e}")))?;
    if !meta.is_file() {
        return Err("executable path must reference an existing regular file".into());
    }
    Ok(exe_str.to_string())
}

pub fn format_autostart_command(
    exe_path: &Path,
    overlay: bool,
    overlay_port: u16,
) -> Result<String, String> {
    validate_port(overlay_port, false).map_err(|e| scrub_pii(&e.to_string()))?;
    let exe_str = validate_autostart_exe_path(exe_path)?;
    if overlay {
        Ok(format!(
            "\"{exe_str}\" serve --tray --minimized --overlay --overlay-port {overlay_port}"
        ))
    } else {
        Ok(format!("\"{exe_str}\" serve --tray --minimized"))
    }
}

pub fn set_autostart_with_backend<B: AutostartRegistryBackend>(
    backend: &B,
    exe_override: Option<&Path>,
    enabled: bool,
    overlay: bool,
    overlay_port: u16,
) -> Result<String, String> {
    if enabled {
        let resolved;
        let exe_path = match exe_override {
            Some(p) => p,
            None => {
                resolved = std::env::current_exe().map_err(|e| scrub_pii(&e.to_string()))?;
                resolved.as_path()
            }
        };
        if !exe_path.is_file() {
            return Err("executable path does not point to an existing regular file".into());
        }
        let cmd = format_autostart_command(exe_path, overlay, overlay_port)?;
        backend.write_run_command(&cmd)?;
        Ok(cmd)
    } else {
        backend.delete_run_command()?;
        Ok("Autostart disabled".into())
    }
}

pub fn set_autostart(enabled: bool, overlay: bool, overlay_port: u16) -> Result<String, String> {
    set_autostart_with_backend(
        &Win32AutostartRegistry::production(),
        None,
        enabled,
        overlay,
        overlay_port,
    )
}

pub fn read_autostart_status_with_backend<B: AutostartRegistryBackend>(
    backend: &B,
) -> Result<Option<String>, String> {
    backend.read_run_command()
}

pub fn read_autostart_status() -> Option<String> {
    read_autostart_status_with_backend(&Win32AutostartRegistry::production())
        .ok()
        .flatten()
}

/// Adapter implementing `ds5_gui::AutostartController` over any `AutostartRegistryBackend`.
/// Production mode strictly uses `HKCU\...\Run` and `std::env::current_exe()` (zero arbitrary paths).
#[derive(Debug, Clone)]
pub struct RegistryAutostartController<B: AutostartRegistryBackend + Send + Sync> {
    backend: B,
    exe_override: Option<PathBuf>,
}

/// Production HKCU-only `AutostartController` backed by `Win32AutostartRegistry` + `current_exe()`.
pub type Win32AutostartController = RegistryAutostartController<Win32AutostartRegistry>;

impl Win32AutostartController {
    pub fn production() -> Self {
        Self {
            backend: Win32AutostartRegistry::production(),
            exe_override: None,
        }
    }
}

impl<B: AutostartRegistryBackend + Send + Sync> RegistryAutostartController<B> {
    /// Creates an autostart controller over an injectable registry backend (for hermetic tests
    /// that must never mutate the host Windows registry).
    pub fn with_backend(backend: B, exe_override: Option<PathBuf>) -> Self {
        Self {
            backend,
            exe_override,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: AutostartRegistryBackend + Send + Sync> AutostartController
    for RegistryAutostartController<B>
{
    fn is_enabled(&self) -> Result<bool, String> {
        read_autostart_status_with_backend(&self.backend).map(|v| v.is_some())
    }

    fn set_enabled(&self, enabled: bool) -> Result<bool, String> {
        set_autostart_with_backend(
            &self.backend,
            self.exe_override.as_deref(),
            enabled,
            false,
            8765,
        )?;
        Ok(enabled)
    }
}

#[cfg(windows)]
mod win32_reg {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use ds5_safety::pii::scrub_pii;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, WIN32_ERROR};
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
        REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::core::{HSTRING, PCWSTR};

    const MAX_RUN_VALUE_BYTES: u32 = 128 * 1024;

    struct ScopedHkey(HKEY);

    impl Drop for ScopedHkey {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Closing owned HKCU registry handle opened in this module once (WAIVER-006).
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    pub(crate) fn delete_hkcu_subkey(subkey: &str) -> Result<(), String> {
        let wide_sub = HSTRING::from(subkey);
        // SAFETY: Deleting isolated test subkey under HKEY_CURRENT_USER (WAIVER-006).
        let rc = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, &wide_sub) };
        if rc == WIN32_ERROR(0) || rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("RegDeleteKeyW failed (Win32 error {})", rc.0))
        }
    }

    pub(crate) fn write_run_value(
        subkey: &str,
        value_name: &str,
        command: &str,
    ) -> Result<(), String> {
        if command.contains('\0') || subkey.contains('\0') || value_name.contains('\0') {
            return Err("autostart registry arguments must not contain interior NUL".into());
        }
        let wide_sub = HSTRING::from(subkey);
        let wide_val = HSTRING::from(value_name);
        let mut hkey = HKEY::default();
        // SAFETY: Creating or opening non-volatile HKCU subkey for write; closed by ScopedHkey (WAIVER-006).
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                &wide_sub,
                Some(0),
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
        };
        if rc != WIN32_ERROR(0) {
            return Err(format!("RegCreateKeyExW failed (Win32 error {})", rc.0));
        }
        let _guard = ScopedHkey(hkey);

        let mut bytes = Vec::with_capacity((command.len() + 1) * 2);
        for unit in command.encode_utf16().chain(std::iter::once(0u16)) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        // SAFETY: Writing NUL-terminated UTF-16 REG_SZ byte slice to live owned `hkey` (WAIVER-006).
        let set_rc = unsafe { RegSetValueExW(hkey, &wide_val, Some(0), REG_SZ, Some(&bytes)) };
        if set_rc != WIN32_ERROR(0) {
            return Err(format!("RegSetValueExW failed (Win32 error {})", set_rc.0));
        }
        Ok(())
    }

    pub(crate) fn delete_run_value(subkey: &str, value_name: &str) -> Result<(), String> {
        let wide_sub = HSTRING::from(subkey);
        let wide_val = HSTRING::from(value_name);
        let mut hkey = HKEY::default();
        // SAFETY: Opening HKCU subkey for value deletion; closed by ScopedHkey on success (WAIVER-006).
        let open_rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                &wide_sub,
                Some(0),
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if open_rc != WIN32_ERROR(0) {
            return Err(scrub_pii(&format!(
                "RegOpenKeyExW failed on autostart disable (Win32 error {})",
                open_rc.0
            )));
        }
        let _guard = ScopedHkey(hkey);
        // SAFETY: Deleting autostart value from live owned `hkey` (WAIVER-006).
        let del_rc = unsafe { RegDeleteValueW(hkey, &wide_val) };
        if del_rc == WIN32_ERROR(0) || del_rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(scrub_pii(&format!(
                "RegDeleteValueW failed on autostart disable (Win32 error {})",
                del_rc.0
            )))
        }
    }

    pub(crate) fn read_run_value(subkey: &str, value_name: &str) -> Result<Option<String>, String> {
        let wide_sub = HSTRING::from(subkey);
        let wide_val = HSTRING::from(value_name);
        let mut hkey = HKEY::default();
        // SAFETY: Read-only HKCU subkey open; closed by ScopedHkey on success (WAIVER-006).
        let open_rc = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, &wide_sub, Some(0), KEY_READ, &mut hkey)
        };
        if open_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_rc != WIN32_ERROR(0) {
            return Err(format!("RegOpenKeyExW read failed (Win32 error {})", open_rc.0));
        }
        let _guard = ScopedHkey(hkey);

        let mut val_type = REG_VALUE_TYPE(0);
        let mut byte_len = 0u32;
        // SAFETY: Two-call dynamic sizing probe (`lpdata = None`) into stack `val_type`/`byte_len` (WAIVER-006).
        let probe_rc = unsafe {
            RegQueryValueExW(
                hkey,
                &wide_val,
                None,
                Some(&mut val_type),
                None,
                Some(&mut byte_len),
            )
        };
        if probe_rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if probe_rc != WIN32_ERROR(0) && probe_rc != ERROR_MORE_DATA {
            return Err(format!(
                "RegQueryValueExW size probe failed (Win32 error {})",
                probe_rc.0
            ));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }
        if byte_len == 0 {
            return Ok(Some(String::new()));
        }

        let mut cap = byte_len.saturating_add(4);
        for _ in 0..3 {
            if cap > MAX_RUN_VALUE_BYTES {
                return Err("HKCU Run value exceeds 128 KiB safety cap".into());
            }
            let mut raw = vec![0u8; cap as usize];
            let mut actual = cap;
            // SAFETY: Querying REG_SZ bytes into heap `raw` of exact capacity `actual` (WAIVER-006).
            let rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    &wide_val,
                    None,
                    Some(&mut val_type),
                    Some(raw.as_mut_ptr()),
                    Some(&mut actual),
                )
            };
            if rc == ERROR_MORE_DATA {
                cap = actual.max(cap.saturating_mul(2)).saturating_add(4);
                continue;
            }
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc != WIN32_ERROR(0) {
                return Err(format!("RegQueryValueExW read failed (Win32 error {})", rc.0));
            }
            let used = (actual as usize).min(raw.len());
            let pair_count = used / 2;
            let mut wide = Vec::with_capacity(pair_count);
            for &[lo, hi] in raw[..pair_count * 2].as_chunks::<2>().0 {
                let u = u16::from_le_bytes([lo, hi]);
                if u == 0 {
                    break;
                }
                wide.push(u);
            }
            return Ok(Some(
                OsString::from_wide(&wide).to_string_lossy().into_owned(),
            ));
        }
        Err("RegQueryValueExW repeatedly returned ERROR_MORE_DATA".into())
    }
}
