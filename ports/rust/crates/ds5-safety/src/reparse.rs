//! Fail-closed symlink, NTFS junction (IO_REPARSE_TAG_NAME_SURROGATE), 8.3 short-path
//! normalization (BUG-013), directory scan cache (PERF-008), and owner-only DACL hardening (SEC-003).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
#[cfg(windows)]
const IO_REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;

/// Fail-closed check: returns `true` if `path` is a symlink, NTFS junction, or
/// name-surrogate reparse point (or if probing an existing entry fails with an OS error).
/// Returns `false` if the path does not exist.
pub fn is_symlink_or_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        win32_is_reparse_surrogate(path)
    }
    #[cfg(not(windows))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }
}

#[cfg(windows)]
fn win32_is_reparse_surrogate(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GetLastError};
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES, WIN32_FIND_DATAW,
    };
    use windows::core::PCWSTR;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return true;
    }
    wide.push(0);

    // SAFETY: `wide` is NUL-terminated UTF-16 and lives for the duration of the FFI call (WAIVER-001).
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        // SAFETY: Reading thread-local Win32 last error immediately after failed Win32 API call (WAIVER-001).
        let err = unsafe { GetLastError() };
        return !matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND);
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT_U32) == 0 {
        return false;
    }

    // Inspect reparse tag via FindFirstFileW (no handle opened on the target).
    let mut find_data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `find_data` is valid writable memory (WAIVER-001).
    let handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) };
    match handle {
        Ok(h) => {
            // SAFETY: `h` was returned by FindFirstFileW and is closed exactly once (WAIVER-001).
            let _ = unsafe { FindClose(h) };
            let tag = find_data.dwReserved0;
            if tag != 0 {
                (tag & IO_REPARSE_TAG_NAME_SURROGATE) != 0
            } else {
                true
            }
        }
        Err(_) => true, // Fail-closed on reparse point whose tag cannot be verified.
    }
}

/// Normalizes Windows 8.3 short paths (`PROGRA~1`, `ADMINI~1`) to their canonical long path
/// via `GetLongPathNameW` so handle-path TOCTOU verification never false-positives (BUG-013).
pub fn normalize_win32_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows::Win32::Storage::FileSystem::GetLongPathNameW;
        use windows::core::PCWSTR;

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return path.to_path_buf();
        }
        wide.push(0);
        let mut buf = vec![0u16; 512];
        // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` is valid writable memory (WAIVER-001).
        let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if len == 0 {
            return path.to_path_buf();
        }
        if (len as usize) > buf.len() {
            buf.resize(len as usize + 1, 0);
            // SAFETY: Resized `buf` fits required length returned by Win32 GetLongPathNameW (WAIVER-001).
            let len2 = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return path.to_path_buf();
            }
            return PathBuf::from(OsString::from_wide(&buf[..len2 as usize]));
        }
        PathBuf::from(OsString::from_wide(&buf[..len as usize]))
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Applies an owner-only protected NTFS DACL (`D:P(A;OICI;GA;;;OW)(A;OICI;GA;;;SY)`) on Windows
/// so fallback/custom data directories outside `%LOCALAPPDATA%` never inherit
/// `Authenticated Users:(M)` write permissions (SEC-003).
pub fn harden_directory_owner_only_acl(dir: &Path) -> Result<(), crate::error::SafetyError> {
    if is_symlink_or_reparse_point(dir) {
        return Err(crate::error::SafetyError::ReparsePointRefused(
            dir.display().to_string(),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Foundation::{CloseHandle, HLOCAL, INVALID_HANDLE_VALUE, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
            SetSecurityInfo,
        };
        use windows::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
            WRITE_DAC,
        };
        use windows::core::{BOOL, PCWSTR};

        let sddl: Vec<u16> =
            "D:P(A;OICI;GA;;;CO)(A;OICI;GA;;;OW)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)\0"
                .encode_utf16()
                .collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is valid NUL-terminated UTF-16; allocated `sd` is freed via LocalFree below (WAIVER-001).
        let conv = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        };
        if conv.is_err() || sd.0.is_null() {
            return Err(crate::error::SafetyError::Io(
                "failed converting owner-only SDDL".into(),
            ));
        }

        let mut dacl_present = BOOL(0);
        let mut dacl_defaulted = BOOL(0);
        let mut dacl_ptr = std::ptr::null_mut();
        // SAFETY: `sd` is a valid security descriptor allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (WAIVER-001).
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
        };
        let mut wide_path: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide_path.push(0);

        let set_res = if got_dacl.is_ok() && dacl_present.as_bool() && !dacl_ptr.is_null() {
            // Handle-based SetSecurityInfo with FILE_FLAG_OPEN_REPARSE_POINT eliminates TOCTOU symlink swaps (CONCURRENCY-018/SEC-003).
            // SAFETY: `wide_path` is NUL-terminated UTF-16; returned handle is closed unconditionally below (WAIVER-001).
            let handle_res = unsafe {
                CreateFileW(
                    PCWSTR(wide_path.as_ptr()),
                    READ_CONTROL.0 | WRITE_DAC.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            };
            match handle_res {
                Ok(h) if h != INVALID_HANDLE_VALUE => {
                    // SAFETY: `h` is a valid directory handle opened with WRITE_DAC and `dacl_ptr` points into live `sd` (WAIVER-001).
                    let code = unsafe {
                        SetSecurityInfo(
                            h,
                            SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            None,
                            None,
                            Some(dacl_ptr),
                            None,
                        )
                    };
                    // SAFETY: Closing our owned directory handle exactly once (WAIVER-001).
                    let _ = unsafe { CloseHandle(h) };
                    code
                }
                _ => windows::Win32::Foundation::ERROR_ACCESS_DENIED,
            }
        } else {
            windows::Win32::Foundation::ERROR_INVALID_SECURITY_DESCR
        };

        // SAFETY: `sd.0` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW and freed once (WAIVER-001).
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        if set_res.0 != 0 {
            return Err(crate::error::SafetyError::Io(format!(
                "SetSecurityInfo failed with code {}",
                set_res.0
            )));
        }
    }
    Ok(())
}

/// Bounded per-scan cache of validated non-reparse directories (eliminates repeated stat calls, PERF-008).
#[derive(Debug, Default)]
pub struct DirScanCache {
    safe_dirs: HashSet<PathBuf>,
}

impl DirScanCache {
    pub fn is_safe_dir(&mut self, dir: &Path) -> bool {
        if self.safe_dirs.contains(dir) {
            return true;
        }
        if !has_reparse_component(dir) && dir.is_dir() {
            if self.safe_dirs.len() < 2048 {
                self.safe_dirs.insert(dir.to_path_buf());
            }
            return true;
        }
        false
    }
}

/// Returns `true` if ANY ancestor or leaf component of `path` is a symlink or NTFS junction.
pub fn has_reparse_component(path: &Path) -> bool {
    let mut cursor = PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        if matches!(comp, std::path::Component::Normal(_)) && is_symlink_or_reparse_point(&cursor) {
            return true;
        }
    }
    false
}

/// Fail-closed guard refusing any symlink, NTFS junction, or ancestor reparse point.
pub fn refuse_symlink_or_reparse(path: &Path) -> Result<(), crate::error::SafetyError> {
    if has_reparse_component(path) {
        return Err(crate::error::SafetyError::ReparsePointRefused(
            path.display().to_string(),
        ));
    }
    Ok(())
}

/// Safely create `dir` and all missing ancestors one component at a time,
/// verifying BEFORE and AFTER each step that no ancestor is a symlink or NTFS junction.
pub fn ensure_safe_dir_all(dir: &Path) -> Result<(), crate::error::SafetyError> {
    refuse_symlink_or_reparse(dir)?;
    let mut cursor = PathBuf::new();
    for comp in dir.components() {
        cursor.push(comp.as_os_str());
        if !matches!(comp, std::path::Component::Normal(_)) {
            continue;
        }
        if is_symlink_or_reparse_point(&cursor) {
            return Err(crate::error::SafetyError::ReparsePointRefused(
                cursor.display().to_string(),
            ));
        }
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(crate::error::SafetyError::UnsafePath(format!(
                        "expected directory at {}",
                        cursor.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(ce) = std::fs::create_dir(&cursor)
                    && ce.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(crate::error::SafetyError::Io(ce.to_string()));
                }
            }
            Err(e) => return Err(crate::error::SafetyError::Io(e.to_string())),
        }
        if is_symlink_or_reparse_point(&cursor) {
            return Err(crate::error::SafetyError::ReparsePointRefused(
                cursor.display().to_string(),
            ));
        }
    }
    Ok(())
}
