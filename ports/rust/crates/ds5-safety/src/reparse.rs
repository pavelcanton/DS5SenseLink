//! Fail-closed symlink, NTFS junction (`IO_REPARSE_TAG_NAME_SURROGATE`), 8.3 short-path
//! normalization (`BUG-013`), handle-safe non-reparse file open (`SEC-003`/`SEC-004`),
//! directory scan cache (`PERF-008`), and current-user SID protected DACL hardening (`SEC-001`).

use std::collections::HashSet;
use std::fs::File;
use std::path::{Component, Path, PathBuf};

use crate::error::SafetyError;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY_U32: u32 = 0x0010;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
#[cfg(windows)]
const IO_REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;

#[cfg(windows)]
fn trim_trailing_seps_preserve_root(mut wide: Vec<u16>) -> Vec<u16> {
    let is_sep = |c: u16| c == (b'\\' as u16) || c == (b'/' as u16);
    while wide.len() > 1 && is_sep(wide[wide.len() - 1]) {
        // Preserve drive root `C:\` (`[drive, ':', '\\']`) and extended root `\\?\C:\` (`len == 7`).
        if wide.len() == 3 && wide[1] == (b':' as u16) {
            break;
        }
        if wide.len() == 7
            && wide[0] == (b'\\' as u16)
            && wide[1] == (b'\\' as u16)
            && wide[2] == (b'?' as u16)
            && wide[3] == (b'\\' as u16)
            && wide[5] == (b':' as u16)
        {
            break;
        }
        wide.pop();
    }
    wide
}

/// Probes `path` for a symlink, NTFS junction, or name-surrogate reparse point while
/// distinguishing `ERROR_ACCESS_DENIED` (and other OS I/O errors) from `ReparsePointRefused` (`SEC-001`)
/// and stripping trailing separators before `FindFirstFileW` (`BUG-001`).
///
/// Returns:
/// - `Ok(false)` if `path` does not exist or is a normal file/directory (including non-surrogate
///   cloud/WOF reparse tags where `IO_REPARSE_TAG_NAME_SURROGATE` is clear).
/// - `Ok(true)` if `path` is a symlink, NTFS directory junction, or name-surrogate reparse point,
///   or contains an interior NUL.
/// - `Err(SafetyError::Io(_))` if querying `path` fails with `ERROR_ACCESS_DENIED` or another OS error.
pub fn probe_reparse_surrogate(path: &Path) -> Result<bool, SafetyError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Foundation::{
            ERROR_BAD_NETPATH, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_INVALID_NAME,
            ERROR_PATH_NOT_FOUND, GetLastError,
        };
        use windows::Win32::Storage::FileSystem::{
            FindClose, FindFirstFileW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
            WIN32_FIND_DATAW,
        };
        use windows::core::PCWSTR;

        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if raw_wide.is_empty() {
            return Ok(false);
        }
        if raw_wide.contains(&0) {
            return Ok(true);
        }
        let mut wide = trim_trailing_seps_preserve_root(raw_wide);
        wide.push(0);

        // SAFETY: [WAIVER-001] `wide` is a valid non-null NUL-terminated UTF-16 buffer alive for the call.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            // SAFETY: [WAIVER-001] Reading thread-local Win32 error immediately after failed GetFileAttributesW.
            let err = unsafe { GetLastError() };
            if matches!(
                err,
                ERROR_FILE_NOT_FOUND
                    | ERROR_PATH_NOT_FOUND
                    | ERROR_INVALID_NAME
                    | ERROR_INVALID_DRIVE
                    | ERROR_BAD_NETPATH
            ) {
                return Ok(false);
            }
            return Err(SafetyError::Io(format!(
                "failed probing path attributes (Win32 error {})",
                err.0
            )));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT_U32) == 0 {
            return Ok(false);
        }

        // Drive roots (`C:\` or `\\?\C:\`) cannot be enumerated via FindFirstFileW; if a root
        // volume carries FILE_ATTRIBUTE_REPARSE_POINT (e.g. subst/mounted volume), treat as surrogate.
        let non_nul_len = wide.len().saturating_sub(1);
        if (non_nul_len == 3 && wide[1] == (b':' as u16))
            || (non_nul_len == 7 && wide[5] == (b':' as u16))
        {
            return Ok(true);
        }

        // Inspect reparse tag via FindFirstFileW on the trailing-slash-trimmed path (BUG-001).
        let mut find_data = WIN32_FIND_DATAW::default();
        // SAFETY: [WAIVER-001] `wide` is NUL-terminated UTF-16 and `find_data` is writable stack storage.
        let handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) };
        match handle {
            Ok(h) => {
                // SAFETY: [WAIVER-001] `h` was returned by FindFirstFileW and is closed once here.
                let _ = unsafe { FindClose(h) };
                let tag = find_data.dwReserved0;
                if tag != 0 {
                    Ok((tag & IO_REPARSE_TAG_NAME_SURROGATE) != 0)
                } else {
                    Ok(true)
                }
            }
            Err(_) => Ok(true),
        }
    }
    #[cfg(not(windows))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(meta.file_type().is_symlink()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SafetyError::Io(e.to_string())),
        }
    }
}

/// Fail-closed boolean check: returns `true` if `path` is a symlink, NTFS junction, or
/// name-surrogate reparse point (or if probing an existing entry fails with an OS error).
/// Returns `false` if the path does not exist or is a non-surrogate cloud/WOF directory.
pub fn is_symlink_or_reparse_point(path: &Path) -> bool {
    probe_reparse_surrogate(path).unwrap_or(true)
}

/// Queries the current process `TokenUser` SID string (e.g. `"S-1-5-21-..."`) using
/// `GetCurrentProcess()` + `OpenProcessToken(TOKEN_QUERY)` + `GetTokenInformation(TokenUser)`
/// + `ConvertSidToStringSidW` (`SEC-001`, Zero external `OpenProcess`).
pub fn query_current_user_sid() -> Result<String, SafetyError> {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        use windows::core::PWSTR;

        let mut token = HANDLE::default();
        // SAFETY: [WAIVER-001] Querying current process pseudo-handle (`GetCurrentProcess()`) with `TOKEN_QUERY`.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|e| SafetyError::Io(format!("OpenProcessToken failed: {e}")))?;

        let mut needed = 0u32;
        // SAFETY: [WAIVER-001] Probing required byte size for `TokenUser` with null buffer (`0` length).
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 || needed > 4096 {
            // SAFETY: [WAIVER-001] Closing owned `token` handle on invalid size early return.
            let _ = unsafe { CloseHandle(token) };
            return Err(SafetyError::Io(format!(
                "unexpected TokenUser size: {needed}"
            )));
        }

        let qwords = (needed as usize).div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; qwords];
        let mut out_len = (buf.len() * size_of::<u64>()) as u32;
        // SAFETY: [WAIVER-001] `buf` is 8-byte aligned and sized `>= needed` bytes for `TOKEN_USER`.
        let info_res = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                out_len,
                &mut out_len,
            )
        };
        // SAFETY: [WAIVER-001] Closing owned `token` handle immediately after `GetTokenInformation`.
        let _ = unsafe { CloseHandle(token) };
        info_res.map_err(|e| SafetyError::Io(format!("GetTokenInformation failed: {e}")))?;
        if (out_len as usize) < size_of::<TOKEN_USER>() {
            return Err(SafetyError::Io("truncated TOKEN_USER buffer".into()));
        }

        // SAFETY: [WAIVER-001] `buf` is 8-byte aligned and populated by `GetTokenInformation(TokenUser)`.
        let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_pwstr = PWSTR::null();
        // SAFETY: [WAIVER-001] `user.User.Sid` points into live `buf`; `sid_pwstr` is freed via `LocalFree` below.
        unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_pwstr) }
            .map_err(|e| SafetyError::Io(format!("ConvertSidToStringSidW failed: {e}")))?;
        if sid_pwstr.is_null() {
            return Err(SafetyError::Io("ConvertSidToStringSidW returned null".into()));
        }
        // SAFETY: [WAIVER-001] `sid_pwstr` is valid NUL-terminated UTF-16 allocated by `ConvertSidToStringSidW`.
        let sid_res = unsafe { sid_pwstr.to_string() }
            .map_err(|e| SafetyError::Io(format!("invalid UTF-16 user SID: {e}")));
        // SAFETY: [WAIVER-001] Freeing `sid_pwstr` heap allocation from `ConvertSidToStringSidW` once.
        let _ = unsafe { LocalFree(Some(HLOCAL(sid_pwstr.0.cast()))) };

        let sid = sid_res?;
        if !sid.starts_with("S-1-") || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SafetyError::Io("malformed TokenUser SID format".into()));
        }
        Ok(sid)
    }
    #[cfg(not(windows))]
    {
        Err(SafetyError::Io(
            "Windows SID query unsupported on non-Windows target".into(),
        ))
    }
}

/// Normalizes Windows 8.3 short paths (`PROGRA~1`, `ADMINI~1`) to their canonical long path
/// via `GetLongPathNameW` so handle-path TOCTOU verification never false-positives (`BUG-013`).
pub fn normalize_win32_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows::Win32::Storage::FileSystem::GetLongPathNameW;
        use windows::core::PCWSTR;

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.is_empty() || wide.contains(&0) {
            return path.to_path_buf();
        }
        wide.push(0);
        let mut buf = vec![0u16; 512];
        // SAFETY: [WAIVER-001] `wide` is NUL-terminated UTF-16 and `buf` is valid writable storage.
        let len = unsafe { GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if len == 0 {
            return path.to_path_buf();
        }
        if (len as usize) > buf.len() {
            buf.resize(len as usize + 1, 0);
            // SAFETY: [WAIVER-001] Resized `buf` fits `len + 1` UTF-16 code units requested by `GetLongPathNameW`.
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

/// Applies an owner-only protected NTFS DACL (`D:P(A;OICI;GA;;;<UserSID>)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)`)
/// on Windows after verifying the full ancestor chain is reparse-free and that the opened handle
/// is a genuine non-reparse directory (`SEC-001`).
pub fn harden_directory_owner_only_acl(dir: &Path) -> Result<(), SafetyError> {
    refuse_symlink_or_reparse(dir)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WIN32_ERROR,
        };
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
            SetSecurityInfo,
        };
        use windows::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };
        use windows::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
        };
        use windows::core::{BOOL, PCWSTR};

        let raw_wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        if raw_wide.is_empty() || raw_wide.contains(&0) {
            return Err(SafetyError::UnsafePath(
                "invalid directory path for DACL hardening".into(),
            ));
        }
        let mut wide_path = trim_trailing_seps_preserve_root(raw_wide);
        wide_path.push(0);

        let user_sid = query_current_user_sid()?;
        let sddl_str =
            format!("D:P(A;OICI;GA;;;{user_sid})(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)\0");
        let sddl: Vec<u16> = sddl_str.encode_utf16().collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: [WAIVER-001] `sddl` is valid NUL-terminated UTF-16; allocated `sd` is freed via `LocalFree` below.
        let conv = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        };
        if conv.is_err() || sd.0.is_null() {
            return Err(SafetyError::Io(
                "failed converting current-user owner-only SDDL".into(),
            ));
        }

        let mut dacl_present = BOOL(0);
        let mut dacl_defaulted = BOOL(0);
        let mut dacl_ptr = std::ptr::null_mut();
        // SAFETY: [WAIVER-001] `sd` is a valid security descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
        };
        if got_dacl.is_err() || !dacl_present.as_bool() || dacl_ptr.is_null() {
            // SAFETY: [WAIVER-001] Freeing `sd.0` allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW` once.
            let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
            return Err(SafetyError::Io(
                "owner-only security descriptor missing DACL".into(),
            ));
        }

        // Open with `FILE_FLAG_OPEN_REPARSE_POINT` so final-component symlinks/junctions are NOT dereferenced.
        // SAFETY: [WAIVER-001] `wide_path` is NUL-terminated UTF-16; returned handle is closed before returning.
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
        let mut non_dir_err: Option<SafetyError> = None;
        let set_res: WIN32_ERROR = match handle_res {
            Ok(h) if h != INVALID_HANDLE_VALUE => {
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                // SAFETY: [WAIVER-001] `h` is a valid open handle and `info` is writable stack memory.
                let info_ok = unsafe { GetFileInformationByHandle(h, &mut info) }.is_ok();
                if !info_ok {
                    non_dir_err = Some(SafetyError::Io(
                        "GetFileInformationByHandle failed during DACL hardening".into(),
                    ));
                    WIN32_ERROR(0)
                } else if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY_U32) == 0 {
                    non_dir_err = Some(SafetyError::UnsafePath(format!(
                        "refusing to harden non-directory target: {}",
                        dir.display()
                    )));
                    WIN32_ERROR(0)
                } else if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0
                    && is_symlink_or_reparse_point(dir)
                {
                    non_dir_err = Some(SafetyError::ReparsePointRefused(
                        dir.display().to_string(),
                    ));
                    WIN32_ERROR(0)
                } else {
                    // SAFETY: [WAIVER-001] `h` is a verified directory handle with `WRITE_DAC`, and `dacl_ptr` lives inside `sd`.
                    unsafe {
                        SetSecurityInfo(
                            h,
                            SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            None,
                            None,
                            Some(dacl_ptr),
                            None,
                        )
                    }
                }
                // Close `h` unconditionally regardless of branch above.
                // (Placed in a block return below.)
                .pipe_close(h)
            }
            _ => ERROR_ACCESS_DENIED,
        };

        trait PipeClose {
            fn pipe_close(self, h: windows::Win32::Foundation::HANDLE) -> Self;
        }
        impl PipeClose for WIN32_ERROR {
            fn pipe_close(self, h: windows::Win32::Foundation::HANDLE) -> Self {
                // SAFETY: [WAIVER-001] Closing our owned directory handle `h` exactly once.
                let _ = unsafe { CloseHandle(h) };
                self
            }
        }

        // SAFETY: [WAIVER-001] `sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW` and freed once here.
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        if let Some(err) = non_dir_err {
            return Err(err);
        }
        if set_res.0 != 0 {
            return Err(SafetyError::Io(format!(
                "SetSecurityInfo failed with Win32 code {}",
                set_res.0
            )));
        }
    }
    Ok(())
}

/// Opens a regular file for reading without following symlinks/NTFS junctions (`FILE_FLAG_OPEN_REPARSE_POINT`)
/// and verifies post-open via `GetFileInformationByHandle` that the opened handle is a regular non-directory,
/// non-reparse file, with bounded jittered WinError 5/32/33 retry (`SEC-003`, `SEC-004`).
pub fn open_regular_file_no_reparse(path: &Path, max_attempts: u32) -> Result<File, SafetyError> {
    refuse_symlink_or_reparse(path)?;
    let attempts = max_attempts.clamp(1, 16);

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows::Win32::Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION,
            ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GENERIC_READ, GetLastError,
            INVALID_HANDLE_VALUE,
        };
        use windows::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
            OPEN_EXISTING,
        };
        use windows::core::PCWSTR;

        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if raw_wide.is_empty() || raw_wide.contains(&0) {
            return Err(SafetyError::UnsafePath("invalid file path".into()));
        }
        let mut wide = raw_wide;
        wide.push(0);

        let mut attempt = 0u32;
        loop {
            // SAFETY: [WAIVER-001] `wide` is valid NUL-terminated UTF-16; returned handle is verified or closed.
            let handle_res = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            };
            match handle_res {
                Ok(h) if h != INVALID_HANDLE_VALUE => {
                    let mut info = BY_HANDLE_FILE_INFORMATION::default();
                    // SAFETY: [WAIVER-001] `h` is a valid open file handle and `info` is writable stack memory.
                    let info_ok = unsafe { GetFileInformationByHandle(h, &mut info) }.is_ok();
                    if !info_ok {
                        // SAFETY: [WAIVER-001] Closing `h` on `GetFileInformationByHandle` failure.
                        let _ = unsafe { CloseHandle(h) };
                        return Err(SafetyError::Io(
                            "GetFileInformationByHandle failed".into(),
                        ));
                    }
                    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0 {
                        // SAFETY: [WAIVER-001] Closing `h` when opened target is a reparse point.
                        let _ = unsafe { CloseHandle(h) };
                        return Err(SafetyError::ReparsePointRefused(
                            path.display().to_string(),
                        ));
                    }
                    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY_U32) != 0 {
                        // SAFETY: [WAIVER-001] Closing `h` when opened target is a directory rather than a regular file.
                        let _ = unsafe { CloseHandle(h) };
                        return Err(SafetyError::UnsafePath(format!(
                            "expected regular file, found directory: {}",
                            path.display()
                        )));
                    }
                    // Re-verify ancestor chain did not swap to a junction concurrently before open.
                    if let Err(e) = refuse_symlink_or_reparse(path) {
                        // SAFETY: [WAIVER-001] Closing `h` when post-open ancestor reparse check fails.
                        let _ = unsafe { CloseHandle(h) };
                        return Err(e);
                    }
                    // SAFETY: [WAIVER-001] `h` is a uniquely owned valid Win32 file handle transferred to `std::fs::File`.
                    return Ok(unsafe { File::from_raw_handle(h.0) });
                }
                _ => {
                    // SAFETY: [WAIVER-001] Reading thread-local Win32 error immediately after failed `CreateFileW`.
                    let err = unsafe { GetLastError() };
                    let is_lock = matches!(
                        err,
                        ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION
                    );
                    if attempt + 1 < attempts && is_lock {
                        let delay_ms = 10u64.saturating_mul(1u64 << attempt.min(4))
                            + (u64::from(std::process::id())
                                .wrapping_add(u64::from(attempt).wrapping_mul(17)))
                                % 13;
                        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                        attempt += 1;
                        continue;
                    }
                    if matches!(err, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                        return Err(SafetyError::Io(format!(
                            "file not found: {}",
                            path.display()
                        )));
                    }
                    return Err(SafetyError::Io(format!(
                        "failed opening regular file (Win32 error {})",
                        err.0
                    )));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = attempts;
        let meta =
            std::fs::symlink_metadata(path).map_err(|e| SafetyError::Io(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(SafetyError::ReparsePointRefused(
                path.display().to_string(),
            ));
        }
        if !meta.is_file() {
            return Err(SafetyError::UnsafePath(format!(
                "expected regular file: {}",
                path.display()
            )));
        }
        File::open(path).map_err(|e| SafetyError::Io(e.to_string()))
    }
}

/// Bounded per-scan cache of validated non-reparse directories (eliminates repeated stat calls, `PERF-008`).
#[derive(Debug, Default)]
pub struct DirScanCache {
    safe_dirs: HashSet<PathBuf>,
}

impl DirScanCache {
    pub fn is_safe_dir(&mut self, dir: &Path) -> bool {
        if self.safe_dirs.contains(dir) {
            return true;
        }
        if !has_reparse_component(dir)
            && std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        {
            if self.safe_dirs.len() < 2048 {
                self.safe_dirs.insert(dir.to_path_buf());
            }
            return true;
        }
        false
    }
}

fn check_reparse_components(path: &Path) -> Result<bool, SafetyError> {
    let mut cursor = PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        if matches!(comp, Component::Normal(_) | Component::RootDir)
            && probe_reparse_surrogate(&cursor)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` if ANY ancestor or leaf component of `path` is a symlink or NTFS junction
/// (or fails closed `true` on OS probe failure).
pub fn has_reparse_component(path: &Path) -> bool {
    check_reparse_components(path).unwrap_or(true)
}

/// Fail-closed guard refusing any symlink, NTFS junction, or ancestor reparse point while
/// preserving distinct `SafetyError::Io` diagnostics on `ERROR_ACCESS_DENIED` (`SEC-001`).
pub fn refuse_symlink_or_reparse(path: &Path) -> Result<(), SafetyError> {
    if check_reparse_components(path)? {
        return Err(SafetyError::ReparsePointRefused(
            path.display().to_string(),
        ));
    }
    Ok(())
}

/// Safely create `dir` and all missing ancestors one component at a time,
/// rejecting `ParentDir` (`..`) traversal, verifying `AlreadyExists` races resolve to real
/// non-reparse directories, and checking BEFORE and AFTER each step (`SEC-003`).
pub fn ensure_safe_dir_all(dir: &Path) -> Result<(), SafetyError> {
    if dir.as_os_str().is_empty() {
        return Err(SafetyError::UnsafePath("empty directory path".into()));
    }
    for comp in dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SafetyError::UnsafePath(format!(
                "ParentDir ('..') traversal refused in ensure_safe_dir_all: {}",
                dir.display()
            )));
        }
    }
    refuse_symlink_or_reparse(dir)?;

    let mut cursor = PathBuf::new();
    for comp in dir.components() {
        cursor.push(comp.as_os_str());
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        if probe_reparse_surrogate(&cursor)? {
            return Err(SafetyError::ReparsePointRefused(
                cursor.display().to_string(),
            ));
        }
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || probe_reparse_surrogate(&cursor)? {
                    return Err(SafetyError::ReparsePointRefused(
                        cursor.display().to_string(),
                    ));
                }
                if !meta.is_dir() {
                    return Err(SafetyError::UnsafePath(format!(
                        "expected directory at {}",
                        cursor.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&cursor) {
                    Ok(()) => {}
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(ce) => return Err(SafetyError::Io(ce.to_string())),
                }
                let post_meta = std::fs::symlink_metadata(&cursor)
                    .map_err(|me| SafetyError::Io(me.to_string()))?;
                if post_meta.file_type().is_symlink() || probe_reparse_surrogate(&cursor)? {
                    return Err(SafetyError::ReparsePointRefused(
                        cursor.display().to_string(),
                    ));
                }
                if !post_meta.is_dir() {
                    return Err(SafetyError::UnsafePath(format!(
                        "concurrent non-directory collision at {}",
                        cursor.display()
                    )));
                }
            }
            Err(e) => return Err(SafetyError::Io(e.to_string())),
        }
    }
    Ok(())
}
