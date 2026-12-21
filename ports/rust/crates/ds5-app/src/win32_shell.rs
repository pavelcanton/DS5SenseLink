//! Isolated Win32 shell/console/dialog helpers for `ds5-app` (WAIVER-006).
//! Strictly obeys the ZERO `OpenProcess` hardware/security invariant (uses Toolhelp32 via `ds5-doctor`).

use std::path::PathBuf;

use ds5_core::automation::ProcessWindowProbe;
use ds5_doctor::Win32ProcessWindowProbe;

/// Checks whether a PID is currently running using read-only Toolhelp32 snapshot (ZERO `OpenProcess`, BUG-016).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Win32ProcessWindowProbe
        .list_running_exes()
        .iter()
        .any(|(p, _)| *p == pid)
}

/// Attaches to the parent console when invoked with CLI flags so a GUI-subsystem binary prints CLI stdout cleanly.
#[cfg(windows)]
pub fn attach_parent_console_if_cli() {
    if std::env::args_os().len() <= 1 {
        return;
    }
    use windows::Win32::Storage::FileSystem::{FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType};
    use windows::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };

    // SAFETY: GetStdHandle/GetFileType/AttachConsole are read-only process-console queries
    // and optional parent-console attachment for CLI invocations (WAIVER-006).
    unsafe {
        let out_redirected = GetStdHandle(STD_OUTPUT_HANDLE)
            .map(|h| !h.is_invalid() && matches!(GetFileType(h), FILE_TYPE_PIPE | FILE_TYPE_DISK))
            .unwrap_or(false);
        let err_redirected = GetStdHandle(STD_ERROR_HANDLE)
            .map(|h| !h.is_invalid() && matches!(GetFileType(h), FILE_TYPE_PIPE | FILE_TYPE_DISK))
            .unwrap_or(false);
        if !out_redirected || !err_redirected {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(windows))]
pub fn attach_parent_console_if_cli() {}

/// Opens the native Win32 `.zip` file dialog (`GetOpenFileNameW`) for local mod archive staging.
#[cfg(windows)]
pub fn pick_local_zip_file() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStringExt;

    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let filter: Vec<u16> = "Mod Archive (*.zip)\0*.zip\0\0".encode_utf16().collect();
    let title: Vec<u16> = "Select Local Mod Archive (.zip)\0".encode_utf16().collect();
    let mut file_buf = [0u16; 1024];

    let mut ofn = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };

    // SAFETY: `ofn` points strictly to stack-resident UTF-16 buffers (`filter`, `title`, `file_buf`)
    // that outlive the synchronous `GetOpenFileNameW` call (WAIVER-006).
    let ok = unsafe { GetOpenFileNameW(&mut ofn) }.as_bool();
    if !ok {
        return None;
    }
    let nul = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    if nul == 0 {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&file_buf[..nul])))
}

#[cfg(not(windows))]
pub fn pick_local_zip_file() -> Option<PathBuf> {
    None
}
