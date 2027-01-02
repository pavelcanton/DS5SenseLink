//! Isolated Win32 shell/console/dialog/DLL-hardening/clipboard helpers for `ds5-app` (`WAIVER-006`).
//! Strictly obeys the ZERO `OpenProcess` / ZERO `GetWindowTextW` / ZERO `SendInput` / ZERO hooks
//! hardware & anti-cheat invariants (`SEC-022`, `CONCURRENCY-012`, `CONCURRENCY-015`, `TEST-012`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use ds5_core::automation::ProcessWindowProbe;
use ds5_doctor::Win32ProcessWindowProbe;

pub const LONG_PATH_UTF16_CAP: usize = 32_768;

static CTRL_SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static CTRL_SHUTDOWN_NOTIFY: OnceLock<Arc<(Mutex<()>, Condvar)>> = OnceLock::new();

/// Hardens the process DLL search order to `%SystemRoot%\System32` at runtime startup (`SEC-022`),
/// complementing the compile-time `/DEPENDENTLOADFLAG:0x800` PE load config flag.
pub fn harden_process_dll_search_order() {
    #[cfg(windows)]
    {
        use windows::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
        };
        // SAFETY: Restricting Win32 dynamic DLL search path strictly to System32 at process entry (WAIVER-006).
        let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
}

/// Checks whether a PID is currently running using read-only Toolhelp32 snapshot (ZERO `OpenProcess`).
pub fn is_pid_alive_with<P: ProcessWindowProbe>(probe: &P, pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    probe.list_running_exes().iter().any(|(p, _)| *p == pid)
}

/// Checks whether a PID belongs to a live `DS5SenseLink` process via Toolhelp32 (`CONCURRENCY-015`).
pub fn is_ds5_pid_alive_with<P: ProcessWindowProbe>(probe: &P, pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    probe.list_running_exes().iter().any(|(p, exe)| {
        if *p != pid {
            return false;
        }
        let low = exe.trim().to_ascii_lowercase();
        low.contains("ds5senselink") || low.contains("ds5-app") || low.contains("ds5_app")
    })
}

pub fn is_pid_alive(pid: u32) -> bool {
    is_pid_alive_with(&Win32ProcessWindowProbe, pid)
}

pub fn is_ds5_pid_alive(pid: u32) -> bool {
    is_ds5_pid_alive_with(&Win32ProcessWindowProbe, pid)
}

/// Registers a Win32 `SetConsoleCtrlHandler` callback so `Ctrl+C` / `CTRL_BREAK` / `CTRL_CLOSE`
/// wakes the main wait loop for clean trigger disarm and PID file teardown (`CONCURRENCY-015`).
pub fn install_console_ctrl_handler(
    shutdown_request: Arc<AtomicBool>,
    wakeup: Arc<(Mutex<()>, Condvar)>,
) {
    let _ = CTRL_SHUTDOWN_FLAG.set(shutdown_request);
    let _ = CTRL_SHUTDOWN_NOTIFY.set(wakeup);
    #[cfg(windows)]
    {
        use windows::Win32::System::Console::SetConsoleCtrlHandler;
        // SAFETY: Registering static `extern "system"` console control handler function (WAIVER-006).
        let _ = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) };
    }
}

/// Signals any installed console shutdown flag + condvar (callable directly in tests).
pub fn trigger_console_shutdown_signal() -> bool {
    if let Some(flag) = CTRL_SHUTDOWN_FLAG.get() {
        flag.store(true, Ordering::SeqCst);
        if let Some(pair) = CTRL_SHUTDOWN_NOTIFY.get() {
            let _g = pair.0.lock().unwrap_or_else(|p| p.into_inner());
            pair.1.notify_all();
        }
        true
    } else {
        false
    }
}

#[cfg(windows)]
// SAFETY: Win32 PHANDLER_ROUTINE callback invoked on dedicated OS Ctrl+C thread (WAIVER-006).
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> windows::core::BOOL {
    let handled = trigger_console_shutdown_signal();
    windows::core::BOOL::from(handled)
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

    // SAFETY: Querying own std handles and optionally attaching to parent console for CLI output (WAIVER-006).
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

/// Returns `true` when `stderr` is attached to an interactive console character device (`CONCURRENCY-015`).
pub fn stderr_is_interactive_console() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType};
        use windows::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE};
        // SAFETY: Querying standard error handle type and console mode without mutating state (WAIVER-006).
        unsafe {
            let Ok(h) = GetStdHandle(STD_ERROR_HANDLE) else {
                return false;
            };
            if h.is_invalid() || h.0.is_null() || GetFileType(h) != FILE_TYPE_CHAR {
                return false;
            }
            let mut mode = windows::Win32::System::Console::CONSOLE_MODE(0);
            GetConsoleMode(h, &mut mode).is_ok()
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Validates a selected `.zip` path from a file dialog against NULs, directories, and symlinks/reparse points.
pub fn validate_picked_zip_path(candidate: &Path) -> Option<PathBuf> {
    if candidate.as_os_str().is_empty() {
        return None;
    }
    if ds5_safety::reparse::refuse_symlink_or_reparse(candidate).is_err() {
        return None;
    }
    if !candidate.is_file() {
        return None;
    }
    Some(candidate.to_path_buf())
}

/// Decodes a NUL-terminated UTF-16 buffer returned by `GetOpenFileNameW` (`TEST-012`).
pub fn decode_open_filename_buffer(file_buf: &[u16]) -> Option<PathBuf> {
    use std::ffi::OsString;
    #[cfg(windows)]
    use std::os::windows::ffi::OsStringExt;

    let nul = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    if nul == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        let p = PathBuf::from(OsString::from_wide(&file_buf[..nul]));
        validate_picked_zip_path(&p)
    }
    #[cfg(not(windows))]
    {
        let s = String::from_utf16_lossy(&file_buf[..nul]);
        let _ = OsString::from(&s);
        validate_picked_zip_path(Path::new(&s))
    }
}

/// Prepares the heap-allocated UTF-16 filter, title, and 32,768-code-unit long-path buffer
/// plus `OFN_NODEREFERENCELINKS` flags for `GetOpenFileNameW` (`CONCURRENCY-012`, `TEST-012`).
pub fn prepare_zip_dialog_buffers() -> (Vec<u16>, Vec<u16>, Vec<u16>, u32) {
    let filter: Vec<u16> = "Mod Archive (*.zip)\0*.zip\0\0".encode_utf16().collect();
    let title: Vec<u16> = "Select Local Mod Archive (.zip)\0".encode_utf16().collect();
    let file_buf = vec![0u16; LONG_PATH_UTF16_CAP];
    #[cfg(windows)]
    let flags = {
        use windows::Win32::UI::Controls::Dialogs::{
            OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_NODEREFERENCELINKS, OFN_PATHMUSTEXIST,
        };
        (OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_NODEREFERENCELINKS).0
    };
    #[cfg(not(windows))]
    let flags = 0x0010_1808;
    (filter, title, file_buf, flags)
}

/// Opens the native Win32 `.zip` file dialog (`GetOpenFileNameW`) with `OFN_NODEREFERENCELINKS`
/// and a dynamic long-path (`32_768` UTF-16 code units) heap buffer (`CONCURRENCY-012`).
#[cfg(windows)]
pub fn pick_local_zip_file() -> Option<PathBuf> {
    std::thread::Builder::new()
        .name("ds5-zip-dialog".to_string())
        .spawn(run_open_file_dialog_sta)
        .ok()
        .and_then(|jh| jh.join().ok().flatten())
}

#[cfg(windows)]
fn run_open_file_dialog_sta() -> Option<PathBuf> {
    use std::mem::size_of;
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OPEN_FILENAME_FLAGS, OPENFILENAMEW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let (filter, title, mut file_buf, flags) = prepare_zip_dialog_buffers();
    let mut ofn = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OPEN_FILENAME_FLAGS(flags),
        ..Default::default()
    };

    // SAFETY: `ofn` references heap-allocated `filter`, `title`, and 32768-u16 `file_buf` alive across `GetOpenFileNameW` (WAIVER-006).
    let ok = unsafe { GetOpenFileNameW(&mut ofn) }.as_bool();
    if !ok {
        return None;
    }
    decode_open_filename_buffer(&file_buf)
}

#[cfg(not(windows))]
pub fn pick_local_zip_file() -> Option<PathBuf> {
    None
}

/// Sanitizes a suggested `.json` backup filename for `IFileSaveDialog::SetFileName`.
pub fn sanitize_suggested_json_filename(default_name: &str) -> String {
    let candidate: String = default_name
        .trim()
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .collect();
    let trimmed = candidate.trim().trim_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 120
        || ds5_safety::paths::is_windows_reserved_filename(trimmed)
    {
        return "ds5senselink_backup.json".to_string();
    }
    if trimmed.to_ascii_lowercase().ends_with(".json") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.json")
    }
}

/// Validates a destination `.json` path returned by `IFileSaveDialog`: rejects empty paths,
/// invalid Windows syntax, reserved device names, existing directories, and symlinks/reparse points.
pub fn validate_picked_json_save_path(candidate: &Path) -> Option<PathBuf> {
    if candidate.as_os_str().is_empty() {
        return None;
    }
    if let Some(s) = candidate.to_str()
        && (s.trim().is_empty()
            || s.contains('\0')
            || ds5_safety::paths::has_invalid_windows_path_syntax(s))
    {
        return None;
    }
    if let Some(fname) = candidate.file_name().and_then(|n| n.to_str())
        && ds5_safety::paths::is_windows_reserved_filename(fname)
    {
        return None;
    }
    if ds5_safety::reparse::refuse_symlink_or_reparse(candidate).is_err() {
        return None;
    }
    if candidate.is_dir() {
        return None;
    }
    Some(candidate.to_path_buf())
}

/// Validates an opened `.json` path returned by `IFileOpenDialog`: refuses symlinks/reparse
/// points and requires an existing regular file.
pub fn validate_picked_json_open_path(candidate: &Path) -> Option<PathBuf> {
    if candidate.as_os_str().is_empty() {
        return None;
    }
    if ds5_safety::reparse::refuse_symlink_or_reparse(candidate).is_err() {
        return None;
    }
    if !candidate.is_file() {
        return None;
    }
    Some(candidate.to_path_buf())
}

/// Returns the `FILEOPENDIALOGOPTIONS` flags used for `IFileSaveDialog` (`.json` export).
pub fn backup_json_save_dialog_options() -> u32 {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::{
            FOS_FORCEFILESYSTEM, FOS_NODEREFERENCELINKS, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST,
        };
        (FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST | FOS_NODEREFERENCELINKS).0
    }
    #[cfg(not(windows))]
    {
        0x0000_0040 | 0x0000_0002 | 0x0000_0800 | 0x0010_0000
    }
}

/// Returns the `FILEOPENDIALOGOPTIONS` flags used for `IFileOpenDialog` (`.json` import).
pub fn backup_json_open_dialog_options() -> u32 {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::{
            FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NODEREFERENCELINKS,
        };
        (FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_NODEREFERENCELINKS).0
    }
    #[cfg(not(windows))]
    {
        0x0000_0040 | 0x0000_1000 | 0x0010_0000
    }
}

#[cfg(windows)]
struct ComStaApartment {
    initialized: bool,
}

#[cfg(windows)]
impl ComStaApartment {
    fn init() -> Option<Self> {
        use windows::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
        };
        // SAFETY: [WAIVER-006] Initializing thread-local COM STA apartment on dedicated dialog worker thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        if hr.is_ok() {
            Some(Self { initialized: true })
        } else {
            None
        }
    }
}

#[cfg(windows)]
impl Drop for ComStaApartment {
    fn drop(&mut self) {
        if self.initialized {
            use windows::Win32::System::Com::CoUninitialize;
            // SAFETY: [WAIVER-006] Balancing successful CoInitializeEx on the same thread after COM objects drop.
            unsafe { CoUninitialize() };
        }
    }
}

#[cfg(windows)]
fn extract_shell_item_filesystem_path(
    item: &windows::Win32::UI::Shell::IShellItem,
) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::SIGDN_FILESYSPATH;
    use windows::core::PWSTR;

    struct ScopedCoTaskMem(PWSTR);
    impl Drop for ScopedCoTaskMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: [WAIVER-006] Freeing COM task memory allocated by IShellItem::GetDisplayName once.
                unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
            }
        }
    }

    // SAFETY: [WAIVER-006] Querying filesystem path string from live COM IShellItem returned by IFileDialog::GetResult.
    let raw = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }.ok()?;
    let guard = ScopedCoTaskMem(raw);
    if guard.0.is_null() {
        return None;
    }
    // SAFETY: [WAIVER-006] `guard.0` is a valid NUL-terminated UTF-16 buffer owned until `guard` drops.
    let wide = unsafe { guard.0.as_wide() };
    if wide.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(wide)))
}

#[cfg(windows)]
fn run_backup_json_save_dialog_sta(default_name: &str) -> Option<PathBuf> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{FILEOPENDIALOGOPTIONS, FileSaveDialog, IFileSaveDialog};
    use windows::core::{HSTRING, w};

    let _com = ComStaApartment::init()?;
    let safe_name = HSTRING::from(sanitize_suggested_json_filename(default_name));
    let filter = [COMDLG_FILTERSPEC {
        pszName: w!("JSON Backup (*.json)"),
        pszSpec: w!("*.json"),
    }];
    let required_opts = FILEOPENDIALOGOPTIONS(backup_json_save_dialog_options());

    // SAFETY: [WAIVER-006] Instantiating standard Windows Shell IFileSaveDialog in STA apartment.
    let dialog: IFileSaveDialog =
        unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER) }.ok()?;
    // SAFETY: [WAIVER-006] Configuring .json filter, default extension, suggested name, and strict filesystem flags on live IFileSaveDialog.
    let selected_item = unsafe {
        let _ = dialog.SetTitle(w!("Save Configuration Backup (.json)"));
        let _ = dialog.SetFileTypes(&filter);
        let _ = dialog.SetFileTypeIndex(1);
        let _ = dialog.SetDefaultExtension(w!("json"));
        let _ = dialog.SetFileName(&safe_name);
        let existing = dialog.GetOptions().unwrap_or_default();
        dialog.SetOptions(existing | required_opts).ok()?;
        dialog.Show(None).ok()?;
        dialog.GetResult().ok()?
    };
    let path = extract_shell_item_filesystem_path(&selected_item)?;
    validate_picked_json_save_path(&path)
}

#[cfg(windows)]
fn run_backup_json_open_dialog_sta() -> Option<PathBuf> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{FILEOPENDIALOGOPTIONS, FileOpenDialog, IFileOpenDialog};
    use windows::core::w;

    let _com = ComStaApartment::init()?;
    let filter = [COMDLG_FILTERSPEC {
        pszName: w!("JSON Backup (*.json)"),
        pszSpec: w!("*.json"),
    }];
    let required_opts = FILEOPENDIALOGOPTIONS(backup_json_open_dialog_options());

    // SAFETY: [WAIVER-006] Instantiating standard Windows Shell IFileOpenDialog in STA apartment.
    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.ok()?;
    // SAFETY: [WAIVER-006] Configuring .json filter and FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_NODEREFERENCELINKS on live IFileOpenDialog.
    let selected_item = unsafe {
        let _ = dialog.SetTitle(w!("Open Configuration Backup (.json)"));
        let _ = dialog.SetFileTypes(&filter);
        let _ = dialog.SetFileTypeIndex(1);
        let existing = dialog.GetOptions().unwrap_or_default();
        dialog.SetOptions(existing | required_opts).ok()?;
        dialog.Show(None).ok()?;
        dialog.GetResult().ok()?
    };
    let path = extract_shell_item_filesystem_path(&selected_item)?;
    validate_picked_json_open_path(&path)
}

/// Opens the native Win32 `IFileSaveDialog` for `.json` configuration backup export on a dedicated COM STA thread.
#[cfg(windows)]
pub fn pick_backup_json_save_file(default_name: &str) -> Option<PathBuf> {
    let suggested = default_name.to_string();
    std::thread::Builder::new()
        .name("ds5-json-save-dialog".to_string())
        .spawn(move || run_backup_json_save_dialog_sta(&suggested))
        .ok()
        .and_then(|jh| jh.join().ok().flatten())
}

#[cfg(not(windows))]
pub fn pick_backup_json_save_file(_default_name: &str) -> Option<PathBuf> {
    None
}

/// Opens the native Win32 `IFileOpenDialog` for `.json` configuration backup import on a dedicated COM STA thread.
#[cfg(windows)]
pub fn pick_backup_json_open_file() -> Option<PathBuf> {
    std::thread::Builder::new()
        .name("ds5-json-open-dialog".to_string())
        .spawn(run_backup_json_open_dialog_sta)
        .ok()
        .and_then(|jh| jh.join().ok().flatten())
}

#[cfg(not(windows))]
pub fn pick_backup_json_open_file() -> Option<PathBuf> {
    None
}

/// Validates that a URL is a strict single-line `http://127.0.0.1:<port>/...` OBS overlay URL (`QW-FEAT-03`).
pub fn validate_loopback_clipboard_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("http://127.0.0.1:")
        || trimmed.len() > 512
        || trimmed.chars().any(char::is_control)
    {
        return Err("refused non-loopback or malformed URL for clipboard copy".into());
    }
    Ok(trimmed)
}

/// Copies a validated loopback OBS overlay URL to the Windows clipboard (`QW-FEAT-03`).
/// When `commit_to_os_clipboard` is `false` (used in automated workstation tests), exercises
/// the full Win32 `GlobalAlloc(GMEM_MOVEABLE)` + `GlobalLock` + UTF-16 copy + `GlobalUnlock` +
/// `GlobalFree` pipeline without overwriting the developer's active desktop clipboard (`TEST-012`).
pub fn copy_loopback_url_to_clipboard_with_mode(
    url: &str,
    commit_to_os_clipboard: bool,
) -> Result<(), String> {
    let trimmed = validate_loopback_clipboard_url(url)?;
    #[cfg(windows)]
    {
        copy_unicode_clipboard_win32(trimmed, commit_to_os_clipboard)
    }
    #[cfg(not(windows))]
    {
        let _ = commit_to_os_clipboard;
        Err("Win32 clipboard is only available on Windows".into())
    }
}

pub fn copy_loopback_url_to_clipboard(url: &str) -> Result<(), String> {
    copy_loopback_url_to_clipboard_with_mode(url, true)
}

#[cfg(windows)]
fn copy_unicode_clipboard_win32(text: &str, commit_to_os_clipboard: bool) -> Result<(), String> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT_ID: u32 = 13;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0u16)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    // SAFETY: Allocating moveable global memory block of exact `byte_len` for `SetClipboardData` (WAIVER-006).
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) }
        .map_err(|e| format!("GlobalAlloc failed: {e}"))?;

    // SAFETY: Locking `hmem` to copy UTF-16 code units before unlocking (WAIVER-006).
    let dst_ptr = unsafe { GlobalLock(hmem) } as *mut u16;
    if dst_ptr.is_null() {
        // SAFETY: Freeing `hmem` on `GlobalLock` failure before clipboard takes ownership (WAIVER-006).
        let _ = unsafe { GlobalFree(Some(hmem)) };
        return Err("GlobalLock returned null".into());
    }
    // SAFETY: `dst_ptr` points to `wide.len()` writable `u16` elements in `hmem`, non-overlapping with `wide` (WAIVER-006).
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst_ptr, wide.len());
        let _ = GlobalUnlock(hmem);
    }

    if !commit_to_os_clipboard {
        // SAFETY: Dry-run verification mode owns `hmem` and frees it directly without mutating user clipboard (WAIVER-006).
        let _ = unsafe { GlobalFree(Some(hmem)) };
        return Ok(());
    }

    // SAFETY: Opening process clipboard; balanced by `CloseClipboard` in all exit paths below (WAIVER-006).
    if let Err(e) = unsafe { OpenClipboard(None) } {
        // SAFETY: Freeing unowned `hmem` because `OpenClipboard` failed (WAIVER-006).
        let _ = unsafe { GlobalFree(Some(hmem)) };
        return Err(format!("OpenClipboard failed: {e}"));
    }

    // SAFETY: Clearing clipboard and transferring `hmem` ownership via `SetClipboardData(CF_UNICODETEXT)` (WAIVER-006).
    let set_res = unsafe {
        let _ = EmptyClipboard();
        SetClipboardData(CF_UNICODETEXT_ID, Some(HANDLE(hmem.0)))
    };
    // SAFETY: Closing opened clipboard immediately after `SetClipboardData` (WAIVER-006).
    let _ = unsafe { CloseClipboard() };

    if let Err(e) = set_res {
        // SAFETY: `SetClipboardData` failed, so OS did not take ownership of `hmem`; free it once (WAIVER-006).
        let _ = unsafe { GlobalFree(Some(hmem)) };
        return Err(format!("SetClipboardData failed: {e}"));
    }
    Ok(())
}
