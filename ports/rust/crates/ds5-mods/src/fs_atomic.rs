//! Atomic unique-nonce file writers, RAII temp cleanup guards, bounded UTF-8 BOM-stripping
//! handle-safe readers, single-handle SHA-256 hashing, read-only attribute clearing, and
//! canonical-directory cross-instance + cross-process exclusive file locking.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ds5_safety::paths::{remove_file_with_retry, rename_with_retry, resolve_longest_long_path};
use ds5_safety::reparse::{open_regular_file_no_reparse, refuse_symlink_or_reparse};
use serde::Serialize;

use crate::error::ModsError;

static ATOMIC_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Normalize a filesystem path to a canonical case-folded key for cross-instance lock and
/// containment comparisons (expanding Windows 8.3 short names on existing prefixes).
pub(crate) fn normalize_path_key(path: &Path) -> String {
    let expanded = resolve_longest_long_path(path);
    let mut parts: Vec<String> = Vec::new();
    for comp in expanded.components() {
        match comp {
            Component::Prefix(p) => {
                let s = p.as_os_str().to_string_lossy();
                let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
                parts.push(clean.chars().flat_map(char::to_lowercase).collect());
            }
            Component::RootDir => {}
            Component::Normal(os) => {
                parts.push(
                    os.to_string_lossy()
                        .chars()
                        .flat_map(char::to_lowercase)
                        .collect(),
                );
            }
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = parts.pop();
            }
        }
    }
    parts.join("\\")
}

/// Split a path (after long-path expansion) into normalized lowercase `(prefix, segments)`.
pub(crate) fn normalized_prefix_and_segments(path: &Path) -> (String, Vec<String>) {
    let expanded = resolve_longest_long_path(path);
    let mut prefix = String::new();
    let mut segs = Vec::new();
    for comp in expanded.components() {
        match comp {
            Component::Prefix(p) => {
                let s = p.as_os_str().to_string_lossy();
                let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
                prefix = clean.chars().flat_map(char::to_lowercase).collect();
            }
            Component::Normal(os) => {
                segs.push(
                    os.to_string_lossy()
                        .chars()
                        .flat_map(char::to_lowercase)
                        .collect(),
                );
            }
            Component::ParentDir => {
                let _ = segs.pop();
            }
            Component::RootDir | Component::CurDir => {}
        }
    }
    (prefix, segs)
}

/// Returns `true` iff `a` equals, contains, or is contained inside `b` (case-insensitive long-path).
pub(crate) fn paths_overlap_ci(a: &Path, b: &Path) -> bool {
    let (pa, sa) = normalized_prefix_and_segments(a);
    let (pb, sb) = normalized_prefix_and_segments(b);
    if pa != pb {
        return false;
    }
    sa.starts_with(&sb) || sb.starts_with(&sa)
}

fn make_permissions_writable(path: &Path, meta: &fs::Metadata) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() | 0o200);
        fs::set_permissions(path, perms)
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            fs::set_permissions(path, perms)
        }
    }
}

/// Clears `FILE_ATTRIBUTE_READONLY` on an existing regular non-reparse file before overwrite or delete.
pub(crate) fn clear_readonly_regular_file(path: &Path) -> Result<(), ModsError> {
    refuse_symlink_or_reparse(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.is_file() && meta.permissions().readonly() {
                make_permissions_writable(path, &meta).map_err(|e| ModsError::Io(e.to_string()))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ModsError::Io(e.to_string())),
    }
}

/// Removes a regular file after refusing reparse points and clearing any read-only attribute.
pub(crate) fn remove_regular_file_writable(path: &Path) -> Result<(), ModsError> {
    clear_readonly_regular_file(path)?;
    remove_file_with_retry(path, 6).map_err(ModsError::Safety)
}

/// RAII temporary file guard that unlinks uncommitted `.ds5tmp` files on `Drop`.
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take()
            && refuse_symlink_or_reparse(&p).is_ok()
        {
            let _ = clear_readonly_regular_file(&p);
            let _ = remove_file_with_retry(&p, 4);
        }
    }
}

fn truncate_str_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Create a uniquely named temporary sibling file with `OpenOptions::create_new(true)`.
/// Never truncates or deletes an existing file on `AlreadyExists`.
pub(crate) fn open_unique_temp_file(
    dest: &Path,
    tag: &str,
) -> Result<(File, TempFileGuard), ModsError> {
    refuse_symlink_or_reparse(dest)?;
    let parent = dest
        .parent()
        .ok_or_else(|| ModsError::Io("atomic write target has no parent directory".into()))?;
    refuse_symlink_or_reparse(parent)?;
    let raw_leaf = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let leaf = truncate_str_prefix(raw_leaf, 64);
    let pid = std::process::id();

    for _ in 0..64 {
        let nonce = ATOMIC_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{leaf}.{tag}.{pid}.{nonce}.ds5tmp"));
        refuse_symlink_or_reparse(&candidate)?;
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(fh) => return Ok((fh, TempFileGuard::new(candidate))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(ModsError::Io(e.to_string())),
        }
    }
    Err(ModsError::Io(
        "could not allocate unique atomic temporary filename".into(),
    ))
}

/// Atomically replace `dest` with `guard`'s temporary file, clearing read-only on `dest` first.
pub(crate) fn commit_temp_file(mut guard: TempFileGuard, dest: &Path) -> Result<(), ModsError> {
    let tmp = guard
        .path()
        .ok_or_else(|| ModsError::Io("temp file guard already consumed".into()))?
        .to_path_buf();
    clear_readonly_regular_file(dest)?;
    rename_with_retry(&tmp, dest, 6).map_err(|e| ModsError::Io(e.to_string()))?;
    guard.disarm();
    Ok(())
}

/// Atomically write `bytes` to `dest` via unique `create_new` temp file + `sync_all` + retry rename.
pub(crate) fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), ModsError> {
    let (mut fh, guard) = open_unique_temp_file(dest, "w")?;
    fh.write_all(bytes)
        .map_err(|e| ModsError::Io(e.to_string()))?;
    fh.sync_all().map_err(|e| ModsError::Io(e.to_string()))?;
    drop(fh);
    commit_temp_file(guard, dest)
}

/// Atomically serialize `val` as pretty JSON to `dest`.
pub(crate) fn atomic_write_json<T: Serialize>(dest: &Path, val: &T) -> Result<(), ModsError> {
    let json = serde_json::to_string_pretty(val).map_err(|e| ModsError::ModHub(e.to_string()))?;
    atomic_write_bytes(dest, json.as_bytes())
}

/// Copy `src` to `dst` via handle-safe `open_regular_file_no_reparse`, unique temp file, `sync_all`,
/// read-only destination clearing, and retried atomic rename.
pub(crate) fn copy_file_atomic_fsync(src: &Path, dst: &Path) -> Result<(), ModsError> {
    let mut reader = open_regular_file_no_reparse(src, 6)?;
    let (mut writer, guard) = open_unique_temp_file(dst, "cp")?;
    std::io::copy(&mut reader, &mut writer).map_err(|e| ModsError::Io(e.to_string()))?;
    writer.sync_all().map_err(|e| ModsError::Io(e.to_string()))?;
    drop(writer);
    drop(reader);
    commit_temp_file(guard, dst)
}

/// Bounded handle-safe UTF-8 file reader refusing symlinks/reparse points and directories,
/// enforcing `max_bytes` BEFORE string allocation, retrying WinError 5/32, and stripping UTF-8 BOM.
pub(crate) fn read_bounded_utf8_file(path: &Path, max_bytes: usize) -> Result<String, ModsError> {
    let fh = open_regular_file_no_reparse(path, 6)?;
    let hint = fh
        .metadata()
        .map(|m| m.len().min(max_bytes as u64) as usize)
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(hint);
    fh.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ModsError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(ModsError::ModHub(format!(
            "file exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    let body = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&buf);
    let text = std::str::from_utf8(body)
        .map_err(|e| ModsError::ModHub(format!("invalid UTF-8 file content: {e}")))?;
    Ok(text.to_string())
}

/// Compute lowercase 64-hex SHA-256 directly from an already-open `File` handle, rewinding before
/// and after hashing so subsequent readers (e.g., `ZipArchive`) read the exact same file handle.
pub(crate) fn sha256_open_file_capped(file: &mut File, max_bytes: u64) -> Result<String, ModsError> {
    if let Ok(meta) = file.metadata()
        && meta.len() > max_bytes
    {
        return Err(ModsError::Safety(ds5_safety::SafetyError::Io(
            "file exceeds maximum allowed byte cap".into(),
        )));
    }
    file.rewind().map_err(|e| ModsError::Io(e.to_string()))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| ModsError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(ModsError::Safety(ds5_safety::SafetyError::Io(
                "file exceeds maximum allowed byte cap".into(),
            )));
        }
        ctx.update(&buf[..n]);
    }
    file.rewind().map_err(|e| ModsError::Io(e.to_string()))?;
    let digest = ctx.finish();
    Ok(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

fn clear_readonly_tree_no_reparse(dir: &Path) -> Result<(), ModsError> {
    refuse_symlink_or_reparse(dir)?;
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ModsError::Io(e.to_string())),
    };
    if meta.permissions().readonly() {
        let _ = make_permissions_writable(dir, &meta);
    }
    if !meta.is_dir() {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ModsError::Io(e.to_string())),
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|e| ModsError::Io(e.to_string()))?;
        let child = entry.path();
        refuse_symlink_or_reparse(&child)?;
        let cmeta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(ModsError::Io(e.to_string())),
        };
        if cmeta.is_dir() {
            clear_readonly_tree_no_reparse(&child)?;
        } else if cmeta.permissions().readonly() {
            let _ = make_permissions_writable(&child, &cmeta);
        }
    }
    Ok(())
}

/// Recursively remove a non-reparse directory tree, clearing read-only attributes and retrying
/// transient Windows sharing/directory-not-empty errors (WinError 5/32/33/145).
pub(crate) fn remove_dir_all_with_retry(dir: &Path, max_attempts: u32) -> Result<(), ModsError> {
    let attempts = max_attempts.clamp(1, 16);
    for attempt in 0..attempts {
        clear_readonly_tree_no_reparse(dir)?;
        match fs::remove_dir_all(dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e)
                if attempt + 1 < attempts
                    && (matches!(e.raw_os_error(), Some(5 | 32 | 33 | 145))
                        || e.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                let delay_ms = 12u64.saturating_mul(1u64 << attempt.min(4));
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
            Err(e) => return Err(ModsError::Io(e.to_string())),
        }
    }
    Ok(())
}

struct InProcessGate {
    locked: Mutex<bool>,
    cvar: Condvar,
}

impl InProcessGate {
    fn new() -> Self {
        Self {
            locked: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }
}

struct InProcessGuard {
    gate: Arc<InProcessGate>,
}

impl Drop for InProcessGuard {
    fn drop(&mut self) {
        let mut g = self.gate.locked.lock().unwrap_or_else(|p| p.into_inner());
        *g = false;
        self.gate.cvar.notify_one();
    }
}

static PROCESS_DIR_GATES: OnceLock<Mutex<BTreeMap<String, Arc<InProcessGate>>>> = OnceLock::new();

fn acquire_in_process_gate(key: &str, timeout: Duration) -> Result<InProcessGuard, ModsError> {
    let table = PROCESS_DIR_GATES.get_or_init(|| Mutex::new(BTreeMap::new()));
    let gate = {
        let mut map = table.lock().unwrap_or_else(|p| p.into_inner());
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(InProcessGate::new())),
        )
    };
    let deadline = Instant::now() + timeout;
    let mut locked = gate.locked.lock().unwrap_or_else(|p| p.into_inner());
    while *locked {
        let now = Instant::now();
        if now >= deadline {
            return Err(ModsError::Io(
                "timed out waiting for in-process transaction lock".into(),
            ));
        }
        let rem = deadline.saturating_duration_since(now);
        let (next, res) = gate
            .cvar
            .wait_timeout(locked, rem)
            .unwrap_or_else(|p| p.into_inner());
        locked = next;
        if res.timed_out() && *locked {
            return Err(ModsError::Io(
                "timed out waiting for in-process transaction lock".into(),
            ));
        }
    }
    *locked = true;
    drop(locked);
    Ok(InProcessGuard { gate })
}

/// Cross-instance + cross-process RAII exclusive lock guard scoped to a canonical directory.
/// Drops the OS exclusive file handle BEFORE releasing the in-process gate.
pub(crate) struct ExclusiveDirLock {
    _os_file: Option<File>,
    _proc_guard: InProcessGuard,
}

pub(crate) fn acquire_exclusive_dir_lock(
    dir: &Path,
    lock_filename: &str,
    timeout: Duration,
) -> Result<ExclusiveDirLock, ModsError> {
    refuse_symlink_or_reparse(dir)?;
    let key = format!("{}::{}", normalize_path_key(dir), lock_filename.to_ascii_lowercase());
    let deadline = Instant::now() + timeout;
    let proc_guard = acquire_in_process_gate(&key, timeout)?;

    let lock_path = dir.join(lock_filename);
    let mut attempt: u32 = 0;
    loop {
        refuse_symlink_or_reparse(&lock_path)?;
        let open_res = open_os_exclusive_lockfile(&lock_path);
        match open_res {
            Ok(mut fh) => {
                if let Err(e) = refuse_symlink_or_reparse(&lock_path) {
                    drop(fh);
                    return Err(ModsError::Safety(e));
                }
                let _ = fh.set_len(0);
                let _ = write!(fh, "{}", std::process::id());
                return Ok(ExclusiveDirLock {
                    _os_file: Some(fh),
                    _proc_guard: proc_guard,
                });
            }
            Err(e) => {
                let is_busy = matches!(e.raw_os_error(), Some(5 | 32 | 33))
                    || matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WouldBlock
                    );
                if !is_busy || Instant::now() >= deadline {
                    return Err(ModsError::Io(format!(
                        "failed acquiring exclusive OS lock {}: {e}",
                        lock_filename
                    )));
                }
                let delay_ms = 5u64.saturating_mul(1u64 << attempt.min(4));
                attempt = attempt.saturating_add(1);
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }
    }
}

fn open_os_exclusive_lockfile(lock_path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // share_mode(0) enforces kernel-level exclusive access across all handles & processes
        // and automatically releases in the Windows kernel if the owning process terminates/crashes.
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(lock_path)
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
    }
}
