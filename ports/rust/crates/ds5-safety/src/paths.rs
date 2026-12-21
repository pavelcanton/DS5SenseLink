//! Windows path validation, reserved name blocking, protected OS dir checks, and user_data_dir.

use std::path::{Component, Path, PathBuf};

use crate::error::SafetyError;
use crate::reparse::{
    ensure_safe_dir_all, harden_directory_owner_only_acl, has_reparse_component,
    is_symlink_or_reparse_point, normalize_win32_long_path,
};

pub const APP_DATA_DIR_NAME: &str = "DualSenseBridge";
pub const ENV_DATA_DIR: &str = "DUALSENSE_DATA_DIR";

const ILLEGAL_WIN_PATH_CHARS: &str = "<>|?*\"";

const ALLOWED_PF_GAME_SUBPATHS: &[&[&str]] = &[
    &["steam", "steamapps", "common"],
    &["epic games"],
    &["rockstar games"],
    &["gog galaxy", "games"],
    &["ubisoft", "ubisoft game launcher", "games"],
    &["ea games"],
    &["origin games"],
    &["battle.net"],
    &["call of duty"],
    &["modifiablewindowsapps"],
];

const WIN_PROTECTED_ENV_VARS: &[&str] = &[
    "SYSTEMROOT",
    "WINDIR",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
];

fn has_control_chars(text: &str) -> bool {
    text.chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F)
}

pub fn is_windows_reserved_filename(filename: &str) -> bool {
    let base = filename.split(':').next().unwrap_or("");
    let stem = base
        .trim_end_matches([' ', '.'])
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();

    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    if let Some(rest) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    {
        if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() {
            return true;
        }
        if matches!(rest, "\u{00b9}" | "\u{00b2}" | "\u{00b3}") {
            return true;
        }
    }
    false
}

fn is_unc_or_device_prefix(text: &str) -> bool {
    let norm = text.replace('\\', "/");
    norm.starts_with("//") || norm.starts_with("/??/")
}

fn is_drive_relative(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'\\' | b'/'))
}

pub fn has_invalid_windows_path_syntax(raw: &str) -> bool {
    if raw.trim().is_empty()
        || has_control_chars(raw)
        || raw.chars().any(|c| ILLEGAL_WIN_PATH_CHARS.contains(c))
    {
        return true;
    }
    let stripped = raw.trim();
    if is_unc_or_device_prefix(raw)
        || is_unc_or_device_prefix(stripped)
        || is_drive_relative(raw)
        || is_drive_relative(stripped)
    {
        return true;
    }
    let bytes = raw.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let tail = if has_drive { &raw[2..] } else { raw };
    if tail.contains(':') {
        return true;
    }
    for seg in tail.replace('\\', "/").split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".."
            || (seg != "." && (seg.ends_with('.') || seg.ends_with(' ')))
            || is_windows_reserved_filename(seg)
        {
            return true;
        }
    }
    false
}

/// Resolves the longest existing prefix of `path` through Win32 `GetLongPathNameW` and
/// re-attaches any non-existent trailing components so Windows 8.3 short aliases
/// (`C:\PROGRA~1`, `C:\PROGRA~3`, `%USERPROFILE%\SSH~1`, `CARGO~1`) can never bypass
/// protected OS directory or SEC-006 user dot-directory guards.
pub fn resolve_longest_long_path(path: &Path) -> PathBuf {
    let mut cur = path;
    loop {
        if std::fs::symlink_metadata(cur).is_ok() {
            let expanded = normalize_win32_long_path(cur);
            if let Ok(suffix) = path.strip_prefix(cur)
                && !suffix.as_os_str().is_empty()
            {
                return expanded.join(suffix);
            }
            return expanded;
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return path.to_path_buf(),
        }
    }
}

fn normalized_lower_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn is_protected_system_segments(segs: &[String]) -> bool {
    if let Some(first) = segs.first()
        && (first == "windows"
            || first == "programdata"
            || first.starts_with("program files")
            || matches!(first.as_str(), "etc" | "usr" | "bin" | "sbin" | "system"))
    {
        return true;
    }
    for var in WIN_PROTECTED_ENV_VARS {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() || has_control_chars(trimmed) {
                continue;
            }
            let prot = resolve_longest_long_path(&PathBuf::from(trimmed));
            let prot_segs = normalized_lower_segments(&prot);
            if !prot_segs.is_empty() && segs.starts_with(&prot_segs) {
                return true;
            }
        }
    }
    false
}

pub fn is_protected_system_dir(path: &Path) -> bool {
    let raw_segs = normalized_lower_segments(path);
    if is_protected_system_segments(&raw_segs) {
        return true;
    }
    let long_path = resolve_longest_long_path(path);
    if long_path != path {
        let long_segs = normalized_lower_segments(&long_path);
        if is_protected_system_segments(&long_segs) {
            return true;
        }
    }
    false
}

fn is_allowed_pf_segments(segs: &[String]) -> bool {
    if segs.len() < 3 || !segs[0].starts_with("program files") {
        return false;
    }
    let after_pf = &segs[1..];
    for allowed in ALLOWED_PF_GAME_SUBPATHS {
        if after_pf.len() > allowed.len()
            && after_pf
                .iter()
                .zip(allowed.iter())
                .all(|(a, b)| a.as_str() == *b)
        {
            return true;
        }
    }
    false
}

pub fn is_allowed_program_files_game_subpath(path: &Path) -> bool {
    let long_path = resolve_longest_long_path(path);
    is_allowed_pf_segments(&normalized_lower_segments(&long_path))
}

pub fn validate_user_data_dir(path: &Path) -> Result<PathBuf, SafetyError> {
    if !path.is_absolute() {
        return Err(SafetyError::UnsafePath(
            "user data directory must be an absolute path".into(),
        ));
    }
    let raw = path.to_string_lossy();
    if has_invalid_windows_path_syntax(&raw) {
        return Err(SafetyError::UnsafePath(
            "invalid Windows path syntax".into(),
        ));
    }
    let long_path = resolve_longest_long_path(path);
    if is_protected_system_dir(path) || is_protected_system_dir(&long_path) {
        return Err(SafetyError::UnsafePath(
            "protected OS directory refused".into(),
        ));
    }
    if is_protected_user_dot_dir_except_app(path)
        || is_protected_user_dot_dir_except_app(&long_path)
    {
        return Err(SafetyError::UnsafePath(
            "sensitive user dot-directory refused".into(),
        ));
    }
    if is_symlink_or_reparse_point(path)
        || has_reparse_component(path)
        || is_symlink_or_reparse_point(&long_path)
        || has_reparse_component(&long_path)
    {
        return Err(SafetyError::ReparsePointRefused(
            "symlink or NTFS junction in user data path".into(),
        ));
    }
    Ok(path.to_path_buf())
}

pub fn resolve_user_data_dir(create: bool) -> Result<PathBuf, SafetyError> {
    let candidate = if let Ok(env_val) = std::env::var(ENV_DATA_DIR) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            PathBuf::from(trimmed)
        } else {
            default_local_app_data_dir()?
        }
    } else {
        default_local_app_data_dir()?
    };

    let validated = validate_user_data_dir(&candidate)?;
    if create {
        ensure_safe_dir_all(&validated)?;
        // Re-verify post-creation against TOCTOU NTFS junctions (CONCURRENCY-018) and
        // harden owner-only protected DACL on custom/fallback dirs (SEC-003).
        if is_symlink_or_reparse_point(&validated) || has_reparse_component(&validated) {
            return Err(SafetyError::ReparsePointRefused(
                "TOCTOU symlink or NTFS junction detected after user data dir creation".into(),
            ));
        }
        let _ = harden_directory_owner_only_acl(&validated);
    }
    Ok(validated)
}

fn is_user_dot_segments(segs: &[String], allow_app_dot_dir: bool) -> bool {
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() || has_control_chars(trimmed) {
                continue;
            }
            let home_raw = PathBuf::from(trimmed);
            let home_long = resolve_longest_long_path(&home_raw);
            for home_segs in [
                normalized_lower_segments(&home_raw),
                normalized_lower_segments(&home_long),
            ] {
                if !home_segs.is_empty()
                    && segs.len() > home_segs.len()
                    && segs.starts_with(&home_segs)
                    && segs[home_segs.len()].starts_with('.')
                {
                    if allow_app_dot_dir && segs[home_segs.len()] == ".dualsense_bridge" {
                        continue;
                    }
                    return true;
                }
            }
        }
    }
    false
}

fn is_protected_user_dot_dir_except_app(path: &Path) -> bool {
    if is_user_dot_segments(&normalized_lower_segments(path), true) {
        return true;
    }
    let long_path = resolve_longest_long_path(path);
    long_path != path && is_user_dot_segments(&normalized_lower_segments(&long_path), true)
}

/// Returns `true` if `path` resides inside any top-level dot-directory directly under
/// `%USERPROFILE%` or `%HOME%` (e.g. `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`,
/// `.config`, `.gemini`, `.cargo`), including via Windows 8.3 short aliases — SEC-006.
pub fn is_protected_user_dot_dir(path: &Path) -> bool {
    if is_user_dot_segments(&normalized_lower_segments(path), false) {
        return true;
    }
    let long_path = resolve_longest_long_path(path);
    long_path != path && is_user_dot_segments(&normalized_lower_segments(&long_path), false)
}

fn default_local_app_data_dir() -> Result<PathBuf, SafetyError> {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(APP_DATA_DIR_NAME));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(".dualsense_bridge"));
        }
    }
    Err(SafetyError::UnsafePath(
        "cannot determine LOCALAPPDATA or USERPROFILE".into(),
    ))
}

pub fn validate_safe_game_dir(path: &Path) -> Result<PathBuf, SafetyError> {
    if !path.is_absolute() {
        return Err(SafetyError::UnsafePath(
            "game directory must be an absolute path".into(),
        ));
    }
    let raw = path.to_string_lossy();
    if has_invalid_windows_path_syntax(&raw) {
        return Err(SafetyError::UnsafePath(
            "invalid game directory syntax".into(),
        ));
    }
    let long_path = resolve_longest_long_path(path);
    if (is_protected_system_dir(path) || is_protected_system_dir(&long_path))
        && !is_allowed_program_files_game_subpath(&long_path)
    {
        return Err(SafetyError::UnsafePath(
            "protected Program Files / system directory refused".into(),
        ));
    }
    if is_protected_user_dot_dir(path) || is_protected_user_dot_dir(&long_path) {
        return Err(SafetyError::UnsafePath(
            "sensitive user dot-directory refused".into(),
        ));
    }
    if is_symlink_or_reparse_point(path)
        || has_reparse_component(path)
        || is_symlink_or_reparse_point(&long_path)
        || has_reparse_component(&long_path)
    {
        return Err(SafetyError::ReparsePointRefused(
            "symlink or NTFS junction in game directory".into(),
        ));
    }
    Ok(path.to_path_buf())
}

fn is_transient_win_lock(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
        || err.kind() == std::io::ErrorKind::PermissionDenied
}

fn retry_delay_ms(attempt: u32) -> u64 {
    let base = 10u64.saturating_mul(1u64 << attempt.min(4));
    let jitter =
        (u64::from(std::process::id()).wrapping_add(u64::from(attempt).wrapping_mul(17))) % 13;
    base.saturating_add(jitter)
}

/// Read file bytes with bounded jittered WinError 5/32 sharing-lock retry (CONCURRENCY-017/022).
pub fn read_file_with_retry(path: &Path, max_attempts: u32) -> Result<Vec<u8>, std::io::Error> {
    let attempts = max_attempts.max(1);
    for idx in 0..attempts {
        match std::fs::read(path) {
            Ok(bytes) => return Ok(bytes),
            Err(e) if idx + 1 < attempts && is_transient_win_lock(&e) => {
                std::thread::sleep(std::time::Duration::from_millis(retry_delay_ms(idx)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "exhausted retries",
    ))
}

/// Rename/replace a file with bounded jittered WinError 5/32 sharing-lock retry (CONCURRENCY-022).
pub fn rename_with_retry(from: &Path, to: &Path, max_attempts: u32) -> Result<(), std::io::Error> {
    let attempts = max_attempts.max(1);
    for idx in 0..attempts {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if idx + 1 < attempts && is_transient_win_lock(&e) => {
                std::thread::sleep(std::time::Duration::from_millis(retry_delay_ms(idx)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "exhausted rename retries",
    ))
}

/// Remove a file with bounded jittered WinError 5/32 retry, checking symlink/reparse first (CONCURRENCY-017).
pub fn remove_file_with_retry(path: &Path, max_attempts: u32) -> Result<(), SafetyError> {
    if is_symlink_or_reparse_point(path) {
        return Err(SafetyError::ReparsePointRefused(path.display().to_string()));
    }
    let attempts = max_attempts.max(1);
    for idx in 0..attempts {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if idx + 1 < attempts && is_transient_win_lock(&e) => {
                std::thread::sleep(std::time::Duration::from_millis(retry_delay_ms(idx)));
            }
            Err(e) => return Err(SafetyError::Io(e.to_string())),
        }
    }
    Ok(())
}

/// Atomically create a unique corrupt-backup file (`O_CREAT | O_EXCL` via `create_new(true)`)
/// so concurrent threads never clobber each other's backup files (CONCURRENCY-022).
pub fn write_unique_corrupt_backup(original: &Path, bytes: &[u8]) -> Result<PathBuf, SafetyError> {
    use std::io::Write;
    let stem = original
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "corrupt".to_string());
    let pid = std::process::id();
    for seq in 0..1024u32 {
        let candidate = if seq == 0 {
            original.with_file_name(format!("{stem}.corrupt"))
        } else {
            original.with_file_name(format!("{stem}.corrupt.{pid}.{seq}.bak"))
        };
        if is_symlink_or_reparse_point(&candidate) {
            continue;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut fh) => {
                fh.write_all(bytes)
                    .and_then(|()| fh.sync_all())
                    .map_err(|e| SafetyError::Io(e.to_string()))?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SafetyError::Io(e.to_string())),
        }
    }
    Err(SafetyError::Io(
        "could not allocate unique corrupt backup filename".into(),
    ))
}

/// Snapshot regular file bytes tolerating concurrent deletion (`None` on NotFound, CONCURRENCY-022).
pub fn snapshot_regular_file(path: &Path) -> Result<Option<Vec<u8>>, SafetyError> {
    if is_symlink_or_reparse_point(path) {
        return Err(SafetyError::ReparsePointRefused(path.display().to_string()));
    }
    match read_file_with_retry(path, 5) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SafetyError::Io(e.to_string())),
    }
}
