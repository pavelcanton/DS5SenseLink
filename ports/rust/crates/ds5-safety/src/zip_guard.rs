//! Bounded streaming ZIP extraction with Zip-Slip, zip-bomb, reparse, Unicode case-folding,
//! 8.3/BiDi/double-extension bans, unique atomic temp files, and rollback on error (`SEC-004`, `CONCURRENCY-001`).

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use zip::ZipArchive;
use zip::read::ZipReadOptions;

use crate::error::SafetyError;
use crate::paths::{
    has_invalid_windows_path_syntax, is_windows_reserved_filename, remove_file_with_retry,
    rename_with_retry,
};
use crate::reparse::{
    ensure_safe_dir_all, open_regular_file_no_reparse, refuse_symlink_or_reparse,
};

const MAX_ZIP_PATH_DEPTH: usize = 32;
const MAX_ZIP_COMPONENT_LEN: usize = 128;
const MAX_ZIP_RELPATH_LEN: usize = 200;
const DOS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static ZIP_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

const BLOCKED_EXTENSIONS: &[&str] = &[
    ".exe",
    ".bat",
    ".cmd",
    ".ps1",
    ".ps1xml",
    ".ps2",
    ".ps2xml",
    ".psc1",
    ".psc2",
    ".psm1",
    ".psd1",
    ".cdxml",
    ".msh",
    ".msh1",
    ".msh2",
    ".mshxml",
    ".msh1xml",
    ".msh2xml",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".wsc",
    ".ws",
    ".lnk",
    ".scr",
    ".com",
    ".msi",
    ".msp",
    ".mst",
    ".msix",
    ".msixbundle",
    ".appx",
    ".appxbundle",
    ".appinstaller",
    ".hta",
    ".pif",
    ".pth",
    ".py",
    ".pyw",
    ".pyc",
    ".pyo",
    ".pyd",
    ".reg",
    ".msc",
    ".cpl",
    ".sct",
    ".url",
    ".scf",
    ".chm",
    ".jar",
    ".jnlp",
    ".library-ms",
    ".appref-ms",
    ".settingcontent-ms",
    ".searchconnector-ms",
    ".search-ms",
    ".website",
    ".diagcab",
    ".inf",
    ".ins",
    ".isp",
    ".ocx",
    ".sys",
    ".drv",
    ".shb",
    ".shs",
    ".vhd",
    ".vhdx",
    ".iso",
    ".img",
    ".xbap",
    ".pyz",
    ".pyzw",
    ".pssc",
    ".application",
    ".msu",
    ".gadget",
    ".xll",
    ".theme",
    ".themepack",
    ".deskthemepack",
    ".rar",
    ".uf2",
];

const BLOCKED_ANTICHEAT_DIRS: &[&str] = &[
    "easyanticheat",
    "easyanticheat_eos",
    "battleye",
    "eaanticheat",
    "nprotect",
    "gameguard",
    "vanguard",
    "ricochet",
    "xigncode",
    "xigncode3",
    "wellbia",
    "equ8",
    "hyperion",
    "punkbuster",
    "anticheatexpert",
];

const BLOCKED_ANTICHEAT_PREFIXES: &[&str] = &[
    "easyanticheat",
    "eaanticheat",
    "battleye",
    "beclient",
    "beservice",
    "vanguard",
    "vgk",
    "vgc",
    "xigncode",
    "gameguard",
];

#[derive(Debug, Clone, Copy)]
pub struct ZipExtractLimits {
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_compression_ratio: u64,
    pub ratio_check_threshold: u64,
}

impl Default for ZipExtractLimits {
    fn default() -> Self {
        Self {
            max_files: 512,
            max_total_bytes: 250 * 1024 * 1024,
            max_compression_ratio: 100,
            ratio_check_threshold: 1024 * 1024,
        }
    }
}

fn fold_unicode_case(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).collect()
}

fn has_bidi_or_format_controls(s: &str) -> bool {
    s.chars().any(|c| {
        let u = c as u32;
        u < 0x20
            || (0x7F..=0x9F).contains(&u)
            || u == 0x061C
            || (0x200B..=0x200F).contains(&u)
            || (0x2028..=0x202E).contains(&u)
            || (0x2060..=0x206F).contains(&u)
            || u == 0xFEFF
    })
}

fn has_blocked_extension_anywhere(leaf_low: &str) -> bool {
    if BLOCKED_EXTENSIONS.iter().any(|ext| leaf_low.ends_with(ext)) {
        return true;
    }
    let parts: Vec<&str> = leaf_low.split('.').collect();
    if parts.len() >= 3 {
        for sub_ext in &parts[1..parts.len() - 1] {
            if sub_ext.is_empty() {
                continue;
            }
            let dotted = format!(".{sub_ext}");
            if BLOCKED_EXTENSIONS.contains(&dotted.as_str()) {
                return true;
            }
        }
    }
    false
}

fn validate_zip_segments(raw_name: &str, is_dir_entry: bool) -> Result<PathBuf, SafetyError> {
    if raw_name.is_empty() || raw_name.len() > MAX_ZIP_RELPATH_LEN {
        return Err(SafetyError::ZipViolation(
            "invalid ZIP entry path length".into(),
        ));
    }
    if has_bidi_or_format_controls(raw_name) {
        return Err(SafetyError::ZipViolation(
            "BiDi/C1/zero-width control characters refused in ZIP entry path".into(),
        ));
    }
    let norm = raw_name.replace('\\', "/");
    if norm.starts_with('/') || norm.contains(':') || has_invalid_windows_path_syntax(&norm) {
        return Err(SafetyError::ZipViolation(format!(
            "Zip-Slip or illegal entry path rejected: {raw_name}"
        )));
    }
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(SafetyError::ZipViolation("empty ZIP entry path".into()));
    }
    if segments.len() > MAX_ZIP_PATH_DEPTH {
        return Err(SafetyError::ZipViolation(
            "ZIP path depth cap exceeded".into(),
        ));
    }

    let mut rel = PathBuf::new();
    for (idx, &seg) in segments.iter().enumerate() {
        if seg.len() > MAX_ZIP_COMPONENT_LEN {
            return Err(SafetyError::ZipViolation(
                "ZIP path component length cap exceeded".into(),
            ));
        }
        if seg == "."
            || seg == ".."
            || seg.contains('~')
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_filename(seg)
        {
            return Err(SafetyError::ZipViolation(format!(
                "unsafe or 8.3 short-alias ZIP path segment rejected: {seg}"
            )));
        }
        let low = fold_unicode_case(seg);
        let is_leaf = idx + 1 == segments.len();
        if (!is_leaf || is_dir_entry) && BLOCKED_ANTICHEAT_DIRS.contains(&low.as_str()) {
            return Err(SafetyError::ZipViolation(
                "refusing to write inside anti-cheat directory".into(),
            ));
        }
        if is_leaf && !is_dir_entry {
            let stem = low.split('.').next().unwrap_or(low.as_str());
            if low == "desktop.ini"
                || BLOCKED_ANTICHEAT_DIRS.contains(&low.as_str())
                || BLOCKED_ANTICHEAT_DIRS.contains(&stem)
                || BLOCKED_ANTICHEAT_PREFIXES
                    .iter()
                    .any(|p| low.starts_with(p))
            {
                return Err(SafetyError::ZipViolation(format!(
                    "blocked filename or anti-cheat leaf in ZIP archive: {seg}"
                )));
            }
            if has_blocked_extension_anywhere(&low) {
                return Err(SafetyError::ZipViolation(format!(
                    "blocked executable/script/firmware extension in ZIP: {seg}"
                )));
            }
        }
        rel.push(seg);
    }
    Ok(rel)
}

pub fn validate_zip_entry_path(raw_name: &str) -> Result<PathBuf, SafetyError> {
    if raw_name.ends_with('/') || raw_name.ends_with('\\') {
        return Err(SafetyError::ZipViolation(
            "directory trailing slash rejected in file path validation".into(),
        ));
    }
    validate_zip_segments(raw_name, false)
}

/// Inspects raw Central Directory external attributes (`unix_mode` AND upper/lower 16-bit fields)
/// so DOS-attributed Unix symlinks, special POSIX modes (FIFO/char/block/socket), and Windows
/// `FILE_ATTRIBUTE_REPARSE_POINT (0x0400)` entries are rejected regardless of `version_made_by` (`SEC-004`).
fn validate_entry_external_attributes(
    unix_mode: Option<u32>,
    ext: u32,
    is_dir: bool,
) -> Result<(), SafetyError> {
    if let Some(mode) = unix_mode {
        let ftype = mode & 0o170000;
        if ftype == 0o120000 {
            return Err(SafetyError::ZipViolation(
                "symlink entry inside ZIP rejected".into(),
            ));
        }
        if ftype != 0 {
            let allowed = if is_dir {
                ftype == 0o040000
            } else {
                ftype == 0o100000
            };
            if !allowed {
                return Err(SafetyError::ZipViolation(format!(
                    "special POSIX file mode 0o{mode:06o} inside ZIP rejected"
                )));
            }
        }
    }
    let low16 = ext & 0xFFFF;
    if (low16 & DOS_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(SafetyError::ZipViolation(
            "Windows reparse point attribute (0x0400) inside ZIP rejected".into(),
        ));
    }
    let high16 = (ext >> 16) & 0xFFFF;
    let high_ftype = high16 & 0o170000;
    if high_ftype == 0o120000
        || matches!(high_ftype, 0o010000 | 0o020000 | 0o060000 | 0o140000)
    {
        return Err(SafetyError::ZipViolation(format!(
            "special or symlink upper-16 external attribute 0o{high16:06o} inside ZIP rejected"
        )));
    }
    Ok(())
}

fn exceeds_compression_ratio(uncompressed: u64, compressed: u64, max_ratio: u64) -> bool {
    if uncompressed == 0 {
        return false;
    }
    if max_ratio == 0 || compressed == 0 {
        return true;
    }
    u128::from(uncompressed) > u128::from(compressed).saturating_mul(u128::from(max_ratio))
}

struct ExtractionRollbackGuard {
    created_files: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
    committed: bool,
}

impl ExtractionRollbackGuard {
    fn new() -> Self {
        Self {
            created_files: Vec::new(),
            created_dirs: Vec::new(),
            committed: false,
        }
    }
}

impl Drop for ExtractionRollbackGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for file in self.created_files.iter().rev() {
            if refuse_symlink_or_reparse(file).is_ok() {
                let _ = remove_file_with_retry(file, 4);
            }
        }
        for dir in self.created_dirs.iter().rev() {
            if refuse_symlink_or_reparse(dir).is_ok() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}

fn record_missing_ancestors(dest_root: &Path, rel: &Path, created_dirs: &mut Vec<PathBuf>) {
    let Some(rel_parent) = rel.parent() else {
        return;
    };
    let mut cur = dest_root.to_path_buf();
    for comp in rel_parent.components() {
        cur.push(comp.as_os_str());
        if std::fs::symlink_metadata(&cur).is_err() && !created_dirs.contains(&cur) {
            created_dirs.push(cur.clone());
        }
    }
}

/// Stream-extract a ZIP archive with strict Zip-Slip, zip-bomb (per-entry & aggregate),
/// symlink/reparse/POSIX-mode, Unicode case-folding collision, and atomic rollback guarantees.
/// Never calls `ZipArchive::extract()`.
pub fn extract_zip_bounded<R: Read + Seek>(
    reader: R,
    dest_root: &Path,
    limits: ZipExtractLimits,
) -> Result<Vec<PathBuf>, SafetyError> {
    refuse_symlink_or_reparse(dest_root)?;
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| SafetyError::ZipViolation(format!("invalid or corrupted ZIP archive: {e}")))?;

    let max_raw_entries = limits.max_files.saturating_mul(4).max(1024);
    if archive.len() > max_raw_entries {
        return Err(SafetyError::ZipViolation(
            "ZIP raw entry count exceeds anti-DoS cap".into(),
        ));
    }
    archive.validate_header_consistency().map_err(|e| {
        SafetyError::ZipViolation(format!("ZIP header consistency check failed: {e}"))
    })?;

    let mut rollback = ExtractionRollbackGuard::new();
    let mut extracted = Vec::new();
    let mut seen_folded = HashSet::new();
    let mut total_written: u64 = 0;
    let mut total_compressed: u64 = 0;
    let read_opts = ZipReadOptions::new().enforce_header_consistency(true);

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index_with_options(idx, read_opts.clone())
            .map_err(|e| SafetyError::ZipViolation(format!("failed reading ZIP entry: {e}")))?;

        let name = entry
            .name()
            .map_err(|e| SafetyError::ZipViolation(format!("invalid ZIP entry name/header: {e}")))?
            .into_owned();
        let is_dir = entry.is_dir() || name.ends_with('/') || name.ends_with('\\');
        validate_entry_external_attributes(entry.unix_mode(), entry.external_attributes(), is_dir)?;

        if entry.enclosed_name().is_none() {
            return Err(SafetyError::ZipViolation(
                "ZIP entry failed enclosed_name containment guard".into(),
            ));
        }

        if is_dir {
            let _ = validate_zip_segments(&name, true)?;
            continue;
        }

        if extracted.len() >= limits.max_files {
            return Err(SafetyError::ZipViolation(
                "ZIP entry count cap exceeded".into(),
            ));
        }

        let rel = validate_zip_entry_path(&name)?;
        let folded_key = fold_unicode_case(&rel.to_string_lossy().replace('\\', "/"));
        if !seen_folded.insert(folded_key) {
            return Err(SafetyError::ZipViolation(
                "duplicate Unicode/NTFS case-insensitive path inside ZIP rejected".into(),
            ));
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if exceeds_compression_ratio(declared_size, compressed_size, limits.max_compression_ratio) {
            return Err(SafetyError::ZipViolation(
                "ZIP entry compression ratio exceeded zip-bomb limit".into(),
            ));
        }
        let next_compressed = total_compressed.saturating_add(compressed_size);
        let projected_uncompressed = total_written.saturating_add(declared_size);
        if projected_uncompressed > limits.max_total_bytes {
            return Err(SafetyError::ZipViolation(
                "ZIP declared uncompressed size exceeds cap (zip-bomb)".into(),
            ));
        }
        if exceeds_compression_ratio(
            projected_uncompressed,
            next_compressed,
            limits.max_compression_ratio,
        ) {
            return Err(SafetyError::ZipViolation(
                "ZIP aggregate compression ratio exceeded zip-bomb limit".into(),
            ));
        }

        let target = dest_root.join(&rel);
        record_missing_ancestors(dest_root, &rel, &mut rollback.created_dirs);
        if let Some(parent) = target.parent() {
            ensure_safe_dir_all(parent)?;
        }
        refuse_symlink_or_reparse(&target)?;
        let target_existed_before = std::fs::symlink_metadata(&target).is_ok();

        let remaining = limits.max_total_bytes.saturating_sub(total_written);
        let entry_cap = remaining.min(declared_size);
        let file_name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "entry".to_string());

        let (tmp_path, written) = stream_entry_to_unique_tmp(
            &mut entry,
            &target,
            &file_name,
            entry_cap,
            compressed_size,
            limits.max_compression_ratio,
        )?;
        total_written = total_written.saturating_add(written);
        total_compressed = next_compressed;
        if exceeds_compression_ratio(total_written, total_compressed, limits.max_compression_ratio)
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(SafetyError::ZipViolation(
                "ZIP actual aggregate compression ratio exceeded zip-bomb limit".into(),
            ));
        }

        // Post-stream TOCTOU reparse re-check + atomic rename_with_retry (`CONCURRENCY-001`).
        if let Err(e) = refuse_symlink_or_reparse(&target) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = rename_with_retry(&tmp_path, &target, 6) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(SafetyError::Io(e.to_string()));
        }
        if !target_existed_before {
            rollback.created_files.push(target);
        }
        extracted.push(rel);
    }

    rollback.committed = true;
    Ok(extracted)
}

fn stream_entry_to_unique_tmp<R: Read>(
    entry: &mut R,
    target: &Path,
    file_name: &str,
    max_bytes: u64,
    compressed_size: u64,
    max_ratio: u64,
) -> Result<(PathBuf, u64), SafetyError> {
    let pid = std::process::id();
    let mut created_tmp: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..64 {
        let nonce = ZIP_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let candidate = target.with_file_name(format!(".{file_name}.ds5tmp.{pid}.{nonce}"));
        refuse_symlink_or_reparse(&candidate)?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(fh) => {
                created_tmp = Some((candidate, fh));
                break;
            }
            // NEVER delete `candidate` on `AlreadyExists` (`CONCURRENCY-001`)!
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SafetyError::Io(e.to_string())),
        }
    }
    let Some((tmp_path, mut out)) = created_tmp else {
        return Err(SafetyError::Io(
            "could not allocate unique ZIP extraction temporary file".into(),
        ));
    };

    let write_res = (|| -> Result<u64, SafetyError> {
        let mut written: u64 = 0;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| SafetyError::ZipViolation(format!("corrupt deflate stream: {e}")))?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > max_bytes
                || exceeds_compression_ratio(written, compressed_size, max_ratio)
            {
                return Err(SafetyError::ZipViolation(
                    "actual decompressed ZIP bytes or ratio exceeded cap (zip-bomb)".into(),
                ));
            }
            out.write_all(&buf[..n])
                .map_err(|e| SafetyError::Io(e.to_string()))?;
        }
        out.sync_all().map_err(|e| SafetyError::Io(e.to_string()))?;
        Ok(written)
    })();

    drop(out);
    match write_res {
        Ok(written) => Ok((tmp_path, written)),
        Err(err) => {
            // Safe to remove ONLY because `create_new(true)` above created `tmp_path` in this call.
            let _ = std::fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Compute lowercase hex SHA-256 of a regular file via handle-safe `open_regular_file_no_reparse`
/// (refusing symlinks, ancestor NTFS junctions, and directories, with WinError 5/32 retry — `SEC-004`).
pub fn sha256_file_safe(path: &Path, max_bytes: u64) -> Result<String, SafetyError> {
    let mut f = open_regular_file_no_reparse(path, 6)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| SafetyError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(SafetyError::Io(
                "file exceeds maximum allowed byte cap".into(),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}
