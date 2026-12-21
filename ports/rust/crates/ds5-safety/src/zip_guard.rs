//! Bounded streaming ZIP extraction with Zip-Slip, zip-bomb, reparse, and executable bans.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use zip::ZipArchive;
use zip::read::ZipReadOptions;

use crate::error::SafetyError;
use crate::paths::{has_invalid_windows_path_syntax, is_windows_reserved_filename};
use crate::reparse::{ensure_safe_dir_all, has_reparse_component, is_symlink_or_reparse_point};

const MAX_ZIP_PATH_DEPTH: usize = 32;
const MAX_ZIP_COMPONENT_LEN: usize = 128;
const MAX_ZIP_RELPATH_LEN: usize = 200;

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

const BLOCKED_ANTICHEAT_PREFIXES: &[&str] =
    &["easyanticheat", "eaanticheat", "beclient", "beservice"];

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

pub fn validate_zip_entry_path(raw_name: &str) -> Result<PathBuf, SafetyError> {
    if raw_name.is_empty() || raw_name.len() > MAX_ZIP_RELPATH_LEN {
        return Err(SafetyError::ZipViolation(
            "invalid ZIP entry path length".into(),
        ));
    }
    let norm = raw_name.replace('\\', "/");
    if norm.starts_with('/') || norm.contains(':') || has_invalid_windows_path_syntax(&norm) {
        return Err(SafetyError::ZipViolation(format!(
            "Zip-Slip or illegal entry path rejected: {raw_name}"
        )));
    }
    let mut rel = PathBuf::new();
    let mut depth = 0usize;
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err(SafetyError::ZipViolation("empty ZIP entry path".into()));
    }

    for (idx, seg) in segments.iter().enumerate() {
        depth += 1;
        if depth > MAX_ZIP_PATH_DEPTH || seg.len() > MAX_ZIP_COMPONENT_LEN {
            return Err(SafetyError::ZipViolation(
                "ZIP path depth/component cap exceeded".into(),
            ));
        }
        if *seg == "." || *seg == ".." || is_windows_reserved_filename(seg) {
            return Err(SafetyError::ZipViolation(format!(
                "unsafe ZIP path segment rejected: {seg}"
            )));
        }
        let low = seg.to_ascii_lowercase();
        let is_leaf = idx + 1 == segments.len();
        if !is_leaf && BLOCKED_ANTICHEAT_DIRS.contains(&low.as_str()) {
            return Err(SafetyError::ZipViolation(
                "refusing to write inside anti-cheat directory".into(),
            ));
        }
        if is_leaf {
            if low == "desktop.ini"
                || BLOCKED_ANTICHEAT_PREFIXES
                    .iter()
                    .any(|p| low.starts_with(p))
            {
                return Err(SafetyError::ZipViolation(format!(
                    "blocked filename in ZIP archive: {seg}"
                )));
            }
            if BLOCKED_EXTENSIONS.iter().any(|ext| low.ends_with(ext)) {
                return Err(SafetyError::ZipViolation(format!(
                    "blocked executable/script/firmware extension in ZIP: {seg}"
                )));
            }
        }
        rel.push(seg);
    }
    Ok(rel)
}

/// Stream-extract a ZIP archive with strict Zip-Slip, zip-bomb, symlink, and extension checks.
/// Never calls `ZipArchive::extract()`.
pub fn extract_zip_bounded<R: Read + Seek>(
    reader: R,
    dest_root: &Path,
    limits: ZipExtractLimits,
) -> Result<Vec<PathBuf>, SafetyError> {
    if is_symlink_or_reparse_point(dest_root) || has_reparse_component(dest_root) {
        return Err(SafetyError::ReparsePointRefused(
            "destination root contains symlink or NTFS junction".into(),
        ));
    }
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| SafetyError::ZipViolation(format!("invalid or corrupted ZIP archive: {e}")))?;

    let max_raw_entries = limits.max_files.saturating_mul(4).max(1024);
    if archive.len() > max_raw_entries {
        return Err(SafetyError::ZipViolation(
            "ZIP raw entry count exceeds anti-DoS cap".into(),
        ));
    }
    // Enforce Local File Header vs Central Directory consistency (filename/CRC/size/method/overlap/gaps).
    archive.validate_header_consistency().map_err(|e| {
        SafetyError::ZipViolation(format!("ZIP header consistency check failed: {e}"))
    })?;

    let mut extracted = Vec::new();
    let mut seen_lower = HashSet::new();
    let mut total_written: u64 = 0;
    let read_opts = ZipReadOptions::new().enforce_header_consistency(true);

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index_with_options(idx, read_opts.clone())
            .map_err(|e| SafetyError::ZipViolation(format!("failed reading ZIP entry: {e}")))?;

        // Reject Unix symlinks stored inside ZIP archives (mode 0o120000).
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(SafetyError::ZipViolation(
                "symlink entry inside ZIP rejected".into(),
            ));
        }

        let name = entry
            .name()
            .map_err(|e| SafetyError::ZipViolation(format!("invalid ZIP entry name/header: {e}")))?
            .into_owned();
        if entry.is_dir() || name.ends_with('/') || name.ends_with('\\') {
            continue;
        }
        // Double-check zip crate's enclosed_name() guard against traversal/absolute paths (RUSTSEC-2026-0369).
        if entry.enclosed_name().is_none() {
            return Err(SafetyError::ZipViolation(
                "ZIP entry failed enclosed_name containment guard".into(),
            ));
        }
        if extracted.len() >= limits.max_files {
            return Err(SafetyError::ZipViolation(
                "ZIP entry count cap exceeded".into(),
            ));
        }

        let rel = validate_zip_entry_path(&name)?;
        let low_key = rel.to_string_lossy().to_ascii_lowercase();
        if !seen_lower.insert(low_key) {
            return Err(SafetyError::ZipViolation(
                "duplicate case-insensitive path inside ZIP rejected".into(),
            ));
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if declared_size >= limits.ratio_check_threshold
            && (compressed_size == 0
                || declared_size / compressed_size > limits.max_compression_ratio)
        {
            return Err(SafetyError::ZipViolation(
                "ZIP compression ratio exceeded zip-bomb limit".into(),
            ));
        }
        if total_written.saturating_add(declared_size) > limits.max_total_bytes {
            return Err(SafetyError::ZipViolation(
                "ZIP declared uncompressed size exceeds cap (zip-bomb)".into(),
            ));
        }

        let target = dest_root.join(&rel);
        if let Some(parent) = target.parent() {
            ensure_safe_dir_all(parent)?;
        }
        if is_symlink_or_reparse_point(&target) {
            return Err(SafetyError::ReparsePointRefused(
                "refusing to overwrite symlink or junction".into(),
            ));
        }

        let remaining = limits.max_total_bytes.saturating_sub(total_written);
        let entry_cap = remaining.min(declared_size);
        let file_name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "entry".to_string());
        let tmp_path = target.with_file_name(format!(".{file_name}.ds5tmp.{}", std::process::id()));

        let write_res = stream_entry_to_file(&mut entry, &tmp_path, entry_cap);
        match write_res {
            Ok(written) => {
                total_written = total_written.saturating_add(written);
                std::fs::rename(&tmp_path, &target).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    SafetyError::Io(e.to_string())
                })?;
                extracted.push(rel);
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
    }
    Ok(extracted)
}

fn stream_entry_to_file<R: Read>(
    entry: &mut R,
    tmp_path: &Path,
    max_bytes: u64,
) -> Result<u64, SafetyError> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .map_err(|e| SafetyError::Io(e.to_string()))?;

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
        if written > max_bytes {
            return Err(SafetyError::ZipViolation(
                "actual decompressed ZIP bytes exceeded cap (zip-bomb)".into(),
            ));
        }
        out.write_all(&buf[..n])
            .map_err(|e| SafetyError::Io(e.to_string()))?;
    }
    out.sync_all().map_err(|e| SafetyError::Io(e.to_string()))?;
    Ok(written)
}

/// Compute lowercase hex SHA-256 of a regular file (refusing symlinks/junctions).
pub fn sha256_file_safe(path: &Path, max_bytes: u64) -> Result<String, SafetyError> {
    if is_symlink_or_reparse_point(path) || has_reparse_component(path) {
        return Err(SafetyError::ReparsePointRefused(
            "refusing to hash symlink/junction".into(),
        ));
    }
    let mut f = File::open(path).map_err(|e| SafetyError::Io(e.to_string()))?;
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
