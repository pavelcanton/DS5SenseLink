#![forbid(unsafe_code)]

//! Zero-PII JSON, Markdown, and Atomic Unified ZIP Support Bundle exporters (`BUG-025`, `SEC-011`).

use std::fmt::Display;
use std::fs::{self, OpenOptions};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use ds5_core::HealthPassport;
use ds5_safety::paths::rename_with_retry;
use ds5_safety::pii::{scrub_json_value, scrub_pii};
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::models::DiagnosticReport;

const MAX_BUNDLE_DIAG_TAIL_BYTES: usize = 256 * 1024;
static BUNDLE_TMP_SEQ: AtomicU32 = AtomicU32::new(1);

fn scrub_err<E: Display>(err: E) -> String {
    scrub_pii(&err.to_string())
}

fn sanitize_markdown_cell(raw: &str) -> String {
    raw.replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
        .replace('|', "\\|")
}

fn bound_and_scrub_diag_tail(diag_log_tail: &str) -> String {
    let aligned = if diag_log_tail.len() > MAX_BUNDLE_DIAG_TAIL_BYTES {
        let min_start = diag_log_tail.len() - MAX_BUNDLE_DIAG_TAIL_BYTES;
        let char_start = diag_log_tail.ceil_char_boundary(min_start);
        match diag_log_tail[char_start..].find('\n') {
            Some(rel_nl) if char_start + rel_nl + 1 < diag_log_tail.len() => {
                &diag_log_tail[char_start + rel_nl + 1..]
            }
            _ => &diag_log_tail[char_start..],
        }
    } else {
        diag_log_tail
    };
    let scrubbed = scrub_pii(aligned);
    if scrubbed.len() <= MAX_BUNDLE_DIAG_TAIL_BYTES {
        scrubbed
    } else {
        let cut = scrubbed.ceil_char_boundary(scrubbed.len() - MAX_BUNDLE_DIAG_TAIL_BYTES);
        scrubbed[cut..].to_string()
    }
}

struct TempZipGuard {
    path: PathBuf,
    armed: bool,
}

impl TempZipGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempZipGuard {
    fn drop(&mut self) {
        if self.armed && refuse_symlink_or_reparse(&self.path).is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn open_unique_temp_zip(dest_zip: &Path) -> Result<(fs::File, TempZipGuard), String> {
    let stem = dest_zip
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("support_bundle.zip");
    let pid = std::process::id();
    let base_seq = BUNDLE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);

    for offset in 0..256u32 {
        let seq = base_seq.wrapping_add(offset);
        let candidate = dest_zip.with_file_name(format!(".{stem}.{pid}.{seq}.tmp"));
        refuse_symlink_or_reparse(&candidate).map_err(scrub_err)?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                return Ok((
                    file,
                    TempZipGuard {
                        path: candidate,
                        armed: true,
                    },
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(scrub_err(e)),
        }
    }
    Err("could not allocate unique temporary file for support bundle".into())
}

fn write_zip_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    opts: SimpleFileOptions,
    entry_name: &str,
    data: &[u8],
) -> Result<(), String> {
    zip.start_file(entry_name, opts).map_err(scrub_err)?;
    zip.write_all(data).map_err(scrub_err)
}

pub fn export_json(report: &DiagnosticReport) -> Result<String, String> {
    let val = serde_json::to_value(report).map_err(scrub_err)?;
    let scrubbed = scrub_json_value(&val);
    serde_json::to_string_pretty(&scrubbed).map_err(scrub_err)
}

pub fn export_markdown(report: &DiagnosticReport) -> String {
    let mut out = format!(
        "# DS5SenseLink System Doctor Report (Zero-PII)\n\n\
         - **Windows Build:** {}\n\
         - **Summary:** {} OK / {} Warn / {} Fail\n\
         - **Port 3240 Isolated:** true\n\n\
         | Check | Status | Details |\n\
         |---|---|---|\n",
        report.windows_build, report.ok_count, report.warn_count, report.fail_count,
    );
    for c in &report.checks {
        let title = sanitize_markdown_cell(&c.title);
        let sum = sanitize_markdown_cell(&c.summary);
        out.push_str(&format!("| {title} | {:?} | {sum} |\n", c.status));
    }
    scrub_pii(&out)
}

pub fn export_support_bundle(
    report: &DiagnosticReport,
    diag_log_tail: &str,
    dest_zip: &Path,
) -> Result<(), String> {
    export_support_bundle_with_passport(report, diag_log_tail, None, dest_zip)
}

/// Atomically export Zero-PII Support Bundle ZIP via unique sibling temp file + `sync_all()` +
/// `rename_with_retry`, optionally embedding Health Lab Passport telemetry (`BUG-025`, `SEC-011`).
pub fn export_support_bundle_with_passport(
    report: &DiagnosticReport,
    diag_log_tail: &str,
    health_passport: Option<&HealthPassport>,
    dest_zip: &Path,
) -> Result<(), String> {
    if let Some(parent) = dest_zip.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_safe_dir_all(parent).map_err(scrub_err)?;
    }
    refuse_symlink_or_reparse(dest_zip).map_err(scrub_err)?;
    if fs::symlink_metadata(dest_zip).is_ok_and(|m| m.is_dir()) {
        return Err("support bundle destination points to a directory".into());
    }

    let json = export_json(report)?;
    let md = export_markdown(report);
    let clean_log = bound_and_scrub_diag_tail(diag_log_tail);

    let (tmp_file, mut tmp_guard) = open_unique_temp_zip(dest_zip)?;
    let mut zip = ZipWriter::new(tmp_file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    write_zip_entry(&mut zip, opts, "doctor_report.json", json.as_bytes())?;
    write_zip_entry(&mut zip, opts, "doctor_report.md", md.as_bytes())?;
    write_zip_entry(&mut zip, opts, "diag_tail.log", clean_log.as_bytes())?;

    if let Some(passport) = health_passport {
        let p_json = passport.to_scrubbed_json().map_err(scrub_err)?;
        let p_md = passport.to_scrubbed_markdown();
        write_zip_entry(&mut zip, opts, "health_passport.json", p_json.as_bytes())?;
        write_zip_entry(&mut zip, opts, "health_passport.md", p_md.as_bytes())?;
    }

    let finished_file = zip.finish().map_err(scrub_err)?;
    finished_file.sync_all().map_err(scrub_err)?;
    drop(finished_file);

    rename_with_retry(&tmp_guard.path, dest_zip, 8).map_err(scrub_err)?;
    tmp_guard.disarm();
    Ok(())
}
