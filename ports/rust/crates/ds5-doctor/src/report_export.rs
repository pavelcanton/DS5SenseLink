//! Zero-PII JSON, Markdown, and Unified ZIP Support Bundle exporters (QW-UI-05).

use std::fs::File;
use std::io::Write;
use std::path::Path;

use ds5_core::HealthPassport;
use ds5_safety::pii::{scrub_json_value, scrub_pii};
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::models::DiagnosticReport;

pub fn export_json(report: &DiagnosticReport) -> Result<String, String> {
    let val = serde_json::to_value(report).map_err(|e| e.to_string())?;
    let scrubbed = scrub_json_value(&val);
    serde_json::to_string_pretty(&scrubbed).map_err(|e| e.to_string())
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
        let sum = c.summary.replace('|', "/").replace('\n', " ");
        out.push_str(&format!("| {} | {:?} | {} |\n", c.title, c.status, sum));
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

/// Export Zero-PII Support Bundle ZIP optionally embedding Health Lab Passport telemetry (QW-UI-05).
pub fn export_support_bundle_with_passport(
    report: &DiagnosticReport,
    diag_log_tail: &str,
    health_passport: Option<&HealthPassport>,
    dest_zip: &Path,
) -> Result<(), String> {
    if let Some(parent) = dest_zip.parent() {
        ensure_safe_dir_all(parent).map_err(|e| e.to_string())?;
    }
    refuse_symlink_or_reparse(dest_zip).map_err(|e| e.to_string())?;

    let json = export_json(report)?;
    let md = export_markdown(report);
    let clean_log = scrub_pii(diag_log_tail);

    let file = File::create(dest_zip).map_err(|e| e.to_string())?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    zip.start_file("doctor_report.json", opts)
        .map_err(|e| e.to_string())?;
    zip.write_all(json.as_bytes()).map_err(|e| e.to_string())?;

    zip.start_file("doctor_report.md", opts)
        .map_err(|e| e.to_string())?;
    zip.write_all(md.as_bytes()).map_err(|e| e.to_string())?;

    zip.start_file("diag_tail.log", opts)
        .map_err(|e| e.to_string())?;
    zip.write_all(clean_log.as_bytes())
        .map_err(|e| e.to_string())?;

    if let Some(passport) = health_passport {
        let p_json = passport.to_scrubbed_json()?;
        let p_md = passport.to_scrubbed_markdown();
        zip.start_file("health_passport.json", opts)
            .map_err(|e| e.to_string())?;
        zip.write_all(p_json.as_bytes())
            .map_err(|e| e.to_string())?;
        zip.start_file("health_passport.md", opts)
            .map_err(|e| e.to_string())?;
        zip.write_all(p_md.as_bytes()).map_err(|e| e.to_string())?;
    }

    zip.finish().map_err(|e| e.to_string())?;
    Ok(())
}
