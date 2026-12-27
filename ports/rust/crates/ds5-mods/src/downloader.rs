//! Safe GitHub Release / HTTPS mod ZIP downloader with constant-time SHA-256 verification,
//! per-mod exclusive staging locks, single-handle hash-before-rename, and v0.8.3-compatible
//! `stage_manifest.json` persistence.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::catalog::{ModCatalogEntry, sanitize_mod_id};
use crate::error::{ModOpErrorCode, ModsError};
use crate::fs_atomic::{
    acquire_exclusive_dir_lock, atomic_write_json, commit_temp_file, open_unique_temp_file,
    read_bounded_utf8_file, sha256_open_file_capped,
};
use crate::http_safe::{
    HttpFetcher, is_floating_latest_release_url, raw_url_targets_floating_latest,
    redact_url_query_and_fragment, validate_allowlisted_https_url,
};

pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 100 * 1024 * 1024;
pub const STAGE_MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAX_RELEASE_API_BYTES: usize = 512 * 1024;
const MAX_STAGE_MANIFEST_BYTES: usize = 512 * 1024;
const STAGE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

fn default_stage_schema_version() -> u32 {
    STAGE_MANIFEST_SCHEMA_VERSION
}

fn deserialize_bool_or_null<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<bool>::deserialize(deserializer)?;
    Ok(opt.unwrap_or(false))
}

pub(crate) fn deserialize_unix_ts_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Null => Ok(0),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                return Ok(u);
            }
            if num.as_i64().is_some() {
                return Err(serde::de::Error::custom("timestamp must be >= 0"));
            }
            if let Some(f) = num.as_f64()
                && f.is_finite()
                && f >= 0.0
                && f <= (u64::MAX as f64)
            {
                return Ok(f as u64);
            }
            Err(serde::de::Error::custom("invalid numeric timestamp"))
        }
        _ => Err(serde::de::Error::custom("timestamp must be number or null")),
    }
}

/// v0.8.3-compatible `stage_manifest.json` record (`PROTO-034`, `SEC-020`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedModRecord {
    #[serde(default = "default_stage_schema_version")]
    pub schema_version: u32,
    pub mod_id: String,
    #[serde(default)]
    pub version: String,
    pub filename: String,
    #[serde(rename = "staged_path", alias = "zip_path")]
    pub zip_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(
        default,
        rename = "sha256_verified",
        alias = "pinned_verified",
        deserialize_with = "deserialize_bool_or_null"
    )]
    pub pinned_verified: bool,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub requires_manual_exec: bool,
    #[serde(default, deserialize_with = "deserialize_unix_ts_u64")]
    pub staged_at: u64,
    #[serde(default)]
    pub release_tag: Option<String>,
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.trim().to_ascii_lowercase();
    let bb = b.trim().to_ascii_lowercase();
    if ab.len() != bb.len() || ab.len() != 64 {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.bytes().zip(bb.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clean_short_tag(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty()
        || s.chars()
            .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F || ((0x80..=0x9F).contains(&(c as u32))))
    {
        return None;
    }
    let truncated: String = s.chars().take(64).collect();
    Some(truncated)
}

pub struct ModDownloader {
    staging_root: PathBuf,
}

impl ModDownloader {
    pub fn new(staging_root: impl AsRef<Path>) -> Result<Self, ModsError> {
        let root = staging_root.as_ref().to_path_buf();
        ensure_safe_dir_all(&root)?;
        refuse_symlink_or_reparse(&root)?;
        Ok(Self { staging_root: root })
    }

    /// Read and validate a persisted `stage_manifest.json` (`PROTO-034` v0.8.3 & v1.0 compatible).
    pub fn read_stage_manifest(&self, mod_id: &str) -> Result<StagedModRecord, ModsError> {
        let clean_id = sanitize_mod_id(mod_id)?;
        let mod_dir = self.staging_root.join(&clean_id);
        refuse_symlink_or_reparse(&mod_dir)?;
        let manifest_path = mod_dir.join("stage_manifest.json");
        let raw = read_bounded_utf8_file(&manifest_path, MAX_STAGE_MANIFEST_BYTES)?;
        let record: StagedModRecord = serde_json::from_str(&raw)
            .map_err(|e| ModsError::ModHub(format!("invalid stage_manifest.json: {e}")))?;
        if !record.mod_id.trim().eq_ignore_ascii_case(&clean_id) {
            return Err(ModsError::ModHub(
                "stage_manifest.json mod_id mismatch".into(),
            ));
        }
        Ok(record)
    }

    /// Download and stage a mod ZIP using `fetcher`, strictly requiring immutable pinned SHA-256
    /// across ALL non-manual tiers (`SEC-002`, `SEC-020`), serializing per-mod writes (`CONCURRENCY-007`),
    /// hashing from the same file handle before rename, and atomically writing `stage_manifest.json`.
    pub fn download_and_stage(
        &self,
        fetcher: &dyn HttpFetcher,
        entry: &ModCatalogEntry,
        max_bytes: usize,
    ) -> Result<StagedModRecord, ModsError> {
        let mod_id = sanitize_mod_id(&entry.id)?;
        if max_bytes == 0 {
            return Err(ModsError::ModHub("max_bytes must be > 0".into()));
        }
        let effective_max = max_bytes.min(DEFAULT_MAX_DOWNLOAD_BYTES);

        if entry.requires_manual_exec {
            return Err(ModsError::ModHub(
                "mod requires manual browser download; automatic execution is forbidden".into(),
            ));
        }

        let clean_asset_type = entry.asset_type.trim().trim_start_matches('.');
        if !clean_asset_type.is_empty() && !clean_asset_type.eq_ignore_ascii_case("zip") {
            return Err(ModsError::ModHub(format!(
                "automatic mod staging only supports .zip archives, got '{}'",
                entry.asset_type.trim()
            )));
        }

        // SEC-002 & SEC-020: Unconditionally reject floating /releases/latest (including percent-encoded
        // or dot-normalized forms) and unpinned automatic downloads across ALL tiers before network I/O.
        if let Some(ref api) = entry.release_api_url
            && raw_url_targets_floating_latest(api)
        {
            return Err(ModsError::typed(
                ModOpErrorCode::UnpinnedModDownload,
                format!("floating /releases/latest download refused for '{mod_id}' (SEC-002)"),
                true,
            ));
        }

        let pinned = entry
            .pinned_sha256
            .as_deref()
            .map(str::trim)
            .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                ModsError::typed(
                    ModOpErrorCode::UnpinnedModDownload,
                    format!("missing audited 64-hex pinned_sha256 for mod '{mod_id}' (SEC-002)"),
                    true,
                )
            })?
            .to_ascii_lowercase();

        let mod_dir = self.staging_root.join(&mod_id);
        ensure_safe_dir_all(&mod_dir)?;
        let _mod_lock = acquire_exclusive_dir_lock(&mod_dir, ".ds5_stage.lock", STAGE_LOCK_TIMEOUT)?;

        let (download_url, release_tag) = resolve_download_url(fetcher, entry)?;
        let parsed_dl = validate_allowlisted_https_url(&download_url)?;

        let resp = fetcher.get_bytes(&download_url, effective_max)?;
        if resp.status != 200 {
            return Err(ModsError::ModHub(format!(
                "mod download failed with HTTP {}",
                resp.status
            )));
        }
        if resp.body.is_empty() {
            return Err(ModsError::ModHub(format!(
                "downloaded empty 0-byte archive for mod '{mod_id}'"
            )));
        }
        if resp.body.len() > effective_max {
            return Err(ModsError::ModHub(format!(
                "download exceeded max size limit of {effective_max} bytes"
            )));
        }
        if raw_url_targets_floating_latest(&resp.final_url) {
            return Err(ModsError::typed(
                ModOpErrorCode::UnpinnedModDownload,
                format!("redirected to floating /releases/latest for '{mod_id}' (SEC-002)"),
                true,
            ));
        }

        let filename = format!("{mod_id}.zip");
        let zip_path = mod_dir.join(&filename);
        let (mut tmp_fh, tmp_guard) = open_unique_temp_file(&zip_path, "stage")?;
        tmp_fh
            .write_all(&resp.body)
            .map_err(|e| ModsError::Io(e.to_string()))?;
        tmp_fh
            .sync_all()
            .map_err(|e| ModsError::Io(e.to_string()))?;
        let actual_sha = sha256_open_file_capped(&mut tmp_fh, effective_max as u64)?;
        drop(tmp_fh);

        if !constant_time_eq_hex(&actual_sha, &pinned) {
            return Err(ModsError::ModHub(format!(
                "SHA-256 mismatch for mod '{mod_id}': expected {pinned}, got {actual_sha}"
            )));
        }

        let source_url = validate_allowlisted_https_url(&resp.final_url)
            .map(|u| redact_url_query_and_fragment(&u))
            .unwrap_or_else(|_| redact_url_query_and_fragment(&parsed_dl));
        let resolved_version = release_tag
            .clone()
            .or_else(|| clean_short_tag(Some(&entry.version)))
            .unwrap_or_else(|| entry.version.clone());

        commit_temp_file(tmp_guard, &zip_path)?;

        let record = StagedModRecord {
            schema_version: STAGE_MANIFEST_SCHEMA_VERSION,
            mod_id,
            version: resolved_version,
            filename,
            zip_path,
            sha256: actual_sha,
            size_bytes: resp.body.len() as u64,
            pinned_verified: true,
            expected_sha256: Some(pinned),
            source_url,
            requires_manual_exec: false,
            staged_at: unix_now_secs(),
            release_tag,
        };

        let manifest_path = mod_dir.join("stage_manifest.json");
        atomic_write_json(&manifest_path, &record)?;
        Ok(record)
    }
}

fn is_metadata_asset(name_lower: &str) -> bool {
    const SUFFIXES: &[&str] = &[".sha256", ".sigstore.json", ".spdx.json", ".sig", ".asc"];
    name_lower.contains("sha256sums") || SUFFIXES.iter().any(|s| name_lower.ends_with(s))
}

fn has_token(name_lower: &str, tokens: &[&str]) -> bool {
    name_lower
        .split(['-', '_', '.'])
        .any(|part| tokens.contains(&part))
}

fn rank_release_asset(idx: usize, name_lower: &str) -> (u8, u8, u8, usize) {
    const AUX: &[&str] = &["-symbols", "_symbols", "-source", "_source", ".pdb"];
    let is_aux = u8::from(AUX.iter().any(|t| name_lower.contains(t)));
    let arch_rank = if has_token(name_lower, &["x64", "amd64", "win64"]) {
        0
    } else if has_token(name_lower, &["x86", "win32"]) {
        2
    } else {
        1
    };
    let lang_rank = if has_token(name_lower, &["en"]) {
        0
    } else if has_token(name_lower, &["cn", "zh", "chs"]) {
        2
    } else {
        1
    };
    (is_aux, arch_rank, lang_rank, idx)
}

fn url_path_has_zip_ext(url: &url::Url) -> bool {
    url.path().to_ascii_lowercase().ends_with(".zip")
}

fn resolve_download_url(
    fetcher: &dyn HttpFetcher,
    entry: &ModCatalogEntry,
) -> Result<(String, Option<String>), ModsError> {
    let api_url = entry
        .release_api_url
        .as_deref()
        .ok_or_else(|| ModsError::ModHub(format!("mod '{}' has no release_api_url", entry.id)))?;
    let parsed_api = validate_allowlisted_https_url(api_url)?;
    // SEC-020: Match `.zip` case-insensitively on the canonical parsed URL path (ignoring query string).
    if url_path_has_zip_ext(&parsed_api) {
        return Ok((api_url.to_string(), None));
    }

    let resp = fetcher.get_bytes(api_url, MAX_RELEASE_API_BYTES)?;
    if resp.status != 200 {
        return Err(ModsError::ModHub(format!(
            "GitHub release API returned HTTP {}",
            resp.status
        )));
    }
    let val: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| ModsError::ModHub(format!("parse release API JSON: {e}")))?;
    let release_tag = clean_short_tag(val.get("tag_name").and_then(Value::as_str));
    let assets = val
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| ModsError::ModHub("release API missing assets array".into()))?;

    // SEC-020: Strictly select `.zip` assets ONLY — NEVER fall back to `.exe`/`.msi`/`.uf2` assets!
    let mut matching_zips: Vec<(usize, String, String)> = Vec::new();
    for (idx, asset) in assets.iter().enumerate() {
        let name = asset
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let url = asset
            .get("browser_download_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if name.is_empty() || url.is_empty() {
            continue;
        }
        let low = name.to_ascii_lowercase();
        if is_metadata_asset(&low) || !low.ends_with(".zip") {
            continue;
        }
        if let Ok(parsed_asset) = validate_allowlisted_https_url(url)
            && !is_floating_latest_release_url(&parsed_asset)
            && url_path_has_zip_ext(&parsed_asset)
        {
            matching_zips.push((idx, low, url.to_string()));
        }
    }

    if let Some((_, _, best_url)) = matching_zips
        .into_iter()
        .min_by_key(|(idx, low, _)| rank_release_asset(*idx, low))
    {
        return Ok((best_url, release_tag));
    }
    Err(ModsError::ModHub(format!(
        "no downloadable .zip release asset found for '{}'",
        entry.id
    )))
}
