//! Safe GitHub Release / HTTPS mod ZIP downloader with constant-time SHA-256 verification
//! and v0.8.3-compatible `stage_manifest.json` staging.

use std::fs;
use std::path::{Path, PathBuf};

use ds5_safety::paths::{remove_file_with_retry, rename_with_retry};
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use ds5_safety::zip_guard::sha256_file_safe;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::{ModCatalogEntry, sanitize_mod_id};
use crate::error::{ModOpErrorCode, ModsError};
use crate::http_safe::{HttpFetcher, validate_allowlisted_https_url};

pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 100 * 1024 * 1024;
const MAX_RELEASE_API_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedModRecord {
    pub mod_id: String,
    pub version: String,
    pub filename: String,
    pub zip_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub pinned_verified: bool,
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

    /// Download and stage a mod ZIP using `fetcher`, strictly requiring immutable pinned SHA-256
    /// across ALL non-manual tiers (SEC-002), and atomically write `stage_manifest.json`.
    pub fn download_and_stage(
        &self,
        fetcher: &dyn HttpFetcher,
        entry: &ModCatalogEntry,
        max_bytes: usize,
    ) -> Result<StagedModRecord, ModsError> {
        let mod_id = sanitize_mod_id(&entry.id)?;
        if entry.requires_manual_exec {
            return Err(ModsError::ModHub(
                "mod requires manual browser download; automatic execution is forbidden".into(),
            ));
        }

        // SEC-002: Unconditionally reject floating /releases/latest and unpinned automatic downloads
        // across ALL tiers (never bypassable via custom/empty tier names).
        if let Some(ref api) = entry.release_api_url
            && api.to_ascii_lowercase().contains("/releases/latest")
        {
            return Err(ModsError::typed(
                ModOpErrorCode::UnpinnedModDownload,
                format!("floating /releases/latest download refused for '{mod_id}' (SEC-002)"),
                true,
            ));
        }
        let valid_pin = entry.pinned_sha256.as_deref().is_some_and(|p| {
            let t = p.trim();
            t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if !valid_pin {
            return Err(ModsError::typed(
                ModOpErrorCode::UnpinnedModDownload,
                format!(
                    "missing audited 64-hex pinned_sha256 for mod '{mod_id}' (SEC-002)"
                ),
                true,
            ));
        }

        let download_url = resolve_download_url(fetcher, entry)?;
        validate_allowlisted_https_url(&download_url)?;

        let resp = fetcher.get_bytes(&download_url, max_bytes.min(DEFAULT_MAX_DOWNLOAD_BYTES))?;
        if resp.status != 200 {
            return Err(ModsError::ModHub(format!(
                "mod download failed with HTTP {}",
                resp.status
            )));
        }

        let mod_dir = self.staging_root.join(&mod_id);
        ensure_safe_dir_all(&mod_dir)?;

        let filename = format!("{mod_id}.zip");
        let zip_path = mod_dir.join(&filename);
        let tmp_zip = mod_dir.join(format!(".{mod_id}.zip.tmp"));
        refuse_symlink_or_reparse(&tmp_zip)?;
        refuse_symlink_or_reparse(&zip_path)?;
        write_and_sync(&tmp_zip, &resp.body)?;

        let actual_sha = sha256_file_safe(&tmp_zip, DEFAULT_MAX_DOWNLOAD_BYTES as u64)?;
        let Some(ref pinned) = entry.pinned_sha256 else {
            let _ = remove_file_with_retry(&tmp_zip, 6);
            return Err(ModsError::typed(
                ModOpErrorCode::UnpinnedModDownload,
                format!("missing pinned_sha256 for mod '{mod_id}' (SEC-002)"),
                true,
            ));
        };
        if !constant_time_eq_hex(&actual_sha, pinned) {
            let _ = remove_file_with_retry(&tmp_zip, 6);
            return Err(ModsError::ModHub(format!(
                "SHA-256 mismatch for mod '{mod_id}': expected {pinned}, got {actual_sha}"
            )));
        }
        let pinned_verified = true;

        refuse_symlink_or_reparse(&zip_path)?;
        rename_with_retry(&tmp_zip, &zip_path, 6).map_err(|e| ModsError::Io(e.to_string()))?;

        let record = StagedModRecord {
            mod_id: mod_id.clone(),
            version: entry.version.clone(),
            filename,
            zip_path,
            sha256: actual_sha,
            size_bytes: resp.body.len() as u64,
            pinned_verified,
        };

        let manifest_path = mod_dir.join("stage_manifest.json");
        let manifest_json =
            serde_json::to_string_pretty(&record).map_err(|e| ModsError::ModHub(e.to_string()))?;
        let tmp_manifest = mod_dir.join(".stage_manifest.json.tmp");
        refuse_symlink_or_reparse(&tmp_manifest)?;
        refuse_symlink_or_reparse(&manifest_path)?;
        write_and_sync(&tmp_manifest, manifest_json.as_bytes())?;
        rename_with_retry(&tmp_manifest, &manifest_path, 6)
            .map_err(|e| ModsError::Io(e.to_string()))?;

        Ok(record)
    }
}

fn write_and_sync(path: &Path, bytes: &[u8]) -> Result<(), ModsError> {
    use std::io::Write;
    let mut f = fs::File::create(path).map_err(|e| ModsError::Io(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| ModsError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| ModsError::Io(e.to_string()))?;
    Ok(())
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

fn resolve_download_url(
    fetcher: &dyn HttpFetcher,
    entry: &ModCatalogEntry,
) -> Result<String, ModsError> {
    let api_url = entry
        .release_api_url
        .as_deref()
        .ok_or_else(|| ModsError::ModHub(format!("mod '{}' has no release_api_url", entry.id)))?;
    validate_allowlisted_https_url(api_url)?;
    if api_url.ends_with(".zip") {
        return Ok(api_url.to_string());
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
    let assets = val
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| ModsError::ModHub("release API missing assets array".into()))?;

    let desired_ext = if entry.asset_type.trim().is_empty() {
        ".zip".to_string()
    } else {
        format!(
            ".{}",
            entry
                .asset_type
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase()
        )
    };
    let mut downloadable: Vec<(usize, String, String)> = Vec::new();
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
        let low = name.to_ascii_lowercase();
        if !name.is_empty() && !url.is_empty() && !is_metadata_asset(&low) {
            downloadable.push((idx, low, url.to_string()));
        }
    }
    let matching_ext: Vec<(usize, String, String)> = downloadable
        .iter()
        .filter(|(_, low, _)| low.ends_with(&desired_ext))
        .cloned()
        .collect();
    let pool = if !matching_ext.is_empty() {
        matching_ext
    } else {
        downloadable
    };
    if let Some((_, _, best_url)) = pool
        .into_iter()
        .min_by_key(|(idx, low, _)| rank_release_asset(*idx, low))
    {
        return Ok(best_url);
    }
    Err(ModsError::ModHub(format!(
        "no downloadable release asset found for '{}'",
        entry.id
    )))
}
