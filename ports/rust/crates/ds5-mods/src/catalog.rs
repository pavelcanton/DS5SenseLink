//! Embedded & user-extensible Games/Mods/Buyer's Guide catalogs + GitHub upstream sync.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use ds5_safety::paths::{is_windows_reserved_filename, remove_file_with_retry, rename_with_retry};
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ModOpErrorCode, ModsError};
use crate::http_safe::HttpFetcher;

const BUNDLED_GAMES_JSON: &str = include_str!("../../../assets/data/games_catalog.json");
const BUNDLED_MODS_JSON: &str = include_str!("../../../assets/data/mods_catalog.json");
const BUNDLED_GUIDE_JSON: &str = include_str!("../../../assets/data/buyers_guide.json");

const UPSTREAM_PRIMARY_BASE: &str =
    "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data";
const UPSTREAM_FALLBACK_BASE: &str =
    "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/src/dualsense_bridge/data";
const MAX_CATALOG_BYTES: usize = 2 * 1024 * 1024;

pub fn sanitize_mod_id(id: &str) -> Result<String, ModsError> {
    let clean = id.trim();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || is_windows_reserved_filename(clean)
    {
        return Err(ModsError::ModHub(format!("invalid mod id: '{clean}'")));
    }
    Ok(clean.to_string())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogGame {
    pub id: String,
    pub title: String,
    pub exe_names: Vec<String>,
    #[serde(default = "default_profile")]
    pub profile_id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub native_dualsense_usb: bool,
    #[serde(default)]
    pub native_dualsense_bt: bool,
    #[serde(default)]
    pub passthrough_mode: String,
    #[serde(default)]
    pub telemetry_source: Option<String>,
    #[serde(default)]
    pub recommended_mods: Vec<String>,
    #[serde(default)]
    pub steam_app_id: Option<u32>,
    #[serde(default)]
    pub notes: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn default_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModCatalogEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub games: Vec<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub bridge_mode: String,
    #[serde(default)]
    pub asset_type: String,
    #[serde(default)]
    pub release_api_url: Option<String>,
    #[serde(default)]
    pub page_url: Option<String>,
    #[serde(default)]
    pub pinned_sha256: Option<String>,
    #[serde(default)]
    pub requires_manual_exec: bool,
    #[serde(default)]
    pub story_only: bool,
    #[serde(default)]
    pub summary_ru: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSyncReport {
    pub games_updated: bool,
    pub mods_updated: bool,
    pub games_count: usize,
    pub mods_count: usize,
    pub used_fallback_path: bool,
}

pub struct CatalogManager {
    games: Vec<CatalogGame>,
    mods: Vec<ModCatalogEntry>,
    buyers_guide: Value,
}

impl CatalogManager {
    pub fn load_bundled(user_catalogs_dir: Option<&Path>) -> Result<Self, ModsError> {
        let mut games: Vec<CatalogGame> = serde_json::from_str(BUNDLED_GAMES_JSON)
            .map_err(|e| ModsError::ModHub(format!("parse bundled games_catalog.json: {e}")))?;
        let mut mods: Vec<ModCatalogEntry> = serde_json::from_str(BUNDLED_MODS_JSON)
            .map_err(|e| ModsError::ModHub(format!("parse bundled mods_catalog.json: {e}")))?;
        let buyers_guide: Value = serde_json::from_str(BUNDLED_GUIDE_JSON)
            .map_err(|e| ModsError::ModHub(format!("parse bundled buyers_guide.json: {e}")))?;

        let mut curated_mod_ids: HashSet<String> =
            mods.iter().map(|m| m.id.to_ascii_lowercase()).collect();

        if let Some(dir) = user_catalogs_dir
            && refuse_symlink_or_reparse(dir).is_ok()
            && fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        {
            // Load synced upstream catalogs if present, then overlay user custom additions.
            for fname in ["games_catalog.json", "user_games.json"] {
                let p = dir.join(fname);
                if refuse_symlink_or_reparse(&p).is_ok()
                    && fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
                    && let Ok(txt) = fs::read_to_string(&p)
                    && txt.len() <= MAX_CATALOG_BYTES
                    && let Ok(extra_games) = serde_json::from_str::<Vec<CatalogGame>>(&txt)
                {
                    merge_games(&mut games, extra_games);
                }
            }
            let synced_mods = dir.join("mods_catalog.json");
            if refuse_symlink_or_reparse(&synced_mods).is_ok()
                && fs::symlink_metadata(&synced_mods).is_ok_and(|m| m.is_file())
                && let Ok(txt) = fs::read_to_string(&synced_mods)
                && txt.len() <= MAX_CATALOG_BYTES
                && let Ok(extra_mods) = serde_json::from_str::<Vec<ModCatalogEntry>>(&txt)
            {
                for m in &extra_mods {
                    if sanitize_mod_id(&m.id).is_ok() {
                        curated_mod_ids.insert(m.id.to_ascii_lowercase());
                    }
                }
                merge_mods(&mut mods, extra_mods);
            }
            let user_mods = dir.join("user_mods.json");
            if refuse_symlink_or_reparse(&user_mods).is_ok()
                && fs::symlink_metadata(&user_mods).is_ok_and(|m| m.is_file())
                && let Ok(txt) = fs::read_to_string(&user_mods)
                && txt.len() <= MAX_CATALOG_BYTES
                && let Ok(extra_mods) = serde_json::from_str::<Vec<ModCatalogEntry>>(&txt)
            {
                let _ = merge_user_mods(&mut mods, &curated_mod_ids, extra_mods);
            }
        }

        Ok(Self {
            games,
            mods,
            buyers_guide,
        })
    }

    pub fn games_snapshot(&self) -> Vec<CatalogGame> {
        self.games.clone()
    }

    pub fn mods_snapshot(&self) -> Vec<ModCatalogEntry> {
        self.mods.clone()
    }

    pub fn find_mod(&self, mod_id: &str) -> Option<ModCatalogEntry> {
        self.mods
            .iter()
            .find(|m| m.id.eq_ignore_ascii_case(mod_id))
            .cloned()
    }

    pub fn buyers_guide_json(&self) -> Value {
        self.buyers_guide.clone()
    }

    /// Safely remove persisted upstream-synced catalog files (`games_catalog.json` /
    /// `mods_catalog.json` and stale `.tmp` files) while refusing symlinks/reparse points and
    /// preserving user-authored `user_games.json` / `user_mods.json` (W5-1-F01).
    pub fn reset_synced_catalogs(user_catalogs_dir: &Path) -> Result<usize, ModsError> {
        if fs::symlink_metadata(user_catalogs_dir).is_err() {
            return Ok(0);
        }
        refuse_symlink_or_reparse(user_catalogs_dir)?;
        let mut removed = 0usize;
        for fname in [
            "games_catalog.json",
            "mods_catalog.json",
            "games_catalog.json.tmp",
            "mods_catalog.json.tmp",
        ] {
            let p = user_catalogs_dir.join(fname);
            if fs::symlink_metadata(&p).is_ok() {
                refuse_symlink_or_reparse(&p)?;
                remove_file_with_retry(&p, 6).map_err(|e| ModsError::Io(e.to_string()))?;
                if fname.ends_with(".json") {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Validate that a user-provided mod entry does not collide case-insensitively with any
    /// bundled/synced curated mod ID and does not forge `trust == "verified"` (SEC-001).
    pub fn validate_user_mod_entry(
        &self,
        entry: &ModCatalogEntry,
    ) -> Result<ModCatalogEntry, ModsError> {
        let clean_id = sanitize_mod_id(&entry.id)?;
        if self
            .mods
            .iter()
            .any(|m| m.id.eq_ignore_ascii_case(&clean_id))
        {
            return Err(ModsError::typed(
                ModOpErrorCode::CuratedModCollision,
                format!("user mod '{clean_id}' collides with a curated catalog entry"),
                true,
            ));
        }
        let mut sanitized = entry.clone();
        sanitized.id = clean_id;
        if let Some(trust) = sanitized.extra.get("trust").and_then(Value::as_str)
            && trust.eq_ignore_ascii_case("verified")
        {
            return Err(ModsError::typed(
                ModOpErrorCode::CuratedModCollision,
                "user-sourced mods cannot claim trust='verified'",
                true,
            ));
        }
        sanitized
            .extra
            .insert("trust".to_string(), Value::String("user".to_string()));
        Ok(sanitized)
    }
}

/// Derive a safe HTTPS mod page URL from `page_url` or `repo` (`owner/repo`, `nexus:<game>/<id>`,
/// `nexusmods:<game>/<id>`, or `nexus/<game>/<id>`, UX-003).
pub fn resolve_mod_page_url(entry: &ModCatalogEntry) -> Option<String> {
    if let Some(ref raw) = entry.page_url {
        let trimmed = raw.trim();
        if let Ok(parsed) = url::Url::parse(trimmed)
            && parsed.scheme() == "https"
            && parsed.port().is_none()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && let Some(host) = parsed.host_str()
            && matches!(
                host.to_ascii_lowercase().as_str(),
                "github.com" | "www.nexusmods.com" | "nexusmods.com"
            )
        {
            return Some(parsed.into());
        }
    }
    resolve_repo_page_url(entry.repo.as_deref()?)
}

fn is_safe_github_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('.')
        && !seg.ends_with('.')
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Derive a safe HTTPS mod page URL from a raw repo string (`owner/repo`, `nexus:<game>/<id>`,
/// `nexusmods:<game>/<id>`, or `nexus/<game>/<id>`, UX-003).
pub fn resolve_repo_page_url(raw_repo: &str) -> Option<String> {
    let repo = raw_repo.trim();
    if let Some(rest) = repo
        .strip_prefix("nexusmods:")
        .or_else(|| repo.strip_prefix("nexus:"))
        .or_else(|| repo.strip_prefix("nexus/"))
    {
        let mut parts = rest.split('/');
        let game = parts.next()?.trim();
        let mod_num = parts.next()?.trim();
        if parts.next().is_none()
            && !game.is_empty()
            && game
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && !mod_num.is_empty()
            && mod_num.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(format!("https://www.nexusmods.com/{game}/mods/{mod_num}"));
        }
        return None;
    }
    let mut parts = repo.split('/');
    let owner = parts.next()?.trim();
    let name = parts.next()?.trim();
    if parts.next().is_none()
        && is_safe_github_repo_segment(owner)
        && is_safe_github_repo_segment(name)
    {
        return Some(format!("https://github.com/{owner}/{name}/releases"));
    }
    None
}

/// Merge user-sourced mods while strictly blocking curated ID collisions and `trust='verified'` (SEC-001).
pub fn merge_user_mods(
    base: &mut Vec<ModCatalogEntry>,
    curated_ids_lower: &HashSet<String>,
    incoming: Vec<ModCatalogEntry>,
) -> Vec<String> {
    let mut rejected = Vec::new();
    for mut m in incoming {
        let Ok(clean_id) = sanitize_mod_id(&m.id) else {
            rejected.push(m.id);
            continue;
        };
        if curated_ids_lower.contains(&clean_id.to_ascii_lowercase()) {
            rejected.push(clean_id);
            continue;
        }
        if m.extra
            .get("trust")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("verified"))
        {
            rejected.push(clean_id);
            continue;
        }
        m.id = clean_id;
        m.extra
            .insert("trust".to_string(), Value::String("user".to_string()));
        if let Some(slot) = base.iter_mut().find(|x| x.id.eq_ignore_ascii_case(&m.id)) {
            *slot = m;
        } else {
            base.push(m);
        }
    }
    rejected
}

fn merge_games(base: &mut Vec<CatalogGame>, incoming: Vec<CatalogGame>) {
    for g in incoming {
        if let Some(slot) = base.iter_mut().find(|x| x.id == g.id) {
            *slot = g;
        } else {
            base.push(g);
        }
    }
}

fn merge_mods(base: &mut Vec<ModCatalogEntry>, incoming: Vec<ModCatalogEntry>) {
    for m in incoming {
        if sanitize_mod_id(&m.id).is_err() {
            continue;
        }
        if let Some(slot) = base.iter_mut().find(|x| x.id == m.id) {
            *slot = m;
        } else {
            base.push(m);
        }
    }
}

/// Sync catalogs from pinned upstream GitHub `assets/data/*.json`, falling back on HTTP 404
/// to legacy `src/dualsense_bridge/data/*.json` for smooth transition compatibility.
pub fn sync_catalogs_from_github(
    fetcher: &dyn HttpFetcher,
    dest_dir: &Path,
) -> Result<CatalogSyncReport, ModsError> {
    ensure_safe_dir_all(dest_dir)?;

    let mut used_fallback = false;
    let fetch_with_fallback = |file: &str, fb: &mut bool| -> Result<Vec<u8>, ModsError> {
        let primary = format!("{UPSTREAM_PRIMARY_BASE}/{file}");
        let resp = fetcher.get_bytes(&primary, MAX_CATALOG_BYTES)?;
        if resp.status == 200 {
            return Ok(resp.body);
        }
        if resp.status == 404 {
            *fb = true;
            let legacy = format!("{UPSTREAM_FALLBACK_BASE}/{file}");
            let r2 = fetcher.get_bytes(&legacy, MAX_CATALOG_BYTES)?;
            if r2.status == 200 {
                return Ok(r2.body);
            }
            return Err(ModsError::ModHub(format!(
                "upstream sync failed for {file}: HTTP {}",
                r2.status
            )));
        }
        Err(ModsError::ModHub(format!(
            "upstream sync failed for {file}: HTTP {}",
            resp.status
        )))
    };

    let games_raw = fetch_with_fallback("games_catalog.json", &mut used_fallback)?;
    let games: Vec<CatalogGame> = serde_json::from_slice(&games_raw)
        .map_err(|e| ModsError::ModHub(format!("invalid upstream games_catalog.json: {e}")))?;

    let mods_raw = fetch_with_fallback("mods_catalog.json", &mut used_fallback)?;
    let mods: Vec<ModCatalogEntry> = serde_json::from_slice(&mods_raw)
        .map_err(|e| ModsError::ModHub(format!("invalid upstream mods_catalog.json: {e}")))?;

    write_atomic(dest_dir.join("games_catalog.json").as_path(), &games_raw)?;
    write_atomic(dest_dir.join("mods_catalog.json").as_path(), &mods_raw)?;

    Ok(CatalogSyncReport {
        games_updated: true,
        mods_updated: true,
        games_count: games.len(),
        mods_count: mods.len(),
        used_fallback_path: used_fallback,
    })
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), ModsError> {
    use std::io::Write;
    refuse_symlink_or_reparse(dest)?;
    let tmp = dest.with_extension("json.tmp");
    refuse_symlink_or_reparse(&tmp)?;
    let mut f = fs::File::create(&tmp).map_err(|e| ModsError::Io(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| ModsError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| ModsError::Io(e.to_string()))?;
    drop(f);
    rename_with_retry(&tmp, dest, 6).map_err(|e| ModsError::Io(e.to_string()))?;
    Ok(())
}
