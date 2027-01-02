//! Atomic download-first Mod Hub Installer TX with v0.8.3-compatible `install_manifest.json`
//! / `pending_install.json`, cross-instance + cross-process exclusive TX lock (`CONCURRENCY-006`),
//! disjoint `backups_root`/`app_data_dir` guard & single-handle ZIP hashing (`SEC-018`),
//! read-only overwrite resilience, non-LIFO overlapping-mod backup handoff, and crash-safe
//! journal preservation (`BUG-012`, `BUG-013`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ds5_safety::paths::{
    ENV_DATA_DIR, has_invalid_windows_path_syntax, is_protected_system_dir,
    is_protected_user_dot_dir, is_windows_reserved_filename, resolve_longest_long_path,
    resolve_user_data_dir, validate_safe_game_dir,
};
use ds5_safety::reparse::{
    ensure_safe_dir_all, open_regular_file_no_reparse, refuse_symlink_or_reparse,
};
use ds5_safety::zip_guard::{ZipExtractLimits, extract_zip_bounded, sha256_file_safe};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::{CatalogManager, sanitize_mod_id};
use crate::downloader::{DEFAULT_MAX_DOWNLOAD_BYTES, deserialize_unix_ts_u64};
use crate::error::{ModOpErrorCode, ModsError};
use crate::fs_atomic::{
    ExclusiveDirLock, acquire_exclusive_dir_lock, atomic_write_bytes, atomic_write_json,
    copy_file_atomic_fsync, normalize_path_key, normalized_prefix_and_segments, paths_overlap_ci,
    read_bounded_utf8_file, remove_dir_all_with_retry, remove_regular_file_writable,
    sha256_open_file_capped,
};

const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_HASHED_FILE_BYTES: u64 = 250 * 1024 * 1024;
const TX_LOCK_FILENAME: &str = ".ds5_tx.lock";
const TX_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

static TX_DIR_NONCE: AtomicU64 = AtomicU64::new(1);

fn normalize_rel_key(rel: &str) -> String {
    rel.replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase()
}

fn lookup_hash_ci<'a>(map: &'a BTreeMap<String, String>, rel: &str) -> Option<&'a str> {
    if let Some(v) = map.get(rel) {
        return Some(v.as_str());
    }
    let key = normalize_rel_key(rel);
    map.iter()
        .find(|(k, _)| normalize_rel_key(k) == key)
        .map(|(_, v)| v.as_str())
}

fn remove_hash_ci(map: &mut BTreeMap<String, String>, rel: &str) {
    let key = normalize_rel_key(rel);
    map.retain(|k, _| normalize_rel_key(k) != key);
}

#[derive(Deserialize)]
struct InstalledModManifestWire {
    mod_id: String,
    #[serde(default)]
    game_id: String,
    #[serde(default)]
    version: String,
    #[serde(alias = "target_dir")]
    game_dir: String,
    #[serde(default)]
    game_leaf: String,
    #[serde(default, alias = "zip_sha256")]
    staged_zip_sha256: String,
    #[serde(default)]
    installed_files: Vec<String>,
    #[serde(default)]
    created_files: Vec<String>,
    #[serde(default)]
    backed_up_files: Vec<String>,
    #[serde(default)]
    installed_file_hashes: BTreeMap<String, String>,
    #[serde(default)]
    backed_up_file_hashes: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_unix_ts_u64")]
    installed_at: u64,
    #[serde(default)]
    install_seq: u64,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// Exact v0.8.3- and v1.0-compatible `install_manifest.json` persisted under `downloads/backups/<tx_id>/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "InstalledModManifestWire")]
pub struct InstalledModManifest {
    pub mod_id: String,
    #[serde(default)]
    pub game_id: String,
    #[serde(default)]
    pub version: String,
    pub game_dir: String,
    #[serde(default)]
    pub game_leaf: String,
    #[serde(default)]
    pub staged_zip_sha256: String,
    #[serde(default)]
    pub installed_files: Vec<String>,
    #[serde(default)]
    pub created_files: Vec<String>,
    #[serde(default)]
    pub backed_up_files: Vec<String>,
    /// Per-file SHA-256 recorded at install time to detect Steam/patch overwrites (BUG-011/012).
    #[serde(default)]
    pub installed_file_hashes: BTreeMap<String, String>,
    /// Per-file SHA-256 of backed-up vanilla files to detect corrupt backups (QW-UI-04).
    #[serde(default)]
    pub backed_up_file_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub installed_at: u64,
    #[serde(default)]
    pub install_seq: u64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl From<InstalledModManifestWire> for InstalledModManifest {
    fn from(mut w: InstalledModManifestWire) -> Self {
        let backed_keys: HashSet<String> = w
            .backed_up_files
            .iter()
            .map(|s| normalize_rel_key(s))
            .collect();

        if w.installed_files.is_empty()
            && (!w.created_files.is_empty() || !w.backed_up_files.is_empty())
        {
            let mut seen = HashSet::new();
            for item in w.backed_up_files.iter().chain(w.created_files.iter()) {
                let k = normalize_rel_key(item);
                if !k.is_empty() && seen.insert(k) {
                    w.installed_files.push(item.replace('\\', "/"));
                }
            }
        }
        if w.created_files.is_empty() && !w.installed_files.is_empty() {
            for item in &w.installed_files {
                let k = normalize_rel_key(item);
                if !k.is_empty() && !backed_keys.contains(&k) {
                    w.created_files.push(item.replace('\\', "/"));
                }
            }
        }
        if w.game_leaf.is_empty() {
            w.game_leaf = Path::new(&w.game_dir)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
        }
        Self {
            mod_id: w.mod_id,
            game_id: w.game_id,
            version: w.version,
            game_dir: w.game_dir,
            game_leaf: w.game_leaf,
            staged_zip_sha256: w.staged_zip_sha256,
            installed_files: w.installed_files,
            created_files: w.created_files,
            backed_up_files: w.backed_up_files,
            installed_file_hashes: w.installed_file_hashes,
            backed_up_file_hashes: w.backed_up_file_hashes,
            installed_at: w.installed_at,
            install_seq: w.install_seq,
            extra: w.extra,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTxRecord {
    pub tx_id: String,
    pub mod_id: String,
    pub game_dir: String,
    pub backup_dir: String,
    pub started_at: u64,
    #[serde(default)]
    pub planned_created_files: Vec<String>,
    #[serde(default)]
    pub planned_backed_up_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingUninstallRecord {
    tx_id: String,
    mod_id: String,
    started_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHealthStatus {
    pub mod_id: String,
    pub game_id: String,
    pub tx_id: String,
    pub healthy: bool,
    pub backup_intact: bool,
    pub missing_installed_files: usize,
    pub missing_backup_files: usize,
    pub drifted_installed_files: Vec<String>,
    pub corrupt_backup_files: Vec<String>,
    pub overlapping_mods: Vec<String>,
}

pub struct ModInstaller {
    backups_root: PathBuf,
    lock_timeout: Duration,
}

fn validate_tx_id(tx_id: &str) -> Result<(), ModsError> {
    if tx_id.is_empty()
        || tx_id.len() > 128
        || tx_id != tx_id.trim()
        || tx_id.starts_with('.')
        || tx_id.ends_with('.')
        || tx_id.ends_with(' ')
        || tx_id.contains("..")
        || !tx_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || is_windows_reserved_filename(tx_id)
        || tx_id.eq_ignore_ascii_case("pending_install.json")
        || tx_id.eq_ignore_ascii_case(TX_LOCK_FILENAME)
    {
        return Err(ModsError::ModHub("invalid tx_id".into()));
    }
    Ok(())
}

fn is_allowed_xbox_program_files_game_dir(path: &Path, long_path: &Path) -> bool {
    if is_protected_user_dot_dir(path) || is_protected_user_dot_dir(long_path) {
        return false;
    }
    let (_, segs) = normalized_prefix_and_segments(long_path);
    // Require `<Drive>\Program Files[(x86)]\XboxGames\<SpecificGame>[...]` (>= 3 segments).
    segs.len() >= 3
        && (segs[0] == "program files" || segs[0] == "program files (x86)")
        && segs[1] == "xboxgames"
        && is_protected_system_dir(long_path)
}

fn candidate_app_data_roots() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(resolved) = resolve_user_data_dir(false) {
        out.push(resolved);
    }
    if let Ok(env_dir) = std::env::var(ENV_DATA_DIR) {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() && !has_invalid_windows_path_syntax(trimmed) {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                out.push(p);
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() && !has_invalid_windows_path_syntax(trimmed) {
            let p = PathBuf::from(trimmed).join(ds5_safety::paths::APP_DATA_DIR_NAME);
            if p.is_absolute() {
                out.push(p);
            }
        }
    }
    out
}

fn is_direct_child_ci(parent_root: &Path, child_dir: &Path, expected_tx_id: &str) -> bool {
    let (pp, ps) = normalized_prefix_and_segments(parent_root);
    let (cp, cs) = normalized_prefix_and_segments(child_dir);
    pp == cp
        && cs.len() == ps.len() + 1
        && cs.starts_with(&ps)
        && cs[ps.len()].eq_ignore_ascii_case(expected_tx_id)
}

impl ModInstaller {
    pub fn new(backups_root: impl AsRef<Path>) -> Result<Self, ModsError> {
        let root = backups_root.as_ref().to_path_buf();
        ensure_safe_dir_all(&root)?;
        refuse_symlink_or_reparse(&root)?;
        Ok(Self {
            backups_root: root,
            lock_timeout: TX_LOCK_TIMEOUT,
        })
    }

    #[doc(hidden)]
    pub fn with_lock_timeout(
        backups_root: impl AsRef<Path>,
        lock_timeout: Duration,
    ) -> Result<Self, ModsError> {
        let mut inst = Self::new(backups_root)?;
        inst.lock_timeout = lock_timeout;
        Ok(inst)
    }

    fn lock_tx(&self) -> Result<ExclusiveDirLock, ModsError> {
        acquire_exclusive_dir_lock(&self.backups_root, TX_LOCK_FILENAME, self.lock_timeout)
    }

    /// Validate `game_dir` against `ds5-safety`, allow `Program Files\XboxGames\<Game>` (`BUG-012`),
    /// call `refuse_symlink_or_reparse` BEFORE long-path/metadata calls, and enforce disjointness
    /// against `backups_root` and `app_data_dir` (`SEC-018`).
    pub(crate) fn validate_installer_game_dir(&self, path: &Path) -> Result<PathBuf, ModsError> {
        if !path.is_absolute() {
            return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafePath(
                "game directory must be an absolute path".into(),
            )));
        }
        let raw = path.to_string_lossy();
        if has_invalid_windows_path_syntax(&raw) {
            return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafePath(
                "invalid game directory syntax".into(),
            )));
        }
        refuse_symlink_or_reparse(path)?;
        let long_path = resolve_longest_long_path(path);
        if long_path != path {
            refuse_symlink_or_reparse(&long_path)?;
        }

        let validated = match validate_safe_game_dir(path) {
            Ok(p) => p,
            Err(e) => {
                if is_allowed_xbox_program_files_game_dir(path, &long_path) {
                    path.to_path_buf()
                } else {
                    return Err(ModsError::Safety(e));
                }
            }
        };

        if paths_overlap_ci(&validated, &self.backups_root) {
            return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafePath(
                "game_dir must not overlap ModInstaller backups_root".into(),
            )));
        }
        for app_data in candidate_app_data_roots() {
            if paths_overlap_ci(&validated, &app_data) {
                return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafePath(
                    "game_dir must not overlap application data directory".into(),
                )));
            }
        }
        Ok(validated)
    }

    fn list_installed_unlocked(&self) -> Result<Vec<(String, InstalledModManifest)>, ModsError> {
        refuse_symlink_or_reparse(&self.backups_root)?;
        let mut out = Vec::new();
        let entries = match fs::read_dir(&self.backups_root) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(ModsError::Io(e.to_string())),
        };
        for entry_res in entries {
            let entry = entry_res.map_err(|e| ModsError::Io(e.to_string()))?;
            let dir = entry.path();
            if refuse_symlink_or_reparse(&dir).is_err()
                || !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir())
            {
                continue;
            }
            let Some(tx_name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if validate_tx_id(tx_name).is_err() {
                continue;
            }
            let manifest_path = dir.join("install_manifest.json");
            refuse_symlink_or_reparse(&manifest_path)?;
            let has_manifest = match fs::symlink_metadata(&manifest_path) {
                Ok(meta) => {
                    if !meta.is_file() {
                        return Err(ModsError::typed(
                            ModOpErrorCode::BackupCorrupt,
                            format!("install_manifest.json is not a regular file for '{tx_name}'"),
                            false,
                        ));
                    }
                    true
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(ModsError::Io(e.to_string())),
            };
            if !has_manifest {
                continue;
            }
            let raw = read_bounded_utf8_file(&manifest_path, MAX_MANIFEST_BYTES).map_err(|e| {
                ModsError::typed(
                    ModOpErrorCode::BackupCorrupt,
                    format!("unreadable install_manifest.json for '{tx_name}': {e}"),
                    false,
                )
            })?;
            let parsed: InstalledModManifest = serde_json::from_str(&raw).map_err(|e| {
                ModsError::typed(
                    ModOpErrorCode::BackupCorrupt,
                    format!("corrupt install_manifest.json for '{tx_name}': {e}"),
                    false,
                )
            })?;
            out.push((tx_name.to_string(), parsed));
        }
        out.sort_by(|(tx_a, ma), (tx_b, mb)| {
            (
                ma.install_seq,
                ma.installed_at,
                ma.mod_id.to_ascii_lowercase(),
                tx_a,
            )
                .cmp(&(
                    mb.install_seq,
                    mb.installed_at,
                    mb.mod_id.to_ascii_lowercase(),
                    tx_b,
                ))
        });
        Ok(out)
    }

    /// List all committed `install_manifest.json` records (compatible with v0.8.3 & v1.0 installs).
    pub fn list_installed(&self) -> Result<Vec<(String, InstalledModManifest)>, ModsError> {
        let _guard = self.lock_tx()?;
        self.list_installed_unlocked()
    }

    /// Case-insensitive check whether any installed direct-HID-yield mod targets `game_id` (`BUG-013`).
    pub fn game_has_direct_hid_mod(
        &self,
        game_id: &str,
        catalog: &CatalogManager,
    ) -> Result<bool, ModsError> {
        let target_low = game_id.trim().to_ascii_lowercase();
        if target_low.is_empty() {
            return Ok(false);
        }
        let _guard = self.lock_tx()?;
        for (_, m) in self.list_installed_unlocked()? {
            let entry = catalog.find_mod(&m.mod_id);
            let is_direct = entry
                .as_ref()
                .is_some_and(|e| e.bridge_mode.eq_ignore_ascii_case("direct_hid_yield"));
            if !is_direct {
                continue;
            }
            let mf_game = m.game_id.trim();
            let matches_game = if !mf_game.is_empty() {
                mf_game.eq_ignore_ascii_case(&target_low)
            } else {
                entry.as_ref().is_some_and(|e| {
                    e.games
                        .iter()
                        .any(|g| g.trim().eq_ignore_ascii_case(&target_low))
                })
            };
            if matches_game {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Case-insensitive readiness check for `direct_hid_yield` mods vs active yield games (`BUG-013`).
    pub fn is_yield_ready_for_game(
        game_id: &str,
        entry_games: &[String],
        active_yield_games: &[String],
    ) -> bool {
        let active_low: HashSet<String> = active_yield_games
            .iter()
            .map(|g| g.trim().to_ascii_lowercase())
            .filter(|g| !g.is_empty())
            .collect();
        let trimmed = game_id.trim();
        if !trimmed.is_empty() {
            return active_low.contains(&trimmed.to_ascii_lowercase());
        }
        entry_games
            .iter()
            .any(|g| active_low.contains(&g.trim().to_ascii_lowercase()))
    }

    /// Recover any incomplete crash-orphaned transaction logged in `pending_install.json` (`BUG-012`).
    pub fn recover_pending_transactions(&self) -> Result<usize, ModsError> {
        let _guard = self.lock_tx()?;
        self.recover_pending_unlocked()
    }

    fn recover_pending_unlocked(&self) -> Result<usize, ModsError> {
        let pending_path = self.backups_root.join("pending_install.json");
        refuse_symlink_or_reparse(&pending_path)?;
        match fs::symlink_metadata(&pending_path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => {
                return Err(ModsError::ModHub(
                    "pending_install.json is not a regular file".into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(ModsError::Io(e.to_string())),
        }

        let raw = read_bounded_utf8_file(&pending_path, MAX_MANIFEST_BYTES)?;
        let pending: PendingTxRecord = serde_json::from_str(&raw)
            .map_err(|e| ModsError::ModHub(format!("corrupt pending_install.json: {e}")))?;

        validate_tx_id(&pending.tx_id)?;
        let _ = sanitize_mod_id(&pending.mod_id)?;
        if has_invalid_windows_path_syntax(&pending.backup_dir) {
            return Err(ModsError::ModHub(
                "invalid backup_dir syntax in pending_install.json".into(),
            ));
        }

        let raw_backup_dir = PathBuf::from(&pending.backup_dir);
        refuse_symlink_or_reparse(&raw_backup_dir)?;
        if !is_direct_child_ci(&self.backups_root, &raw_backup_dir, &pending.tx_id) {
            return Err(ModsError::ModHub(
                "pending_install.json backup_dir is outside backups_root".into(),
            ));
        }
        let backup_dir = self.backups_root.join(&pending.tx_id);
        refuse_symlink_or_reparse(&backup_dir)?;

        let game_dir_raw = PathBuf::from(&pending.game_dir);
        let safe_game = self.validate_installer_game_dir(&game_dir_raw)?;

        // If crash occurred right AFTER `install_manifest.json` committed and BEFORE unlinking
        // `pending_install.json`, verify the committed manifest and clear only the stale journal!
        let committed_manifest_path = backup_dir.join("install_manifest.json");
        refuse_symlink_or_reparse(&committed_manifest_path)?;
        if fs::symlink_metadata(&committed_manifest_path).is_ok_and(|m| m.is_file()) {
            let mf_raw = read_bounded_utf8_file(&committed_manifest_path, MAX_MANIFEST_BYTES)?;
            let mf: InstalledModManifest = serde_json::from_str(&mf_raw).map_err(|e| {
                ModsError::ModHub(format!("corrupt committed install_manifest.json: {e}"))
            })?;
            if mf.mod_id.eq_ignore_ascii_case(&pending.mod_id) {
                remove_regular_file_writable(&pending_path)?;
                return Ok(1);
            }
            return Err(ModsError::ModHub(
                "committed install_manifest.json mod_id mismatches pending_install.json".into(),
            ));
        }

        let backup_dir_exists = match fs::symlink_metadata(&backup_dir) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(ModsError::ModHub(
                        "pending backup_dir is not a directory".into(),
                    ));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(ModsError::Io(e.to_string())),
        };

        if !backup_dir_exists && !pending.planned_backed_up_files.is_empty() {
            return Err(ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                "pending transaction backup_dir missing while planned_backed_up_files is non-empty",
                false,
            ));
        }

        if backup_dir_exists {
            let files_dir = backup_dir.join("files");
            refuse_symlink_or_reparse(&files_dir)?;
            match fs::symlink_metadata(&files_dir) {
                Ok(m) if m.is_dir() => {
                    restore_tree_into(&files_dir, &files_dir, &safe_game)?;
                }
                Ok(_) => {
                    return Err(ModsError::ModHub(
                        "pending backup_dir/files is not a directory".into(),
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ModsError::Io(e.to_string())),
            }
        }

        let backed_keys: HashSet<String> = pending
            .planned_backed_up_files
            .iter()
            .map(|s| normalize_rel_key(s))
            .collect();
        let mut recovery_errs: Vec<String> = Vec::new();
        for rel in &pending.planned_created_files {
            if backed_keys.contains(&normalize_rel_key(rel)) {
                continue;
            }
            let safe_rel = sanitize_manifest_rel_path(rel)?;
            let target = safe_game.join(&safe_rel);
            refuse_symlink_or_reparse(&target)?;
            match fs::symlink_metadata(&target) {
                Ok(meta) if meta.is_file() => {
                    if let Err(e) = remove_regular_file_writable(&target) {
                        recovery_errs.push(format!("{rel}: {e}"));
                    } else {
                        prune_empty_parents(target.parent(), &safe_game);
                    }
                }
                Ok(_) => {
                    recovery_errs.push(format!("{rel}: expected regular file, found directory"));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => recovery_errs.push(format!("{rel}: {e}")),
            }
        }
        if !recovery_errs.is_empty() {
            return Err(ModsError::Io(format!(
                "pending transaction recovery incomplete (vanilla backups preserved): {}",
                recovery_errs.join("; ")
            )));
        }

        if backup_dir_exists {
            remove_dir_all_with_retry(&backup_dir, 6)?;
        }
        remove_regular_file_writable(&pending_path)?;
        Ok(1)
    }

    fn allocate_unique_tx_dir(
        &self,
        clean_mod: &str,
        next_seq: u64,
        now: u64,
    ) -> Result<(String, PathBuf), ModsError> {
        refuse_symlink_or_reparse(&self.backups_root)?;
        for attempt in 0..64u32 {
            let tx_id = if attempt == 0 {
                format!("{clean_mod}_{next_seq}_{now}")
            } else {
                let nonce = TX_DIR_NONCE.fetch_add(1, Ordering::Relaxed);
                format!("{clean_mod}_{next_seq}_{now}_{nonce}")
            };
            validate_tx_id(&tx_id)?;
            let candidate = self.backups_root.join(&tx_id);
            refuse_symlink_or_reparse(&candidate)?;
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    refuse_symlink_or_reparse(&candidate)?;
                    return Ok((tx_id, candidate));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(ModsError::Io(e.to_string())),
            }
        }
        Err(ModsError::Io(
            "could not allocate unique non-colliding tx_backup_dir".into(),
        ))
    }

    /// Atomically install a verified local ZIP into `game_dir` with automatic backup, per-file
    /// SHA-256 recording, crash-recovery journal, single-handle ZIP read, and rollback on error.
    pub fn install_zip_atomic(
        &self,
        mod_id: &str,
        version: &str,
        zip_path: &Path,
        game_dir: &Path,
    ) -> Result<(String, InstalledModManifest), ModsError> {
        self.install_zip_atomic_for_game(mod_id, "", version, zip_path, game_dir)
    }

    pub fn install_zip_atomic_for_game(
        &self,
        mod_id: &str,
        game_id: &str,
        version: &str,
        zip_path: &Path,
        game_dir: &Path,
    ) -> Result<(String, InstalledModManifest), ModsError> {
        let _guard = self.lock_tx()?;
        let clean_mod = sanitize_mod_id(mod_id)?;
        let safe_game = self.validate_installer_game_dir(game_dir)?;
        if !fs::symlink_metadata(&safe_game).is_ok_and(|m| m.is_dir()) {
            return Err(ModsError::typed(
                ModOpErrorCode::GameNotFound,
                "target game_dir does not exist",
                true,
            ));
        }

        // Open `zip_path` ONCE via handle-safe no-reparse open to eliminate hash-to-extract TOCTOU (`SEC-018`).
        let mut zip_file = match open_regular_file_no_reparse(zip_path, 6) {
            Ok(f) => f,
            Err(ds5_safety::SafetyError::Io(ref msg)) if msg.starts_with("file not found:") => {
                return Err(ModsError::typed(
                    ModOpErrorCode::ModNotStaged,
                    format!("staged archive missing for mod '{clean_mod}'"),
                    true,
                ));
            }
            Err(e) => return Err(ModsError::Safety(e)),
        };

        refuse_symlink_or_reparse(&self.backups_root)?;

        // Fail closed if prior crash recovery cannot clean up (`BUG-003`, `BUG-012`).
        self.recover_pending_unlocked()?;

        let existing = self.list_installed_unlocked()?;
        if existing
            .iter()
            .any(|(_, m)| m.mod_id.eq_ignore_ascii_case(&clean_mod))
        {
            return Err(ModsError::ModHub(format!(
                "mod '{clean_mod}' is already installed; uninstall first"
            )));
        }

        let max_seq = existing
            .iter()
            .map(|(_, m)| m.install_seq)
            .max()
            .unwrap_or(0);
        let next_seq = max_seq.checked_add(1).ok_or_else(|| {
            ModsError::ModHub("install_seq overflow (u64::MAX reached)".into())
        })?;

        let zip_sha =
            sha256_open_file_capped(&mut zip_file, DEFAULT_MAX_DOWNLOAD_BYTES as u64)?;
        let now = unix_now_secs();
        let (tx_id, tx_backup_dir) = self.allocate_unique_tx_dir(&clean_mod, next_seq, now)?;
        let stage_extract_dir = tx_backup_dir.join("_stage_extract");
        let backup_files_dir = tx_backup_dir.join("files");

        if let Err(e) =
            ensure_safe_dir_all(&stage_extract_dir).and_then(|()| ensure_safe_dir_all(&backup_files_dir))
        {
            let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
            return Err(ModsError::Safety(e));
        }

        // 1. Extract & validate the ENTIRE ZIP from the exact same `zip_file` handle inside isolated staging.
        let rel_files = match extract_zip_bounded(
            &mut zip_file,
            &stage_extract_dir,
            ZipExtractLimits::default(),
        ) {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => {
                let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
                return Err(ModsError::ModHub(
                    "ZIP archive contained no extractable files".into(),
                ));
            }
            Err(e) => {
                let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
                return Err(ModsError::Safety(e));
            }
        };
        drop(zip_file);

        // Classify planned created vs backed-up files BEFORE mutating `game_dir`.
        let mut planned_created = Vec::new();
        let mut planned_backed_up = Vec::new();
        for rel in &rel_files {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let candidate = safe_game.join(rel);
            if let Err(e) = refuse_symlink_or_reparse(&candidate) {
                let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
                return Err(ModsError::Safety(e));
            }
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.is_dir() => {
                    let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
                    return Err(ModsError::ModHub(format!(
                        "file/directory collision at target path: {rel_str}"
                    )));
                }
                Ok(_) => planned_backed_up.push(rel_str),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => planned_created.push(rel_str),
                Err(e) => {
                    let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
                    return Err(ModsError::Io(e.to_string()));
                }
            }
        }

        // 2. Write crash-recovery journal `pending_install.json` before touching `game_dir`.
        let pending_path = self.backups_root.join("pending_install.json");
        let pending = PendingTxRecord {
            tx_id: tx_id.clone(),
            mod_id: clean_mod.clone(),
            game_dir: safe_game.to_string_lossy().into_owned(),
            backup_dir: tx_backup_dir.to_string_lossy().into_owned(),
            started_at: now,
            planned_created_files: planned_created.clone(),
            planned_backed_up_files: planned_backed_up,
        };
        if let Err(e) = atomic_write_json(&pending_path, &pending) {
            let _ = remove_dir_all_with_retry(&tx_backup_dir, 4);
            return Err(e);
        }

        // 3. Apply files AND commit `install_manifest.json` inside a single rollback scope (`BUG-012`).
        let mut installed_rels: Vec<String> = Vec::with_capacity(rel_files.len());
        let mut created_rels: Vec<String> = Vec::new();
        let mut attempted_rels: Vec<String> = Vec::with_capacity(rel_files.len());
        let mut backed_up_rels: Vec<String> = Vec::new();
        let mut installed_hashes: BTreeMap<String, String> = BTreeMap::new();
        let mut backed_up_hashes: BTreeMap<String, String> = BTreeMap::new();

        let game_leaf = safe_game
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        let tx_res = (|| -> Result<InstalledModManifest, ModsError> {
            for rel in &rel_files {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let dst = safe_game.join(rel);
                if let Some(parent) = dst.parent() {
                    ensure_safe_dir_all(parent)?;
                }
                refuse_symlink_or_reparse(&dst)?;
                if fs::symlink_metadata(&dst).is_ok() {
                    let bak = backup_files_dir.join(rel);
                    if let Some(bp) = bak.parent() {
                        ensure_safe_dir_all(bp)?;
                    }
                    refuse_symlink_or_reparse(&bak)?;
                    copy_file_atomic_fsync(&dst, &bak)?;
                    let bak_sha = sha256_file_safe(&bak, MAX_HASHED_FILE_BYTES)?;
                    backed_up_hashes.insert(rel_str.clone(), bak_sha);
                    backed_up_rels.push(rel_str.clone());
                } else {
                    created_rels.push(rel_str.clone());
                }
                attempted_rels.push(rel_str.clone());
                let src = stage_extract_dir.join(rel);
                copy_file_atomic_fsync(&src, &dst)?;
                let inst_sha = sha256_file_safe(&dst, MAX_HASHED_FILE_BYTES)?;
                installed_hashes.insert(rel_str.clone(), inst_sha);
                installed_rels.push(rel_str);
            }

            let _ = remove_dir_all_with_retry(&stage_extract_dir, 4);

            let manifest = InstalledModManifest {
                mod_id: clean_mod,
                game_id: game_id.trim().to_ascii_lowercase(),
                version: version.to_string(),
                game_dir: safe_game.to_string_lossy().into_owned(),
                game_leaf,
                staged_zip_sha256: zip_sha,
                installed_files: installed_rels,
                created_files: created_rels,
                backed_up_files: backed_up_rels.clone(),
                installed_file_hashes: installed_hashes,
                backed_up_file_hashes: backed_up_hashes,
                installed_at: now,
                install_seq: next_seq,
                extra: BTreeMap::new(),
            };
            atomic_write_json(&tx_backup_dir.join("install_manifest.json"), &manifest)?;
            Ok(manifest)
        })();

        let _ = remove_dir_all_with_retry(&stage_extract_dir, 4);

        match tx_res {
            Ok(manifest) => {
                let _ = remove_regular_file_writable(&pending_path);
                Ok((tx_id, manifest))
            }
            Err(err) => {
                let _ = remove_regular_file_writable(&tx_backup_dir.join("install_manifest.json"));
                let rb_res = rollback_files(
                    &safe_game,
                    &backup_files_dir,
                    &attempted_rels,
                    &backed_up_rels,
                );
                if rb_res.is_ok() {
                    let _ = remove_dir_all_with_retry(&tx_backup_dir, 6);
                    let _ = remove_regular_file_writable(&pending_path);
                    return Err(err);
                }
                let rb_msg = rb_res.err().map(|e| e.to_string()).unwrap_or_default();
                Err(ModsError::Io(format!(
                    "{err}; rollback incomplete (vanilla backups and pending_install.json preserved): {rb_msg}"
                )))
            }
        }
    }

    /// 1-click rollback & uninstall with pre-flight backup, drift verification, and non-LIFO
    /// overlapping-mod backup handoff (`BUG-012`, `QW-UI-04`).
    pub fn uninstall_tx(&self, tx_id: &str) -> Result<(), ModsError> {
        self.uninstall_tx_with_options(tx_id, false)
    }

    /// Uninstall with optional `force` override when post-update file drift is detected (`BUG-012`).
    pub fn uninstall_tx_with_options(&self, tx_id: &str, force: bool) -> Result<(), ModsError> {
        let _guard = self.lock_tx()?;
        validate_tx_id(tx_id)?;

        let tx_dir = self.backups_root.join(tx_id);
        refuse_symlink_or_reparse(&tx_dir)?;
        if !fs::symlink_metadata(&tx_dir).is_ok_and(|m| m.is_dir()) {
            return Err(ModsError::typed(
                ModOpErrorCode::ModNotInstalled,
                format!("mod transaction '{tx_id}' is not installed"),
                false,
            ));
        }

        let pending_uninstall_path = tx_dir.join("pending_uninstall.json");
        refuse_symlink_or_reparse(&pending_uninstall_path)?;
        let resuming_interrupted =
            fs::symlink_metadata(&pending_uninstall_path).is_ok_and(|m| m.is_file());

        let manifest_path = tx_dir.join("install_manifest.json");
        refuse_symlink_or_reparse(&manifest_path)?;
        if !fs::symlink_metadata(&manifest_path).is_ok_and(|m| m.is_file()) {
            if resuming_interrupted {
                remove_dir_all_with_retry(&tx_dir, 6)?;
                return Ok(());
            }
            return Err(ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                format!("install_manifest.json missing for '{tx_id}'"),
                false,
            ));
        }
        let raw = read_bounded_utf8_file(&manifest_path, MAX_MANIFEST_BYTES).map_err(|e| {
            ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                format!("unreadable install_manifest.json: {e}"),
                false,
            )
        })?;
        let manifest: InstalledModManifest = serde_json::from_str(&raw).map_err(|e| {
            ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                format!("invalid install_manifest.json: {e}"),
                false,
            )
        })?;

        let game_dir = self.validate_installer_game_dir(Path::new(&manifest.game_dir))?;
        let game_dir_key = normalize_path_key(&game_dir);
        let backup_files_dir = tx_dir.join("files");

        // Validate ALL manifest relative paths upfront BEFORE mutating any peer or game file!
        for rel in manifest
            .installed_files
            .iter()
            .chain(manifest.backed_up_files.iter())
        {
            let _ = sanitize_manifest_rel_path(rel)?;
        }

        // Pre-flight 1 (QW-UI-04): verify all backed-up files exist & match recorded SHA-256.
        let mut verified_backup_shas: HashMap<String, String> = HashMap::new();
        for rel in &manifest.backed_up_files {
            let safe_rel = sanitize_manifest_rel_path(rel)?;
            let bak = backup_files_dir.join(&safe_rel);
            if refuse_symlink_or_reparse(&bak).is_err()
                || !fs::symlink_metadata(&bak).is_ok_and(|m| m.is_file())
            {
                return Err(ModsError::typed(
                    ModOpErrorCode::BackupCorrupt,
                    format!("backup file missing or unsafe: {rel}"),
                    false,
                ));
            }
            let actual = sha256_file_safe(&bak, MAX_HASHED_FILE_BYTES)?;
            if let Some(expected) = lookup_hash_ci(&manifest.backed_up_file_hashes, rel)
                && !actual.eq_ignore_ascii_case(expected)
            {
                return Err(ModsError::typed(
                    ModOpErrorCode::BackupCorrupt,
                    format!("backup file checksum corrupted: {rel}"),
                    false,
                ));
            }
            verified_backup_shas.insert(normalize_rel_key(rel), actual);
        }

        // Discover newer installed mods targeting the same `game_dir` (sorted earliest-newer first).
        let self_order = (
            manifest.install_seq,
            manifest.installed_at,
            manifest.mod_id.to_ascii_lowercase(),
            tx_id.to_string(),
        );
        let all_installed = self.list_installed_unlocked()?;
        let mut newer_peers: Vec<(String, InstalledModManifest)> = Vec::new();
        for (other_tx, other_mf) in all_installed {
            if other_tx == tx_id {
                continue;
            }
            let Ok(other_game) = self.validate_installer_game_dir(Path::new(&other_mf.game_dir))
            else {
                continue;
            };
            if normalize_path_key(&other_game) != game_dir_key {
                continue;
            }
            let other_order = (
                other_mf.install_seq,
                other_mf.installed_at,
                other_mf.mod_id.to_ascii_lowercase(),
                other_tx.clone(),
            );
            if other_order > self_order {
                newer_peers.push((other_tx, other_mf));
            }
        }

        let mut earliest_newer_by_key: HashMap<String, usize> = HashMap::new();
        for (peer_idx, (_, peer_mf)) in newer_peers.iter().enumerate() {
            for rel in peer_mf
                .installed_files
                .iter()
                .chain(peer_mf.backed_up_files.iter())
            {
                let k = normalize_rel_key(rel);
                if !k.is_empty() {
                    earliest_newer_by_key.entry(k).or_insert(peer_idx);
                }
            }
        }

        // Pre-flight 2 (`BUG-012`): check drift ONLY on files not superseded by a newer mod,
        // and skip when resuming a previously interrupted `uninstall_tx`!
        if !force && !resuming_interrupted && !manifest.installed_file_hashes.is_empty() {
            let mut drifted = Vec::new();
            for (rel, expected_sha) in &manifest.installed_file_hashes {
                let k = normalize_rel_key(rel);
                if earliest_newer_by_key.contains_key(&k) {
                    continue;
                }
                let safe_rel = sanitize_manifest_rel_path(rel)?;
                let live = game_dir.join(&safe_rel);
                if refuse_symlink_or_reparse(&live).is_ok()
                    && fs::symlink_metadata(&live).is_ok_and(|m| m.is_file())
                {
                    let live_sha = sha256_file_safe(&live, MAX_HASHED_FILE_BYTES)?;
                    if !live_sha.eq_ignore_ascii_case(expected_sha) {
                        drifted.push(rel.clone());
                    }
                }
            }
            if !drifted.is_empty() {
                return Err(ModsError::typed(
                    ModOpErrorCode::RollbackDriftDetected,
                    format!(
                        "refused rollback downgrade over updated/drifted game files: {}",
                        drifted.join(", ")
                    ),
                    true,
                ));
            }
        }

        // Mark uninstall in-progress so retries after mid-uninstall interruption are idempotent (`BUG-012`).
        if !resuming_interrupted {
            let marker = PendingUninstallRecord {
                tx_id: tx_id.to_string(),
                mod_id: manifest.mod_id.clone(),
                started_at: unix_now_secs(),
            };
            atomic_write_json(&pending_uninstall_path, &marker)?;
        }

        // Partition files into direct rollback vs non-LIFO peer backup handoff (`BUG-012`).
        let self_backed_keys: HashSet<String> = manifest
            .backed_up_files
            .iter()
            .map(|s| normalize_rel_key(s))
            .collect();
        let mut direct_installed = Vec::new();
        let mut direct_backed_up = Vec::new();
        let mut peer_dirty = vec![false; newer_peers.len()];
        let mut peer_backup_copies: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut peer_stale_backups: Vec<PathBuf> = Vec::new();
        let mut seen_rel_keys = HashSet::new();

        for rel in manifest
            .installed_files
            .iter()
            .chain(manifest.backed_up_files.iter())
        {
            let k = normalize_rel_key(rel);
            if k.is_empty() || !seen_rel_keys.insert(k.clone()) {
                continue;
            }
            let safe_rel = sanitize_manifest_rel_path(rel)?;
            let was_backed_up = self_backed_keys.contains(&k);

            if let Some(&peer_idx) = earliest_newer_by_key.get(&k) {
                let (ref peer_tx, ref mut peer_mf) = newer_peers[peer_idx];
                let peer_files_dir = self.backups_root.join(peer_tx).join("files");
                refuse_symlink_or_reparse(&peer_files_dir)?;
                let peer_bak_path = peer_files_dir.join(&safe_rel);
                refuse_symlink_or_reparse(&peer_bak_path)?;

                if was_backed_up {
                    let src_bak = backup_files_dir.join(&safe_rel);
                    peer_backup_copies.push((src_bak, peer_bak_path));
                    let norm_str = rel.replace('\\', "/");
                    peer_mf.created_files.retain(|x| normalize_rel_key(x) != k);
                    if !peer_mf
                        .backed_up_files
                        .iter()
                        .any(|x| normalize_rel_key(x) == k)
                    {
                        peer_mf.backed_up_files.push(norm_str.clone());
                    }
                    if let Some(sha) = verified_backup_shas.get(&k) {
                        remove_hash_ci(&mut peer_mf.backed_up_file_hashes, rel);
                        peer_mf
                            .backed_up_file_hashes
                            .insert(norm_str, sha.clone());
                    }
                    peer_dirty[peer_idx] = true;
                } else {
                    // File was newly created by `manifest`: remove stale intermediate backup from `peer`
                    // so `peer` treats the file as created-by-peer when `peer` eventually uninstalls!
                    let had_peer_backup = peer_mf
                        .backed_up_files
                        .iter()
                        .any(|x| normalize_rel_key(x) == k);
                    if had_peer_backup {
                        peer_mf
                            .backed_up_files
                            .retain(|x| normalize_rel_key(x) != k);
                        remove_hash_ci(&mut peer_mf.backed_up_file_hashes, rel);
                        let norm_str = rel.replace('\\', "/");
                        if !peer_mf
                            .created_files
                            .iter()
                            .any(|x| normalize_rel_key(x) == k)
                        {
                            peer_mf.created_files.push(norm_str);
                        }
                        peer_stale_backups.push(peer_bak_path);
                        peer_dirty[peer_idx] = true;
                    }
                }
            } else {
                direct_installed.push(rel.clone());
                if was_backed_up {
                    direct_backed_up.push(rel.clone());
                }
            }
        }

        // Commit peer handoff copies & updated manifests atomically with in-memory undo on failure.
        if !peer_backup_copies.is_empty() || peer_dirty.iter().any(|&d| d) {
            self.commit_peer_handoff(&newer_peers, &peer_dirty, &peer_backup_copies, &peer_stale_backups)?;
        }

        rollback_files(
            &game_dir,
            &backup_files_dir,
            &direct_installed,
            &direct_backed_up,
        )?;
        remove_dir_all_with_retry(&tx_dir, 6)?;
        Ok(())
    }

    fn commit_peer_handoff(
        &self,
        newer_peers: &[(String, InstalledModManifest)],
        peer_dirty: &[bool],
        peer_backup_copies: &[(PathBuf, PathBuf)],
        peer_stale_backups: &[PathBuf],
    ) -> Result<(), ModsError> {
        let mut saved_peer_files: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        let mut saved_peer_manifests: Vec<(PathBuf, Vec<u8>)> = Vec::new();

        let commit_res = (|| -> Result<(), ModsError> {
            for (src_bak, dst_bak) in peer_backup_copies {
                if let Some(parent) = dst_bak.parent() {
                    ensure_safe_dir_all(parent)?;
                }
                refuse_symlink_or_reparse(dst_bak)?;
                let prev = if fs::symlink_metadata(dst_bak).is_ok_and(|m| m.is_file()) {
                    Some(fs::read(dst_bak).map_err(|e| ModsError::Io(e.to_string()))?)
                } else {
                    None
                };
                saved_peer_files.push((dst_bak.clone(), prev));
                copy_file_atomic_fsync(src_bak, dst_bak)?;
            }

            for (idx, (peer_tx, peer_mf)) in newer_peers.iter().enumerate() {
                if !peer_dirty[idx] {
                    continue;
                }
                let mf_path = self.backups_root.join(peer_tx).join("install_manifest.json");
                let prev_bytes = read_bounded_utf8_file(&mf_path, MAX_MANIFEST_BYTES)?.into_bytes();
                saved_peer_manifests.push((mf_path.clone(), prev_bytes));
                atomic_write_json(&mf_path, peer_mf)?;
            }
            Ok(())
        })();

        if let Err(err) = commit_res {
            for (mf_path, prev_bytes) in saved_peer_manifests.into_iter().rev() {
                let _ = atomic_write_bytes(&mf_path, &prev_bytes);
            }
            for (dst_bak, prev_opt) in saved_peer_files.into_iter().rev() {
                match prev_opt {
                    Some(bytes) => {
                        let _ = atomic_write_bytes(&dst_bak, &bytes);
                    }
                    None => {
                        let _ = remove_regular_file_writable(&dst_bak);
                    }
                }
            }
            return Err(err);
        }

        for stale in peer_stale_backups {
            if refuse_symlink_or_reparse(stale).is_ok()
                && fs::symlink_metadata(stale).is_ok_and(|m| m.is_file())
            {
                let _ = remove_regular_file_writable(stale);
            }
        }
        Ok(())
    }

    /// Audit health, SHA-256 live/backup integrity (`BUG-011`), and slash/case-normalized overlaps (`BUG-013`, `CONCURRENCY-006`).
    pub fn inspect_health(&self) -> Result<Vec<ModHealthStatus>, ModsError> {
        let _guard = self.lock_tx()?;
        let installed = self.list_installed_unlocked()?;
        let safe_games: Vec<Option<PathBuf>> = installed
            .iter()
            .map(|(_, m)| self.validate_installer_game_dir(Path::new(&m.game_dir)).ok())
            .collect();
        let normalized_dirs: Vec<Option<String>> = safe_games
            .iter()
            .map(|opt| opt.as_ref().map(|p| normalize_path_key(p)))
            .collect();

        // Map `(game_dir_key, rel_key)` -> index of the newest installed mod owning that file.
        let mut latest_owner: HashMap<(String, String), usize> = HashMap::new();
        for (idx, (_, m)) in installed.iter().enumerate() {
            if let Some(ref dir_key) = normalized_dirs[idx] {
                for rel in &m.installed_files {
                    let rk = normalize_rel_key(rel);
                    if !rk.is_empty() {
                        latest_owner.insert((dir_key.clone(), rk), idx);
                    }
                }
            }
        }

        let mut results = Vec::with_capacity(installed.len());

        for (i, (tx_id, m)) in installed.iter().enumerate() {
            let safe_game_opt = &safe_games[i];
            let backup_files = self.backups_root.join(tx_id).join("files");

            let mut missing_installed = 0usize;
            let mut drifted_installed = Vec::new();
            for rel in &m.installed_files {
                let Some(game_dir) = safe_game_opt else {
                    missing_installed += 1;
                    continue;
                };
                let Ok(safe_rel) = sanitize_manifest_rel_path(rel) else {
                    missing_installed += 1;
                    continue;
                };
                let live = game_dir.join(&safe_rel);
                if refuse_symlink_or_reparse(&live).is_err()
                    || !fs::symlink_metadata(&live).is_ok_and(|m| m.is_file())
                {
                    missing_installed += 1;
                } else if let Some(expected_sha) = lookup_hash_ci(&m.installed_file_hashes, rel) {
                    let is_latest = normalized_dirs[i]
                        .as_ref()
                        .and_then(|dk| latest_owner.get(&(dk.clone(), normalize_rel_key(rel))))
                        .is_none_or(|&owner_idx| owner_idx == i);
                    if is_latest {
                        let ok = sha256_file_safe(&live, MAX_HASHED_FILE_BYTES)
                            .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected_sha));
                        if !ok {
                            drifted_installed.push(rel.clone());
                        }
                    }
                }
            }

            let mut missing_backup = 0usize;
            let mut corrupt_backups = Vec::new();
            for rel in &m.backed_up_files {
                let Ok(safe_rel) = sanitize_manifest_rel_path(rel) else {
                    missing_backup += 1;
                    continue;
                };
                let bak = backup_files.join(&safe_rel);
                if refuse_symlink_or_reparse(&bak).is_err()
                    || !fs::symlink_metadata(&bak).is_ok_and(|m| m.is_file())
                {
                    missing_backup += 1;
                } else if let Some(expected_sha) = lookup_hash_ci(&m.backed_up_file_hashes, rel) {
                    let ok = sha256_file_safe(&bak, MAX_HASHED_FILE_BYTES)
                        .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected_sha));
                    if !ok {
                        corrupt_backups.push(rel.clone());
                    }
                }
            }

            let my_set: HashSet<String> = m
                .installed_files
                .iter()
                .map(|s| normalize_rel_key(s))
                .filter(|s| !s.is_empty())
                .collect();
            let mut overlaps = Vec::new();
            if let Some(ref my_dir) = normalized_dirs[i] {
                for (j, (_, other)) in installed.iter().enumerate() {
                    if i == j || normalized_dirs[j].as_deref() != Some(my_dir.as_str()) {
                        continue;
                    }
                    if other
                        .installed_files
                        .iter()
                        .any(|f| my_set.contains(&normalize_rel_key(f)))
                    {
                        overlaps.push(other.mod_id.clone());
                    }
                }
            }

            let backup_intact = missing_backup == 0 && corrupt_backups.is_empty();
            let healthy = missing_installed == 0 && backup_intact && drifted_installed.is_empty();

            results.push(ModHealthStatus {
                mod_id: m.mod_id.clone(),
                game_id: m.game_id.clone(),
                tx_id: tx_id.clone(),
                healthy,
                backup_intact,
                missing_installed_files: missing_installed,
                missing_backup_files: missing_backup,
                drifted_installed_files: drifted_installed,
                corrupt_backup_files: corrupt_backups,
                overlapping_mods: overlaps,
            });
        }
        Ok(results)
    }
}

fn sanitize_manifest_rel_path(rel: &str) -> Result<PathBuf, ModsError> {
    if rel.is_empty() || rel.len() > 260 {
        return Err(ModsError::ModHub(
            "invalid manifest relative path length".into(),
        ));
    }
    let norm = rel.replace('\\', "/");
    if norm.starts_with('/') || norm.contains(':') || has_invalid_windows_path_syntax(&norm) {
        return Err(ModsError::ModHub(format!(
            "unsafe manifest path rejected: {rel}"
        )));
    }
    let mut out = PathBuf::new();
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        out.push(seg);
    }
    if out.as_os_str().is_empty() || out.is_absolute() {
        return Err(ModsError::ModHub("empty or absolute manifest path".into()));
    }
    Ok(out)
}

fn rollback_files(
    game_dir: &Path,
    backup_files_dir: &Path,
    installed_files: &[String],
    backed_up_files: &[String],
) -> Result<(), ModsError> {
    let backed_set: HashSet<String> = backed_up_files
        .iter()
        .map(|s| normalize_rel_key(s))
        .collect();

    for rel in installed_files {
        let key = normalize_rel_key(rel);
        if backed_set.contains(&key) {
            continue;
        }
        let safe_rel = sanitize_manifest_rel_path(rel)?;
        let target = game_dir.join(&safe_rel);
        refuse_symlink_or_reparse(&target)?;
        if fs::symlink_metadata(&target).is_ok_and(|m| m.is_file()) {
            remove_regular_file_writable(&target)?;
            prune_empty_parents(target.parent(), game_dir);
        }
    }

    let mut restored_keys: HashSet<String> = HashSet::new();
    for rel in backed_up_files {
        let key = normalize_rel_key(rel);
        if !restored_keys.insert(key) {
            continue;
        }
        let safe_rel = sanitize_manifest_rel_path(rel)?;
        let target = game_dir.join(&safe_rel);
        refuse_symlink_or_reparse(&target)?;
        let bak = backup_files_dir.join(&safe_rel);
        refuse_symlink_or_reparse(&bak)?;
        if !fs::symlink_metadata(&bak).is_ok_and(|m| m.is_file()) {
            return Err(ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                format!("missing recorded vanilla backup during rollback: {rel}"),
                false,
            ));
        }
        if let Some(parent) = target.parent() {
            ensure_safe_dir_all(parent)?;
        }
        copy_file_atomic_fsync(&bak, &target)?;
    }
    Ok(())
}

fn is_transient_atomic_tmp_name(name: &str) -> bool {
    name.ends_with(".ds5tmp") || name.ends_with(".tmp")
}

fn restore_tree_into(root: &Path, cur: &Path, game_dir: &Path) -> Result<(), ModsError> {
    refuse_symlink_or_reparse(cur)?;
    let entries = fs::read_dir(cur).map_err(|e| ModsError::Io(e.to_string()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| ModsError::Io(e.to_string()))?;
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && is_transient_atomic_tmp_name(name)
        {
            continue;
        }
        refuse_symlink_or_reparse(&p)?;
        let meta = fs::symlink_metadata(&p).map_err(|e| ModsError::Io(e.to_string()))?;
        if meta.is_dir() {
            restore_tree_into(root, &p, game_dir)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| ModsError::Io(e.to_string()))?;
            let rel_str = rel.to_string_lossy();
            let safe_rel = sanitize_manifest_rel_path(&rel_str)?;
            let dst = game_dir.join(safe_rel);
            if let Some(parent) = dst.parent() {
                ensure_safe_dir_all(parent)?;
            }
            refuse_symlink_or_reparse(&dst)?;
            copy_file_atomic_fsync(&p, &dst)?;
        }
    }
    Ok(())
}

fn prune_empty_parents(mut cur: Option<&Path>, stop_at: &Path) {
    while let Some(dir) = cur {
        if dir == stop_at {
            break;
        }
        if refuse_symlink_or_reparse(dir).is_err() || fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
