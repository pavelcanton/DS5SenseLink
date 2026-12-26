//! Atomic download-first Mod Hub Installer TX with v0.8.3-compatible `install_manifest.json`
//! / `pending_install.json`, SHA-256 live-file & backup integrity verification (BUG-011/012),
//! crash-recovery `planned_created_files` threading (BUG-003), case-insensitive game yield checks
//! (BUG-004/005), safe path normalization (SEC-005), typed error codes (QW-UI-04), and lock-serialized
//! retry resilience (CONCURRENCY-017/023).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ds5_safety::paths::{
    has_invalid_windows_path_syntax, is_windows_reserved_filename, remove_file_with_retry,
    rename_with_retry, validate_safe_game_dir,
};
use ds5_safety::reparse::{
    ensure_safe_dir_all, normalize_win32_long_path, refuse_symlink_or_reparse,
};
use ds5_safety::zip_guard::{ZipExtractLimits, extract_zip_bounded, sha256_file_safe};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::{CatalogManager, sanitize_mod_id};
use crate::downloader::DEFAULT_MAX_DOWNLOAD_BYTES;
use crate::error::{ModOpErrorCode, ModsError};

const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_HASHED_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Exact v0.8.3-compatible `install_manifest.json` persisted under `downloads/backups/<tx_id>/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTxRecord {
    pub tx_id: String,
    pub mod_id: String,
    pub game_dir: String,
    pub backup_dir: String,
    pub started_at: u64,
    /// Planned newly-created mod files recorded before mutation so crash recovery cleans orphans (BUG-003).
    #[serde(default)]
    pub planned_created_files: Vec<String>,
    /// Planned overwritten vanilla files backed up into `backup_dir/files` (BUG-003).
    #[serde(default)]
    pub planned_backed_up_files: Vec<String>,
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
    /// Serializes install/uninstall/recovery transactions atomically (CONCURRENCY-023).
    tx_lock: Mutex<()>,
}

impl ModInstaller {
    pub fn new(backups_root: impl AsRef<Path>) -> Result<Self, ModsError> {
        let root = backups_root.as_ref().to_path_buf();
        ensure_safe_dir_all(&root)?;
        refuse_symlink_or_reparse(&root)?;
        Ok(Self {
            backups_root: root,
            tx_lock: Mutex::new(()),
        })
    }

    fn list_installed_unlocked(&self) -> Result<Vec<(String, InstalledModManifest)>, ModsError> {
        refuse_symlink_or_reparse(&self.backups_root)?;
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&self.backups_root) else {
            return Ok(out);
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if refuse_symlink_or_reparse(&dir).is_err()
                || !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir())
            {
                continue;
            }
            let manifest_path = dir.join("install_manifest.json");
            if refuse_symlink_or_reparse(&manifest_path).is_err()
                || !fs::symlink_metadata(&manifest_path).is_ok_and(|m| m.is_file())
            {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&manifest_path)
                && raw.len() <= MAX_MANIFEST_BYTES
                && let Ok(parsed) = serde_json::from_str::<InstalledModManifest>(&raw)
            {
                let tx_id = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string();
                out.push((tx_id, parsed));
            }
        }
        out.sort_by_key(|(_, m)| (m.install_seq, m.installed_at));
        Ok(out)
    }

    /// List all committed `install_manifest.json` records (compatible with v0.8.3 installs).
    pub fn list_installed(&self) -> Result<Vec<(String, InstalledModManifest)>, ModsError> {
        let _guard = self.tx_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.list_installed_unlocked()
    }

    /// Case-insensitive check whether any installed direct-HID-yield mod still targets `game_id` (BUG-004/005).
    pub fn game_has_direct_hid_mod(
        &self,
        game_id: &str,
        catalog: &CatalogManager,
    ) -> Result<bool, ModsError> {
        let target_low = game_id.trim().to_ascii_lowercase();
        if target_low.is_empty() {
            return Ok(false);
        }
        for (_, m) in self.list_installed()? {
            let entry = catalog.find_mod(&m.mod_id);
            let is_direct = entry
                .as_ref()
                .is_some_and(|e| e.bridge_mode.eq_ignore_ascii_case("direct_hid_yield"));
            if !is_direct {
                continue;
            }
            let manifest_match =
                !m.game_id.is_empty() && m.game_id.trim().eq_ignore_ascii_case(&target_low);
            let catalog_match = entry.as_ref().is_some_and(|e| {
                e.games
                    .iter()
                    .any(|g| g.trim().eq_ignore_ascii_case(&target_low))
            });
            if manifest_match || catalog_match {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Case-insensitive readiness check for `direct_hid_yield` mods vs active yield games (BUG-004).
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
        if !game_id.trim().is_empty() && active_low.contains(&game_id.trim().to_ascii_lowercase()) {
            return true;
        }
        entry_games
            .iter()
            .any(|g| active_low.contains(&g.trim().to_ascii_lowercase()))
    }

    /// Recover any incomplete crash-orphaned transaction logged in `pending_install.json` (BUG-003).
    pub fn recover_pending_transactions(&self) -> Result<usize, ModsError> {
        let _guard = self.tx_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.recover_pending_unlocked()
    }

    fn recover_pending_unlocked(&self) -> Result<usize, ModsError> {
        let pending_path = self.backups_root.join("pending_install.json");
        refuse_symlink_or_reparse(&pending_path)?;
        if !fs::symlink_metadata(&pending_path).is_ok_and(|m| m.is_file()) {
            return Ok(0);
        }
        let raw = fs::read_to_string(&pending_path).map_err(|e| ModsError::Io(e.to_string()))?;
        let pending: PendingTxRecord = serde_json::from_str(&raw)
            .map_err(|e| ModsError::ModHub(format!("corrupt pending_install.json: {e}")))?;

        let backup_dir = PathBuf::from(&pending.backup_dir);
        let game_dir = PathBuf::from(&pending.game_dir);
        let valid_backup_child = backup_dir
            .strip_prefix(&self.backups_root)
            .ok()
            .is_some_and(|rel| {
                let comps: Vec<_> = rel.components().collect();
                comps.len() == 1 && matches!(comps[0], std::path::Component::Normal(_))
            });
        if valid_backup_child
            && refuse_symlink_or_reparse(&backup_dir).is_ok()
            && fs::symlink_metadata(&backup_dir).is_ok_and(|m| m.is_dir())
            && fs::symlink_metadata(backup_dir.join("install_manifest.json")).is_err()
            && let Ok(safe_game) = validate_safe_game_dir(&game_dir)
        {
            // Restore any backed-up vanilla files from the partial TX back into `game_dir`.
            let files_dir = backup_dir.join("files");
            if refuse_symlink_or_reparse(&files_dir).is_ok()
                && fs::symlink_metadata(&files_dir).is_ok_and(|m| m.is_dir())
            {
                restore_tree_into(&files_dir, &files_dir, &safe_game)?;
            }
            // BUG-003: Remove any partially extracted newly-created mod files recorded in
            // `planned_created_files` so they are never misclassified as vanilla backups on retry!
            let backed_lower: HashSet<String> = pending
                .planned_backed_up_files
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            let mut recovery_errs: Vec<String> = Vec::new();
            for rel in &pending.planned_created_files {
                if backed_lower.contains(&rel.to_ascii_lowercase()) {
                    continue;
                }
                if let Ok(safe_rel) = sanitize_manifest_rel_path(rel) {
                    let target = safe_game.join(&safe_rel);
                    if refuse_symlink_or_reparse(&target).is_ok()
                        && fs::symlink_metadata(&target).is_ok_and(|m| m.is_file())
                    {
                        if let Err(e) = remove_file_with_retry(&target, 6) {
                            recovery_errs.push(format!("{rel}: {e}"));
                        } else {
                            prune_empty_parents(target.parent(), &safe_game);
                        }
                    }
                }
            }
            if !recovery_errs.is_empty() {
                // Preserve backup_dir and pending_install.json intact so a future retry can finish cleanly.
                return Err(ModsError::Io(format!(
                    "pending transaction recovery incomplete (vanilla backups preserved): {}",
                    recovery_errs.join("; ")
                )));
            }
            fs::remove_dir_all(&backup_dir).map_err(|e| ModsError::Io(e.to_string()))?;
        }
        remove_file_with_retry(&pending_path, 6).map_err(|e| ModsError::Io(e.to_string()))?;
        Ok(1)
    }

    /// Atomically install a verified local ZIP into `game_dir` with automatic backup, per-file
    /// SHA-256 recording (BUG-011/012), crash-recovery journal (BUG-003), and rollback on error.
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
        let _guard = self.tx_lock.lock().unwrap_or_else(|p| p.into_inner());
        let clean_mod = sanitize_mod_id(mod_id)?;
        let safe_game = validate_safe_game_dir(game_dir)?;
        if !fs::symlink_metadata(&safe_game).is_ok_and(|m| m.is_dir()) {
            return Err(ModsError::typed(
                ModOpErrorCode::GameNotFound,
                "target game_dir does not exist",
                true,
            ));
        }
        refuse_symlink_or_reparse(zip_path)?;
        if !fs::symlink_metadata(zip_path).is_ok_and(|m| m.is_file()) {
            return Err(ModsError::typed(
                ModOpErrorCode::ModNotStaged,
                format!("staged archive missing for mod '{clean_mod}'"),
                true,
            ));
        }
        refuse_symlink_or_reparse(&self.backups_root)?;

        // Automatically recover any crashed prior TX before starting a new install (BUG-003).
        // Fail closed if prior recovery cannot clean up so orphaned mod files are NEVER misclassified as vanilla backups!
        self.recover_pending_unlocked()?;

        let zip_sha = sha256_file_safe(zip_path, DEFAULT_MAX_DOWNLOAD_BYTES as u64)?;
        let now = unix_now_secs();
        let next_seq = self
            .list_installed_unlocked()?
            .iter()
            .map(|(_, m)| m.install_seq)
            .max()
            .unwrap_or(0)
            + 1;
        let tx_id = format!("{clean_mod}_{next_seq}_{now}");
        let tx_backup_dir = self.backups_root.join(&tx_id);
        let stage_extract_dir = tx_backup_dir.join("_stage_extract");
        let backup_files_dir = tx_backup_dir.join("files");

        ensure_safe_dir_all(&stage_extract_dir)?;
        ensure_safe_dir_all(&backup_files_dir)?;

        // 1. Extract & validate the ENTIRE ZIP inside isolated staging first (zero game_dir mutation!).
        let file = File::open(zip_path).map_err(|e| ModsError::Io(e.to_string()))?;
        let rel_files =
            match extract_zip_bounded(file, &stage_extract_dir, ZipExtractLimits::default()) {
                Ok(list) if !list.is_empty() => list,
                Ok(_) => {
                    let _ = fs::remove_dir_all(&tx_backup_dir);
                    return Err(ModsError::ModHub(
                        "ZIP archive contained no extractable files".into(),
                    ));
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&tx_backup_dir);
                    return Err(ModsError::Safety(e));
                }
            };

        // Classify planned created vs backed-up files BEFORE mutating `game_dir` (BUG-003).
        let mut planned_created = Vec::new();
        let mut planned_backed_up = Vec::new();
        for rel in &rel_files {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let candidate = safe_game.join(rel);
            refuse_symlink_or_reparse(&candidate)?;
            if fs::symlink_metadata(&candidate).is_ok() {
                planned_backed_up.push(rel_str);
            } else {
                planned_created.push(rel_str);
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
            planned_created_files: planned_created,
            planned_backed_up_files: planned_backed_up,
        };
        write_json_atomic(&pending_path, &pending)?;

        // 3. Apply files with atomic fsync per-file backup, SHA-256 hashing, & crash-safe rollback on error.
        let mut installed_rels: Vec<String> = Vec::with_capacity(rel_files.len());
        let mut attempted_rels: Vec<String> = Vec::with_capacity(rel_files.len());
        let mut backed_up_rels: Vec<String> = Vec::new();
        let mut installed_hashes: BTreeMap<String, String> = BTreeMap::new();
        let mut backed_up_hashes: BTreeMap<String, String> = BTreeMap::new();

        let apply_res = (|| -> Result<(), ModsError> {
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
                }
                // Record attempted_rels BEFORE mutating live dst so a mid-write failure never leaves an orphan!
                attempted_rels.push(rel_str.clone());
                let src = stage_extract_dir.join(rel);
                copy_file_atomic_fsync(&src, &dst)?;
                let inst_sha = sha256_file_safe(&dst, MAX_HASHED_FILE_BYTES)?;
                installed_hashes.insert(rel_str.clone(), inst_sha);
                installed_rels.push(rel_str);
            }
            Ok(())
        })();

        let _ = fs::remove_dir_all(&stage_extract_dir);

        if let Err(err) = apply_res {
            let rb_res = rollback_files(
                &safe_game,
                &backup_files_dir,
                &attempted_rels,
                &backed_up_rels,
            );
            if rb_res.is_ok() {
                // ONLY delete backup dir and pending journal when EVERY rollback restore/delete succeeded!
                let _ = fs::remove_dir_all(&tx_backup_dir);
                let _ = remove_file_with_retry(&pending_path, 6);
                return Err(err);
            }
            let rb_msg = rb_res.err().map(|e| e.to_string()).unwrap_or_default();
            return Err(ModsError::Io(format!(
                "{err}; rollback incomplete (vanilla backups and pending_install.json preserved): {rb_msg}"
            )));
        }

        let game_leaf = safe_game
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        let manifest = InstalledModManifest {
            mod_id: clean_mod,
            game_id: game_id.trim().to_ascii_lowercase(),
            version: version.to_string(),
            game_dir: safe_game.to_string_lossy().into_owned(),
            game_leaf,
            staged_zip_sha256: zip_sha,
            installed_files: installed_rels,
            backed_up_files: backed_up_rels,
            installed_file_hashes: installed_hashes,
            backed_up_file_hashes: backed_up_hashes,
            installed_at: now,
            install_seq: next_seq,
            extra: BTreeMap::new(),
        };

        // 4. Commit `install_manifest.json` and clear `pending_install.json`.
        write_json_atomic(&tx_backup_dir.join("install_manifest.json"), &manifest)?;
        let _ = remove_file_with_retry(&pending_path, 6);

        Ok((tx_id, manifest))
    }

    /// 1-click rollback & uninstall with pre-flight backup & post-update drift verification (BUG-012, QW-UI-04).
    pub fn uninstall_tx(&self, tx_id: &str) -> Result<(), ModsError> {
        self.uninstall_tx_with_options(tx_id, false)
    }

    /// Uninstall with optional `force` override when post-update file drift is detected (BUG-012).
    pub fn uninstall_tx_with_options(&self, tx_id: &str, force: bool) -> Result<(), ModsError> {
        let _guard = self.tx_lock.lock().unwrap_or_else(|p| p.into_inner());
        if tx_id.is_empty()
            || tx_id == "."
            || tx_id.contains('/')
            || tx_id.contains('\\')
            || tx_id.contains(':')
            || tx_id.contains("..")
        {
            return Err(ModsError::ModHub("invalid tx_id".into()));
        }
        let tx_dir = self.backups_root.join(tx_id);
        refuse_symlink_or_reparse(&tx_dir)?;
        if !fs::symlink_metadata(&tx_dir).is_ok_and(|m| m.is_dir()) {
            return Err(ModsError::typed(
                ModOpErrorCode::ModNotInstalled,
                format!("mod transaction '{tx_id}' is not installed"),
                false,
            ));
        }
        let manifest_path = tx_dir.join("install_manifest.json");
        refuse_symlink_or_reparse(&manifest_path)?;
        if !fs::symlink_metadata(&manifest_path).is_ok_and(|m| m.is_file()) {
            return Err(ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                format!("install_manifest.json missing for '{tx_id}'"),
                false,
            ));
        }
        let raw = fs::read_to_string(&manifest_path).map_err(|e| ModsError::Io(e.to_string()))?;
        let manifest: InstalledModManifest = serde_json::from_str(&raw).map_err(|e| {
            ModsError::typed(
                ModOpErrorCode::BackupCorrupt,
                format!("invalid install_manifest.json: {e}"),
                false,
            )
        })?;

        let game_dir = validate_safe_game_dir(Path::new(&manifest.game_dir))?;
        let backup_files_dir = tx_dir.join("files");

        // Pre-flight 1 (QW-UI-04): verify all backed-up files exist & match recorded SHA-256.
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
            if let Some(expected) = manifest.backed_up_file_hashes.get(rel) {
                let actual = sha256_file_safe(&bak, MAX_HASHED_FILE_BYTES)?;
                if !actual.eq_ignore_ascii_case(expected) {
                    return Err(ModsError::typed(
                        ModOpErrorCode::BackupCorrupt,
                        format!("backup file checksum corrupted: {rel}"),
                        false,
                    ));
                }
            }
        }

        // Pre-flight 2 (BUG-012): refuse silent V2->V1 rollback downgrade when live files drifted
        // from their installed mod hashes unless caller explicitly passes `force = true`.
        if !force && !manifest.installed_file_hashes.is_empty() {
            let mut drifted = Vec::new();
            for (rel, expected_sha) in &manifest.installed_file_hashes {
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

        rollback_files(
            &game_dir,
            &backup_files_dir,
            &manifest.installed_files,
            &manifest.backed_up_files,
        )?;
        fs::remove_dir_all(&tx_dir).map_err(|e| ModsError::Io(e.to_string()))?;
        Ok(())
    }

    /// Audit health, SHA-256 live/backup integrity (BUG-011), and safe-resolved overlaps (SEC-005).
    pub fn inspect_health(&self) -> Result<Vec<ModHealthStatus>, ModsError> {
        let installed = self.list_installed()?;
        let normalized_dirs: Vec<Option<String>> = installed
            .iter()
            .map(|(_, m)| {
                // SEC-005: validate game_dir BEFORE any normalization/resolution so UNC/device
                // paths never trigger SMB/NTLM lookups.
                validate_safe_game_dir(Path::new(&m.game_dir))
                    .ok()
                    .map(|p| {
                        normalize_win32_long_path(&p)
                            .to_string_lossy()
                            .to_ascii_lowercase()
                    })
            })
            .collect();

        let mut results = Vec::with_capacity(installed.len());

        for (i, (tx_id, m)) in installed.iter().enumerate() {
            let safe_game_opt = validate_safe_game_dir(Path::new(&m.game_dir)).ok();
            let backup_files = self.backups_root.join(tx_id).join("files");

            let mut missing_installed = 0usize;
            let mut drifted_installed = Vec::new();
            for rel in &m.installed_files {
                let Some(ref game_dir) = safe_game_opt else {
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
                } else if let Some(expected_sha) = m.installed_file_hashes.get(rel) {
                    let ok = sha256_file_safe(&live, MAX_HASHED_FILE_BYTES)
                        .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected_sha));
                    if !ok {
                        drifted_installed.push(rel.clone());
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
                } else if let Some(expected_sha) = m.backed_up_file_hashes.get(rel) {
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
                .map(|s| s.to_ascii_lowercase())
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
                        .any(|f| my_set.contains(&f.to_ascii_lowercase()))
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
        if seg == "." || seg == ".." || is_windows_reserved_filename(seg) {
            return Err(ModsError::ModHub(format!(
                "unsafe manifest path segment rejected: {seg}"
            )));
        }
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
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut restored_lower: HashSet<String> = HashSet::new();

    for rel in installed_files {
        let safe_rel = sanitize_manifest_rel_path(rel)?;
        let low = rel.to_ascii_lowercase();
        let target = game_dir.join(&safe_rel);
        refuse_symlink_or_reparse(&target)?;
        if backed_set.contains(&low) {
            let bak = backup_files_dir.join(&safe_rel);
            refuse_symlink_or_reparse(&bak)?;
            if fs::symlink_metadata(&bak).is_ok_and(|m| m.is_file()) {
                if let Some(parent) = target.parent() {
                    ensure_safe_dir_all(parent)?;
                }
                copy_file_atomic_fsync(&bak, &target)?;
            }
            restored_lower.insert(low);
        } else if fs::symlink_metadata(&target).is_ok_and(|m| m.is_file()) {
            remove_file_with_retry(&target, 6)?;
            prune_empty_parents(target.parent(), game_dir);
        }
    }

    for rel in backed_up_files {
        let low = rel.to_ascii_lowercase();
        if restored_lower.contains(&low) {
            continue;
        }
        let safe_rel = sanitize_manifest_rel_path(rel)?;
        let target = game_dir.join(&safe_rel);
        refuse_symlink_or_reparse(&target)?;
        let bak = backup_files_dir.join(&safe_rel);
        refuse_symlink_or_reparse(&bak)?;
        if fs::symlink_metadata(&bak).is_ok_and(|m| m.is_file()) {
            if let Some(parent) = target.parent() {
                ensure_safe_dir_all(parent)?;
            }
            copy_file_atomic_fsync(&bak, &target)?;
        }
    }
    Ok(())
}

fn restore_tree_into(root: &Path, cur: &Path, game_dir: &Path) -> Result<(), ModsError> {
    let Ok(entries) = fs::read_dir(cur) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let p = entry.path();
        refuse_symlink_or_reparse(&p)?;
        if p.is_dir() {
            restore_tree_into(root, &p, game_dir)?;
        } else if p.is_file()
            && let Ok(rel) = p.strip_prefix(root)
        {
            let dst = game_dir.join(rel);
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
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn copy_file_atomic_fsync(src: &Path, dst: &Path) -> Result<(), ModsError> {
    refuse_symlink_or_reparse(src)?;
    refuse_symlink_or_reparse(dst)?;
    let parent = dst
        .parent()
        .ok_or_else(|| ModsError::Io("copy destination has no parent directory".into()))?;
    let leaf = dst.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{leaf}.{}.{nonce}.ds5tmp", std::process::id()));
    refuse_symlink_or_reparse(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        let mut reader = File::open(src)?;
        let mut writer = File::create(&tmp)?;
        std::io::copy(&mut reader, &mut writer)?;
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(ModsError::Io(e.to_string()));
    }
    if let Err(e) = rename_with_retry(&tmp, dst, 6) {
        let _ = fs::remove_file(&tmp);
        return Err(ModsError::Io(e.to_string()));
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(dest: &Path, val: &T) -> Result<(), ModsError> {
    use std::io::Write;
    refuse_symlink_or_reparse(dest)?;
    let json = serde_json::to_string_pretty(val).map_err(|e| ModsError::ModHub(e.to_string()))?;
    let tmp = dest.with_extension("json.tmp");
    refuse_symlink_or_reparse(&tmp)?;
    let mut f = fs::File::create(&tmp).map_err(|e| ModsError::Io(e.to_string()))?;
    f.write_all(json.as_bytes())
        .map_err(|e| ModsError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| ModsError::Io(e.to_string()))?;
    drop(f);
    rename_with_retry(&tmp, dest, 6).map_err(|e| ModsError::Io(e.to_string()))?;
    Ok(())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
