//! Crash-recoverable on-disk transaction journal for `ConfigBackup` replace imports (BUG-007/030).
//! Preserves verbatim raw profile JSON strings so aborted or crashed replace imports never lose
//! prior custom profiles or unknown forward-compat keys.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ds5_safety::paths::remove_file_with_retry;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use serde::{Deserialize, Serialize};

use crate::config::{
    AppSettings, AutoChainRule, BackupImportMode, ConfigBackup, EasyModeState, MAX_CONFIG_BYTES,
    atomic_write_json_file, read_bounded_json_file,
};
use crate::error::CoreError;
use crate::profiles::{ProfileConfig, ProfileStore};

const JOURNAL_FILENAME: &str = "backup_tx_journal.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BackupTxJournal {
    pub settings_json: String,
    pub easy_mode_json: String,
    pub auto_chains: Vec<AutoChainRule>,
    pub raw_profiles: BTreeMap<String, String>,
}

pub(crate) fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join(JOURNAL_FILENAME)
}

pub(crate) fn write_backup_journal(
    data_dir: &Path,
    settings: &AppSettings,
    easy: &EasyModeState,
    auto_chains: Vec<AutoChainRule>,
    profiles: &ProfileStore,
) -> Result<(), CoreError> {
    let journal = BackupTxJournal {
        settings_json: serde_json::to_string_pretty(settings)
            .map_err(|e| CoreError::Storage(format!("serialize journal settings: {e}")))?,
        easy_mode_json: serde_json::to_string_pretty(easy)
            .map_err(|e| CoreError::Storage(format!("serialize journal easy_mode: {e}")))?,
        auto_chains,
        raw_profiles: profiles.snapshot_raw_disk_profiles(),
    };
    let raw = serde_json::to_string_pretty(&journal)
        .map_err(|e| CoreError::Storage(format!("serialize backup journal: {e}")))?;
    atomic_write_json_file(&journal_path(data_dir), &raw)
}

pub(crate) fn clear_backup_journal(data_dir: &Path) {
    let jp = journal_path(data_dir);
    if refuse_symlink_or_reparse(&jp).is_ok()
        && std::fs::symlink_metadata(&jp).is_ok_and(|m| m.is_file())
    {
        let _ = remove_file_with_retry(&jp, 6);
    }
}

/// Automatically recovers an incomplete crashed `mode="replace"` import on startup (BUG-007/030).
pub(crate) fn recover_backup_journal_on_startup(
    data_dir: &Path,
    settings_path: &Path,
    easy_path: &Path,
    chains_path: &Path,
    profiles: &mut ProfileStore,
) -> bool {
    let jp = journal_path(data_dir);
    if refuse_symlink_or_reparse(&jp).is_err()
        || !std::fs::symlink_metadata(&jp).is_ok_and(|m| m.is_file())
    {
        return false;
    }
    let Ok(raw) = read_bounded_json_file(&jp, MAX_CONFIG_BYTES) else {
        return false;
    };
    let Ok(journal) = serde_json::from_str::<BackupTxJournal>(&raw) else {
        clear_backup_journal(data_dir);
        return false;
    };
    let settings_ok = atomic_write_json_file(settings_path, &journal.settings_json).is_ok();
    let easy_ok = atomic_write_json_file(easy_path, &journal.easy_mode_json).is_ok();
    let chains_ok = serde_json::to_string_pretty(&journal.auto_chains)
        .ok()
        .is_some_and(|chains_json| atomic_write_json_file(chains_path, &chains_json).is_ok());
    let profiles_ok = restore_profiles_verbatim(profiles, &journal.raw_profiles);
    // W5-2-F02: preserve journal on disk when WinError 32 or any restore write fails
    // so the next startup cleanly retries and finishes transaction recovery.
    if settings_ok && easy_ok && chains_ok && profiles_ok {
        clear_backup_journal(data_dir);
        true
    } else {
        false
    }
}

/// Restore disk profiles verbatim from a raw JSON snapshot, preserving all unknown keys (BUG-030).
/// Returns `true` only when every profile deletion and write succeeds.
pub(crate) fn restore_profiles_verbatim(
    profiles: &mut ProfileStore,
    snapshot: &BTreeMap<String, String>,
) -> bool {
    let mut all_ok = true;
    let current_ids = profiles.disk_profile_ids();
    for id in current_ids {
        if !snapshot.contains_key(&id) && profiles.delete(&id).is_err() {
            all_ok = false;
        }
    }
    for (id, raw_json) in snapshot {
        if profiles.save_raw_json(id, raw_json).is_err() {
            all_ok = false;
        }
    }
    all_ok
}

/// Validate every profile inside an incoming `ConfigBackup` before mutating any store.
pub(crate) fn parse_backup_profiles(
    backup: &ConfigBackup,
) -> Result<Vec<ProfileConfig>, CoreError> {
    let mut parsed = Vec::with_capacity(backup.profiles.len());
    for raw_prof in &backup.profiles {
        let p: ProfileConfig = serde_json::from_value(raw_prof.clone())
            .map_err(|e| CoreError::InvalidInput(format!("backup profile: {e}")))?;
        p.validate()?;
        p.to_output_command()?;
        parsed.push(p);
    }
    Ok(parsed)
}

/// Apply validated backup profiles into `ProfileStore` (honoring Replace vs Merge semantics).
pub(crate) fn apply_backup_profiles(
    profiles: &mut ProfileStore,
    parsed_profiles: Vec<ProfileConfig>,
    mode: BackupImportMode,
) -> Result<(), CoreError> {
    if mode == BackupImportMode::Replace {
        let incoming_ids: std::collections::BTreeSet<&str> =
            parsed_profiles.iter().map(|p| p.id.as_str()).collect();
        for existing_id in profiles.disk_profile_ids() {
            if !incoming_ids.contains(existing_id.as_str()) {
                profiles.delete(&existing_id)?;
            }
        }
    }
    for p in parsed_profiles {
        profiles.save(p)?;
    }
    Ok(())
}
