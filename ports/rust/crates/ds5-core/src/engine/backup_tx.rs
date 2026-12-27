//! Crash-recoverable on-disk transaction journal for `ConfigBackup` imports (`BUG-007/030`,
//! `BUG-016` 64 MiB multi-profile support, and `CONCURRENCY-009` two-phase commit marker so a
//! transient `WinError 32` unlink failure on `backup_tx_journal.json` can NEVER roll back a
//! committed import on next startup).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ds5_safety::SafetyError;
use ds5_safety::paths::remove_file_with_retry;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use serde::{Deserialize, Serialize};

use crate::config::{
    AppSettings, AutoChainRule, BackupImportMode, BoundedReadOutcome, ConfigBackup, EasyModeState,
    MAX_BACKUP_JOURNAL_BYTES, MAX_CONFIG_BYTES, atomic_write_json_file_bounded,
    read_bounded_json_classified,
};
use crate::error::CoreError;
use crate::profiles::{ProfileConfig, ProfileStore};

const JOURNAL_FILENAME: &str = "backup_tx_journal.json";
const COMMITTED_MARKER_FILENAME: &str = "backup_tx_journal.committed.json";

static JOURNAL_TX_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BackupTxJournal {
    #[serde(default)]
    pub tx_id: String,
    #[serde(default)]
    pub committed: bool,
    pub settings_json: String,
    pub easy_mode_json: String,
    pub auto_chains: Vec<AutoChainRule>,
    pub raw_profiles: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommittedMarker {
    tx_id: String,
}

pub(crate) fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join(JOURNAL_FILENAME)
}

pub(crate) fn committed_marker_path(data_dir: &Path) -> PathBuf {
    data_dir.join(COMMITTED_MARKER_FILENAME)
}

fn map_remove_err(err: SafetyError, path: &Path) -> CoreError {
    match err {
        SafetyError::Io(msg) => CoreError::Storage(format!("remove {}: {msg}", path.display())),
        other => CoreError::Safety(other),
    }
}

fn committed_marker_matches(data_dir: &Path, tx_id: &str) -> bool {
    if tx_id.is_empty() {
        return false;
    }
    let mp = committed_marker_path(data_dir);
    match read_bounded_json_classified(&mp, MAX_CONFIG_BYTES) {
        BoundedReadOutcome::Text(raw) => serde_json::from_str::<CommittedMarker>(&raw)
            .is_ok_and(|m| !m.tx_id.is_empty() && m.tx_id == tx_id),
        _ => false,
    }
}

/// Persists a pre-import rollback journal and returns its unique `tx_id` (`CONCURRENCY-009`, `BUG-016`).
pub(crate) fn write_backup_journal(
    data_dir: &Path,
    settings: &AppSettings,
    easy: &EasyModeState,
    auto_chains: Vec<AutoChainRule>,
    profiles: &ProfileStore,
) -> Result<String, CoreError> {
    let mp = committed_marker_path(data_dir);
    remove_file_with_retry(&mp, 6).map_err(|e| map_remove_err(e, &mp))?;

    let tx_id = format!(
        "{}-{}",
        std::process::id(),
        JOURNAL_TX_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let journal = BackupTxJournal {
        tx_id: tx_id.clone(),
        committed: false,
        settings_json: serde_json::to_string_pretty(settings)
            .map_err(|e| CoreError::Storage(format!("serialize journal settings: {e}")))?,
        easy_mode_json: serde_json::to_string_pretty(easy)
            .map_err(|e| CoreError::Storage(format!("serialize journal easy_mode: {e}")))?,
        auto_chains,
        raw_profiles: profiles.snapshot_raw_disk_profiles(),
    };
    let raw = serde_json::to_string_pretty(&journal)
        .map_err(|e| CoreError::Storage(format!("serialize backup journal: {e}")))?;
    atomic_write_json_file_bounded(&journal_path(data_dir), &raw, MAX_BACKUP_JOURNAL_BYTES)?;
    Ok(tx_id)
}

/// Removes `backup_tx_journal.json` with WinError 5/32 retries, propagating any failure instead of
/// swallowing it with `let _ =` (`CONCURRENCY-009`).
pub(crate) fn clear_backup_journal(data_dir: &Path) -> Result<(), CoreError> {
    let jp = journal_path(data_dir);
    refuse_symlink_or_reparse(&jp)?;
    remove_file_with_retry(&jp, 6).map_err(|e| map_remove_err(e, &jp))?;
    let mp = committed_marker_path(data_dir);
    let _ = remove_file_with_retry(&mp, 6);
    Ok(())
}

/// Atomically records commit intent for `tx_id` BEFORE unlinking `backup_tx_journal.json` (`CONCURRENCY-009`).
/// Even if unlinking `backup_tx_journal.json` fails with `WinError 32` (propagated as `Err`),
/// the sibling commit marker prevents the next startup from rolling back the committed import!
pub(crate) fn commit_and_clear_backup_journal(data_dir: &Path, tx_id: &str) -> Result<(), CoreError> {
    if !tx_id.is_empty() {
        let marker = CommittedMarker {
            tx_id: tx_id.to_string(),
        };
        let marker_json = serde_json::to_string(&marker)
            .map_err(|e| CoreError::Storage(format!("serialize commit marker: {e}")))?;
        atomic_write_json_file_bounded(&committed_marker_path(data_dir), &marker_json, 4096)?;
    }
    clear_backup_journal(data_dir)
}

/// Recovers an incomplete crashed import on startup, ignoring and cleaning up already-committed
/// journals (`CONCURRENCY-009`, `BUG-007/030`).
pub(crate) fn recover_backup_journal_on_startup(
    data_dir: &Path,
    settings_path: &Path,
    easy_path: &Path,
    chains_path: &Path,
    profiles: &mut ProfileStore,
) -> bool {
    let jp = journal_path(data_dir);
    let raw = match read_bounded_json_classified(&jp, MAX_BACKUP_JOURNAL_BYTES) {
        BoundedReadOutcome::Text(t) => t,
        BoundedReadOutcome::NotFound => {
            let _ = remove_file_with_retry(&committed_marker_path(data_dir), 3);
            return false;
        }
        BoundedReadOutcome::LockedOrIo(_) | BoundedReadOutcome::RefusedSafety => return false,
        BoundedReadOutcome::Corrupt(_) => {
            let _ = clear_backup_journal(data_dir);
            return false;
        }
    };
    let Ok(journal) = serde_json::from_str::<BackupTxJournal>(&raw) else {
        let _ = clear_backup_journal(data_dir);
        return false;
    };

    // CONCURRENCY-009: If the transaction was already committed before a WinError 32 unlink failure,
    // NEVER roll back the user's post-import config — simply delete the stale journal & marker!
    if journal.committed || committed_marker_matches(data_dir, &journal.tx_id) {
        let _ = clear_backup_journal(data_dir);
        return false;
    }

    let settings_ok =
        atomic_write_json_file_bounded(settings_path, &journal.settings_json, MAX_CONFIG_BYTES)
            .is_ok();
    let easy_ok =
        atomic_write_json_file_bounded(easy_path, &journal.easy_mode_json, MAX_CONFIG_BYTES)
            .is_ok();
    let chains_ok = serde_json::to_string_pretty(&journal.auto_chains)
        .ok()
        .is_some_and(|chains_json| {
            atomic_write_json_file_bounded(chains_path, &chains_json, MAX_CONFIG_BYTES).is_ok()
        });
    let profiles_ok = restore_profiles_verbatim(profiles, &journal.raw_profiles);
    if settings_ok && easy_ok && chains_ok && profiles_ok {
        let _ = clear_backup_journal(data_dir);
        true
    } else {
        false
    }
}

/// Restore disk profiles verbatim from a raw JSON snapshot, preserving all unknown keys (`BUG-030`).
pub(crate) fn restore_profiles_verbatim(
    profiles: &mut ProfileStore,
    snapshot: &BTreeMap<String, String>,
) -> bool {
    let mut all_ok = true;
    let current_ids = profiles.disk_profile_ids();
    for id in current_ids {
        if !snapshot.keys().any(|k| k.eq_ignore_ascii_case(&id)) && profiles.delete(&id).is_err() {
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

/// Validate every profile inside an incoming `ConfigBackup` (including intra-backup NTFS
/// case-insensitive ID collisions, `BUG-015`/`BUG-016`) before mutating any store.
pub(crate) fn parse_backup_profiles(
    backup: &ConfigBackup,
) -> Result<Vec<ProfileConfig>, CoreError> {
    let mut parsed: Vec<ProfileConfig> = Vec::with_capacity(backup.profiles.len());
    for raw_prof in &backup.profiles {
        let p: ProfileConfig = serde_json::from_value(raw_prof.clone())
            .map_err(|e| CoreError::InvalidInput(format!("backup profile: {e}")))?;
        p.validate()?;
        p.to_output_command()?;
        if parsed
            .iter()
            .any(|prev| prev.id != p.id && prev.id.eq_ignore_ascii_case(&p.id))
        {
            return Err(CoreError::InvalidInput(format!(
                "backup contains case-insensitively colliding profile IDs for '{}'",
                p.id
            )));
        }
        parsed.push(p);
    }
    Ok(parsed)
}

/// Apply validated backup profiles into `ProfileStore` (honoring Replace vs Merge semantics
/// and resolving differently-cased NTFS replacements cleanly, `BUG-015`/`BUG-016`).
pub(crate) fn apply_backup_profiles(
    profiles: &mut ProfileStore,
    parsed_profiles: Vec<ProfileConfig>,
    mode: BackupImportMode,
) -> Result<(), CoreError> {
    let existing_disk = profiles.disk_profile_ids();
    if mode == BackupImportMode::Replace {
        for existing_id in &existing_disk {
            let keep_same_case = parsed_profiles.iter().any(|p| p.id == *existing_id);
            if !keep_same_case {
                profiles.delete(existing_id)?;
            }
        }
    } else {
        // In Merge mode, if an incoming profile has different casing than an existing disk profile,
        // reject the collision consistently with ProfileStore::save (`BUG-015`).
        for incoming in &parsed_profiles {
            if let Some(colliding) = existing_disk
                .iter()
                .find(|ex| ex.as_str() != incoming.id && ex.eq_ignore_ascii_case(&incoming.id))
            {
                return Err(CoreError::InvalidInput(format!(
                    "backup profile '{}' collides case-insensitively with existing profile '{colliding}'",
                    incoming.id
                )));
            }
        }
    }
    for p in parsed_profiles {
        profiles.save(p)?;
    }
    Ok(())
}
