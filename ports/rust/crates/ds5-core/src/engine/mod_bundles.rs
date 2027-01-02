//! Off-tick Mod Hub dependency bundle planner (`ds5_mods::build_install_plan`) and transactional
//! multi-mod installer (`ModInstaller::install_bundle_with_fetcher`) with Zero-PII status and
//! rollback reporting.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread;

use ds5_mods::{
    BundleInstallReport, CatalogManager, DEFAULT_MAX_DOWNLOAD_BYTES, ModCatalogEntry,
    ModDownloader, ModInstallPlan, ModInstaller, ModsError, build_install_plan,
    build_install_plan_from_entries,
};
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use tokio::sync::{mpsc, oneshot};

use crate::error::CoreError;

use super::platform::EnginePlatform;
use super::vcm_jobs::{InternalBgEvent, unpark_actor};

fn backups_dir_for(data_dir: &Path) -> PathBuf {
    data_dir.join("downloads").join("backups")
}

fn staged_dir_for(data_dir: &Path) -> PathBuf {
    data_dir.join("downloads").join("staged")
}

fn load_installed_ids_readonly(data_dir: Option<&Path>) -> Result<HashSet<String>, CoreError> {
    let Some(dir) = data_dir else {
        return Ok(HashSet::new());
    };
    let backups = backups_dir_for(dir);
    refuse_symlink_or_reparse(&backups)?;
    if !fs::symlink_metadata(&backups).is_ok_and(|m| m.is_dir()) {
        return Ok(HashSet::new());
    }
    let installer = ModInstaller::new(&backups)?;
    installer.installed_mod_ids().map_err(CoreError::from)
}

fn compute_plan(
    data_dir: Option<&Path>,
    catalog_override: Option<&[ModCatalogEntry]>,
    mod_id: &str,
    installed_ids: &HashSet<String>,
) -> Result<ModInstallPlan, CoreError> {
    if let Some(entries) = catalog_override {
        return build_install_plan_from_entries(entries, mod_id, installed_ids)
            .map_err(CoreError::from);
    }
    let catalogs_dir = data_dir.map(|d| d.join("catalogs"));
    let catalog = CatalogManager::load_bundled(catalogs_dir.as_deref())?;
    build_install_plan(&catalog, mod_id, installed_ids).map_err(CoreError::from)
}

pub(super) fn format_bundle_install_ok(report: &BundleInstallReport) -> String {
    scrub_pii(&format!(
        "Installed mod bundle '{}' ({} installed, {} already installed)",
        report.target_mod_id,
        report.installed.len(),
        report.skipped_already_installed.len()
    ))
}

pub(super) fn format_bundle_install_err(mod_id: &str, err: &CoreError) -> String {
    if let CoreError::Mods(ModsError::BundleInstallFailed(report)) = err {
        let step_num = report.step_index.saturating_add(1);
        let rollback_summary = if report.rolled_back_mod_ids.is_empty() && report.rollback_complete
        {
            "No changes were left on disk.".to_string()
        } else if report.rollback_complete {
            format!(
                "Rolled back {} mod(s): {}.",
                report.rolled_back_mod_ids.len(),
                report.rolled_back_mod_ids.join(", ")
            )
        } else {
            format!(
                "Partial rollback ({} rolled back, {} rollback error(s)).",
                report.rolled_back_mod_ids.len(),
                report.rollback_errors.len()
            )
        };
        return scrub_pii(&format!(
            "Mod bundle '{}' failed at step {} ('{}'): {}. {}",
            report.target_mod_id, step_num, report.failed_mod_id, report.cause, rollback_summary
        ));
    }
    scrub_pii(&format!("Mod bundle '{}' failed: {err}", mod_id.trim()))
}

pub(super) fn spawn_preview_mod_bundle(
    data_dir: Option<PathBuf>,
    platform: Arc<dyn EnginePlatform>,
    mod_id: String,
    reply: oneshot::Sender<Result<ModInstallPlan, CoreError>>,
) {
    let spawn_res = thread::Builder::new()
        .name("ds5-mod-plan".to_string())
        .spawn(move || {
            let res = (|| -> Result<ModInstallPlan, CoreError> {
                let installed = load_installed_ids_readonly(data_dir.as_deref())?;
                let ov = platform.mod_catalog_override();
                compute_plan(data_dir.as_deref(), ov.as_deref(), &mod_id, &installed)
            })();
            let _ = reply.send(res);
        });
    if let Err(err) = spawn_res {
        // Note: `reply` was moved into closure only on spawn attempt; if spawn fails before running,
        // `Builder::spawn` drops closure which closes the oneshot cleanly (`CoreError::EngineClosed`).
        let _ = err;
    }
}

pub(super) struct ModBundleInstallJob {
    pub(super) data_dir: Option<PathBuf>,
    pub(super) platform: Arc<dyn EnginePlatform>,
    pub(super) mod_id: String,
    pub(super) game_id: String,
    pub(super) game_dir: PathBuf,
    pub(super) internal_tx: mpsc::Sender<InternalBgEvent>,
    pub(super) actor_thread: Arc<OnceLock<thread::Thread>>,
    pub(super) reply: Option<oneshot::Sender<Result<BundleInstallReport, CoreError>>>,
}

fn execute_mod_bundle_install(job: &ModBundleInstallJob) -> Result<BundleInstallReport, CoreError> {
    let Some(ref data_dir) = job.data_dir else {
        return Err(CoreError::Storage(
            "mod bundle install requires a configured data_dir".into(),
        ));
    };
    let backups_dir = backups_dir_for(data_dir);
    let staged_dir = staged_dir_for(data_dir);
    let installer = ModInstaller::new(&backups_dir)?;
    let downloader = ModDownloader::new(&staged_dir)?;
    let installed_ids = installer.installed_mod_ids()?;
    let catalog_override = job.platform.mod_catalog_override();
    let plan = compute_plan(
        Some(data_dir.as_path()),
        catalog_override.as_deref(),
        &job.mod_id,
        &installed_ids,
    )?;
    let fetcher = job.platform.mod_http_fetcher()?;
    installer
        .install_bundle_with_fetcher(
            &plan,
            &job.game_id,
            &job.game_dir,
            &downloader,
            fetcher.as_ref(),
            DEFAULT_MAX_DOWNLOAD_BYTES,
        )
        .map_err(CoreError::from)
}

pub(super) fn spawn_install_mod_bundle(mut job: ModBundleInstallJob) -> Result<(), CoreError> {
    let reply = job.reply.take();
    let tx = job.internal_tx.clone();
    let actor_thread = Arc::clone(&job.actor_thread);
    thread::Builder::new()
        .name("ds5-mod-bundle".to_string())
        .spawn(move || {
            let res = execute_mod_bundle_install(&job);
            let status = match &res {
                Ok(report) => format_bundle_install_ok(report),
                Err(err) => format_bundle_install_err(&job.mod_id, err),
            };
            let wiretap_detail = status.clone();
            let mod_id = scrub_pii(job.mod_id.trim());
            let _ = tx.blocking_send(InternalBgEvent::ModBundleFinished {
                mod_id,
                status,
                wiretap_detail,
                res,
                reply,
            });
            unpark_actor(&actor_thread);
        })
        .map(|_| ())
        .map_err(|e| CoreError::Storage(format!("spawn mod bundle thread: {e}")))
}
