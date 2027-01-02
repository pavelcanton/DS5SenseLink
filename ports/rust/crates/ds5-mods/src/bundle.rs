//! Cycle-safe topological Mod Hub dependency planner (`build_install_plan`) and transactional
//! multi-mod bundle installer with automatic reverse-order rollback (`k-1 ..= 0`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::catalog::{CatalogManager, ModCatalogEntry, resolve_mod_page_url, sanitize_mod_id};
use crate::downloader::ModDownloader;
use crate::error::{BundleFailureReport, ModOpErrorCode, ModsError};
use crate::http_safe::{
    HttpFetcher, is_floating_latest_release_url, raw_url_targets_floating_latest,
    validate_allowlisted_https_url,
};
use crate::installer::{InstalledModManifest, ModInstaller};

/// Hard cap on total resolved mods (including transitive dependencies) in a single bundle plan.
pub const MAX_BUNDLE_STEPS: usize = 16;

/// One ordered step in a [`ModInstallPlan`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModInstallStep {
    pub mod_id: String,
    pub name: String,
    pub version: String,
    pub tier: String,
    pub asset_type: String,
    pub is_target: bool,
    /// True if catalog marks `requires_manual_exec`, or if the entry is NexusMods or non-ZIP.
    pub requires_manual_exec: bool,
    pub is_nexusmods: bool,
    /// True ONLY when `!requires_manual_exec && !is_nexusmods`, asset is `.zip` (or empty),
    /// `release_api_url` is a non-floating allowlisted HTTPS URL, and `pinned_sha256` is 64-hex.
    pub can_auto_download: bool,
    pub story_only: bool,
    pub page_url: Option<String>,
    pub requires: Vec<String>,
    pub entry: ModCatalogEntry,
}

/// Deterministic topological install plan for a target mod and its transitive `requires`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModInstallPlan {
    pub target_mod_id: String,
    /// Pending steps to install (prerequisites first, target mod last), skipping already-installed IDs.
    pub steps: Vec<ModInstallStep>,
    /// Canonical catalog IDs of prerequisite dependencies already present in `already_installed`.
    pub already_installed_deps: Vec<String>,
    /// True if `target_mod_id` itself is already present in `already_installed`.
    pub target_already_installed: bool,
    /// True if any pending step requires manual download/execution or is NexusMods.
    pub has_manual_steps: bool,
    /// True if every pending step can be automatically downloaded (pinned SHA-256) and installed.
    pub can_auto_install_all: bool,
    /// True if any resolved mod in the bundle (including already-installed deps) is `story_only`.
    pub story_only: bool,
}

impl ModInstallPlan {
    /// Ordered mod IDs of pending steps to install.
    pub fn step_mod_ids(&self) -> Vec<&str> {
        self.steps.iter().map(|s| s.mod_id.as_str()).collect()
    }
}

/// Single committed step inside a [`BundleInstallReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleStepResult {
    pub mod_id: String,
    pub tx_id: String,
    pub manifest: InstalledModManifest,
}

/// Result of a committed multi-mod bundle installation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleInstallReport {
    pub target_mod_id: String,
    pub installed: Vec<BundleStepResult>,
    pub skipped_already_installed: Vec<String>,
}

fn is_zip_asset_type(asset_type: &str) -> bool {
    let clean = asset_type.trim().trim_start_matches('.');
    clean.is_empty() || clean.eq_ignore_ascii_case("zip")
}

/// Return true if a catalog entry belongs to NexusMods (which strictly requires manual browser download).
pub fn is_nexusmods_entry(entry: &ModCatalogEntry) -> bool {
    if entry.tier.trim().eq_ignore_ascii_case("nexusmods") {
        return true;
    }
    if entry.repo.as_deref().is_some_and(|r| {
        let low = r.trim().to_ascii_lowercase();
        low.starts_with("nexus:") || low.starts_with("nexusmods:") || low.starts_with("nexus/")
    }) {
        return true;
    }
    entry.page_url.as_deref().is_some_and(|raw| {
        Url::parse(raw.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|h| h == "nexusmods.com" || h == "www.nexusmods.com")
    })
}

/// Return true ONLY if `entry` satisfies all `SEC-002`/`SEC-020` invariants for automated download & ZIP install.
pub fn is_entry_auto_downloadable(entry: &ModCatalogEntry) -> bool {
    if entry.requires_manual_exec || is_nexusmods_entry(entry) || !is_zip_asset_type(&entry.asset_type)
    {
        return false;
    }
    let Some(pin) = entry.pinned_sha256.as_deref().map(str::trim) else {
        return false;
    };
    if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Some(api_url) = entry.release_api_url.as_deref().map(str::trim) else {
        return false;
    };
    if raw_url_targets_floating_latest(api_url) {
        return false;
    }
    validate_allowlisted_https_url(api_url)
        .is_ok_and(|parsed| !is_floating_latest_release_url(&parsed))
}

fn sanitize_label(raw: &str) -> String {
    let scrubbed = scrub_pii(raw.trim());
    scrubbed.chars().take(64).collect()
}

struct TopoState<'a> {
    index: HashMap<String, &'a ModCatalogEntry>,
    visiting_keys: Vec<String>,
    visiting_ids: Vec<String>,
    visited: HashSet<String>,
    order: Vec<&'a ModCatalogEntry>,
}

impl<'a> TopoState<'a> {
    fn visit(&mut self, raw_id: &str, required_by: Option<&str>) -> Result<(), ModsError> {
        let clean = sanitize_mod_id(raw_id).map_err(|_| {
            let label = sanitize_label(raw_id);
            let msg = match required_by {
                Some(parent) => format!("unknown or invalid dependency '{label}' required by '{parent}'"),
                None => format!("unknown or invalid mod id '{label}'"),
            };
            ModsError::typed(ModOpErrorCode::ModNotFound, msg, true)
        })?;
        let key = clean.to_ascii_lowercase();

        let entry = self.index.get(&key).copied().ok_or_else(|| {
            let msg = match required_by {
                Some(parent) => format!("unknown dependency '{clean}' required by '{parent}'"),
                None => format!("mod '{clean}' not found in catalog"),
            };
            ModsError::typed(ModOpErrorCode::ModNotFound, msg, true)
        })?;

        // Cycle check runs BEFORE size/depth cap so cycles of length <= MAX_BUNDLE_STEPS are always DependencyCycle.
        if let Some(pos) = self.visiting_keys.iter().position(|k| k == &key) {
            let mut chain: Vec<String> = self.visiting_ids[pos..].to_vec();
            chain.push(entry.id.clone());
            return Err(ModsError::DependencyCycle(chain));
        }
        if self.visited.contains(&key) {
            return Ok(());
        }
        if self.visiting_keys.len() + self.visited.len() >= MAX_BUNDLE_STEPS {
            return Err(ModsError::typed(
                ModOpErrorCode::BundleTooLarge,
                format!(
                    "mod dependency graph exceeds hard cap of {MAX_BUNDLE_STEPS} steps (at '{}')",
                    entry.id
                ),
                true,
            ));
        }

        self.visiting_keys.push(key.clone());
        self.visiting_ids.push(entry.id.clone());
        for dep in &entry.requires {
            self.visit(dep, Some(&entry.id))?;
        }
        self.visiting_keys.pop();
        self.visiting_ids.pop();
        self.visited.insert(key);
        self.order.push(entry);
        Ok(())
    }
}

/// Build a cycle-safe, topologically ordered [`ModInstallPlan`] from a [`CatalogManager`].
pub fn build_install_plan(
    catalog: &CatalogManager,
    mod_id: &str,
    already_installed: &HashSet<String>,
) -> Result<ModInstallPlan, ModsError> {
    let entries = catalog.mods_snapshot();
    build_install_plan_from_entries(&entries, mod_id, already_installed)
}

/// Build a cycle-safe, topologically ordered [`ModInstallPlan`] from a slice of catalog entries.
pub fn build_install_plan_from_entries(
    entries: &[ModCatalogEntry],
    mod_id: &str,
    already_installed: &HashSet<String>,
) -> Result<ModInstallPlan, ModsError> {
    let mut index: HashMap<String, &ModCatalogEntry> = HashMap::with_capacity(entries.len());
    for entry in entries {
        if let Ok(clean) = sanitize_mod_id(&entry.id) {
            index.entry(clean.to_ascii_lowercase()).or_insert(entry);
        }
    }

    let mut state = TopoState {
        index,
        visiting_keys: Vec::new(),
        visiting_ids: Vec::new(),
        visited: HashSet::new(),
        order: Vec::new(),
    };
    state.visit(mod_id, None)?;

    let installed_fold: HashSet<String> = already_installed
        .iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .filter(|id| !id.is_empty())
        .collect();

    let Some(target_entry) = state.order.last().copied() else {
        return Err(ModsError::typed(
            ModOpErrorCode::ModNotFound,
            format!("mod '{}' not found in catalog", sanitize_label(mod_id)),
            true,
        ));
    };
    let target_key = target_entry.id.to_ascii_lowercase();

    let mut steps = Vec::with_capacity(state.order.len());
    let mut already_installed_deps = Vec::new();
    let mut target_already_installed = false;
    let mut story_only = false;

    for entry in state.order {
        story_only |= entry.story_only;
        let entry_key = entry.id.to_ascii_lowercase();
        let is_target = entry_key == target_key;
        if installed_fold.contains(&entry_key) {
            if is_target {
                target_already_installed = true;
            } else {
                already_installed_deps.push(entry.id.clone());
            }
            continue;
        }
        let is_nexusmods = is_nexusmods_entry(entry);
        let requires_manual_exec =
            entry.requires_manual_exec || is_nexusmods || !is_zip_asset_type(&entry.asset_type);
        let can_auto_download = is_entry_auto_downloadable(entry);
        steps.push(ModInstallStep {
            mod_id: entry.id.clone(),
            name: entry.name.clone(),
            version: entry.version.clone(),
            tier: entry.tier.clone(),
            asset_type: entry.asset_type.clone(),
            is_target,
            requires_manual_exec,
            is_nexusmods,
            can_auto_download,
            story_only: entry.story_only,
            page_url: resolve_mod_page_url(entry),
            requires: entry.requires.clone(),
            entry: entry.clone(),
        });
    }

    let has_manual_steps = steps
        .iter()
        .any(|s| s.requires_manual_exec || s.is_nexusmods);
    let can_auto_install_all = steps.iter().all(|s| s.can_auto_download);

    Ok(ModInstallPlan {
        target_mod_id: target_entry.id.clone(),
        steps,
        already_installed_deps,
        target_already_installed,
        has_manual_steps,
        can_auto_install_all,
        story_only,
    })
}

impl CatalogManager {
    /// Convenience method delegating to [`build_install_plan`].
    pub fn build_install_plan(
        &self,
        mod_id: &str,
        already_installed: &HashSet<String>,
    ) -> Result<ModInstallPlan, ModsError> {
        build_install_plan(self, mod_id, already_installed)
    }
}

fn resolve_step_game_id<'a>(caller_game_id: &'a str, entry: &'a ModCatalogEntry) -> &'a str {
    let trimmed = caller_game_id.trim();
    if !trimmed.is_empty() {
        return trimmed;
    }
    if entry.games.len() == 1 {
        return entry.games[0].trim();
    }
    ""
}

fn validate_plan_basics(plan: &ModInstallPlan) -> Result<(), ModsError> {
    if plan.steps.len() > MAX_BUNDLE_STEPS {
        return Err(ModsError::typed(
            ModOpErrorCode::BundleTooLarge,
            format!(
                "bundle plan has {} steps, exceeding hard cap {MAX_BUNDLE_STEPS}",
                plan.steps.len()
            ),
            true,
        ));
    }
    let mut seen = HashSet::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let clean = sanitize_mod_id(&step.mod_id)?;
        let entry_clean = sanitize_mod_id(&step.entry.id)?;
        if !clean.eq_ignore_ascii_case(&entry_clean) {
            return Err(ModsError::ModHub(format!(
                "bundle step mod_id '{clean}' mismatches catalog entry id '{entry_clean}'"
            )));
        }
        if !seen.insert(clean.to_ascii_lowercase()) {
            return Err(ModsError::ModHub(format!(
                "duplicate mod id '{clean}' in bundle install plan"
            )));
        }
    }
    Ok(())
}

fn lookup_zip_path_ci<'a>(
    zip_paths: &'a HashMap<String, PathBuf>,
    mod_id: &str,
) -> Option<&'a Path> {
    if let Some(p) = zip_paths.get(mod_id) {
        return Some(p.as_path());
    }
    zip_paths
        .iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(mod_id))
        .map(|(_, v)| v.as_path())
}

impl ModInstaller {
    /// Return the set of currently installed mod IDs for passing to [`build_install_plan`].
    pub fn installed_mod_ids(&self) -> Result<HashSet<String>, ModsError> {
        let installed = self.list_installed()?;
        Ok(installed.into_iter().map(|(_, mf)| mf.mod_id).collect())
    }

    fn validate_bundle_game_dir(&self, game_dir: &Path) -> Result<PathBuf, ModsError> {
        let safe_game = self.validate_installer_game_dir(game_dir)?;
        if !fs::symlink_metadata(&safe_game).is_ok_and(|m| m.is_dir()) {
            return Err(ModsError::typed(
                ModOpErrorCode::GameNotFound,
                "target game_dir does not exist",
                true,
            ));
        }
        Ok(safe_game)
    }

    fn rollback_bundle_steps(
        &self,
        target_mod_id: &str,
        failed_mod_id: &str,
        step_index: usize,
        err: &ModsError,
        installed: &[BundleStepResult],
    ) -> BundleFailureReport {
        let mut rolled_back_mod_ids = Vec::with_capacity(installed.len());
        let mut rollback_errors = Vec::new();
        for done in installed.iter().rev() {
            match self.uninstall_tx(&done.tx_id) {
                Ok(()) => rolled_back_mod_ids.push(done.mod_id.clone()),
                Err(rb_err) => rollback_errors.push(format!(
                    "{}: {}",
                    sanitize_label(&done.mod_id),
                    scrub_pii(&rb_err.to_string())
                )),
            }
        }
        BundleFailureReport {
            target_mod_id: target_mod_id.to_string(),
            failed_mod_id: failed_mod_id.to_string(),
            step_index,
            cause_code: err.error_code(),
            cause: scrub_pii(&err.to_string()),
            rolled_back_mod_ids,
            rollback_complete: rollback_errors.is_empty(),
            rollback_errors,
        }
    }

    /// Execute a [`ModInstallPlan`] sequentially from pre-staged/local `.zip` archives.
    ///
    /// Refuses non-ZIP assets and non-NexusMods `requires_manual_exec` entries before touching
    /// `game_dir`. If any step `k` fails, automatically rolls back steps `k-1 ..= 0` in reverse
    /// order via [`Self::uninstall_tx`] so `game_dir` is never left half-modded.
    pub fn install_bundle_from_zips(
        &self,
        plan: &ModInstallPlan,
        game_id: &str,
        game_dir: &Path,
        zip_paths: &HashMap<String, PathBuf>,
    ) -> Result<BundleInstallReport, ModsError> {
        validate_plan_basics(plan)?;
        let safe_game = self.validate_bundle_game_dir(game_dir)?;

        // Pre-flight manual/non-ZIP safety: never auto-extract .exe/.rar/.uf2 or manual SDK ZIPs,
        // and refuse NexusMods steps unless the user explicitly supplied a local .zip archive.
        for (idx, step) in plan.steps.iter().enumerate() {
            let is_nexus = step.is_nexusmods || is_nexusmods_entry(&step.entry);
            let non_zip =
                !is_zip_asset_type(&step.asset_type) || !is_zip_asset_type(&step.entry.asset_type);
            let non_nexus_manual = !is_nexus && (step.requires_manual_exec || step.entry.requires_manual_exec);
            let nexus_missing_local_zip =
                is_nexus && lookup_zip_path_ci(zip_paths, &step.mod_id).is_none();

            if non_zip || non_nexus_manual || nexus_missing_local_zip {
                return Err(ModsError::BundleInstallFailed(Box::new(
                    BundleFailureReport {
                        target_mod_id: plan.target_mod_id.clone(),
                        failed_mod_id: step.mod_id.clone(),
                        step_index: idx,
                        cause_code: Some(ModOpErrorCode::ManualStepRequired),
                        cause: format!(
                            "step '{}' requires manual download or manual execution",
                            sanitize_label(&step.mod_id)
                        ),
                        rolled_back_mod_ids: Vec::new(),
                        rollback_complete: true,
                        rollback_errors: Vec::new(),
                    },
                )));
            }
        }

        let mut installed: Vec<BundleStepResult> = Vec::with_capacity(plan.steps.len());
        for (step_index, step) in plan.steps.iter().enumerate() {
            let step_res = (|| -> Result<BundleStepResult, ModsError> {
                let zip_path = lookup_zip_path_ci(zip_paths, &step.mod_id).ok_or_else(|| {
                    ModsError::typed(
                        ModOpErrorCode::ModNotStaged,
                        format!(
                            "missing local/staged .zip archive for mod '{}'",
                            sanitize_label(&step.mod_id)
                        ),
                        true,
                    )
                })?;
                let resolved_game_id = resolve_step_game_id(game_id, &step.entry);
                let version = if step.version.trim().is_empty() {
                    step.entry.version.as_str()
                } else {
                    step.version.as_str()
                };
                let (tx_id, manifest) = self.install_zip_atomic_for_game(
                    &step.mod_id,
                    resolved_game_id,
                    version,
                    zip_path,
                    &safe_game,
                )?;
                Ok(BundleStepResult {
                    mod_id: manifest.mod_id.clone(),
                    tx_id,
                    manifest,
                })
            })();

            match step_res {
                Ok(done) => installed.push(done),
                Err(err) => {
                    let report = self.rollback_bundle_steps(
                        &plan.target_mod_id,
                        &step.mod_id,
                        step_index,
                        &err,
                        &installed,
                    );
                    return Err(ModsError::BundleInstallFailed(Box::new(report)));
                }
            }
        }

        Ok(BundleInstallReport {
            target_mod_id: plan.target_mod_id.clone(),
            installed,
            skipped_already_installed: plan.already_installed_deps.clone(),
        })
    }

    /// Execute a [`ModInstallPlan`] sequentially by downloading & SHA-256-verifying each step via
    /// [`ModDownloader::download_and_stage`] and atomically installing via
    /// [`Self::install_zip_atomic_for_game`].
    ///
    /// Strictly refuses any step with `requires_manual_exec`, NexusMods tier/URL, or non-ZIP asset
    /// before any network I/O. If step `k` fails (download, SHA-256 verification, or install),
    /// automatically rolls back steps `k-1 ..= 0` in reverse order via [`Self::uninstall_tx`].
    pub fn install_bundle_with_fetcher(
        &self,
        plan: &ModInstallPlan,
        game_id: &str,
        game_dir: &Path,
        downloader: &ModDownloader,
        fetcher: &dyn HttpFetcher,
        max_bytes_per_mod: usize,
    ) -> Result<BundleInstallReport, ModsError> {
        validate_plan_basics(plan)?;
        if max_bytes_per_mod == 0 {
            return Err(ModsError::ModHub("max_bytes_per_mod must be > 0".into()));
        }

        // Fail closed BEFORE any network I/O if any step requires manual exec/download or NexusMods.
        for (idx, step) in plan.steps.iter().enumerate() {
            if step.requires_manual_exec
                || step.is_nexusmods
                || step.entry.requires_manual_exec
                || is_nexusmods_entry(&step.entry)
                || !is_zip_asset_type(&step.asset_type)
                || !is_zip_asset_type(&step.entry.asset_type)
            {
                return Err(ModsError::BundleInstallFailed(Box::new(
                    BundleFailureReport {
                        target_mod_id: plan.target_mod_id.clone(),
                        failed_mod_id: step.mod_id.clone(),
                        step_index: idx,
                        cause_code: Some(ModOpErrorCode::ManualStepRequired),
                        cause: format!(
                            "step '{}' requires manual browser download or manual execution",
                            sanitize_label(&step.mod_id)
                        ),
                        rolled_back_mod_ids: Vec::new(),
                        rollback_complete: true,
                        rollback_errors: Vec::new(),
                    },
                )));
            }
        }

        let safe_game = self.validate_bundle_game_dir(game_dir)?;

        let mut installed: Vec<BundleStepResult> = Vec::with_capacity(plan.steps.len());
        for (step_index, step) in plan.steps.iter().enumerate() {
            let step_res = (|| -> Result<BundleStepResult, ModsError> {
                let staged =
                    downloader.download_and_stage(fetcher, &step.entry, max_bytes_per_mod)?;
                let resolved_game_id = resolve_step_game_id(game_id, &step.entry);
                let version = if staged.version.trim().is_empty() {
                    step.version.as_str()
                } else {
                    staged.version.as_str()
                };
                let (tx_id, manifest) = self.install_zip_atomic_for_game(
                    &step.mod_id,
                    resolved_game_id,
                    version,
                    &staged.zip_path,
                    &safe_game,
                )?;
                Ok(BundleStepResult {
                    mod_id: manifest.mod_id.clone(),
                    tx_id,
                    manifest,
                })
            })();

            match step_res {
                Ok(done) => installed.push(done),
                Err(err) => {
                    let report = self.rollback_bundle_steps(
                        &plan.target_mod_id,
                        &step.mod_id,
                        step_index,
                        &err,
                        &installed,
                    );
                    return Err(ModsError::BundleInstallFailed(Box::new(report)));
                }
            }
        }

        Ok(BundleInstallReport {
            target_mod_id: plan.target_mod_id.clone(),
            installed,
            skipped_already_installed: plan.already_installed_deps.clone(),
        })
    }
}
