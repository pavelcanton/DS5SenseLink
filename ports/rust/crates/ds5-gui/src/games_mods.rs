//! Pro Tabs 5 & 6 — Games & Profiles and Mod Hub (`BUG-028`, `BUG-031`, `CONCURRENCY-006`,
//! `CONCURRENCY-012`, `SEC-011`, `TEST-013`, `QW-UI-02`, `QW-UI-03`, `QW-UI-05`, `QW-FEAT-01`):
//! - Tab 5 Arbitrary-EXE Per-Game Auto-Chains Studio Editor wired to `snap.auto_chains` &
//!   `EngineCommand::SaveAutoChains` with "Pick from running apps" dropdown (`QW-FEAT-01`, `BUG-031`)
//! - Slugifies local NexusMods ZIP `file_stem()` (spaces/dots/Cyrillic) into a valid ASCII `mod_id`
//!   and retains staged catalog `(mod_id, version, game_id)` into `Install ZIP` (`BUG-031`)
//! - Renders `Delete` ONLY for custom/overridden profiles (never on 11 untouched built-ins),
//!   protected by confirmation modal + 1-click Undo (`BUG-031`, `QW-UI-05`)
//! - Passes `snap.settings.custom_scan_dirs` to `scan_installed_games` (`BUG-031`)
//! - Surfaces full `ModHealthStatus` drift/overlap details, confirmed `Force Rollback`, and
//!   `Recover Pending TX` (`BUG-031`) using shared `Arc<ModInstaller>` (`CONCURRENCY-006`)
//! - Strict 64-hex `pinned_sha256` + non-floating `release_api_url` check before green `SHA-256 OK` (`BUG-031`)
//! - Unicode `.to_lowercase()` catalog search (`BUG-031`)
//! - Focus-trapped `egui::Modal` dialogs gating background mutations (`BUG-031`, `QW-UI-03`, `QW-UI-05`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ds5_core::automation::{GameCatalogEntry, PassthroughMode};
use ds5_core::profiles::builtin_profiles;
use ds5_core::{
    AutoChainRule, BackupImportDiff, BackupImportMode, EngineCommand, EngineHandle, EngineSnapshot,
    ProfileConfig, derive_unique_profile_slug,
};
use ds5_mods::{
    CatalogGame, CatalogManager, DEFAULT_MAX_DOWNLOAD_BYTES, DetectedGameInstall, HttpFetcher,
    InstalledModManifest, ModCatalogEntry, ModDownloader, ModHealthStatus, ModInstaller,
    SafeRustlsFetcher, is_floating_latest_release_url, resolve_repo_page_url, sanitize_mod_id,
    scan_installed_games, sync_catalogs_from_github, validate_allowlisted_https_url,
};
use ds5_safety::paths::{is_windows_reserved_filename, resolve_user_data_dir};
use ds5_safety::reparse::refuse_symlink_or_reparse;
use egui::{RichText, Ui};

use crate::human_error::{
    ManagedWorker, WorkerPoll, humanize_core_error, humanize_mods_error, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, show_full_width_card};

#[derive(Debug, Clone)]
struct InstalledModEntry {
    tx_id: String,
    manifest: InstalledModManifest,
    health: Option<ModHealthStatus>,
}

impl InstalledModEntry {
    fn backup_intact(&self) -> bool {
        self.health.as_ref().is_some_and(|h| h.backup_intact)
    }

    fn has_drift(&self) -> bool {
        self.health
            .as_ref()
            .is_some_and(|h| !h.drifted_installed_files.is_empty() || h.missing_installed_files > 0)
    }
}

#[derive(Debug, Clone)]
struct StagedZipMeta {
    mod_id: String,
    version: String,
    game_id: String,
}

#[derive(Debug, Clone)]
enum ConfirmDialog {
    DeleteProfile(Box<ProfileConfig>),
    ResetCatalogs,
    RollbackMod {
        tx_id: String,
        mod_id: String,
        force: bool,
    },
}

#[derive(Debug, Clone)]
enum UndoToken {
    RestoreProfile(Box<ProfileConfig>),
    RestoreCatalogs {
        games: Vec<CatalogGame>,
        mods: Vec<ModCatalogEntry>,
    },
}

enum ModJobOutcome {
    Scan(Vec<DetectedGameInstall>),
    InstalledRefreshed {
        mods: Vec<InstalledModEntry>,
        has_pending_tx: bool,
        message: Option<String>,
    },
    DownloadStaged {
        zip_path: PathBuf,
        meta: StagedZipMeta,
        message: String,
    },
    CatalogSynced {
        games: Vec<CatalogGame>,
        mods: Vec<ModCatalogEntry>,
        message: String,
    },
    BackupExported(Result<String, ds5_core::CoreError>),
    BackupPreviewed {
        raw_json: String,
        res: Result<BackupImportDiff, ds5_core::CoreError>,
    },
    BackupImported(Result<(), ds5_core::CoreError>),
    ProfileSaved {
        slug: String,
        res: Result<(), ds5_core::CoreError>,
    },
    ProfileDeleted {
        deleted: Box<ProfileConfig>,
        res: Result<(), ds5_core::CoreError>,
    },
    AutoChainsSaved(Result<(), ds5_core::CoreError>),
    Message(String),
}

pub(crate) struct GamesModsState {
    games_search: String,
    mods_search: String,
    new_profile_name: String,
    chain_exe_input: String,
    chain_profile_id: String,
    chain_haptics: bool,
    chain_dsu: bool,
    chain_dsx: bool,
    games: Vec<CatalogGame>,
    mods: Vec<ModCatalogEntry>,
    builtins_map: BTreeMap<String, ProfileConfig>,
    detected_installs: Vec<DetectedGameInstall>,
    installed_mods: Vec<InstalledModEntry>,
    has_pending_tx: bool,
    backup_json_buf: String,
    pending_backup_diff: Option<(BackupImportDiff, String)>,
    confirm_dialog: Option<ConfirmDialog>,
    last_undo: Option<UndoToken>,
    custom_mod_repo: String,
    selected_zip_path: Option<PathBuf>,
    staged_meta: Option<StagedZipMeta>,
    target_game_dir_buf: String,
    status_msg: String,
    worker: ManagedWorker<ModJobOutcome>,
    installed_loaded: bool,
    data_dir_override: Option<PathBuf>,
    fetcher_override: Option<Arc<dyn HttpFetcher>>,
    shared_installer: Option<Arc<ModInstaller>>,
}

impl Default for GamesModsState {
    fn default() -> Self {
        let data_dir = resolve_user_data_dir(false).ok();
        Self::new_with_env(data_dir, None)
    }
}

/// BUG-031: Strict 64-lowercase/uppercase ASCII hex SHA-256 pin + non-floating `release_api_url` check.
pub(crate) fn is_strictly_pinned_catalog_mod(m: &ModCatalogEntry) -> bool {
    if m.requires_manual_exec {
        return false;
    }
    let Some(ref sha) = m.pinned_sha256 else {
        return false;
    };
    let clean_sha = sha.trim();
    if clean_sha.len() != 64 || !clean_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    match m.release_api_url {
        Some(ref url) => validate_allowlisted_https_url(url.trim())
            .is_ok_and(|parsed| !is_floating_latest_release_url(&parsed)),
        None => false,
    }
}

/// BUG-031: Slugify arbitrary NexusMods / user ZIP filenames (spaces, dots, parens, Cyrillic)
/// into a valid `^[a-zA-Z0-9_-]{1,64}$` ASCII `mod_id` accepted by `sanitize_mod_id`.
pub(crate) fn derive_safe_mod_id_from_filename(stem: &str) -> String {
    let slug = derive_unique_profile_slug(stem, &[]);
    if let Ok(valid) = sanitize_mod_id(&slug) {
        return valid;
    }
    let ascii: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let trimmed = ascii.trim_matches(['_', '-']);
    if trimmed.is_empty() || is_windows_reserved_filename(trimmed) {
        "local_mod".to_string()
    } else {
        trimmed.to_string()
    }
}

fn load_installed_entries(
    installer: Option<&ModInstaller>,
    backups_dir: Option<&Path>,
) -> (Vec<InstalledModEntry>, bool) {
    let has_pending = backups_dir.is_some_and(|b| {
        let p = b.join("pending_install.json");
        refuse_symlink_or_reparse(&p).is_ok() && std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
    });
    let Some(inst) = installer else {
        return (Vec::new(), has_pending);
    };
    let Ok(list) = inst.list_installed() else {
        return (Vec::new(), has_pending);
    };
    let mut health_map: std::collections::HashMap<String, ModHealthStatus> = inst
        .inspect_health()
        .unwrap_or_default()
        .into_iter()
        .map(|h| (h.tx_id.clone(), h))
        .collect();
    let rows = list
        .into_iter()
        .map(|(tx_id, manifest)| {
            let health = health_map.remove(&tx_id);
            InstalledModEntry {
                tx_id,
                manifest,
                health,
            }
        })
        .collect();
    (rows, has_pending)
}

impl GamesModsState {
    pub(crate) fn new_with_env(
        data_dir_override: Option<PathBuf>,
        fetcher_override: Option<Arc<dyn HttpFetcher>>,
    ) -> Self {
        let catalogs_dir = data_dir_override.as_ref().map(|d| d.join("catalogs"));
        let (games, mods) = CatalogManager::load_bundled(catalogs_dir.as_deref())
            .map(|m| (m.games_snapshot(), m.mods_snapshot()))
            .unwrap_or_default();
        Self {
            games_search: String::new(),
            mods_search: String::new(),
            new_profile_name: String::new(),
            chain_exe_input: String::new(),
            chain_profile_id: "default".into(),
            chain_haptics: false,
            chain_dsu: false,
            chain_dsx: false,
            games,
            mods,
            builtins_map: builtin_profiles(),
            detected_installs: Vec::new(),
            installed_mods: Vec::new(),
            has_pending_tx: false,
            backup_json_buf: String::new(),
            pending_backup_diff: None,
            confirm_dialog: None,
            last_undo: None,
            custom_mod_repo: String::new(),
            selected_zip_path: None,
            staged_meta: None,
            target_game_dir_buf: String::new(),
            status_msg: String::new(),
            worker: ManagedWorker::default(),
            installed_loaded: false,
            data_dir_override,
            fetcher_override,
            shared_installer: None,
        }
    }

    fn resolve_data_dir(&self, create: bool) -> Result<PathBuf, String> {
        if let Some(ref dir) = self.data_dir_override {
            if create {
                std::fs::create_dir_all(dir).map_err(|e| sanitize_ui_message(&e.to_string()))?;
            }
            return Ok(dir.clone());
        }
        resolve_user_data_dir(create).map_err(|e| sanitize_ui_message(&e.to_string()))
    }

    /// CONCURRENCY-006: Share a single `Arc<ModInstaller>` instance scoped to `downloads/backups`
    /// instead of instantiating duplicate `ModInstaller` handles on every UI operation.
    fn get_or_init_installer(&mut self, create: bool) -> Result<(PathBuf, Option<Arc<ModInstaller>>), String> {
        let data_dir = self.resolve_data_dir(create)?;
        let backups_dir = data_dir.join("downloads").join("backups");
        refuse_symlink_or_reparse(&backups_dir).map_err(|e| sanitize_ui_message(&e.to_string()))?;
        if let Some(ref inst) = self.shared_installer {
            return Ok((backups_dir, Some(Arc::clone(inst))));
        }
        if !create && !std::fs::symlink_metadata(&backups_dir).is_ok_and(|m| m.is_dir()) {
            return Ok((backups_dir, None));
        }
        let inst = Arc::new(
            ModInstaller::new(&backups_dir).map_err(|e| sanitize_ui_message(&e.to_string()))?,
        );
        self.shared_installer = Some(Arc::clone(&inst));
        Ok((backups_dir, Some(inst)))
    }

    pub(crate) fn set_selected_zip(&mut self, path: PathBuf) {
        let leaf = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive.zip");
        self.status_msg = format!("ZIP: {}", sanitize_ui_message(leaf));
        self.selected_zip_path = Some(path);
        // Clear catalog metadata when the user manually picks an arbitrary local .zip file
        self.staged_meta = None;
    }

    /// BUG-031: True only when `prof` is a custom disk profile or a disk override differing from untouched built-ins.
    fn is_profile_deletable(&self, prof: &ProfileConfig) -> bool {
        if prof.id == "default" {
            return false;
        }
        match self.builtins_map.get(&prof.id) {
            None => true,
            Some(builtin) => prof != builtin,
        }
    }

    fn poll_async_job(&mut self, ui_ctx: &egui::Context, lang: Lang) {
        match self.worker.poll() {
            WorkerPoll::Ready(outcome) => match outcome {
                ModJobOutcome::Scan(found) => {
                    self.status_msg = match lang {
                        Lang::Ru => format!("Сканирование 9 лаунчеров нашло игр: {}", found.len()),
                        Lang::En => {
                            format!("9-Launcher RO scan found {} installed game(s)", found.len())
                        }
                    };
                    self.detected_installs = found;
                }
                ModJobOutcome::InstalledRefreshed {
                    mods,
                    has_pending_tx,
                    message,
                } => {
                    self.installed_mods = mods;
                    self.has_pending_tx = has_pending_tx;
                    if let Some(m) = message {
                        self.status_msg = sanitize_ui_message(&m);
                    }
                }
                ModJobOutcome::DownloadStaged {
                    zip_path,
                    meta,
                    message,
                } => {
                    self.selected_zip_path = Some(zip_path);
                    self.staged_meta = Some(meta);
                    self.status_msg = sanitize_ui_message(&message);
                }
                ModJobOutcome::CatalogSynced {
                    games,
                    mods,
                    message,
                } => {
                    self.games = games;
                    self.mods = mods;
                    self.status_msg = sanitize_ui_message(&message);
                }
                ModJobOutcome::BackupExported(Ok(json)) => {
                    self.backup_json_buf = json.clone();
                    ui_ctx.copy_text(json);
                    self.status_msg = match lang {
                        Lang::Ru => "Zero-PII резервная копия конфига скопирована в буфер обмена".into(),
                        Lang::En => "Zero-PII Config Backup exported to clipboard".into(),
                    };
                }
                ModJobOutcome::BackupExported(Err(e))
                | ModJobOutcome::BackupImported(Err(e))
                | ModJobOutcome::AutoChainsSaved(Err(e)) => {
                    self.status_msg = humanize_core_error(lang, &e);
                }
                ModJobOutcome::BackupPreviewed {
                    raw_json,
                    res: Ok(diff),
                } => {
                    self.pending_backup_diff = Some((diff, raw_json));
                }
                ModJobOutcome::BackupPreviewed { res: Err(e), .. } => {
                    self.status_msg = humanize_core_error(lang, &e);
                }
                ModJobOutcome::BackupImported(Ok(())) => {
                    self.status_msg = match lang {
                        Lang::Ru => "Резервная копия конфига успешно применена".into(),
                        Lang::En => "Config backup applied cleanly with journal safety".into(),
                    };
                }
                ModJobOutcome::ProfileSaved { slug, res: Ok(()) } => {
                    self.new_profile_name.clear();
                    self.status_msg = match lang {
                        Lang::Ru => format!("Профиль «{slug}» сохранён"),
                        Lang::En => format!("Saved profile '{slug}'"),
                    };
                }
                ModJobOutcome::ProfileSaved { res: Err(e), .. } => {
                    self.status_msg = humanize_core_error(lang, &e);
                }
                ModJobOutcome::ProfileDeleted { deleted, res: Ok(()) } => {
                    self.last_undo = Some(UndoToken::RestoreProfile(deleted));
                    self.status_msg = match lang {
                        Lang::Ru => "Профиль удалён (доступна кнопка отмены)".into(),
                        Lang::En => "Profile deleted (Undo available)".into(),
                    };
                }
                ModJobOutcome::ProfileDeleted { res: Err(e), .. } => {
                    self.status_msg = humanize_core_error(lang, &e);
                }
                ModJobOutcome::AutoChainsSaved(Ok(())) => {
                    self.chain_exe_input.clear();
                    self.status_msg = match lang {
                        Lang::Ru => "Правила авто-цепочек (.exe) сохранены".into(),
                        Lang::En => "Per-game Auto-Chain rules saved".into(),
                    };
                }
                ModJobOutcome::Message(msg) => {
                    self.status_msg = sanitize_ui_message(&msg);
                }
            },
            WorkerPoll::Failed(err) => {
                self.status_msg = sanitize_ui_message(&err);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }
    }

    pub(crate) fn draw_games_and_profiles(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        self.poll_async_job(ui.ctx(), lang);
        let modal_open = self.pending_backup_diff.is_some() || self.confirm_dialog.is_some();
        let busy = self.worker.is_busy() || modal_open;

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Top Scanner & Catalog Sync Card
            show_full_width_card(ui, palette, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(Tr::ScanLaunchers.get(lang))
                            .size(14.5)
                            .strong(),
                    );
                    if self.worker.is_busy() {
                        ui.spinner();
                    }
                    let scan_btn = egui::Button::new(
                        RichText::new(Tr::ScanLaunchers.get(lang))
                            .color(palette.text_on_accent)
                            .strong(),
                    )
                    .fill(palette.accent_blue);
                    if ui.add_enabled(!busy, scan_btn).clicked() {
                        let games_clone = self.games.clone();
                        // BUG-031: wire `snap.settings.custom_scan_dirs` into `scan_installed_games`!
                        let custom_dirs: Vec<PathBuf> = snap
                            .settings
                            .custom_scan_dirs
                            .iter()
                            .map(PathBuf::from)
                            .collect();
                        self.status_msg = match lang {
                            Lang::Ru => "Чтение папок 9 лаунчеров (только чтение)...".into(),
                            Lang::En => "Scanning 9 game launchers (read-only)...".into(),
                        };
                        let _ = self
                            .worker
                            .spawn(ui.ctx(), "ds5-launcher-scan", move |_| {
                                ModJobOutcome::Scan(scan_installed_games(&games_clone, &custom_dirs))
                            });
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new(Tr::SyncCatalogsBtn.get(lang)))
                        .clicked()
                    {
                        let eng = engine.clone();
                        let data_dir_res = self.resolve_data_dir(true);
                        let fetcher_ov = self.fetcher_override.clone();
                        self.status_msg = match lang {
                            Lang::Ru => "Синхронизация каталогов по HTTPS...".into(),
                            Lang::En => "Syncing Games & Mods catalogs via HTTPS...".into(),
                        };
                        let _ = self
                            .worker
                            .spawn(ui.ctx(), "ds5-catalog-sync", move |_| {
                                match data_dir_res.and_then(|dir| {
                                    let cat_dir = dir.join("catalogs");
                                    let rep = if let Some(ref f) = fetcher_ov {
                                        sync_catalogs_from_github(f.as_ref(), &cat_dir)
                                            .map_err(|e| humanize_mods_error(lang, &e))?
                                    } else {
                                        let fetcher = SafeRustlsFetcher::new()
                                            .map_err(|e| humanize_mods_error(lang, &e))?;
                                        sync_catalogs_from_github(&fetcher, &cat_dir)
                                            .map_err(|e| humanize_mods_error(lang, &e))?
                                    };
                                    let mgr = CatalogManager::load_bundled(Some(&cat_dir))
                                        .map_err(|e| humanize_mods_error(lang, &e))?;
                                    let games = mgr.games_snapshot();
                                    let mods = mgr.mods_snapshot();
                                    let engine_entries: Vec<GameCatalogEntry> =
                                        games.iter().cloned().map(catalog_game_to_engine).collect();
                                    let _ = eng.send(EngineCommand::ReloadGameCatalog {
                                        entries: engine_entries,
                                    });
                                    Ok((games, mods, rep))
                                }) {
                                    Ok((games, mods, rep)) => ModJobOutcome::CatalogSynced {
                                        games,
                                        mods,
                                        message: match lang {
                                            Lang::Ru => format!(
                                                "Обновлено: {} игр и {} модов",
                                                rep.games_count, rep.mods_count
                                            ),
                                            Lang::En => format!(
                                                "Synced {} games & {} mods",
                                                rep.games_count, rep.mods_count
                                            ),
                                        },
                                    },
                                    Err(e) => ModJobOutcome::Message(e),
                                }
                            });
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new(Tr::ResetBundledBtn.get(lang)))
                        .clicked()
                    {
                        self.confirm_dialog = Some(ConfirmDialog::ResetCatalogs);
                    }
                    if self.last_undo.is_some()
                        && ui
                            .add_enabled(!busy, egui::Button::new(Tr::UndoAction.get(lang)).small())
                            .clicked()
                    {
                        self.execute_undo(ui.ctx(), lang, engine);
                    }
                });
                if !self.status_msg.is_empty() {
                    ui.colored_label(palette.accent_cyan, &self.status_msg);
                }
                if !self.detected_installs.is_empty() {
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("detected_installs_scroll")
                        .max_height(110.0)
                        .show(ui, |ui| {
                            for inst in &self.detected_installs {
                                let leaf = inst
                                    .install_dir
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("game_dir");
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(sanitize_ui_message(&inst.title));
                                    pill_badge(
                                        ui,
                                        palette.bg_elevated,
                                        palette.accent_cyan,
                                        &sanitize_ui_message(&inst.launcher),
                                    );
                                    ui.label(
                                        RichText::new(sanitize_ui_message(leaf))
                                            .color(palette.text_muted)
                                            .size(10.5),
                                    );
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);
            // QW-FEAT-01 / BUG-031: Per-Game Arbitrary-EXE Auto-Chains Studio Editor!
            self.draw_auto_chains_card(ui, palette, lang, snap, engine, busy);

            ui.add_space(8.0);
            if ui.available_width() >= 900.0 {
                ui.columns(2, |cols| {
                    self.draw_profiles_card(&mut cols[0], palette, lang, snap, engine, busy);
                    self.draw_games_catalog_card(&mut cols[1], palette, lang);
                });
            } else {
                self.draw_profiles_card(ui, palette, lang, snap, engine, busy);
                ui.add_space(8.0);
                self.draw_games_catalog_card(ui, palette, lang);
            }
        });

        self.draw_backup_confirm_modal(ui, palette, lang, engine);
        self.draw_action_confirm_modal(ui, palette, lang, Some(engine));
    }

    fn draw_auto_chains_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        busy: bool,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        Tr::AutoChainsTitle.get(lang),
                        snap.auto_chains.len()
                    ))
                    .size(14.0)
                    .strong(),
                );
                pill_badge(
                    ui,
                    palette.accent_blue.gamma_multiply(0.16),
                    palette.accent_cyan,
                    "0 OpenProcess · Toolhelp32 RO",
                );
            });
            ui.add_space(4.0);

            if !snap.profile_ids.iter().any(|p| p == &self.chain_profile_id)
                && let Some(first) = snap.profile_ids.first()
            {
                self.chain_profile_id = first.clone();
            }

            ui.horizontal_wrapped(|ui| {
                let exe_lbl = ui.label(".exe:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.chain_exe_input)
                        .desired_width(145.0)
                        .char_limit(120)
                        .hint_text("MyGame-Win64.exe"),
                )
                .labelled_by(exe_lbl.id);

                let pick_w = 155.0_f32.min((ui.available_width() - 40.0).max(100.0));
                egui::ComboBox::from_id_salt("auto_chain_pick_running_exe")
                    .width(pick_w)
                    .selected_text(Tr::PickRunningAppLabel.get(lang))
                    .show_ui(ui, |ui| {
                        let mut seen = std::collections::HashSet::new();
                        for (pid, exe) in snap.running_exes.iter() {
                            if *pid <= 4 || !exe.to_ascii_lowercase().ends_with(".exe") {
                                continue;
                            }
                            let low = exe.to_ascii_lowercase();
                            if matches!(
                                low.as_str(),
                                "svchost.exe"
                                    | "csrss.exe"
                                    | "smss.exe"
                                    | "lsass.exe"
                                    | "services.exe"
                                    | "wininit.exe"
                                    | "winlogon.exe"
                                    | "dwm.exe"
                                    | "conhost.exe"
                                    | "runtimebroker.exe"
                            ) || !seen.insert(low)
                            {
                                continue;
                            }
                            let clean = sanitize_ui_message(exe);
                            if ui.selectable_label(self.chain_exe_input == clean, &clean).clicked()
                            {
                                self.chain_exe_input = clean;
                            }
                        }
                    });

                let prof_lbl = ui.label(match lang {
                    Lang::Ru => "Профиль:",
                    Lang::En => "Profile:",
                });
                egui::ComboBox::from_id_salt("auto_chain_profile_select")
                    .width(135.0)
                    .selected_text(&self.chain_profile_id)
                    .show_ui(ui, |ui| {
                        for pid in snap.profile_ids.iter() {
                            ui.selectable_value(
                                &mut self.chain_profile_id,
                                pid.clone(),
                                pid.as_str(),
                            );
                        }
                    })
                    .response
                    .labelled_by(prof_lbl.id);

                ui.checkbox(&mut self.chain_haptics, "Haptics");
                ui.checkbox(&mut self.chain_dsu, "DSU");
                ui.checkbox(&mut self.chain_dsx, "DSX");

                let can_add = !busy && !self.chain_exe_input.trim().is_empty();
                if ui
                    .add_enabled(can_add, egui::Button::new(Tr::AddAutoChainBtn.get(lang)).small())
                    .clicked()
                {
                    let raw_exe = self.chain_exe_input.trim().to_string();
                    let existing_ids: Vec<String> =
                        snap.auto_chains.iter().map(|r| r.id.clone()).collect();
                    let rule_id = derive_unique_profile_slug(&raw_exe, &existing_ids);
                    let new_rule = AutoChainRule {
                        id: rule_id,
                        enabled: true,
                        match_exe: raw_exe,
                        profile_id: self.chain_profile_id.clone(),
                        start_haptics: self.chain_haptics.then_some(true),
                        start_dsu: self.chain_dsu.then_some(true),
                        start_dsx: self.chain_dsx.then_some(true),
                        extra: BTreeMap::new(),
                    };
                    let mut next_rules: Vec<AutoChainRule> = snap.auto_chains.to_vec();
                    if let Some(slot) = next_rules.iter_mut().find(|r| {
                        r.match_exe
                            .trim()
                            .eq_ignore_ascii_case(new_rule.match_exe.trim())
                    }) {
                        *slot = new_rule;
                    } else {
                        next_rules.push(new_rule);
                    }
                    self.dispatch_save_auto_chains(ui.ctx(), engine, next_rules);
                }
            });

            if !snap.auto_chains.is_empty() {
                ui.add_space(4.0);
                let mut mutated_rules: Option<Vec<AutoChainRule>> = None;
                for (idx, rule) in snap.auto_chains.iter().enumerate() {
                    inner_frame(palette).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            let mut enabled = rule.enabled;
                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Checkbox::new(
                                        &mut enabled,
                                        RichText::new(sanitize_ui_message(&rule.match_exe))
                                            .strong(),
                                    ),
                                )
                                .changed()
                            {
                                let mut list = snap.auto_chains.to_vec();
                                if let Some(r) = list.get_mut(idx) {
                                    r.enabled = enabled;
                                }
                                mutated_rules = Some(list);
                            }
                            pill_badge(
                                ui,
                                palette.bg_card,
                                palette.accent_cyan,
                                &rule.profile_id,
                            );
                            let mut h = rule.start_haptics.unwrap_or(false);
                            let mut dsu = rule.start_dsu.unwrap_or(false);
                            let mut dsx = rule.start_dsx.unwrap_or(false);
                            let mut flags_changed = false;
                            flags_changed |=
                                ui.add_enabled(!busy, egui::Checkbox::new(&mut h, "Haptics")).changed();
                            flags_changed |=
                                ui.add_enabled(!busy, egui::Checkbox::new(&mut dsu, "DSU")).changed();
                            flags_changed |=
                                ui.add_enabled(!busy, egui::Checkbox::new(&mut dsx, "DSX")).changed();
                            if flags_changed {
                                let mut list = snap.auto_chains.to_vec();
                                if let Some(r) = list.get_mut(idx) {
                                    r.start_haptics = h.then_some(true);
                                    r.start_dsu = dsu.then_some(true);
                                    r.start_dsx = dsx.then_some(true);
                                }
                                mutated_rules = Some(list);
                            }
                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(Tr::DeleteBtn.get(lang)).small(),
                                )
                                .clicked()
                            {
                                let mut list = snap.auto_chains.to_vec();
                                if idx < list.len() {
                                    list.remove(idx);
                                }
                                mutated_rules = Some(list);
                            }
                        });
                    });
                    ui.add_space(3.0);
                }
                if let Some(rules) = mutated_rules {
                    self.dispatch_save_auto_chains(ui.ctx(), engine, rules);
                }
            }
        });
    }

    fn dispatch_save_auto_chains(
        &mut self,
        ctx: &egui::Context,
        engine: &EngineHandle,
        rules: Vec<AutoChainRule>,
    ) {
        let eng = engine.clone();
        let _ = self
            .worker
            .spawn(ctx, "ds5-save-auto-chains", move |_| {
                ModJobOutcome::AutoChainsSaved(eng.request(|reply| {
                    EngineCommand::SaveAutoChains {
                        rules,
                        reply: Some(reply),
                    }
                }))
            });
    }

    fn draw_profiles_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        busy: bool,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::ProfilesTitle.get(lang))
                        .size(14.0)
                        .strong(),
                );
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(Tr::ExportBackup.get(lang)).small(),
                    )
                    .clicked()
                {
                    let eng = engine.clone();
                    let _ = self
                        .worker
                        .spawn(ui.ctx(), "ds5-export-backup", move |_| {
                            ModJobOutcome::BackupExported(
                                eng.request(|reply| EngineCommand::ExportConfigBackup { reply }),
                            )
                        });
                }
            });
            ui.add_space(4.0);
            let mut ordered_profiles: Vec<&ProfileConfig> = snap.profiles.iter().collect();
            ordered_profiles.sort_by_key(|prof| {
                let active = snap.selected_profile_id == prof.id;
                let deletable = self.is_profile_deletable(prof);
                (!active, !deletable)
            });
            egui::ScrollArea::vertical()
                .id_salt("profiles_scroll")
                .max_height(240.0)
                .show(ui, |ui| {
                    for prof in ordered_profiles {
                        let active = snap.selected_profile_id == prof.id;
                        let deletable = self.is_profile_deletable(prof);
                        inner_frame(palette).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(sanitize_ui_message(&prof.name)).strong(),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    if active {
                                        pill_badge(
                                            ui,
                                            palette.ok.gamma_multiply(0.18),
                                            palette.ok,
                                            match lang {
                                                Lang::Ru => "АКТИВЕН",
                                                Lang::En => "ACTIVE",
                                            },
                                        );
                                    } else if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new(Tr::ActivateProfileBtn.get(lang))
                                                .small(),
                                        )
                                        .clicked()
                                    {
                                        let _ = engine.send(EngineCommand::SelectProfile {
                                            profile_id: prof.id.clone(),
                                            reply: None,
                                        });
                                    }
                                    // BUG-031 + QW-UI-05: Render Delete ONLY for custom/overridden profiles, with confirmation!
                                    if deletable
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(Tr::DeleteBtn.get(lang)).small(),
                                            )
                                            .clicked()
                                    {
                                        self.confirm_dialog = Some(ConfirmDialog::DeleteProfile(
                                            Box::new(prof.clone()),
                                        ));
                                    }
                                });
                                if !prof.description.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(sanitize_ui_message(&prof.description))
                                                .color(palette.text_muted)
                                                .size(11.0),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                });

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                let np_lbl = ui.label(Tr::NewCloneProfileLabel.get(lang));
                let max_w = (ui.available_width() - 150.0).clamp(110.0, 220.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_profile_name)
                        .desired_width(max_w)
                        .char_limit(80)
                        .hint_text("custom_profile"),
                )
                .labelled_by(np_lbl.id);
                if ui
                    .add_enabled(
                        !busy && !self.new_profile_name.trim().is_empty(),
                        egui::Button::new(Tr::CloneActiveBtn.get(lang)).small(),
                    )
                    .clicked()
                {
                    let raw = self.new_profile_name.trim().to_string();
                    if let Some(mut base) = snap
                        .profiles
                        .iter()
                        .find(|p| p.id == snap.selected_profile_id)
                        .cloned()
                    {
                        let existing_ids: Vec<String> =
                            snap.profiles.iter().map(|p| p.id.clone()).collect();
                        let slug = derive_unique_profile_slug(&raw, &existing_ids);
                        base.id = slug.clone();
                        base.name = raw;
                        let eng = engine.clone();
                        let _ =
                            self.worker
                                .spawn(ui.ctx(), "ds5-clone-profile", move |_| {
                                    ModJobOutcome::ProfileSaved {
                                        slug,
                                        res: eng.request(|reply| EngineCommand::SaveProfile {
                                            profile: Box::new(base),
                                            reply: Some(reply),
                                        }),
                                    }
                                });
                    }
                }
            });

            ui.separator();
            let bak_lbl = ui.label(RichText::new(Tr::ConfigBackupTitle.get(lang)).strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.backup_json_buf)
                    .desired_width(ui.available_width())
                    .hint_text("Config Backup JSON"),
            )
            .labelled_by(bak_lbl.id);
            ui.horizontal_wrapped(|ui| {
                let has_json = !self.backup_json_buf.trim().is_empty();
                if ui
                    .add_enabled(
                        !busy && has_json,
                        egui::Button::new(Tr::PreviewBackup.get(lang)).small(),
                    )
                    .clicked()
                {
                    self.request_backup_preview(ui.ctx(), engine, BackupImportMode::Merge);
                }
                if ui
                    .add_enabled(
                        !busy && has_json,
                        egui::Button::new(Tr::ImportMerge.get(lang)).small(),
                    )
                    .clicked()
                {
                    self.request_backup_preview(ui.ctx(), engine, BackupImportMode::Merge);
                }
                if ui
                    .add_enabled(
                        !busy && has_json,
                        egui::Button::new(Tr::ImportReplace.get(lang)).small(),
                    )
                    .clicked()
                {
                    self.request_backup_preview(ui.ctx(), engine, BackupImportMode::Replace);
                }
            });
        });
    }

    fn draw_games_catalog_card(&mut self, ui: &mut Ui, palette: &Palette, lang: Lang) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                let g_lbl = ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        Tr::GamesLibraryTitle.get(lang),
                        self.games.len()
                    ))
                    .size(14.0)
                    .strong(),
                );
                let max_w = (ui.available_width() - 56.0).clamp(120.0, 240.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.games_search)
                        .desired_width(max_w)
                        .hint_text(Tr::FilterGamesHint.get(lang)),
                )
                .labelled_by(g_lbl.id);
                if !self.games_search.is_empty()
                    && ui.small_button(Tr::ClearBtn.get(lang)).clicked()
                {
                    self.games_search.clear();
                }
            });
            ui.add_space(4.0);
            // BUG-031: Unicode `.to_lowercase()` so Cyrillic & international game searches match!
            let q = self.games_search.trim().to_lowercase();
            egui::ScrollArea::vertical()
                .id_salt("games_catalog_scroll")
                .max_height(330.0)
                .show(ui, |ui| {
                    for g in self.games.iter().filter(|g| {
                        q.is_empty()
                            || g.title.to_lowercase().contains(&q)
                            || g.category.to_lowercase().contains(&q)
                            || g.id.to_lowercase().contains(&q)
                            || g.exe_names.iter().any(|e| e.to_lowercase().contains(&q))
                    }) {
                        inner_frame(palette).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(sanitize_ui_message(&g.title)).strong(),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    pill_badge(
                                        ui,
                                        palette.accent_blue.gamma_multiply(0.16),
                                        palette.accent_cyan,
                                        &g.passthrough_mode,
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{} · profile: {}",
                                                g.exe_names.join(", "),
                                                g.profile_id
                                            ))
                                            .color(palette.text_muted)
                                            .size(10.5),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
        });
    }

    pub(crate) fn draw_mod_hub(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        pick_zip_requested: &mut bool,
    ) {
        self.poll_async_job(ui.ctx(), lang);
        if !self.installed_loaded && !self.worker.is_busy() {
            self.installed_loaded = true;
            if let Ok((backups_dir, inst_opt)) = self.get_or_init_installer(false) {
                let _ = self.worker.spawn(ui.ctx(), "ds5-mods-health", move |_| {
                    let (mods, has_pending_tx) =
                        load_installed_entries(inst_opt.as_deref(), Some(&backups_dir));
                    ModJobOutcome::InstalledRefreshed {
                        mods,
                        has_pending_tx,
                        message: None,
                    }
                });
            }
        }
        let modal_open = self.confirm_dialog.is_some() || self.pending_backup_diff.is_some();
        let busy = self.worker.is_busy() || modal_open;

        egui::ScrollArea::vertical().show(ui, |ui| {
            if ui.available_width() >= 900.0 {
                ui.columns(2, |cols| {
                    self.draw_mod_catalog_card(&mut cols[0], palette, lang, busy);
                    self.draw_mod_staging_card(
                        &mut cols[1],
                        palette,
                        lang,
                        pick_zip_requested,
                        busy,
                    );
                });
            } else {
                self.draw_mod_catalog_card(ui, palette, lang, busy);
                ui.add_space(8.0);
                self.draw_mod_staging_card(ui, palette, lang, pick_zip_requested, busy);
            }
        });

        self.draw_action_confirm_modal(ui, palette, lang, None);
    }

    fn draw_mod_catalog_card(&mut self, ui: &mut Ui, palette: &Palette, lang: Lang, busy: bool) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                let m_lbl =
                    ui.label(RichText::new(Tr::ModHubTitle.get(lang)).size(14.5).strong());
                let max_w = (ui.available_width() - 56.0).clamp(120.0, 240.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.mods_search)
                        .desired_width(max_w)
                        .hint_text(Tr::FilterModsHint.get(lang)),
                )
                .labelled_by(m_lbl.id);
                if !self.mods_search.is_empty()
                    && ui.small_button(Tr::ClearBtn.get(lang)).clicked()
                {
                    self.mods_search.clear();
                }
                if self.worker.is_busy() {
                    ui.spinner();
                }
            });
            // BUG-031: Unicode `.to_lowercase()` search across name, id, summary_ru, and games!
            let q = self.mods_search.trim().to_lowercase();
            let mut download_entry: Option<ModCatalogEntry> = None;
            egui::ScrollArea::vertical()
                .id_salt("mod_hub_scroll")
                .max_height(360.0)
                .show(ui, |ui| {
                    for m in self.mods.iter().filter(|m| {
                        q.is_empty()
                            || m.name.to_lowercase().contains(&q)
                            || m.id.to_lowercase().contains(&q)
                            || m.summary_ru.to_lowercase().contains(&q)
                            || m.games.iter().any(|g| g.to_lowercase().contains(&q))
                    }) {
                        let verified_pin = is_strictly_pinned_catalog_mod(m);
                        inner_frame(palette).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(sanitize_ui_message(&m.name)).strong(),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    // BUG-031: render green 'SHA-256 OK' ONLY for valid 64-hex pins with non-floating URL!
                                    if verified_pin {
                                        pill_badge(
                                            ui,
                                            palette.ok.gamma_multiply(0.18),
                                            palette.ok,
                                            "SHA-256 OK",
                                        );
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(Tr::DownloadModBtn.get(lang))
                                                    .small(),
                                            )
                                            .clicked()
                                        {
                                            download_entry = Some(m.clone());
                                        }
                                    } else {
                                        pill_badge(
                                            ui,
                                            palette.warn.gamma_multiply(0.18),
                                            palette.warn,
                                            Tr::ManualModBadge.get(lang),
                                        );
                                    }
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} · {} · games: {}",
                                            sanitize_ui_message(&m.version),
                                            sanitize_ui_message(&m.bridge_mode),
                                            m.games.join(", ")
                                        ))
                                        .color(palette.text_muted)
                                        .size(10.5),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
            if let Some(entry) = download_entry {
                let data_dir_res = self.resolve_data_dir(true);
                let fetcher_ov = self.fetcher_override.clone();
                let meta = StagedZipMeta {
                    mod_id: entry.id.clone(),
                    version: if entry.version.trim().is_empty() {
                        "1.0.0".to_string()
                    } else {
                        entry.version.clone()
                    },
                    game_id: entry.games.first().cloned().unwrap_or_default(),
                };
                self.status_msg = match lang {
                    Lang::Ru => format!("Загрузка проверенного мода «{}»...", entry.id),
                    Lang::En => format!("Downloading verified mod '{}'...", entry.id),
                };
                let _ = self.worker.spawn(ui.ctx(), "ds5-mod-download", move |_| {
                    match data_dir_res.and_then(|dir| {
                        let dl = ModDownloader::new(dir.join("downloads").join("staged"))
                            .map_err(|e| humanize_mods_error(lang, &e))?;
                        if let Some(ref f) = fetcher_ov {
                            dl.download_and_stage(f.as_ref(), &entry, DEFAULT_MAX_DOWNLOAD_BYTES)
                                .map_err(|e| humanize_mods_error(lang, &e))
                        } else {
                            let fetcher = SafeRustlsFetcher::new()
                                .map_err(|e| humanize_mods_error(lang, &e))?;
                            dl.download_and_stage(&fetcher, &entry, DEFAULT_MAX_DOWNLOAD_BYTES)
                                .map_err(|e| humanize_mods_error(lang, &e))
                        }
                    }) {
                        Ok(rec) => ModJobOutcome::DownloadStaged {
                            zip_path: rec.zip_path,
                            meta,
                            message: match lang {
                                Lang::Ru => format!(
                                    "Проверен SHA-256 и подготовлен «{}» ({} Б)",
                                    rec.mod_id, rec.size_bytes
                                ),
                                Lang::En => format!(
                                    "Verified & staged '{}' ({} bytes)",
                                    rec.mod_id, rec.size_bytes
                                ),
                            },
                        },
                        Err(e) => ModJobOutcome::Message(e),
                    }
                });
            }
        });
    }

    fn draw_mod_staging_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        pick_zip_requested: &mut bool,
        busy: bool,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.label(
                RichText::new(Tr::InstallLocalZipTitle.get(lang))
                    .size(14.0)
                    .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new(Tr::ChooseZipFile.get(lang)))
                    .clicked()
                {
                    *pick_zip_requested = true;
                }
                if let Some(ref zp) = self.selected_zip_path {
                    let leaf = zp
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("archive.zip");
                    ui.label(sanitize_ui_message(leaf));
                }
            });
            let dir_lbl = ui.label(match lang {
                Lang::Ru => "Папка игры для установки .zip:",
                Lang::En => "Target game folder for .zip install:",
            });
            ui.horizontal_wrapped(|ui| {
                let max_w = (ui.available_width() - 150.0).clamp(130.0, 320.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.target_game_dir_buf)
                        .desired_width(max_w)
                        .hint_text(r"D:\Games\Cyberpunk 2077"),
                )
                .labelled_by(dir_lbl.id);
                let can_install = !busy
                    && self.selected_zip_path.is_some()
                    && !self.target_game_dir_buf.trim().is_empty();
                if ui
                    .add_enabled(can_install, egui::Button::new(Tr::InstallZipBtn.get(lang)))
                    .clicked()
                    && let Some(zp) = self.selected_zip_path.clone()
                {
                    let game_dir = PathBuf::from(self.target_game_dir_buf.trim());
                    // BUG-031: retain staged catalog `(mod_id, version, game_id)` when present,
                    // otherwise slugify arbitrary NexusMods ZIP `file_stem()` cleanly!
                    let (mod_id, version, game_id) = match self.staged_meta.clone() {
                        Some(m) => (m.mod_id, m.version, m.game_id),
                        None => {
                            let raw_stem = zp
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("local_mod");
                            (
                                derive_safe_mod_id_from_filename(raw_stem),
                                "local".to_string(),
                                String::new(),
                            )
                        }
                    };
                    match self.get_or_init_installer(true) {
                        Ok((backups_dir, Some(inst))) => {
                            self.status_msg = match lang {
                                Lang::Ru => "Атомарная установка ZIP с созданием бэкапа...".into(),
                                Lang::En => "Installing mod ZIP atomically with backup...".into(),
                            };
                            let _ = self.worker.spawn(ui.ctx(), "ds5-zip-install", move |_| {
                                match inst.install_zip_atomic_for_game(
                                    &mod_id, &game_id, &version, &zp, &game_dir,
                                ) {
                                    Ok((tx_id, _)) => {
                                        let (mods, has_pending_tx) = load_installed_entries(
                                            Some(&inst),
                                            Some(&backups_dir),
                                        );
                                        ModJobOutcome::InstalledRefreshed {
                                            mods,
                                            has_pending_tx,
                                            message: Some(match lang {
                                                Lang::Ru => {
                                                    format!("ZIP успешно установлен (TX {tx_id})")
                                                }
                                                Lang::En => {
                                                    format!("Installed ZIP cleanly (TX {tx_id})")
                                                }
                                            }),
                                        }
                                    }
                                    Err(e) => ModJobOutcome::Message(humanize_mods_error(lang, &e)),
                                }
                            });
                        }
                        Ok((_, None)) => {}
                        Err(e) => self.status_msg = e,
                    }
                }
            });

            ui.separator();
            let repo_lbl = ui.label(match lang {
                Lang::Ru => "Проверка URL GitHub / NexusMods (owner/repo или nexus:game/id):",
                Lang::En => "GitHub / NexusMods URL check (owner/repo or nexus:game/id):",
            });
            ui.horizontal_wrapped(|ui| {
                let max_w = (ui.available_width() - 120.0).clamp(130.0, 320.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_mod_repo)
                        .desired_width(max_w)
                        .char_limit(160)
                        .hint_text("owner/repo or nexus:game/id"),
                )
                .labelled_by(repo_lbl.id);
                if ui.small_button(Tr::ValidateUrlBtn.get(lang)).clicked() {
                    match resolve_repo_page_url(&self.custom_mod_repo) {
                        Some(url) => {
                            self.status_msg = format!("OK: {}", sanitize_ui_message(&url));
                        }
                        None => {
                            self.status_msg = match lang {
                                Lang::Ru => "Неверный формат (используйте owner/repo или nexus:game/id)".into(),
                                Lang::En => "Invalid repo (use owner/repo or nexus:game/id)".into(),
                            };
                        }
                    }
                }
            });

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::InstalledModsTitle.get(lang))
                        .size(13.5)
                        .strong(),
                );
                // BUG-031: Explicit crash-recovery button when `pending_install.json` exists!
                if self.has_pending_tx
                    && ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(Tr::RecoverPendingTxBtn.get(lang)).small(),
                        )
                        .clicked()
                    && let Ok((backups_dir, Some(inst))) = self.get_or_init_installer(true)
                {
                    let _ = self.worker.spawn(ui.ctx(), "ds5-recover-tx", move |_| {
                        match inst.recover_pending_transactions() {
                            Ok(n) => {
                                let (mods, has_pending_tx) =
                                    load_installed_entries(Some(&inst), Some(&backups_dir));
                                ModJobOutcome::InstalledRefreshed {
                                    mods,
                                    has_pending_tx,
                                    message: Some(match lang {
                                        Lang::Ru => format!("Восстановлено незавершённых транзакций: {n}"),
                                        Lang::En => format!("Recovered {n} pending transaction(s)"),
                                    }),
                                }
                            }
                            Err(e) => ModJobOutcome::Message(humanize_mods_error(lang, &e)),
                        }
                    });
                }
            });

            if self.installed_mods.is_empty() {
                ui.label(
                    RichText::new(Tr::NoModsInstalledYet.get(lang)).color(palette.text_muted),
                );
            } else {
                for entry in &self.installed_mods {
                    let backup_intact = entry.backup_intact();
                    let has_drift = entry.has_drift();
                    inner_frame(palette).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.vertical(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(sanitize_ui_message(&entry.manifest.mod_id));
                                ui.label(format!(
                                    "{} -> {}",
                                    sanitize_ui_message(&entry.manifest.version),
                                    sanitize_ui_message(&entry.manifest.game_leaf)
                                ));
                            });
                            // BUG-031: Display full ModHealthStatus drift & overlapping-mod warnings!
                            if let Some(ref h) = entry.health {
                                if !h.drifted_installed_files.is_empty()
                                    || h.missing_installed_files > 0
                                {
                                    ui.colored_label(
                                        palette.warn,
                                        match lang {
                                            Lang::Ru => format!(
                                                "Изменено файлов: {} | Отсутствует: {}",
                                                h.drifted_installed_files.len(),
                                                h.missing_installed_files
                                            ),
                                            Lang::En => format!(
                                                "Drifted files: {} | Missing: {}",
                                                h.drifted_installed_files.len(),
                                                h.missing_installed_files
                                            ),
                                        },
                                    );
                                }
                                if !h.overlapping_mods.is_empty() {
                                    ui.colored_label(
                                        palette.accent_cyan,
                                        match lang {
                                            Lang::Ru => format!(
                                                "Общие файлы с модами: {}",
                                                h.overlapping_mods.join(", ")
                                            ),
                                            Lang::En => format!(
                                                "Overlaps with: {}",
                                                h.overlapping_mods.join(", ")
                                            ),
                                        },
                                    );
                                }
                            }
                            ui.add_space(2.0);
                            ui.horizontal_wrapped(|ui| {
                                let btn = egui::Button::new(if backup_intact {
                                    Tr::RollbackMod.get(lang)
                                } else {
                                    Tr::BackupCorruptBlocked.get(lang)
                                });
                                if ui.add_enabled(backup_intact && !busy, btn).clicked() {
                                    self.confirm_dialog = Some(ConfirmDialog::RollbackMod {
                                        tx_id: entry.tx_id.clone(),
                                        mod_id: entry.manifest.mod_id.clone(),
                                        force: false,
                                    });
                                }
                                // BUG-031: Confirmed Force Rollback option when files drifted after a game patch!
                                if backup_intact
                                    && has_drift
                                    && ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new(Tr::ForceRollbackMod.get(lang)),
                                        )
                                        .clicked()
                                {
                                    self.confirm_dialog = Some(ConfirmDialog::RollbackMod {
                                        tx_id: entry.tx_id.clone(),
                                        mod_id: entry.manifest.mod_id.clone(),
                                        force: true,
                                    });
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            }

            if !self.status_msg.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(palette.accent_cyan, &self.status_msg);
            }
        });
    }

    fn execute_undo(&mut self, ctx: &egui::Context, lang: Lang, engine: &EngineHandle) {
        let Some(token) = self.last_undo.take() else {
            return;
        };
        match token {
            UndoToken::RestoreProfile(prof) => {
                let slug = prof.id.clone();
                let eng = engine.clone();
                let _ = self.worker.spawn(ctx, "ds5-undo-profile", move |_| {
                    ModJobOutcome::ProfileSaved {
                        slug,
                        res: eng.request(|reply| EngineCommand::SaveProfile {
                            profile: prof,
                            reply: Some(reply),
                        }),
                    }
                });
            }
            UndoToken::RestoreCatalogs { games, mods } => {
                self.games = games.clone();
                self.mods = mods;
                let entries = games.into_iter().map(catalog_game_to_engine).collect();
                let _ = engine.send(EngineCommand::ReloadGameCatalog { entries });
                self.status_msg = match lang {
                    Lang::Ru => "Предыдущий каталог игр и модов восстановлен в памяти".into(),
                    Lang::En => "Restored previous Games & Mods catalog snapshot".into(),
                };
            }
        }
    }

    fn request_backup_preview(
        &mut self,
        ctx: &egui::Context,
        engine: &EngineHandle,
        mode: BackupImportMode,
    ) {
        let trimmed = self.backup_json_buf.trim().to_string();
        let eng = engine.clone();
        let _ = self
            .worker
            .spawn(ctx, "ds5-preview-backup", move |_| {
                let res = eng.request(|reply| EngineCommand::PreviewConfigBackup {
                    json: trimmed.clone(),
                    mode,
                    reply,
                });
                ModJobOutcome::BackupPreviewed { raw_json: trimmed, res }
            });
    }

    fn draw_backup_confirm_modal(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        engine: &EngineHandle,
    ) {
        let Some((diff, raw_json)) = self.pending_backup_diff.clone() else {
            return;
        };
        // QW-UI-02 / QW-UI-03 / QW-UI-05: Focus-trapped egui::Modal with Esc close, localized RU/EN text, & wrapping!
        let mut close_modal = false;
        let max_modal_w = (ui.ctx().content_rect().width() - 32.0).clamp(260.0, 540.0);
        let modal_resp =
            egui::Modal::new(egui::Id::unique("backup_overwrite_confirm_modal")).show(ui.ctx(), |ui| {
                ui.set_max_width(max_modal_w);
                ui.strong(Tr::ConfirmOverwriteTitle.get(lang));
                ui.add_space(4.0);
                let mode_str = match (diff.mode, lang) {
                    (BackupImportMode::Merge, Lang::Ru) => "Слияние (Merge)",
                    (BackupImportMode::Replace, Lang::Ru) => "Полная замена (Replace)",
                    (BackupImportMode::Merge, Lang::En) => "Merge",
                    (BackupImportMode::Replace, Lang::En) => "Full Replace",
                };
                ui.colored_label(
                    palette.warn,
                    match lang {
                        Lang::Ru => format!("Режим импорта: {mode_str}"),
                        Lang::En => format!("Import mode: {mode_str}"),
                    },
                );
                if !diff.added_profiles.is_empty() {
                    ui.add(
                        egui::Label::new(format!("+ {}: {}", match lang {
                            Lang::Ru => "Новые профили",
                            Lang::En => "Added profiles",
                        }, diff.added_profiles.join(", ")))
                        .wrap(),
                    );
                }
                if !diff.updated_profiles.is_empty() {
                    ui.add(
                        egui::Label::new(format!("~ {}: {}", match lang {
                            Lang::Ru => "Обновляемые профили",
                            Lang::En => "Updated profiles",
                        }, diff.updated_profiles.join(", ")))
                        .wrap(),
                    );
                }
                if !diff.removed_profiles.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("- {}: {}", match lang {
                                Lang::Ru => "Удаляемые профили",
                                Lang::En => "Removed profiles",
                            }, diff.removed_profiles.join(", ")))
                            .color(palette.danger),
                        )
                        .wrap(),
                    );
                }
                if !diff.changed_settings_sections.is_empty() {
                    ui.add(
                        egui::Label::new(format!("~ {}: {}", match lang {
                            Lang::Ru => "Разделы настроек",
                            Lang::En => "Settings sections",
                        }, diff.changed_settings_sections.join(", ")))
                        .wrap(),
                    );
                }
                if !diff.changed_easy_sections.is_empty() {
                    ui.add(
                        egui::Label::new(format!("~ {}: {}", match lang {
                            Lang::Ru => "Простой режим / Авто-цепочки",
                            Lang::En => "Easy / Auto-Chains sections",
                        }, diff.changed_easy_sections.join(", ")))
                        .wrap(),
                    );
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let confirm_btn = egui::Button::new(
                        RichText::new(Tr::ConfirmApply.get(lang))
                            .color(palette.text_on_accent)
                            .strong(),
                    )
                    .fill(palette.danger_fill);
                    if ui.add(confirm_btn).clicked() {
                        let eng = engine.clone();
                        let mode = diff.mode;
                        let payload = raw_json.clone();
                        let _ =
                            self.worker
                                .spawn(ui.ctx(), "ds5-import-backup", move |_| {
                                    ModJobOutcome::BackupImported(eng.request(|reply| {
                                        EngineCommand::ImportConfigBackup {
                                            json: payload,
                                            mode,
                                            reply,
                                        }
                                    }))
                                });
                        close_modal = true;
                    }
                    if ui.button(Tr::Cancel.get(lang)).clicked() {
                        close_modal = true;
                    }
                });
            },
        );
        if close_modal || modal_resp.should_close() {
            self.pending_backup_diff = None;
        }
    }

    fn draw_action_confirm_modal(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        engine_opt: Option<&EngineHandle>,
    ) {
        let Some(dialog) = self.confirm_dialog.clone() else {
            return;
        };
        let mut close_modal = false;
        let max_modal_w = (ui.ctx().content_rect().width() - 32.0).clamp(260.0, 480.0);
        let modal_resp =
            egui::Modal::new(egui::Id::unique("destructive_confirm_modal")).show(ui.ctx(), |ui| {
                ui.set_max_width(max_modal_w);
                ui.strong(Tr::ConfirmActionTitle.get(lang));
                ui.add_space(4.0);
                match &dialog {
                    ConfirmDialog::DeleteProfile(prof) => {
                        ui.add(
                            egui::Label::new(match lang {
                                Lang::Ru => format!(
                                    "Удалить пользовательский профиль «{}» ({})?",
                                    sanitize_ui_message(&prof.name),
                                    prof.id
                                ),
                                Lang::En => format!(
                                    "Delete custom profile '{}' ({})?",
                                    sanitize_ui_message(&prof.name),
                                    prof.id
                                ),
                            })
                            .wrap(),
                        );
                    }
                    ConfirmDialog::ResetCatalogs => {
                        ui.add(
                            egui::Label::new(match lang {
                                Lang::Ru => "Удалить синхронизированные каталоги с диска и вернуться к встроенной базе?",
                                Lang::En => "Delete synced disk catalogs and restore bundled Games & Mods catalogs?",
                            })
                            .wrap(),
                        );
                    }
                    ConfirmDialog::RollbackMod { mod_id, force, .. } => {
                        let clean_mod = sanitize_ui_message(mod_id);
                        ui.add(
                            egui::Label::new(match (lang, *force) {
                                (Lang::Ru, false) => format!("Откатить мод «{clean_mod}» и восстановить оригинальные файлы игры?"),
                                (Lang::Ru, true) => format!("Изменённые файлы игры будут перезаписаны бэкапом мода «{clean_mod}». Продолжить принудительный откат?"),
                                (Lang::En, false) => format!("Roll back mod '{clean_mod}' and restore vanilla game files?"),
                                (Lang::En, true) => format!("Drifted game files will be overwritten with the vanilla backup for '{clean_mod}'. Force rollback?"),
                            })
                            .wrap(),
                        );
                    }
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let confirm_btn = egui::Button::new(
                        RichText::new(Tr::ConfirmApply.get(lang))
                            .color(palette.text_on_accent)
                            .strong(),
                    )
                    .fill(palette.danger_fill);
                    if ui.add(confirm_btn).clicked() {
                        match dialog {
                            ConfirmDialog::DeleteProfile(prof) => {
                                if let Some(engine) = engine_opt {
                                    let pid = prof.id.clone();
                                    let saved_copy = prof;
                                    let eng = engine.clone();
                                    let _ = self.worker.spawn(ui.ctx(), "ds5-del-profile", move |_| {
                                        let res = eng.request(|reply| EngineCommand::DeleteProfile {
                                            profile_id: pid,
                                            reply: Some(reply),
                                        });
                                        ModJobOutcome::ProfileDeleted {
                                            deleted: saved_copy,
                                            res,
                                        }
                                    });
                                }
                            }
                            ConfirmDialog::ResetCatalogs => {
                                let prev_games = self.games.clone();
                                let prev_mods = self.mods.clone();
                                let reset_res = self.resolve_data_dir(false).and_then(|dir| {
                                    let cat_dir = dir.join("catalogs");
                                    CatalogManager::reset_synced_catalogs(&cat_dir)
                                        .map_err(|e| humanize_mods_error(lang, &e))?;
                                    CatalogManager::load_bundled(Some(&cat_dir))
                                        .map_err(|e| humanize_mods_error(lang, &e))
                                });
                                match reset_res {
                                    Ok(mgr) => {
                                        self.last_undo = Some(UndoToken::RestoreCatalogs {
                                            games: prev_games,
                                            mods: prev_mods,
                                        });
                                        self.games = mgr.games_snapshot();
                                        self.mods = mgr.mods_snapshot();
                                        if let Some(engine) = engine_opt {
                                            let entries = self
                                                .games
                                                .iter()
                                                .cloned()
                                                .map(catalog_game_to_engine)
                                                .collect();
                                            let _ = engine
                                                .send(EngineCommand::ReloadGameCatalog { entries });
                                        }
                                        self.status_msg = match lang {
                                            Lang::Ru => "Встроенные каталоги игр и модов восстановлены".into(),
                                            Lang::En => "Restored bundled Games & Mods catalogs".into(),
                                        };
                                    }
                                    Err(e) => self.status_msg = e,
                                }
                            }
                            ConfirmDialog::RollbackMod { tx_id, force, .. } => {
                                self.spawn_mod_rollback(ui.ctx(), lang, tx_id, force);
                            }
                        }
                        close_modal = true;
                    }
                    if ui.button(Tr::Cancel.get(lang)).clicked() {
                        close_modal = true;
                    }
                });
            });
        if close_modal || modal_resp.should_close() {
            self.confirm_dialog = None;
        }
    }

    fn spawn_mod_rollback(
        &mut self,
        ctx: &egui::Context,
        lang: Lang,
        tx_id: String,
        force: bool,
    ) {
        match self.get_or_init_installer(false) {
            Ok((backups_dir, Some(inst))) => {
                self.status_msg = match lang {
                    Lang::Ru => format!("Откат транзакции «{tx_id}»..."),
                    Lang::En => format!("Rolling back TX '{tx_id}'..."),
                };
                let _ = self.worker.spawn(ctx, "ds5-mod-rollback", move |_| {
                    match inst.uninstall_tx_with_options(&tx_id, force) {
                        Ok(()) => {
                            let (mods, has_pending_tx) =
                                load_installed_entries(Some(&inst), Some(&backups_dir));
                            ModJobOutcome::InstalledRefreshed {
                                mods,
                                has_pending_tx,
                                message: Some(match lang {
                                    Lang::Ru => format!("Транзакция «{tx_id}» успешно откачена"),
                                    Lang::En => format!("Rolled back TX '{tx_id}'"),
                                }),
                            }
                        }
                        Err(e) => ModJobOutcome::Message(humanize_mods_error(lang, &e)),
                    }
                });
            }
            Ok((_, None)) => {
                self.status_msg = match lang {
                    Lang::Ru => "Папка бэкапов Mod Hub не инициализирована".into(),
                    Lang::En => "Mod backups directory is not initialized".into(),
                };
            }
            Err(e) => self.status_msg = e,
        }
    }
}

fn catalog_game_to_engine(g: CatalogGame) -> GameCatalogEntry {
    GameCatalogEntry {
        id: g.id,
        title: g.title,
        exe_names: g.exe_names,
        profile_id: g.profile_id,
        category: g.category,
        native_dualsense_usb: g.native_dualsense_usb,
        native_dualsense_bt: g.native_dualsense_bt,
        passthrough_mode: match g.passthrough_mode.as_str() {
            "native_usb_yield" => PassthroughMode::NativeUsbYield,
            "direct_hid_mod_yield" => PassthroughMode::DirectHidModYield,
            "telemetry" => PassthroughMode::Telemetry,
            "dsx_udp" => PassthroughMode::DsxUdp,
            "dsu" => PassthroughMode::Dsu,
            _ => PassthroughMode::Profile,
        },
        telemetry_source: g.telemetry_source,
        recommended_mods: g.recommended_mods,
        steam_app_id: g.steam_app_id,
        notes: g.notes,
    }
}
