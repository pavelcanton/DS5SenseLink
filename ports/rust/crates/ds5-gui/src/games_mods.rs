//! Pro Tabs 5 & 6 — Games & Profiles (`docs/screenshots/games.png`) and Mod Hub
//! (`docs/screenshots/mod_hub.png`), with QW-UI-04 Dry-Run Backup Overwrite Diff modal,
//! Corrupt-Backup Rollback Guard (`!backup_intact`), UX-003 Nexus `nexus:<game>/<id>` URL check,
//! and native `.zip` file picker integration.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use ds5_core::automation::{GameCatalogEntry, PassthroughMode};
use ds5_core::{BackupImportDiff, BackupImportMode, EngineCommand, EngineHandle, EngineSnapshot};
use ds5_mods::{
    CatalogGame, CatalogManager, DEFAULT_MAX_DOWNLOAD_BYTES, DetectedGameInstall,
    InstalledModManifest, ModCatalogEntry, ModDownloader, ModInstaller, SafeRustlsFetcher,
    resolve_repo_page_url, scan_installed_games, sync_catalogs_from_github,
};
use ds5_safety::paths::resolve_user_data_dir;
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use egui::{RichText, Ui};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

type InstalledModRow = (String, InstalledModManifest, bool);

enum ModJobOutcome {
    Scan(Vec<DetectedGameInstall>),
    InstalledRefreshed {
        mods: Vec<InstalledModRow>,
        message: Option<String>,
    },
    DownloadStaged {
        zip_path: PathBuf,
        message: String,
    },
    CatalogSynced {
        games: Vec<CatalogGame>,
        mods: Vec<ModCatalogEntry>,
        message: String,
    },
    Message(String),
}

pub(crate) struct GamesModsState {
    games_search: String,
    mods_search: String,
    new_profile_name: String,
    games: Vec<CatalogGame>,
    mods: Vec<ModCatalogEntry>,
    detected_installs: Vec<DetectedGameInstall>,
    installed_mods: Vec<InstalledModRow>,
    backup_json_buf: String,
    pending_backup_diff: Option<(BackupImportDiff, String)>,
    custom_mod_repo: String,
    selected_zip_path: Option<PathBuf>,
    target_game_dir_buf: String,
    status_msg: String,
    job_rx: Option<Receiver<ModJobOutcome>>,
    installed_loaded: bool,
}

impl Default for GamesModsState {
    fn default() -> Self {
        let data_dir = resolve_user_data_dir(false).ok();
        let catalogs_dir = data_dir.as_ref().map(|d| d.join("catalogs"));
        let (games, mods) = CatalogManager::load_bundled(catalogs_dir.as_deref())
            .map(|m| (m.games_snapshot(), m.mods_snapshot()))
            .unwrap_or_default();
        Self {
            games_search: String::new(),
            mods_search: String::new(),
            new_profile_name: String::new(),
            games,
            mods,
            detected_installs: Vec::new(),
            installed_mods: Vec::new(),
            backup_json_buf: String::new(),
            pending_backup_diff: None,
            custom_mod_repo: String::new(),
            selected_zip_path: None,
            target_game_dir_buf: String::new(),
            status_msg: String::new(),
            job_rx: None,
            installed_loaded: false,
        }
    }
}

fn load_installed_with_health(data_dir: Option<&std::path::Path>) -> Vec<InstalledModRow> {
    let Some(dir) = data_dir else {
        return Vec::new();
    };
    let backups_dir = dir.join("downloads/backups");
    if refuse_symlink_or_reparse(&backups_dir).is_err()
        || !std::fs::symlink_metadata(&backups_dir).is_ok_and(|m| m.is_dir())
    {
        return Vec::new();
    }
    let Ok(inst) = ModInstaller::new(backups_dir) else {
        return Vec::new();
    };
    let Ok(list) = inst.list_installed() else {
        return Vec::new();
    };
    let health_map: std::collections::HashMap<String, bool> = inst
        .inspect_health()
        .unwrap_or_default()
        .into_iter()
        .map(|h| (h.tx_id, h.backup_intact))
        .collect();
    list.into_iter()
        .map(|(tx_id, manifest)| {
            let backup_intact = health_map.get(&tx_id).copied().unwrap_or(false);
            (tx_id, manifest, backup_intact)
        })
        .collect()
}

impl GamesModsState {
    pub(crate) fn set_selected_zip(&mut self, path: PathBuf) {
        self.status_msg = format!(
            "Selected .zip: {}",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("archive.zip")
        );
        self.selected_zip_path = Some(path);
    }

    fn poll_async_job(&mut self) {
        if let Some(ref rx) = self.job_rx
            && let Ok(outcome) = rx.try_recv()
        {
            self.job_rx = None;
            match outcome {
                ModJobOutcome::Scan(found) => {
                    self.status_msg =
                        format!("9-Launcher RO scan found {} installed game(s)", found.len());
                    self.detected_installs = found;
                }
                ModJobOutcome::InstalledRefreshed { mods, message } => {
                    self.installed_mods = mods;
                    if let Some(m) = message {
                        self.status_msg = m;
                    }
                }
                ModJobOutcome::DownloadStaged { zip_path, message } => {
                    self.selected_zip_path = Some(zip_path);
                    self.status_msg = message;
                }
                ModJobOutcome::CatalogSynced {
                    games,
                    mods,
                    message,
                } => {
                    self.games = games;
                    self.mods = mods;
                    self.status_msg = message;
                }
                ModJobOutcome::Message(msg) => {
                    self.status_msg = msg;
                }
            }
        }
    }

    fn spawn_job(&mut self, ctx: &egui::Context, name: &str, f: impl FnOnce() -> ModJobOutcome + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        let ctx_bg = ctx.clone();
        if thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let res = f();
                let _ = tx.send(res);
                ctx_bg.request_repaint();
            })
            .is_ok()
        {
            self.job_rx = Some(rx);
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
        self.poll_async_job();
        let busy = self.job_rx.is_some();
        egui::ScrollArea::vertical().show(ui, |ui| {
            // Top Scanner Card (non-blocking background scan + live discovered installs list)
            card_frame(palette).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(Tr::ScanLaunchers.get(lang))
                            .size(14.5)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let scan_btn = egui::Button::new(
                            RichText::new(Tr::ScanLaunchers.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add_enabled(!busy, scan_btn).clicked() {
                            let games_clone = self.games.clone();
                            self.status_msg = "Scanning 9 game launchers (read-only)...".into();
                            self.spawn_job(ui.ctx(), "ds5-launcher-scan", move || {
                                ModJobOutcome::Scan(scan_installed_games(&games_clone, &[]))
                            });
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("Sync Catalogs (GitHub)"))
                            .clicked()
                        {
                            let eng = engine.clone();
                            self.status_msg = "Syncing Games & Mods catalogs via HTTPS...".into();
                            self.spawn_job(ui.ctx(), "ds5-catalog-sync", move || {
                                match resolve_user_data_dir(true)
                                    .map_err(|e| e.to_string())
                                    .and_then(|dir| {
                                        let cat_dir = dir.join("catalogs");
                                        let fetcher =
                                            SafeRustlsFetcher::new().map_err(|e| e.to_string())?;
                                        let rep = sync_catalogs_from_github(&fetcher, &cat_dir)
                                            .map_err(|e| e.to_string())?;
                                        let mgr = CatalogManager::load_bundled(Some(&cat_dir))
                                            .map_err(|e| e.to_string())?;
                                        let games = mgr.games_snapshot();
                                        let mods = mgr.mods_snapshot();
                                        let engine_entries: Vec<GameCatalogEntry> = games
                                            .iter()
                                            .cloned()
                                            .map(catalog_game_to_engine)
                                            .collect();
                                        let _ = eng.send(EngineCommand::ReloadGameCatalog {
                                            entries: engine_entries,
                                        });
                                        Ok((games, mods, rep))
                                    }) {
                                    Ok((games, mods, rep)) => ModJobOutcome::CatalogSynced {
                                        games,
                                        mods,
                                        message: format!(
                                            "Synced {} games & {} mods",
                                            rep.games_count, rep.mods_count
                                        ),
                                    },
                                    Err(e) => ModJobOutcome::Message(format!(
                                        "Catalog sync error: {}",
                                        scrub_pii(&e)
                                    )),
                                }
                            });
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("Reset Bundled"))
                            .clicked()
                        {
                            let reset_res = resolve_user_data_dir(false)
                                .map_err(|e| e.to_string())
                                .and_then(|dir| {
                                    let cat_dir = dir.join("catalogs");
                                    CatalogManager::reset_synced_catalogs(&cat_dir)
                                        .map_err(|e| e.to_string())?;
                                    CatalogManager::load_bundled(Some(&cat_dir))
                                        .map_err(|e| e.to_string())
                                });
                            match reset_res {
                                Ok(mgr) => {
                                    self.games = mgr.games_snapshot();
                                    self.mods = mgr.mods_snapshot();
                                    let entries = self
                                        .games
                                        .iter()
                                        .cloned()
                                        .map(catalog_game_to_engine)
                                        .collect();
                                    let _ = engine.send(EngineCommand::ReloadGameCatalog { entries });
                                    self.status_msg =
                                        "Restored bundled Games & Mods catalogs".into();
                                }
                                Err(e) => {
                                    self.status_msg =
                                        format!("Catalog reset error: {}", scrub_pii(&e));
                                }
                            }
                        }
                    });
                });
                if !self.status_msg.is_empty() {
                    ui.colored_label(palette.accent_cyan, &self.status_msg);
                }
                if !self.detected_installs.is_empty() {
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .id_salt("detected_installs_scroll")
                        .max_height(120.0)
                        .show(ui, |ui| {
                            for inst in &self.detected_installs {
                                let leaf = inst
                                    .install_dir
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("game_dir");
                                ui.horizontal_wrapped(|ui| {
                                    ui.strong(&inst.title);
                                    pill_badge(
                                        ui,
                                        palette.bg_elevated,
                                        palette.accent_cyan,
                                        &inst.launcher,
                                    );
                                    ui.label(
                                        RichText::new(scrub_pii(leaf))
                                            .color(palette.text_muted)
                                            .size(10.5),
                                    );
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);
            if ui.available_width() >= 900.0 {
                ui.columns(2, |cols| {
                    self.draw_profiles_card(&mut cols[0], palette, lang, snap, engine);
                    self.draw_games_catalog_card(&mut cols[1], palette, lang);
                });
            } else {
                self.draw_profiles_card(ui, palette, lang, snap, engine);
                ui.add_space(8.0);
                self.draw_games_catalog_card(ui, palette, lang);
            }
        });

        // QW-UI-04: Explicit Dry-Run Backup Overwrite Diff Confirmation Modal
        self.draw_backup_confirm_modal(ui, palette, lang, engine);
    }

    fn draw_profiles_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::ProfilesTitle.get(lang))
                        .size(14.0)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(Tr::ExportBackup.get(lang)).clicked() {
                        match engine.request(|reply| EngineCommand::ExportConfigBackup { reply }) {
                            Ok(json) => {
                                self.backup_json_buf = json.clone();
                                ui.ctx().copy_text(json);
                                self.status_msg =
                                    "Zero-PII Config Backup exported to clipboard".into();
                            }
                            Err(e) => self.status_msg = format!("Export failed: {e}"),
                        }
                    }
                });
            });
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt("profiles_scroll")
                .max_height(240.0)
                .show(ui, |ui| {
                    for prof in &snap.profiles {
                        let active = snap.selected_profile_id == prof.id;
                        inner_frame(palette).show(ui, |ui| {
                            // W5-3-F02: keep wrapped title and action controls on separate rows
                            // so long RU/EN profile names (up to 80 chars) never collide with buttons.
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&prof.name).strong()).wrap(),
                                );
                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    if active {
                                        pill_badge(
                                            ui,
                                            palette.ok.gamma_multiply(0.18),
                                            palette.ok,
                                            "ACTIVE",
                                        );
                                    } else if ui.small_button("Activate").clicked() {
                                        let _ = engine.send(EngineCommand::SelectProfile {
                                            profile_id: prof.id.clone(),
                                            reply: None,
                                        });
                                    }
                                    if prof.id != "default" && ui.small_button("Delete").clicked() {
                                        let _ = engine.send(EngineCommand::DeleteProfile {
                                            profile_id: prof.id.clone(),
                                            reply: None,
                                        });
                                    }
                                });
                                if !prof.description.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&prof.description)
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
                let np_lbl = ui.label("New / Clone Profile:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_profile_name)
                        .hint_text("custom_profile"),
                )
                .labelled_by(np_lbl.id);
                if ui.small_button("Clone Active").clicked() {
                    let raw = self.new_profile_name.trim();
                    if !raw.is_empty()
                        && let Some(mut base) = snap
                            .profiles
                            .iter()
                            .find(|p| p.id == snap.selected_profile_id)
                            .cloned()
                    {
                        let existing_ids: Vec<String> =
                            snap.profiles.iter().map(|p| p.id.clone()).collect();
                        let slug = ds5_core::derive_unique_profile_slug(raw, &existing_ids);
                        base.id = slug.clone();
                        base.name = raw.to_string();
                        match engine.request(|reply| EngineCommand::SaveProfile {
                            profile: Box::new(base),
                            reply: Some(reply),
                        }) {
                            Ok(()) => {
                                self.status_msg = format!("Saved profile '{slug}'");
                                self.new_profile_name.clear();
                            }
                            Err(e) => {
                                self.status_msg =
                                    format!("Save profile error: {}", scrub_pii(&e.to_string()));
                            }
                        }
                    }
                }
            });

            ui.separator();
            let bak_lbl = ui.label(RichText::new(Tr::ConfigBackupTitle.get(lang)).strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.backup_json_buf)
                    .hint_text("Config Backup JSON"),
            )
            .labelled_by(bak_lbl.id);
            ui.horizontal_wrapped(|ui| {
                if ui.small_button(Tr::ImportMerge.get(lang)).clicked() {
                    self.request_backup_preview(engine, BackupImportMode::Merge);
                }
                if ui.small_button(Tr::ImportReplace.get(lang)).clicked() {
                    self.request_backup_preview(engine, BackupImportMode::Replace);
                }
            });
        });
    }

    fn draw_games_catalog_card(&mut self, ui: &mut Ui, palette: &Palette, lang: Lang) {
        card_frame(palette).show(ui, |ui| {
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
                ui.add(
                    egui::TextEdit::singleline(&mut self.games_search)
                        .hint_text("Filter games..."),
                )
                .labelled_by(g_lbl.id);
            });
            ui.add_space(4.0);
            let q = self.games_search.trim().to_ascii_lowercase();
            egui::ScrollArea::vertical()
                .id_salt("games_catalog_scroll")
                .max_height(330.0)
                .show(ui, |ui| {
                    for g in self.games.iter().filter(|g| {
                        q.is_empty()
                            || g.title.to_ascii_lowercase().contains(&q)
                            || g.category.to_ascii_lowercase().contains(&q)
                    }) {
                        inner_frame(palette).show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&g.title).strong()).wrap(),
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
        self.poll_async_job();
        if !self.installed_loaded && self.job_rx.is_none() {
            self.installed_loaded = true;
            self.spawn_job(ui.ctx(), "ds5-mods-health", || {
                let data_dir = resolve_user_data_dir(false).ok();
                ModJobOutcome::InstalledRefreshed {
                    mods: load_installed_with_health(data_dir.as_deref()),
                    message: None,
                }
            });
        }
        let busy = self.job_rx.is_some();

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
    }

    fn draw_mod_catalog_card(&mut self, ui: &mut Ui, palette: &Palette, lang: Lang, busy: bool) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let m_lbl =
                    ui.label(RichText::new(Tr::ModHubTitle.get(lang)).size(14.5).strong());
                ui.add(
                    egui::TextEdit::singleline(&mut self.mods_search).hint_text("Filter mods..."),
                )
                .labelled_by(m_lbl.id);
            });
            let q = self.mods_search.trim().to_ascii_lowercase();
            let mut download_entry: Option<ModCatalogEntry> = None;
            egui::ScrollArea::vertical()
                .id_salt("mod_hub_scroll")
                .max_height(360.0)
                .show(ui, |ui| {
                    for m in self.mods.iter().filter(|m| {
                        q.is_empty()
                            || m.name.to_ascii_lowercase().contains(&q)
                            || m.id.to_ascii_lowercase().contains(&q)
                    }) {
                        inner_frame(palette).show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&m.name).strong()).wrap(),
                                );
                                ui.add_space(2.0);
                                ui.horizontal_wrapped(|ui| {
                                    if m.pinned_sha256.is_some() && !m.requires_manual_exec {
                                        pill_badge(
                                            ui,
                                            palette.ok.gamma_multiply(0.18),
                                            palette.ok,
                                            "SHA-256 OK",
                                        );
                                        if ui
                                            .add_enabled(!busy, egui::Button::new("Download").small())
                                            .clicked()
                                        {
                                            download_entry = Some(m.clone());
                                        }
                                    } else {
                                        pill_badge(
                                            ui,
                                            palette.warn.gamma_multiply(0.18),
                                            palette.warn,
                                            "Manual",
                                        );
                                    }
                                });
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} · {} · games: {}",
                                            m.version,
                                            m.bridge_mode,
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
                self.status_msg = format!("Downloading verified mod '{}'...", entry.id);
                self.spawn_job(ui.ctx(), "ds5-mod-download", move || {
                    match resolve_user_data_dir(true)
                        .map_err(|e| e.to_string())
                        .and_then(|dir| {
                            let dl = ModDownloader::new(dir.join("downloads/staged"))
                                .map_err(|e| e.to_string())?;
                            let fetcher = SafeRustlsFetcher::new().map_err(|e| e.to_string())?;
                            dl.download_and_stage(&fetcher, &entry, DEFAULT_MAX_DOWNLOAD_BYTES)
                                .map_err(|e| e.to_string())
                        }) {
                        Ok(rec) => ModJobOutcome::DownloadStaged {
                            zip_path: rec.zip_path,
                            message: format!(
                                "Verified & staged '{}' ({} bytes)",
                                rec.mod_id, rec.size_bytes
                            ),
                        },
                        Err(e) => ModJobOutcome::Message(format!(
                            "Mod download failed: {}",
                            scrub_pii(&e)
                        )),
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
        card_frame(palette).show(ui, |ui| {
            ui.label(
                RichText::new(Tr::InstallLocalZipTitle.get(lang))
                    .size(14.0)
                    .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                if ui.button(Tr::ChooseZipFile.get(lang)).clicked() {
                    *pick_zip_requested = true;
                }
                if let Some(ref zp) = self.selected_zip_path {
                    ui.label(
                        zp.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("archive.zip"),
                    );
                }
            });
            let dir_lbl = ui.label(match lang {
                Lang::Ru => "Папка игры для установки .zip:",
                Lang::En => "Target game folder for .zip install:",
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.target_game_dir_buf)
                        .hint_text(r"D:\Games\Cyberpunk 2077"),
                )
                .labelled_by(dir_lbl.id);
                let can_install = !busy
                    && self.selected_zip_path.is_some()
                    && !self.target_game_dir_buf.trim().is_empty();
                if ui
                    .add_enabled(can_install, egui::Button::new("Install ZIP"))
                    .clicked()
                    && let Some(zp) = self.selected_zip_path.clone()
                {
                    let game_dir = PathBuf::from(self.target_game_dir_buf.trim());
                    let mod_id = zp
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("local_mod")
                        .to_string();
                    self.status_msg = "Installing local mod ZIP atomically...".into();
                    self.spawn_job(ui.ctx(), "ds5-zip-install", move || {
                        match resolve_user_data_dir(true)
                            .map_err(|e| e.to_string())
                            .and_then(|data_dir| {
                                let inst = ModInstaller::new(data_dir.join("downloads/backups"))
                                    .map_err(|e| e.to_string())?;
                                let (tx_id, _) = inst
                                    .install_zip_atomic(&mod_id, "local", &zp, &game_dir)
                                    .map_err(|e| e.to_string())?;
                                let mods = load_installed_with_health(Some(&data_dir));
                                Ok((tx_id, mods))
                            }) {
                            Ok((tx_id, mods)) => ModJobOutcome::InstalledRefreshed {
                                mods,
                                message: Some(format!("Installed ZIP cleanly (TX {tx_id})")),
                            },
                            Err(e) => ModJobOutcome::Message(format!(
                                "ZIP install rejected: {}",
                                scrub_pii(&e)
                            )),
                        }
                    });
                }
            });

            ui.separator();
            let repo_lbl =
                ui.label("GitHub / NexusMods URL check (owner/repo or nexus:game/id):");
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_mod_repo)
                        .hint_text("owner/repo or nexus:game/id"),
                )
                .labelled_by(repo_lbl.id);
                if ui.small_button("Validate").clicked() {
                    match resolve_repo_page_url(&self.custom_mod_repo) {
                        Some(url) => self.status_msg = format!("Valid mod URL: {url}"),
                        None => {
                            self.status_msg =
                                "Invalid repo (use owner/repo or nexus:game/id)".into()
                        }
                    }
                }
            });

            ui.separator();
            ui.label(
                RichText::new(Tr::InstalledModsTitle.get(lang))
                    .size(13.5)
                    .strong(),
            );
            if self.installed_mods.is_empty() {
                ui.label(
                    RichText::new("No mods installed via Mod Hub yet.").color(palette.text_muted),
                );
            } else {
                let mut rollback_tx: Option<String> = None;
                for (tx_id, m, backup_intact) in &self.installed_mods {
                    inner_frame(palette).show(ui, |ui| {
                        // W5-3-F02: keep metadata and rollback/corrupt-backup CTA on separate rows
                        // so long RU disabled labels never overlap mod/game text at any width.
                        ui.vertical(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(&m.mod_id);
                                ui.label(format!("{} -> {}", m.version, m.game_leaf));
                            });
                            ui.add_space(2.0);
                            ui.horizontal_wrapped(|ui| {
                                let btn = egui::Button::new(if *backup_intact {
                                    Tr::RollbackMod.get(lang)
                                } else {
                                    Tr::BackupCorruptBlocked.get(lang)
                                });
                                if ui.add_enabled(*backup_intact && !busy, btn).clicked() {
                                    rollback_tx = Some(tx_id.clone());
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
                if let Some(tx) = rollback_tx {
                    self.status_msg = format!("Rolling back TX '{tx}'...");
                    self.spawn_job(ui.ctx(), "ds5-mod-rollback", move || {
                        match resolve_user_data_dir(false)
                            .map_err(|e| e.to_string())
                            .and_then(|data_dir| {
                                let backups_dir = data_dir.join("downloads/backups");
                                refuse_symlink_or_reparse(&backups_dir)
                                    .map_err(|e| e.to_string())?;
                                if !std::fs::symlink_metadata(&backups_dir)
                                    .is_ok_and(|m| m.is_dir())
                                {
                                    return Err("mod backups directory not initialized".into());
                                }
                                let inst = ModInstaller::new(backups_dir)
                                    .map_err(|e| e.to_string())?;
                                inst.uninstall_tx(&tx).map_err(|e| e.to_string())?;
                                Ok(load_installed_with_health(Some(&data_dir)))
                            }) {
                            Ok(mods) => ModJobOutcome::InstalledRefreshed {
                                mods,
                                message: Some(format!("Rolled back TX '{tx}'")),
                            },
                            Err(e) => ModJobOutcome::Message(format!(
                                "Rollback error: {}",
                                scrub_pii(&e)
                            )),
                        }
                    });
                }
            }

            if !self.status_msg.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(palette.accent_cyan, &self.status_msg);
            }
        });
    }

    fn request_backup_preview(&mut self, engine: &EngineHandle, mode: BackupImportMode) {
        let trimmed = self.backup_json_buf.trim().to_string();
        match engine.request(|reply| EngineCommand::PreviewConfigBackup {
            json: trimmed.clone(),
            mode,
            reply,
        }) {
            Ok(diff) => {
                if diff.has_overwrites {
                    self.pending_backup_diff = Some((diff, trimmed));
                } else {
                    match engine.request(|reply| EngineCommand::ImportConfigBackup {
                        json: trimmed,
                        mode,
                        reply,
                    }) {
                        Ok(()) => self.status_msg = "Config backup imported cleanly".into(),
                        Err(e) => self.status_msg = format!("Import error: {e}"),
                    }
                }
            }
            Err(e) => self.status_msg = format!("Backup rejected: {e}"),
        }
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
        let mut close_modal = false;
        egui::Window::new(Tr::ConfirmOverwriteTitle.get(lang))
            .collapsible(false)
            .resizable(false)
            .show(ui.ctx(), |ui| {
                ui.colored_label(
                    palette.warn,
                    format!("Mode: {:?} — Overwrites detected:", diff.mode),
                );
                if !diff.added_profiles.is_empty() {
                    ui.label(format!(
                        "+ Added profiles: {}",
                        diff.added_profiles.join(", ")
                    ));
                }
                if !diff.updated_profiles.is_empty() {
                    ui.label(format!(
                        "~ Updated profiles: {}",
                        diff.updated_profiles.join(", ")
                    ));
                }
                if !diff.removed_profiles.is_empty() {
                    ui.colored_label(
                        palette.danger,
                        format!("- Removed profiles: {}", diff.removed_profiles.join(", ")),
                    );
                }
                if !diff.changed_settings_sections.is_empty() {
                    ui.label(format!(
                        "~ Settings sections: {}",
                        diff.changed_settings_sections.join(", ")
                    ));
                }
                if !diff.changed_easy_sections.is_empty() {
                    ui.label(format!(
                        "~ Easy/Desktop sections: {}",
                        diff.changed_easy_sections.join(", ")
                    ));
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let confirm_btn = egui::Button::new(
                        RichText::new(Tr::ConfirmApply.get(lang))
                            .color(palette.text_on_accent)
                            .strong(),
                    )
                    .fill(palette.danger_fill);
                    if ui.add(confirm_btn).clicked() {
                        match engine.request(|reply| EngineCommand::ImportConfigBackup {
                            json: raw_json.clone(),
                            mode: diff.mode,
                            reply,
                        }) {
                            Ok(()) => self.status_msg = "Backup applied with journal safety".into(),
                            Err(e) => self.status_msg = format!("Import failed (rolled back): {e}"),
                        }
                        close_modal = true;
                    }
                    if ui.button(Tr::Cancel.get(lang)).clicked() {
                        close_modal = true;
                    }
                });
            });
        if close_modal {
            self.pending_backup_diff = None;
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
