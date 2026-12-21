//! Pro Tabs 5 & 6 — Games & Profiles (`docs/screenshots/games.png`) and Mod Hub
//! (`docs/screenshots/mod_hub.png`), with QW-UI-04 Dry-Run Backup Overwrite Diff modal,
//! Corrupt-Backup Rollback Guard (`!backup_intact`), UX-003 Nexus `nexus:<game>/<id>` URL check,
//! and native `.zip` file picker integration.

use std::path::PathBuf;

use ds5_core::{BackupImportDiff, BackupImportMode, EngineCommand, EngineHandle, EngineSnapshot};
use ds5_mods::{
    CatalogGame, CatalogManager, DetectedGameInstall, InstalledModManifest, ModCatalogEntry,
    ModInstaller, resolve_repo_page_url, scan_installed_games,
};
use ds5_safety::paths::resolve_user_data_dir;
use egui::{RichText, Ui};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

pub(crate) struct GamesModsState {
    search: String,
    games: Vec<CatalogGame>,
    mods: Vec<ModCatalogEntry>,
    detected_installs: Vec<DetectedGameInstall>,
    installed_mods: Vec<(String, InstalledModManifest, bool)>,
    backup_json_buf: String,
    pending_backup_diff: Option<(BackupImportDiff, String)>,
    custom_mod_repo: String,
    selected_zip_path: Option<PathBuf>,
    target_game_dir_buf: String,
    status_msg: String,
}

impl Default for GamesModsState {
    fn default() -> Self {
        let data_dir = resolve_user_data_dir(false).ok();
        let catalogs_dir = data_dir.as_ref().map(|d| d.join("catalogs"));
        let (games, mods) = CatalogManager::load_bundled(catalogs_dir.as_deref())
            .map(|m| (m.games_snapshot(), m.mods_snapshot()))
            .unwrap_or_default();
        let installed_mods = load_installed_with_health(data_dir.as_deref());
        Self {
            search: String::new(),
            games,
            mods,
            detected_installs: Vec::new(),
            installed_mods,
            backup_json_buf: String::new(),
            pending_backup_diff: None,
            custom_mod_repo: String::new(),
            selected_zip_path: None,
            target_game_dir_buf: String::new(),
            status_msg: String::new(),
        }
    }
}

fn load_installed_with_health(
    data_dir: Option<&std::path::Path>,
) -> Vec<(String, InstalledModManifest, bool)> {
    let Some(dir) = data_dir else {
        return Vec::new();
    };
    let Ok(inst) = ModInstaller::new(dir.join("downloads/backups")) else {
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

    pub(crate) fn draw_games_and_profiles(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            // Top Scanner Card
            card_frame(palette).show(ui, |ui| {
                ui.horizontal(|ui| {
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
                        if ui.add(scan_btn).clicked() {
                            self.detected_installs = scan_installed_games(&self.games, &[]);
                            self.status_msg = format!(
                                "9-Launcher RO scan found {} installed game(s)",
                                self.detected_installs.len()
                            );
                        }
                    });
                });
                if !self.status_msg.is_empty() {
                    ui.colored_label(palette.accent_cyan, &self.status_msg);
                }
            });

            ui.add_space(8.0);
            ui.columns(2, |cols| {
                // Left: Controller Profiles + Zero-PII Config Backup (QW-UI-04 dry-run diff!)
                card_frame(palette).show(&mut cols[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(Tr::ProfilesTitle.get(lang))
                                .size(14.0)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button(Tr::ExportBackup.get(lang)).clicked() {
                                match engine
                                    .request(|reply| EngineCommand::ExportConfigBackup { reply })
                                {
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
                                    ui.horizontal(|ui| {
                                        ui.strong(&prof.name);
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if active {
                                                    pill_badge(
                                                        ui,
                                                        palette.ok.gamma_multiply(0.18),
                                                        palette.ok,
                                                        "ACTIVE",
                                                    );
                                                } else if ui.small_button("Activate").clicked() {
                                                    let _ =
                                                        engine.send(EngineCommand::SelectProfile {
                                                            profile_id: prof.id.clone(),
                                                            reply: None,
                                                        });
                                                }
                                            },
                                        );
                                    });
                                    ui.label(
                                        RichText::new(&prof.description)
                                            .color(palette.text_muted)
                                            .size(11.0),
                                    );
                                });
                                ui.add_space(4.0);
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

                // Right: 57+ Games Catalog
                card_frame(palette).show(&mut cols[1], |ui| {
                    ui.horizontal(|ui| {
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
                            egui::TextEdit::singleline(&mut self.search)
                                .hint_text("Filter games..."),
                        )
                        .labelled_by(g_lbl.id);
                    });
                    ui.add_space(4.0);
                    let q = self.search.trim().to_ascii_lowercase();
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
                                    ui.horizontal(|ui| {
                                        ui.strong(&g.title);
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                pill_badge(
                                                    ui,
                                                    palette.accent_blue.gamma_multiply(0.16),
                                                    palette.accent_cyan,
                                                    &g.passthrough_mode,
                                                );
                                            },
                                        );
                                    });
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · profile: {}",
                                            g.exe_names.join(", "),
                                            g.profile_id
                                        ))
                                        .color(palette.text_muted)
                                        .size(10.5),
                                    );
                                });
                                ui.add_space(4.0);
                            }
                        });
                });
            });
        });

        // QW-UI-04: Explicit Dry-Run Backup Overwrite Diff Confirmation Modal
        self.draw_backup_confirm_modal(ui, palette, lang, engine);
    }

    pub(crate) fn draw_mod_hub(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        pick_zip_requested: &mut bool,
    ) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                // Left: Curated Mod Hub Catalog (SEC-002 SHA-256 / Manual EXE badges)
                card_frame(palette).show(&mut cols[0], |ui| {
                    ui.horizontal(|ui| {
                        let m_lbl =
                            ui.label(RichText::new(Tr::ModHubTitle.get(lang)).size(14.5).strong());
                        ui.add(
                            egui::TextEdit::singleline(&mut self.search)
                                .hint_text("Filter mods..."),
                        )
                        .labelled_by(m_lbl.id);
                    });
                    let q = self.search.trim().to_ascii_lowercase();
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
                                    ui.horizontal(|ui| {
                                        ui.strong(&m.name);
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if m.pinned_sha256.is_some() {
                                                    pill_badge(
                                                        ui,
                                                        palette.ok.gamma_multiply(0.18),
                                                        palette.ok,
                                                        "SHA-256 OK",
                                                    );
                                                } else {
                                                    pill_badge(
                                                        ui,
                                                        palette.warn.gamma_multiply(0.18),
                                                        palette.warn,
                                                        "Manual",
                                                    );
                                                }
                                            },
                                        );
                                    });
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · {} · games: {}",
                                            m.version,
                                            m.bridge_mode,
                                            m.games.join(", ")
                                        ))
                                        .color(palette.text_muted)
                                        .size(10.5),
                                    );
                                });
                                ui.add_space(4.0);
                            }
                        });
                });

                // Right: Local .zip Staging + Custom Repo Validator (UX-003) + Installed Rollback (QW-UI-04)
                card_frame(palette).show(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new(Tr::InstallLocalZipTitle.get(lang))
                            .size(14.0)
                            .strong(),
                    );
                    ui.horizontal(|ui| {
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
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.target_game_dir_buf)
                                .hint_text(r"D:\Games\Cyberpunk 2077"),
                        )
                        .labelled_by(dir_lbl.id);
                        let can_install = self.selected_zip_path.is_some()
                            && !self.target_game_dir_buf.trim().is_empty();
                        if ui
                            .add_enabled(can_install, egui::Button::new("Install ZIP"))
                            .clicked()
                            && let Some(ref zp) = self.selected_zip_path
                        {
                            let game_dir = PathBuf::from(self.target_game_dir_buf.trim());
                            let mod_id = zp
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("local_mod");
                            match resolve_user_data_dir(true)
                                .map_err(|e| e.to_string())
                                .and_then(|data_dir| {
                                    let inst =
                                        ModInstaller::new(data_dir.join("downloads/backups"))
                                            .map_err(|e| e.to_string())?;
                                    let (tx_id, _) = inst
                                        .install_zip_atomic(mod_id, "local", zp, &game_dir)
                                        .map_err(|e| e.to_string())?;
                                    self.installed_mods =
                                        load_installed_with_health(Some(&data_dir));
                                    Ok(tx_id)
                                }) {
                                Ok(tx_id) => {
                                    self.status_msg = format!("Installed ZIP cleanly (TX {tx_id})");
                                }
                                Err(e) => {
                                    self.status_msg = format!(
                                        "ZIP install rejected: {}",
                                        ds5_safety::pii::scrub_pii(&e)
                                    );
                                }
                            }
                        }
                    });

                    ui.separator();
                    // UX-003: validate `owner/repo` OR `nexus:<game>/<id>`
                    let repo_lbl =
                        ui.label("GitHub / NexusMods URL check (owner/repo or nexus:game/id):");
                    ui.horizontal(|ui| {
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
                            RichText::new("No mods installed via Mod Hub yet.")
                                .color(palette.text_muted),
                        );
                    } else {
                        let mut rollback_tx: Option<String> = None;
                        for (tx_id, m, backup_intact) in &self.installed_mods {
                            inner_frame(palette).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.strong(&m.mod_id);
                                    ui.label(format!("{} -> {}", m.version, m.game_leaf));
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            // QW-UI-04: disable rollback button when `!backup_intact`!
                                            let btn = egui::Button::new(if *backup_intact {
                                                Tr::RollbackMod.get(lang)
                                            } else {
                                                Tr::BackupCorruptBlocked.get(lang)
                                            });
                                            if ui.add_enabled(*backup_intact, btn).clicked() {
                                                rollback_tx = Some(tx_id.clone());
                                            }
                                        },
                                    );
                                });
                            });
                            ui.add_space(4.0);
                        }
                        if let Some(tx) = rollback_tx
                            && let Ok(data_dir) = resolve_user_data_dir(false)
                            && let Ok(inst) = ModInstaller::new(data_dir.join("downloads/backups"))
                        {
                            match inst.uninstall_tx(&tx) {
                                Ok(()) => {
                                    self.status_msg = format!("Rolled back TX '{tx}'");
                                    self.installed_mods =
                                        load_installed_with_health(Some(&data_dir));
                                }
                                Err(e) => self.status_msg = format!("Rollback error: {e}"),
                            }
                        }
                    }

                    if !self.status_msg.is_empty() {
                        ui.add_space(4.0);
                        ui.colored_label(palette.accent_cyan, &self.status_msg);
                    }
                });
            });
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
                    .fill(palette.danger);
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
