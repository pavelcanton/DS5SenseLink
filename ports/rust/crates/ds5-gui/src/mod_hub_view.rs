//! Pro Tab 6 — Mod Hub catalog, clickable NexusMods/GitHub page launcher, atomic ZIP staging,
//! and 1-click transactional rollback (`BUG-031`, `CONCURRENCY-006`, `SEC-011`).

use std::path::PathBuf;

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_mods::{
    DEFAULT_MAX_DOWNLOAD_BYTES, ModCatalogEntry, ModDownloader, SafeRustlsFetcher,
    resolve_repo_page_url, scan_installed_games,
};
use egui::{Key, RichText, Ui};

use crate::games_mods::{
    ConfirmDialog, GamesModsState, ModJobOutcome, StagedZipMeta, derive_safe_mod_id_from_filename,
    is_strictly_pinned_catalog_mod, load_installed_entries,
};
use crate::human_error::{
    humanize_mods_error, sanitize_ui_message, sanitize_version_label, validated_mod_page_url,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, show_full_width_card};

fn contains_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

impl GamesModsState {
    pub(crate) fn draw_mod_hub(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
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
        let busy = self.worker.is_busy() || snap.mod_bundle_busy || modal_open;

        egui::ScrollArea::vertical().show(ui, |ui| {
            if ui.available_width() >= 900.0 {
                ui.columns(2, |cols| {
                    self.draw_mod_catalog_card(&mut cols[0], palette, lang, engine, busy);
                    self.draw_mod_staging_card(
                        &mut cols[1],
                        palette,
                        lang,
                        snap,
                        engine,
                        pick_zip_requested,
                        busy,
                    );
                });
            } else {
                self.draw_mod_catalog_card(ui, palette, lang, engine, busy);
                ui.add_space(8.0);
                self.draw_mod_staging_card(
                    ui,
                    palette,
                    lang,
                    snap,
                    engine,
                    pick_zip_requested,
                    busy,
                );
            }
        });

        self.draw_action_confirm_modal(ui, palette, lang, None);
    }

    fn draw_mod_catalog_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        engine: &EngineHandle,
        busy: bool,
    ) {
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
            let mut preview_bundle_id: Option<String> = None;
            let mut open_page_url: Option<String> = None;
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
                        let page_url = validated_mod_page_url(m);
                        let clean_name = sanitize_ui_message(&m.name);
                        inner_frame(palette).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&clean_name).strong()).wrap(),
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
                                    if m.story_only {
                                        pill_badge(
                                            ui,
                                            palette.danger.gamma_multiply(0.18),
                                            palette.danger,
                                            Tr::StoryOnlyBadge.get(lang),
                                        )
                                        .on_hover_text(Tr::StoryOnlyHint.get(lang));
                                    }
                                    if verified_pin || !m.requires.is_empty() {
                                        let plan_txt = Tr::PreviewBundleBtn.get(lang);
                                        let a11y_lbl = format!(
                                            "{plan_txt} ({})",
                                            sanitize_ui_message(&m.id)
                                        );
                                        let plan_resp = ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(plan_txt).small(),
                                            )
                                            .on_hover_text(match lang {
                                                Lang::Ru => {
                                                    "Строит порядок установки зависимостей и проверяет ручные шаги"
                                                }
                                                Lang::En => {
                                                    "Builds topological dependency install plan and checks manual steps"
                                                }
                                            });
                                        plan_resp.widget_info(move || {
                                            egui::WidgetInfo::labeled(
                                                egui::Role::Button,
                                                true,
                                                a11y_lbl.clone(),
                                            )
                                        });
                                        if plan_resp.clicked() {
                                            preview_bundle_id = Some(m.id.clone());
                                        }
                                    }
                                    if let Some(ref url) = page_url {
                                        let is_nexus = url.starts_with("https://www.nexusmods.com/")
                                            || url.starts_with("https://nexusmods.com/");
                                        if is_nexus || !verified_pin {
                                            let btn_txt = if is_nexus {
                                                Tr::OpenNexusPageBtn.get(lang)
                                            } else {
                                                Tr::OpenModPageBtn.get(lang)
                                            };
                                            let a11y_lbl = format!(
                                                "{btn_txt} ({})",
                                                sanitize_ui_message(&m.id)
                                            );
                                            let resp = ui.add(egui::Button::new(btn_txt).small());
                                            resp.widget_info(move || {
                                                egui::WidgetInfo::labeled(
                                                    egui::Role::Button,
                                                    true,
                                                    a11y_lbl.clone(),
                                                )
                                            });
                                            if resp.clicked() {
                                                open_page_url = Some(url.clone());
                                            }
                                        }
                                    }
                                });
                                if !m.requires.is_empty() {
                                    let req_joined = m
                                        .requires
                                        .iter()
                                        .map(|r| sanitize_ui_message(r))
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    pill_badge(
                                        ui,
                                        palette.accent_blue.gamma_multiply(0.14),
                                        palette.accent_cyan,
                                        &format!("{} {req_joined}", Tr::RequiresDepsLabel.get(lang)),
                                    )
                                    .on_hover_text(match lang {
                                        Lang::Ru => {
                                            "Этот мод требует указанные зависимости — используйте «План зависимостей»"
                                        }
                                        Lang::En => {
                                            "This mod requires the listed dependencies — use 'Bundle Plan' to install in order"
                                        }
                                    });
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} · {} · {}: {}",
                                            sanitize_version_label(&m.version),
                                            sanitize_ui_message(&m.bridge_mode),
                                            match lang {
                                                Lang::Ru => "игры",
                                                Lang::En => "games",
                                            },
                                            m.games.join(", ")
                                        ))
                                        .color(palette.text_muted)
                                        .size(10.5),
                                    )
                                    .wrap(),
                                );
                                let desc_opt = match lang {
                                    Lang::Ru => {
                                        let raw = if !m.summary_ru.trim().is_empty() {
                                            m.summary_ru.as_str()
                                        } else {
                                            m.notes.as_str()
                                        };
                                        (!raw.trim().is_empty()).then(|| sanitize_ui_message(raw))
                                    }
                                    Lang::En => {
                                        let raw = m.notes.trim();
                                        (!raw.is_empty() && !contains_cyrillic(raw))
                                            .then(|| sanitize_ui_message(raw))
                                    }
                                };
                                if let Some(desc) = desc_opt {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(desc)
                                                .color(palette.text_muted)
                                                .size(10.5),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
            if let Some(mod_id) = preview_bundle_id {
                let eng = engine.clone();
                self.status_msg = match lang {
                    Lang::Ru => format!("Построение плана зависимостей для «{mod_id}»..."),
                    Lang::En => format!("Computing dependency install plan for '{mod_id}'..."),
                };
                let _ = self
                    .worker
                    .spawn(ui.ctx(), "ds5-preview-mod-bundle", move |_| {
                        ModJobOutcome::BundlePlanReady(
                            eng.request(|reply| EngineCommand::PreviewModBundle { mod_id, reply }),
                        )
                    });
            }
            if let Some(url) = open_page_url {
                ui.ctx().open_url(egui::OpenUrl::new_tab(url.clone()));
                self.status_msg = match lang {
                    Lang::Ru => format!("Открыта страница мода: {url}"),
                    Lang::En => format!("Opened mod page: {url}"),
                };
            }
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

    #[allow(clippy::too_many_arguments)]
    fn draw_mod_staging_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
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

            // 1-click Detected Game Install picker filling target_game_dir_buf & game_id
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let pick_lbl = ui.label(Tr::DetectedGamePickerLabel.get(lang));
                let sel_txt = self
                    .detected_installs
                    .iter()
                    .find(|d| d.install_dir.to_string_lossy() == self.target_game_dir_buf.trim())
                    .map(|d| {
                        format!(
                            "{} [{}]",
                            sanitize_ui_message(&d.title),
                            sanitize_ui_message(&d.launcher)
                        )
                    })
                    .unwrap_or_else(|| match lang {
                        Lang::Ru => {
                            if self.detected_installs.is_empty() {
                                "Сначала нажмите «Найти игры»".into()
                            } else {
                                "Выберите найденную игру...".into()
                            }
                        }
                        Lang::En => {
                            if self.detected_installs.is_empty() {
                                "Run 'Scan 9 Launchers' first".into()
                            } else {
                                "Select detected game folder...".into()
                            }
                        }
                    });
                let combo_w = (ui.available_width() - 165.0).clamp(130.0, 260.0);
                egui::ComboBox::from_id_salt("mod_hub_detected_game_picker")
                    .width(combo_w)
                    .selected_text(sel_txt)
                    .show_ui(ui, |ui| {
                        for inst in &self.detected_installs {
                            let label = format!(
                                "{} [{}]",
                                sanitize_ui_message(&inst.title),
                                sanitize_ui_message(&inst.launcher)
                            );
                            let path_str = inst.install_dir.to_string_lossy().to_string();
                            if ui
                                .selectable_label(self.target_game_dir_buf == path_str, label)
                                .clicked()
                            {
                                self.target_game_dir_buf = path_str;
                                self.selected_target_game_id = Some(inst.game_id.clone());
                            }
                        }
                    })
                    .response
                    .labelled_by(pick_lbl.id);
                if ui
                    .add_enabled(!busy, egui::Button::new(Tr::ScanLaunchers.get(lang)).small())
                    .clicked()
                {
                    let games_clone = self.games.clone();
                    let custom_dirs: Vec<PathBuf> = snap
                        .settings
                        .custom_scan_dirs
                        .iter()
                        .map(PathBuf::from)
                        .collect();
                    let _ = self
                        .worker
                        .spawn(ui.ctx(), "ds5-modhub-scan", move |_| {
                            ModJobOutcome::Scan(scan_installed_games(&games_clone, &custom_dirs))
                        });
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
                                self.selected_target_game_id.clone().unwrap_or_default(),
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

            // 1-Click Dependency Bundle Plan & Transactional Installer Panel
            self.draw_bundle_plan_panel(ui, palette, lang, snap, engine, busy);

            ui.separator();
            let repo_lbl = ui.label(match lang {
                Lang::Ru => "Проверка URL GitHub / NexusMods (owner/repo или nexus:game/id):",
                Lang::En => "GitHub / NexusMods URL check (owner/repo or nexus:game/id):",
            });
            ui.horizontal_wrapped(|ui| {
                let max_w = (ui.available_width() - 120.0).clamp(130.0, 320.0);
                let repo_resp = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.custom_mod_repo)
                            .desired_width(max_w)
                            .char_limit(160)
                            .hint_text("owner/repo or nexus:game/id"),
                    )
                    .labelled_by(repo_lbl.id);
                let repo_enter =
                    repo_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if ui.small_button(Tr::ValidateUrlBtn.get(lang)).clicked() || repo_enter {
                    match resolve_repo_page_url(&self.custom_mod_repo) {
                        Some(url) => {
                            self.status_msg = format!("OK: {}", sanitize_ui_message(&url));
                        }
                        None => {
                            self.status_msg = match lang {
                                Lang::Ru => {
                                    "Неверный формат (используйте owner/repo или nexus:game/id)"
                                        .into()
                                }
                                Lang::En => {
                                    "Invalid repo (use owner/repo or nexus:game/id)".into()
                                }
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
                                        Lang::Ru => {
                                            format!("Восстановлено незавершённых транзакций: {n}")
                                        }
                                        Lang::En => {
                                            format!("Recovered {n} pending transaction(s)")
                                        }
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
                                    sanitize_version_label(&entry.manifest.version),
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

    fn draw_bundle_plan_panel(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        busy: bool,
    ) {
        let has_plan = self.active_bundle_plan.is_some();
        let has_status = snap
            .last_mod_bundle_status
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_plan && !has_status && !snap.mod_bundle_busy {
            return;
        }
        ui.add_space(6.0);
        let mut clear_plan = false;
        let mut launch_install: Option<(String, String)> = None;
        inner_frame(palette).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.strong(Tr::PreviewBundleBtn.get(lang));
                if snap.mod_bundle_busy {
                    ui.spinner();
                }
                if has_plan && ui.small_button(Tr::Dismiss.get(lang)).clicked() {
                    clear_plan = true;
                }
            });
            if let Some(ref plan) = self.active_bundle_plan {
                if plan.story_only {
                    ui.colored_label(palette.danger, Tr::StoryOnlyHint.get(lang));
                }
                if !plan.already_installed_deps.is_empty() {
                    ui.label(
                        RichText::new(match lang {
                            Lang::Ru => format!(
                                "Уже установлены: {}",
                                plan.already_installed_deps.join(", ")
                            ),
                            Lang::En => format!(
                                "Already installed: {}",
                                plan.already_installed_deps.join(", ")
                            ),
                        })
                        .color(palette.ok)
                        .size(10.5),
                    );
                }
                for (idx, step) in plan.steps.iter().enumerate() {
                    let badge = if step.can_auto_download {
                        "SHA-256"
                    } else if step.is_nexusmods {
                        "NexusMods"
                    } else {
                        Tr::ManualModBadge.get(lang)
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "{}. {} ({})",
                            idx + 1,
                            sanitize_ui_message(&step.name),
                            sanitize_version_label(&step.version)
                        ));
                        let col = if step.can_auto_download {
                            palette.ok
                        } else {
                            palette.warn
                        };
                        pill_badge(ui, col.gamma_multiply(0.18), col, badge);
                    });
                }
                if plan.has_manual_steps {
                    ui.colored_label(
                        palette.warn,
                        match lang {
                            Lang::Ru => {
                                "План содержит ручные шаги (NexusMods / архив вручную): авто-установка заблокирована — скачайте их со страницы мода и установите через «Выбрать .zip файл»."
                            }
                            Lang::En => {
                                "Plan contains manual/NexusMods steps: automatic bundle install fails closed — download those archives manually and stage them via 'Choose .zip File'."
                            }
                        },
                    );
                }
                let can_install_bundle = !busy
                    && plan.can_auto_install_all
                    && !plan.steps.is_empty()
                    && !self.target_game_dir_buf.trim().is_empty();
                let install_btn = egui::Button::new(
                    RichText::new(Tr::InstallWithDepsBtn.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.accent_blue);
                let resp = ui
                    .add_enabled(can_install_bundle, install_btn)
                    .on_hover_text(match lang {
                        Lang::Ru => {
                            "Атомарно скачивает и устанавливает все шаги с SHA-256 проверкой и авто-откатом при сбое"
                        }
                        Lang::En => {
                            "Downloads and installs all SHA-256 pinned steps in order with automatic reverse rollback on failure"
                        }
                    })
                    .on_disabled_hover_text(match lang {
                        Lang::Ru => {
                            "Выберите папку игры и убедитесь, что все шаги имеют SHA-256 без ручной загрузки"
                        }
                        Lang::En => {
                            "Select a target game folder and ensure all steps are auto-downloadable (no manual steps)"
                        }
                    });
                if resp.clicked() {
                    let game_id = self
                        .selected_target_game_id
                        .clone()
                        .or_else(|| {
                            plan.steps
                                .iter()
                                .find(|s| s.is_target)
                                .and_then(|s| s.entry.games.first().cloned())
                        })
                        .unwrap_or_default();
                    launch_install = Some((plan.target_mod_id.clone(), game_id));
                }
            }
            if let Some(ref st) = snap.last_mod_bundle_status
                && !st.trim().is_empty()
            {
                ui.add(
                    egui::Label::new(
                        RichText::new(sanitize_ui_message(st))
                            .color(palette.accent_cyan)
                            .size(10.5),
                    )
                    .wrap(),
                );
            }
        });
        if clear_plan {
            self.active_bundle_plan = None;
        }
        if let Some((mod_id, game_id)) = launch_install {
            let game_dir = PathBuf::from(self.target_game_dir_buf.trim());
            let eng = engine.clone();
            let inst_pair = self.get_or_init_installer(true).ok();
            self.status_msg = match lang {
                Lang::Ru => format!("Установка пакета «{mod_id}» с зависимостями..."),
                Lang::En => format!("Installing mod bundle '{mod_id}' with dependencies..."),
            };
            let _ = self
                .worker
                .spawn(ui.ctx(), "ds5-install-mod-bundle", move |_| {
                    let res = eng.request(|reply| EngineCommand::InstallModBundle {
                        mod_id,
                        game_id,
                        game_dir,
                        reply: Some(reply),
                    });
                    let (mods, has_pending_tx) = match inst_pair {
                        Some((backups_dir, inst_opt)) => {
                            load_installed_entries(inst_opt.as_deref(), Some(&backups_dir))
                        }
                        None => (Vec::new(), false),
                    };
                    ModJobOutcome::BundleInstalled {
                        mods,
                        has_pending_tx,
                        res,
                    }
                });
        }
    }
}
