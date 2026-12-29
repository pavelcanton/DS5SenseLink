//! Pro Tab 9 (part 1) — System Doctor panel (`BUG-028`, `BUG-030`, `CONCURRENCY-012`,
//! `PERF-017`, `SEC-011`, `QW-UI-06`, `QW-FEAT-04`):
//! - Runtime-aware `run_diagnostics_with_runtime` passing `RuntimeDiagnosticContext::from_snapshot`
//! - Severity-sorted flat list (`Fail -> Warn -> Info -> Ok`) without nested 250px scroll trap
//! - Async background execution of `run_doctor_action` (zero main-thread COM/ShellExecuteW stalls)
//! - Full RU/EN localization + unique AccessKit labels for per-check Fix/Guide buttons
//! - Accurate Health Passport presence reporting in exported `support_bundle.zip`.

use std::path::PathBuf;

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_doctor::{
    CheckStatus, DiagnosticCheck, DiagnosticOptions, DiagnosticReport, DoctorActionId,
    RotatingDiagLog, RuntimeDiagnosticContext, Win32ProcessWindowProbe, export_json,
    export_markdown, export_support_bundle_with_passport, run_diagnostics_with_runtime,
    run_doctor_action,
};
use ds5_safety::paths::resolve_user_data_dir;
use egui::{RichText, Ui};

use crate::human_error::{
    ManagedWorker, WorkerPoll, localize_check_status, localize_doctor_action_label,
    lookup_steam_app_id_for_game, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, show_full_width_card};

#[derive(Default)]
pub(crate) struct DoctorViewState {
    report: Option<DiagnosticReport>,
    last_hid_blocked: bool,
    last_connected: bool,
    last_dongle_detected: bool,
    last_action_msg: String,
    diag_worker: ManagedWorker<DiagnosticReport>,
    bundle_worker: ManagedWorker<String>,
    action_worker: ManagedWorker<String>,
    diag_requested: bool,
    data_dir_override: Option<PathBuf>,
}

fn check_severity_rank(status: CheckStatus) -> u8 {
    match status {
        CheckStatus::Fail => 0,
        CheckStatus::Warn => 1,
        CheckStatus::Info => 2,
        CheckStatus::Ok => 3,
    }
}

impl DoctorViewState {
    pub(crate) fn clear_status_msg(&mut self) {
        self.last_action_msg.clear();
    }

    pub(crate) fn new(data_dir_override: Option<PathBuf>) -> Self {
        Self {
            data_dir_override,
            ..Self::default()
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

    fn spawn_diagnostics(&mut self, ctx: &egui::Context, snap: &EngineSnapshot, lang: Lang) {
        self.last_hid_blocked = snap.hid_open_blocked;
        self.last_connected = snap.connected;
        self.last_dongle_detected = snap.ds5_dongle.detected;
        self.diag_requested = true;
        let hid_open_blocked = snap.hid_open_blocked;
        let runtime_ctx = RuntimeDiagnosticContext::from_snapshot(snap);
        let dir_override = self.data_dir_override.clone();
        if let Err(err) = self.diag_worker.spawn(ctx, "ds5-doctor-diag", move |_| {
            let mut rep = run_diagnostics_with_runtime(
                &Win32ProcessWindowProbe,
                DiagnosticOptions {
                    data_dir_override: dir_override.as_deref(),
                    hid_open_blocked,
                },
                Some(&runtime_ctx),
            );
            // QW-UI-06: sort checks Fail -> Warn -> Info -> Ok for immediate triage!
            rep.checks
                .sort_by_key(|c| check_severity_rank(c.status));
            rep
        }) {
            self.last_action_msg = match lang {
                Lang::Ru => format!("Ошибка запуска диагностики: {err}"),
                Lang::En => format!("Failed to start diagnostics: {err}"),
            };
        }
    }

    /// Returns `true` when an async repair action or re-check completed so Simple Hero blockers refresh (`QW-UI-06`).
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        licenses_modal_open: &mut bool,
    ) -> bool {
        let mut diagnostics_updated = false;
        match self.diag_worker.poll() {
            WorkerPoll::Ready(rep) => {
                self.report = Some(rep);
                // BUG-030: clear stale "Running checks..." banner once refresh completes!
                self.last_action_msg.clear();
                diagnostics_updated = true;
            }
            WorkerPoll::Failed(err) => {
                self.last_action_msg = sanitize_ui_message(&err);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }
        match self.bundle_worker.poll() {
            WorkerPoll::Ready(msg) | WorkerPoll::Failed(msg) => {
                self.last_action_msg = sanitize_ui_message(&msg);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }
        match self.action_worker.poll() {
            WorkerPoll::Ready(msg) => {
                self.last_action_msg = sanitize_ui_message(&msg);
                // Re-run read-only checks after a repair action so UI reflects new state
                self.spawn_diagnostics(ui.ctx(), snap, lang);
                diagnostics_updated = true;
            }
            WorkerPoll::Failed(msg) => {
                self.last_action_msg = sanitize_ui_message(&msg);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }

        let hw_changed = self.last_hid_blocked != snap.hid_open_blocked
            || self.last_connected != snap.connected
            || self.last_dongle_detected != snap.ds5_dongle.detected;
        if (!self.diag_requested || hw_changed) && !self.diag_worker.is_busy() {
            self.spawn_diagnostics(ui.ctx(), snap, lang);
        }

        let diag_loading = self.diag_worker.is_busy();
        let bundle_loading = self.bundle_worker.is_busy();
        let action_loading = self.action_worker.is_busy();

        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::DoctorTitle.get(lang)).size(14.5).strong());
                if diag_loading || bundle_loading || action_loading {
                    ui.spinner();
                }
                if ui
                    .add_enabled(
                        !diag_loading,
                        egui::Button::new(Tr::RefreshDoctor.get(lang)).small(),
                    )
                    .clicked()
                {
                    self.last_action_msg = Tr::DoctorRunningChecks.get(lang).to_string();
                    self.spawn_diagnostics(ui.ctx(), snap, lang);
                }
                // BUG-030: gate Copy / Export buttons while diagnostics are actively loading!
                let can_export = !diag_loading && self.report.is_some();
                if ui
                    .add_enabled(
                        can_export,
                        egui::Button::new(Tr::CopyDoctorMd.get(lang)).small(),
                    )
                    .clicked()
                    && let Some(ref rep) = self.report
                {
                    ui.ctx().copy_text(export_markdown(rep));
                    self.last_action_msg = match lang {
                        Lang::Ru => "Zero-PII Markdown-отчёт скопирован в буфер обмена".into(),
                        Lang::En => "Zero-PII Markdown report copied to clipboard".into(),
                    };
                }
                if ui
                    .add_enabled(
                        can_export,
                        egui::Button::new(Tr::CopyDoctorJson.get(lang)).small(),
                    )
                    .clicked()
                    && let Some(ref rep) = self.report
                {
                    match export_json(rep) {
                        Ok(js) => {
                            ui.ctx().copy_text(js);
                            self.last_action_msg = match lang {
                                Lang::Ru => "Zero-PII JSON-отчёт скопирован в буфер обмена".into(),
                                Lang::En => "Zero-PII JSON report copied to clipboard".into(),
                            };
                        }
                        Err(e) => {
                            let clean = sanitize_ui_message(&e);
                            self.last_action_msg = match lang {
                                Lang::Ru => format!("Ошибка экспорта JSON: {clean}"),
                                Lang::En => format!("JSON export error: {clean}"),
                            };
                        }
                    }
                }
                if ui
                    .add_enabled(
                        can_export && !bundle_loading,
                        egui::Button::new(Tr::ExportSupportZip.get(lang)).small(),
                    )
                    .clicked()
                    && let Some(rep) = self.report.clone()
                {
                    let eng = engine.clone();
                    let data_dir_res = self.resolve_data_dir(true);
                    self.last_action_msg = match lang {
                        Lang::Ru => "Экспорт Zero-PII архива диагностики (.zip)...".into(),
                        Lang::En => "Exporting Zero-PII Support Bundle (.zip)...".into(),
                    };
                    let _ = self
                        .bundle_worker
                        .spawn(ui.ctx(), "ds5-doctor-bundle", move |_| match data_dir_res {
                            Ok(data_dir) => {
                                let dest = data_dir.join("support_bundle.zip");
                                let diag_tail =
                                    RotatingDiagLog::open(data_dir.join("diag_tail.log"))
                                        .map(|log| log.read_tail(64 * 1024))
                                        .unwrap_or_default();
                                let passport = eng
                                    .query(|reply| EngineCommand::ExportHealthPassport { reply })
                                    .ok();
                                let has_passport = passport.is_some();
                                match export_support_bundle_with_passport(
                                    &rep,
                                    &diag_tail,
                                    passport.as_ref(),
                                    &dest,
                                ) {
                                    Ok(()) => match (lang, has_passport) {
                                        (Lang::Ru, true) => {
                                            "Zero-PII Support Bundle (с Паспортом здоровья) сохранён"
                                                .into()
                                        }
                                        (Lang::Ru, false) => {
                                            "Zero-PII Support Bundle сохранён (без Паспорта здоровья)"
                                                .into()
                                        }
                                        (Lang::En, true) => {
                                            "Zero-PII Support Bundle (with Health Passport) exported"
                                                .into()
                                        }
                                        (Lang::En, false) => {
                                            "Zero-PII Support Bundle exported (without Health Passport)"
                                                .into()
                                        }
                                    },
                                    Err(e) => {
                                        let clean = sanitize_ui_message(&e);
                                        match lang {
                                            Lang::Ru => format!("Ошибка экспорта архива: {clean}"),
                                            Lang::En => format!("Bundle export error: {clean}"),
                                        }
                                    }
                                }
                            }
                            Err(e) => match lang {
                                Lang::Ru => format!("Ошибка папки данных: {e}"),
                                Lang::En => format!("Data directory error: {e}"),
                            },
                        });
                }
                if ui.small_button(Tr::LicensesBtn.get(lang)).clicked() {
                    *licenses_modal_open = true;
                }
            });

            if !self.last_action_msg.is_empty() {
                ui.add_space(3.0);
                ui.colored_label(palette.accent_cyan, &self.last_action_msg);
            }

            let Some(ref report) = self.report else {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(Tr::DoctorRunningChecks.get(lang)).color(palette.text_muted),
                );
                return;
            };

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                pill_badge(
                    ui,
                    palette.ok.gamma_multiply(0.18),
                    palette.ok,
                    &format!("{} OK", report.ok_count),
                );
                pill_badge(
                    ui,
                    palette.warn.gamma_multiply(0.18),
                    palette.warn,
                    &format!(
                        "{} {}",
                        report.warn_count,
                        localize_check_status(lang, CheckStatus::Warn)
                    ),
                );
                pill_badge(
                    ui,
                    palette.danger.gamma_multiply(0.18),
                    palette.danger,
                    &format!(
                        "{} {}",
                        report.fail_count,
                        localize_check_status(lang, CheckStatus::Fail)
                    ),
                );
                ui.label(
                    RichText::new(match lang {
                        Lang::Ru => format!(
                            "Сборка Windows {} · Порт 3240 изолирован",
                            report.windows_build
                        ),
                        Lang::En => format!(
                            "Win Build {} · Port 3240 Isolated",
                            report.windows_build
                        ),
                    })
                    .color(palette.text_muted)
                    .size(11.0),
                );
            });
            ui.add_space(6.0);

            // QW-UI-06 / PERF-017: flat severity-sorted list (zero nested 250px ScrollArea trap!)
            // with async background action dispatch and distinct AccessKit button labels per row!
            let steam_app_id = lookup_steam_app_id_for_game(snap.detected_game.as_ref());
            let mut triggered_action: Option<(DoctorActionId, String)> = None;
            for check in &report.checks {
                self.draw_check_row(
                    ui,
                    palette,
                    lang,
                    check,
                    action_loading,
                    &mut triggered_action,
                );
                ui.add_space(4.0);
            }
            if let Some((action, title)) = triggered_action {
                self.last_action_msg = match lang {
                    Lang::Ru => format!("Выполняется действие: {title}..."),
                    Lang::En => format!("Running repair action: {title}..."),
                };
                let _ = self
                    .action_worker
                    .spawn(ui.ctx(), "ds5-doctor-action", move |_| {
                        let res = run_doctor_action(action, steam_app_id, false);
                        sanitize_ui_message(&res.message)
                    });
            }
        });

        diagnostics_updated
    }

    fn draw_check_row(
        &self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        check: &DiagnosticCheck,
        action_loading: bool,
        triggered_action: &mut Option<(DoctorActionId, String)>,
    ) {
        let color = match check.status {
            CheckStatus::Ok => palette.ok,
            CheckStatus::Warn => palette.warn,
            CheckStatus::Fail => palette.danger,
            CheckStatus::Info => palette.accent_cyan,
        };
        inner_frame(palette).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                pill_badge(
                    ui,
                    color.gamma_multiply(0.18),
                    color,
                    localize_check_status(lang, check.status),
                );
                ui.strong(sanitize_ui_message(&check.title));
                if let Some(action) = check.suggested_action {
                    let btn_txt = localize_doctor_action_label(lang, action);
                    let a11y_label = format!("{btn_txt} — {}", sanitize_ui_message(&check.title));
                    let resp = ui.add_enabled(
                        !action_loading,
                        egui::Button::new(btn_txt)
                            .small()
                            .stroke(egui::Stroke::new(1.0, palette.border_control)),
                    );
                    resp.widget_info(move || {
                        egui::WidgetInfo::labeled(egui::Role::Button, true, a11y_label.clone())
                    });
                    if resp.clicked() {
                        *triggered_action = Some((action, check.title.clone()));
                    }
                }
            });
            ui.add(
                egui::Label::new(RichText::new(sanitize_ui_message(&check.summary)).size(12.0))
                    .wrap(),
            );
            if !check.recommendation.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(sanitize_ui_message(&check.recommendation))
                            .color(palette.text_muted)
                            .size(11.0),
                    )
                    .wrap(),
                );
            }
        });
    }
}
