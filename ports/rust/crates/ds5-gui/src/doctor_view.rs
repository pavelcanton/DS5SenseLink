//! Pro Tab 9 (part 1) — System Doctor panel with BUG-017 `hid_open_blocked` parity,
//! QW-UI-02 Steam global/per-game guidance (zero `steam://`), QW-UI-05 RuDesktop signal cleanup
//! & Unified Support Bundle ZIP with embedded Health Passport.

use std::sync::mpsc::{self, Receiver};
use std::thread;

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_doctor::{
    CheckStatus, DiagnosticOptions, DiagnosticReport, RotatingDiagLog, Win32ProcessWindowProbe,
    export_json, export_markdown, export_support_bundle_with_passport,
    run_diagnostics_with_options, run_doctor_action,
};
use ds5_safety::paths::resolve_user_data_dir;
use egui::{RichText, Ui};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, pill_badge};

#[derive(Default)]
pub(crate) struct DoctorViewState {
    report: Option<DiagnosticReport>,
    last_hid_blocked: bool,
    last_action_msg: String,
    diag_rx: Option<Receiver<DiagnosticReport>>,
    bundle_rx: Option<Receiver<String>>,
    diag_requested: bool,
}

impl DoctorViewState {
    fn spawn_diagnostics(&mut self, ctx: &egui::Context, hid_open_blocked: bool) {
        self.last_hid_blocked = hid_open_blocked;
        self.diag_requested = true;
        let (tx, rx) = mpsc::channel();
        let ctx_bg = ctx.clone();
        if thread::Builder::new()
            .name("ds5-doctor-diag".to_string())
            .spawn(move || {
                let rep = run_diagnostics_with_options(
                    &Win32ProcessWindowProbe,
                    DiagnosticOptions {
                        data_dir_override: None,
                        hid_open_blocked,
                    },
                );
                let _ = tx.send(rep);
                ctx_bg.request_repaint();
            })
            .is_ok()
        {
            self.diag_rx = Some(rx);
        }
    }

    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        licenses_modal_open: &mut bool,
    ) {
        if let Some(ref rx) = self.diag_rx
            && let Ok(rep) = rx.try_recv()
        {
            self.report = Some(rep);
            self.diag_rx = None;
        }
        if let Some(ref rx) = self.bundle_rx
            && let Ok(msg) = rx.try_recv()
        {
            self.last_action_msg = msg;
            self.bundle_rx = None;
        }
        if (!self.diag_requested || self.last_hid_blocked != snap.hid_open_blocked)
            && self.diag_rx.is_none()
        {
            self.spawn_diagnostics(ui.ctx(), snap.hid_open_blocked);
        }

        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::DoctorTitle.get(lang)).size(14.5).strong());
                if ui
                    .add_enabled(
                        self.diag_rx.is_none(),
                        egui::Button::new(Tr::RefreshDoctor.get(lang)).small(),
                    )
                    .clicked()
                {
                    self.spawn_diagnostics(ui.ctx(), snap.hid_open_blocked);
                    self.last_action_msg = "Running read-only System Doctor checks...".into();
                }
                if ui.small_button(Tr::CopyDoctorMd.get(lang)).clicked()
                    && let Some(ref rep) = self.report
                {
                    ui.ctx().copy_text(export_markdown(rep));
                    self.last_action_msg = "Zero-PII Markdown report copied to clipboard".into();
                }
                if ui.small_button("Copy JSON (Zero-PII)").clicked()
                    && let Some(ref rep) = self.report
                {
                    match export_json(rep) {
                        Ok(js) => {
                            ui.ctx().copy_text(js);
                            self.last_action_msg = "Zero-PII JSON report copied to clipboard".into();
                        }
                        Err(e) => self.last_action_msg = format!("JSON export error: {e}"),
                    }
                }
                if ui
                    .add_enabled(
                        self.bundle_rx.is_none() && self.report.is_some(),
                        egui::Button::new(Tr::ExportSupportZip.get(lang)).small(),
                    )
                    .clicked()
                    && let Some(rep) = self.report.clone()
                {
                    let eng = engine.clone();
                    let ctx_bg = ui.ctx().clone();
                    let (tx, rx) = mpsc::channel();
                    self.last_action_msg = "Exporting Zero-PII Support Bundle...".into();
                    if thread::Builder::new()
                        .name("ds5-doctor-bundle".to_string())
                        .spawn(move || {
                            let msg = match resolve_user_data_dir(true) {
                                Ok(data_dir) => {
                                    let dest = data_dir.join("support_bundle.zip");
                                    let diag_tail =
                                        RotatingDiagLog::open(data_dir.join("diag_tail.log"))
                                            .map(|log| log.read_tail(64 * 1024))
                                            .unwrap_or_default();
                                    let passport = eng
                                        .query(|reply| EngineCommand::ExportHealthPassport {
                                            reply,
                                        })
                                        .ok();
                                    match export_support_bundle_with_passport(
                                        &rep,
                                        &diag_tail,
                                        passport.as_ref(),
                                        &dest,
                                    ) {
                                        Ok(()) => {
                                            "Zero-PII Support Bundle (with Health Passport) exported"
                                                .to_string()
                                        }
                                        Err(e) => format!("Bundle export error: {e}"),
                                    }
                                }
                                Err(e) => format!("Data directory error: {e}"),
                            };
                            let _ = tx.send(msg);
                            ctx_bg.request_repaint();
                        })
                        .is_ok()
                    {
                        self.bundle_rx = Some(rx);
                    }
                }
                if ui.small_button(Tr::LicensesBtn.get(lang)).clicked() {
                    *licenses_modal_open = true;
                }
            });

            if !self.last_action_msg.is_empty() {
                ui.colored_label(palette.accent_cyan, &self.last_action_msg);
            }

            let Some(ref report) = self.report else {
                ui.label(
                    RichText::new(if lang == Lang::Ru {
                        "Выполняется read-only диагностика системы..."
                    } else {
                        "Running read-only system diagnostics..."
                    })
                    .color(palette.text_muted),
                );
                return;
            };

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
                    &format!("{} Warn", report.warn_count),
                );
                pill_badge(
                    ui,
                    palette.danger.gamma_multiply(0.18),
                    palette.danger,
                    &format!("{} Fail", report.fail_count),
                );
                ui.label(
                    RichText::new(format!(
                        "Win Build {} · Port 3240 Isolated",
                        report.windows_build
                    ))
                    .color(palette.text_muted)
                    .size(11.0),
                );
            });
            ui.add_space(6.0);

            egui::ScrollArea::vertical()
                .id_salt("doctor_checks_scroll")
                .max_height(250.0)
                .show(ui, |ui| {
                    for check in &report.checks {
                        let color = match check.status {
                            CheckStatus::Ok => palette.ok,
                            CheckStatus::Warn => palette.warn,
                            CheckStatus::Fail => palette.danger,
                            CheckStatus::Info => palette.accent_cyan,
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.colored_label(color, format!("[{:?}]", check.status));
                            ui.strong(&check.title);
                            if let Some(action) = check.suggested_action
                                && ui.small_button("Fix / Guide").clicked()
                            {
                                let res = run_doctor_action(action, None, false);
                                self.last_action_msg = res.message;
                            }
                        });
                        ui.label(&check.summary);
                        if !check.recommendation.is_empty() {
                            ui.label(
                                RichText::new(&check.recommendation)
                                    .color(palette.text_muted)
                                    .size(11.0),
                            );
                        }
                        ui.separator();
                    }
                });
        });
    }
}
