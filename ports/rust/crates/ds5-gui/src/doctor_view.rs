//! Pro Tab 9 (part 1) — System Doctor panel with BUG-017 `hid_open_blocked` parity,
//! QW-UI-02 Steam global/per-game guidance (zero `steam://`), QW-UI-05 RuDesktop signal cleanup
//! & Unified Support Bundle ZIP with embedded Health Passport.

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_doctor::{
    CheckStatus, DiagnosticOptions, DiagnosticReport, Win32ProcessWindowProbe, export_markdown,
    export_support_bundle_with_passport, run_diagnostics_with_options, run_doctor_action,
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
}

impl DoctorViewState {
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        if self.report.is_none() || self.last_hid_blocked != snap.hid_open_blocked {
            self.last_hid_blocked = snap.hid_open_blocked;
            self.report = Some(run_diagnostics_with_options(
                &Win32ProcessWindowProbe,
                DiagnosticOptions {
                    data_dir_override: None,
                    hid_open_blocked: snap.hid_open_blocked,
                },
            ));
        }

        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::DoctorTitle.get(lang)).size(14.5).strong());
                if ui.small_button(Tr::RefreshDoctor.get(lang)).clicked() {
                    self.report = Some(run_diagnostics_with_options(
                        &Win32ProcessWindowProbe,
                        DiagnosticOptions {
                            data_dir_override: None,
                            hid_open_blocked: snap.hid_open_blocked,
                        },
                    ));
                    self.last_action_msg = "Refreshed read-only System Doctor checks".into();
                }
                if ui.small_button(Tr::CopyDoctorMd.get(lang)).clicked()
                    && let Some(ref rep) = self.report
                {
                    ui.ctx().copy_text(export_markdown(rep));
                    self.last_action_msg = "Zero-PII Markdown report copied to clipboard".into();
                }
                if ui.small_button(Tr::ExportSupportZip.get(lang)).clicked()
                    && let Some(ref rep) = self.report
                    && let Ok(data_dir) = resolve_user_data_dir(true)
                {
                    let dest = data_dir.join("support_bundle.zip");
                    let passport = engine
                        .query(|reply| EngineCommand::ExportHealthPassport { reply })
                        .ok();
                    match export_support_bundle_with_passport(rep, "", passport.as_ref(), &dest) {
                        Ok(()) => {
                            self.last_action_msg =
                                "Zero-PII Support Bundle (with Health Passport) exported".into();
                        }
                        Err(e) => self.last_action_msg = format!("Bundle export error: {e}"),
                    }
                }
            });

            if !self.last_action_msg.is_empty() {
                ui.colored_label(palette.accent_cyan, &self.last_action_msg);
            }

            let Some(ref report) = self.report else {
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
