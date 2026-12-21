//! Pro Tab 4 — Racing Telemetry & CemuHook/DSU Motion Server matching `docs/screenshots/telemetry.png`:
//! Single-port racing receivers (Forza/F1/AC/AC EVO/BeamNG/Codemasters/SCS), live simulator,
//! and DSU UDP :26760 with 2-second Desk-Stillness Gyro Tare, Activation Gate, and Deadzone (QW-FEAT-03).

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_telemetry::{GyroActivationGate, ImuFilterConfig, TelemetryFrame, TelemetrySource};
use egui::{ProgressBar, RichText, Ui};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

pub(crate) struct TelemetryViewState {
    sim_speed: f64,
    sim_rpm: f64,
    sim_brake: f64,
    sim_abs: bool,
    sim_tc: bool,
    dsu_port: u16,
    status_msg: String,
}

impl Default for TelemetryViewState {
    fn default() -> Self {
        Self {
            sim_speed: 195.0,
            sim_rpm: 7200.0,
            sim_brake: 0.80,
            sim_abs: true,
            sim_tc: false,
            dsu_port: 26760,
            status_msg: String::new(),
        }
    }
}

impl TelemetryViewState {
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                // Left: Racing Receivers + Live RPM/Brake gauges
                card_frame(palette).show(&mut cols[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(Tr::TelemetryTitle.get(lang))
                                .size(14.0)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let active = snap.telemetry_source.is_some();
                            pill_badge(
                                ui,
                                if active {
                                    palette.ok.gamma_multiply(0.18)
                                } else {
                                    palette.bg_elevated
                                },
                                if active {
                                    palette.ok
                                } else {
                                    palette.text_muted
                                },
                                snap.telemetry_source.as_deref().unwrap_or("IDLE"),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        for src in [
                            TelemetrySource::Forza,
                            TelemetrySource::F1,
                            TelemetrySource::AcAcc,
                            TelemetrySource::AcEvo,
                            TelemetrySource::Beamng,
                            TelemetrySource::Codemasters,
                            TelemetrySource::Scs,
                        ] {
                            let active = snap.telemetry_source.as_deref() == Some(src.as_str());
                            if ui.selectable_label(active, src.as_str()).clicked() {
                                if active {
                                    let _ = engine.send(EngineCommand::StopTelemetry);
                                } else {
                                    match engine.request(|reply| EngineCommand::StartTelemetry {
                                        source: src,
                                        port_override: None,
                                        reply: Some(reply),
                                    }) {
                                        Ok(()) => {
                                            self.status_msg =
                                                format!("Telemetry '{}' started", src.as_str())
                                        }
                                        Err(e) => self.status_msg = format!("Telemetry error: {e}"),
                                    }
                                }
                            }
                        }
                    });
                    ui.add_space(6.0);
                    let rpm_frac = (snap.telemetry_rpm / 8500.0).clamp(0.0, 1.0);
                    ui.label(format!(
                        "Speed: {:.0} km/h | RPM: {:.0} / 8500",
                        snap.telemetry_speed_kmh, snap.telemetry_rpm
                    ));
                    ui.add(
                        ProgressBar::new(rpm_frac)
                            .desired_height(8.0)
                            .fill(palette.accent_blue),
                    );
                });

                // Right: Live Telemetry Simulator (active + paused frame testing BUG-015)
                card_frame(palette).show(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new(Tr::TelemetrySimTitle.get(lang))
                            .size(14.0)
                            .strong(),
                    );
                    ui.add(egui::Slider::new(&mut self.sim_speed, 0.0..=360.0).text("km/h"));
                    ui.add(egui::Slider::new(&mut self.sim_rpm, 800.0..=9500.0).text("RPM"));
                    ui.add(egui::Slider::new(&mut self.sim_brake, 0.0..=1.0).text("Brake"));
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.sim_abs, "ABS (L2)");
                        ui.checkbox(&mut self.sim_tc, "TC Slip (R2)");
                    });
                    ui.horizontal(|ui| {
                        let send_btn = egui::Button::new(
                            RichText::new("Send Telemetry Frame")
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add(send_btn).clicked() {
                            let mut frame = TelemetryFrame::inactive(TelemetrySource::Forza, "sim");
                            frame.is_race_on = true;
                            frame.speed_kmh = self.sim_speed;
                            frame.rpm = self.sim_rpm;
                            frame.max_rpm = 8500.0;
                            frame.gear = 4;
                            frame.brake = self.sim_brake;
                            frame.abs_active = self.sim_abs;
                            frame.tc_active = self.sim_tc;
                            let _ = engine.send(EngineCommand::InjectTelemetryFrame { frame });
                        }
                        if ui.button("Pause Frame (Auto-Expire)").clicked() {
                            let frame = TelemetryFrame::inactive(TelemetrySource::Forza, "sim");
                            let _ = engine.send(EngineCommand::InjectTelemetryFrame { frame });
                        }
                    });
                });
            });

            ui.add_space(8.0);
            // Bottom full-width card: CemuHook / DSU :26760 + QW-FEAT-03 Gyro Tare & Activation Gate
            card_frame(palette).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(Tr::DsuTitle.get(lang)).size(14.5).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(
                            ui,
                            palette.accent_blue.gamma_multiply(0.18),
                            palette.accent_cyan,
                            "127.0.0.1 · Zero-NVS",
                        );
                    });
                });
                ui.add_space(4.0);

                ui.horizontal_wrapped(|ui| {
                    let dsu_lbl = ui.label("UDP Port:");
                    ui.add(egui::DragValue::new(&mut self.dsu_port).range(1024..=65535))
                        .labelled_by(dsu_lbl.id);
                    if !snap.dsu_running {
                        let btn = egui::Button::new(
                            RichText::new("Start DSU")
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add(btn).clicked() {
                            match engine.request(|reply| EngineCommand::StartDsu {
                                port: self.dsu_port,
                                reply: Some(reply),
                            }) {
                                Ok(p) => self.status_msg = format!("DSU bound 127.0.0.1:{p}"),
                                Err(e) => self.status_msg = format!("DSU error: {e}"),
                            }
                        }
                    } else if ui.button("Stop DSU").clicked() {
                        let _ = engine.send(EngineCommand::StopDsu);
                    }
                    ui.label(format!(
                        "Clients: {} | Bound: {}",
                        snap.dsu_clients, snap.dsu_bound_port
                    ));
                });

                ui.add_space(6.0);
                // QW-FEAT-03: Independent Drift, 1-Euro, Gyro Gate, Deadzone & 2s Desk Tare!
                let mut cfg = ImuFilterConfig {
                    drift_calibration: snap.settings.dsu_drift_calibration,
                    one_euro_filter: snap.settings.dsu_one_euro_filter,
                    activation_gate: snap.settings.dsu_gyro_activation_gate,
                    gyro_deadzone_dps: snap.settings.dsu_gyro_deadzone_dps,
                    gyro_tare_bias_dps: [0.0; 3],
                };
                let mut imu_changed = false;
                ui.horizontal_wrapped(|ui| {
                    imu_changed |= ui
                        .checkbox(&mut cfg.drift_calibration, "Stationary Drift Cal")
                        .changed();
                    imu_changed |= ui
                        .checkbox(&mut cfg.one_euro_filter, "1-Euro Filter")
                        .changed();
                    ui.separator();
                    ui.label(Tr::GyroGateLabel.get(lang));
                    for (lbl, gate) in [
                        ("Always", GyroActivationGate::Always),
                        ("L2 Hold", GyroActivationGate::L2Hold),
                        ("Touchpad", GyroActivationGate::TouchpadTouch),
                        ("Edge Paddle", GyroActivationGate::EdgePaddle),
                    ] {
                        if ui
                            .selectable_label(cfg.activation_gate == gate, lbl)
                            .clicked()
                        {
                            cfg.activation_gate = gate;
                            imu_changed = true;
                        }
                    }
                });
                ui.horizontal(|ui| {
                    let dz_lbl = ui.label(Tr::GyroDeadzoneLabel.get(lang));
                    imu_changed |= ui
                        .add(egui::Slider::new(&mut cfg.gyro_deadzone_dps, 0.0..=15.0))
                        .labelled_by(dz_lbl.id)
                        .changed();
                });
                if imu_changed {
                    let _ = engine.send(EngineCommand::SetDsuFilterConfig { config: cfg });
                }

                ui.add_space(4.0);
                inner_frame(palette).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let tare_btn = egui::Button::new(
                            RichText::new(Tr::GyroTareStart.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add_enabled(!snap.gyro_tare_active, tare_btn).clicked() {
                            let _ = engine.send(EngineCommand::StartGyroTare);
                        }
                        if ui.button(Tr::GyroTareClear.get(lang)).clicked() {
                            let _ = engine.send(EngineCommand::ClearGyroTare);
                        }
                        let [bx, by, bz] = snap.gyro_tare_bias_dps;
                        ui.label(
                            RichText::new(format!(
                                "Software Tare Bias: ({bx:+.3}, {by:+.3}, {bz:+.3}) deg/s"
                            ))
                            .monospace()
                            .size(11.0),
                        );
                    });
                    if snap.gyro_tare_active {
                        ui.add(
                            ProgressBar::new(snap.gyro_tare_progress)
                                .text("Keep DualSense flat & still on desk (2.0s)..."),
                        );
                    }
                });

                if !self.status_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.colored_label(palette.accent_cyan, &self.status_msg);
                }
            });
        });
    }
}
