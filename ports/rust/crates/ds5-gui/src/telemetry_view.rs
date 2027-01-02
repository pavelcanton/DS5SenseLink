//! Pro Tab 4 — Racing Telemetry & CemuHook/DSU Motion Server (`BUG-028`, `BUG-030`,
//! `CONCURRENCY-012`, `PERF-013`, `QW-UI-02..05`):
//! - `ImuFilterConfig` drag-guarded draft state committing once on release (`BUG-030`, `PERF-013`)
//! - Dynamic `max_rpm` from live `snap.telemetry_frame` + `is_finite()` guards + AccessKit progress label (`BUG-030`, `QW-UI-03`)
//! - Embeds live 3D Gyro Horizon HUD inside Telemetry tab (`QW-UI-04`)
//! - Confirmation modal + 1-click Undo safeguard around `Clear Tare` (`QW-UI-05`)
//! - Non-blocking `ManagedWorker` for `StartDsu` and `StartTelemetry` (`CONCURRENCY-012`).

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_telemetry::{GyroActivationGate, ImuFilterConfig, TelemetryFrame, TelemetrySource};
use egui::{ProgressBar, RichText, Ui};

use crate::dualsense_view::draw_gyro_tilt_horizon;
use crate::human_error::{ManagedWorker, WorkerPoll, humanize_core_error, sanitize_ui_message};
use crate::i18n::{Lang, Tr};
use crate::theme::{
    Palette, framed_progress_bar, inner_frame, pill_badge, segment_btn, show_full_width_card,
};

enum TelemetryAsyncOutcome {
    DsuStarted(Result<u16, ds5_core::CoreError>),
    ReceiverStarted(String, Result<(), ds5_core::CoreError>),
}

pub(crate) struct TelemetryViewState {
    sim_speed: f64,
    sim_rpm: f64,
    sim_max_rpm: f64,
    sim_brake: f64,
    sim_abs: bool,
    sim_tc: bool,
    dsu_port: u16,
    imu_draft: ImuFilterConfig,
    last_synced_imu: ImuFilterConfig,
    imu_initialized: bool,
    confirm_clear_tare_open: bool,
    undo_tare_settings: Option<ds5_core::AppSettings>,
    status_msg: String,
    worker: ManagedWorker<TelemetryAsyncOutcome>,
}

impl Default for TelemetryViewState {
    fn default() -> Self {
        Self {
            sim_speed: 195.0,
            sim_rpm: 7200.0,
            sim_max_rpm: 8500.0,
            sim_brake: 0.80,
            sim_abs: true,
            sim_tc: false,
            dsu_port: 26760,
            imu_draft: ImuFilterConfig::default(),
            last_synced_imu: ImuFilterConfig::default(),
            imu_initialized: false,
            confirm_clear_tare_open: false,
            undo_tare_settings: None,
            status_msg: String::new(),
            worker: ManagedWorker::default(),
        }
    }
}

impl TelemetryViewState {
    pub(crate) fn clear_status_msg(&mut self) {
        self.status_msg.clear();
    }

    fn sync_imu_draft(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        if ctx.dragged_id().is_some() && self.imu_initialized {
            return;
        }
        let snap_cfg = ImuFilterConfig {
            drift_calibration: snap.settings.dsu_drift_calibration,
            one_euro_filter: snap.settings.dsu_one_euro_filter,
            activation_gate: snap.settings.dsu_gyro_activation_gate,
            gyro_deadzone_dps: if snap.settings.dsu_gyro_deadzone_dps.is_finite() {
                snap.settings.dsu_gyro_deadzone_dps.clamp(0.0, 15.0)
            } else {
                0.0
            },
            gyro_tare_bias_dps: [0.0; 3],
        };
        if !self.imu_initialized || snap_cfg != self.last_synced_imu {
            self.imu_draft = snap_cfg;
            self.last_synced_imu = snap_cfg;
            self.imu_initialized = true;
        }
    }

    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        self.sync_imu_draft(ui.ctx(), snap);
        match self.worker.poll() {
            WorkerPoll::Ready(TelemetryAsyncOutcome::DsuStarted(Ok(p))) => {
                self.status_msg = match lang {
                    Lang::Ru => format!("DSU сервер запущен на 127.0.0.1:{p}"),
                    Lang::En => format!("DSU bound on 127.0.0.1:{p}"),
                };
            }
            WorkerPoll::Ready(TelemetryAsyncOutcome::ReceiverStarted(name, Ok(()))) => {
                self.status_msg = match lang {
                    Lang::Ru => format!("Приёмник телеметрии «{name}» запущен"),
                    Lang::En => format!("Telemetry receiver '{name}' started"),
                };
            }
            WorkerPoll::Ready(TelemetryAsyncOutcome::DsuStarted(Err(e)))
            | WorkerPoll::Ready(TelemetryAsyncOutcome::ReceiverStarted(_, Err(e))) => {
                self.status_msg = humanize_core_error(lang, &e);
            }
            WorkerPoll::Failed(err) => {
                self.status_msg = sanitize_ui_message(&err);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }

        let busy = self.worker.is_busy();
        egui::ScrollArea::vertical().show(ui, |ui| {
            // BUG-030: Display `snap.last_error` in Telemetry view (e.g. gyro tare rejection / UDP error)
            if let Some(ref err) = snap.last_error {
                ui.colored_label(palette.warn, sanitize_ui_message(err));
                ui.add_space(4.0);
            }

            if ui.available_width() >= 980.0 {
                ui.columns(2, |cols| {
                    self.draw_receivers_card(&mut cols[0], palette, lang, snap, engine, busy);
                    self.draw_simulator_card(&mut cols[1], palette, lang, engine);
                });
            } else {
                self.draw_receivers_card(ui, palette, lang, snap, engine, busy);
                ui.add_space(8.0);
                self.draw_simulator_card(ui, palette, lang, engine);
            }

            ui.add_space(8.0);
            self.draw_dsu_motion_card(ui, palette, lang, snap, engine, busy);
        });

        // QW-UI-03 / QW-UI-05: Focus-trapped egui::Modal confirmation for Clear Tare with Esc dismissal!
        if self.confirm_clear_tare_open {
            let modal_resp =
                egui::Modal::new(egui::Id::unique("confirm_clear_gyro_tare_modal")).show(ui.ctx(), |ui| {
                    ui.set_max_width(420.0);
                    ui.strong(Tr::ConfirmActionTitle.get(lang));
                    ui.add_space(4.0);
                    ui.label(match lang {
                        Lang::Ru => "Сбросить сохранённую программную калибровку нуля гироскопа?",
                        Lang::En => "Clear the saved software zero-bias gyro tare for this controller?",
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let confirm_btn = egui::Button::new(
                            RichText::new(Tr::GyroTareClear.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.danger_fill);
                        if ui.add(confirm_btn).clicked() {
                            self.undo_tare_settings = Some(snap.settings.clone());
                            let _ = engine.send(EngineCommand::ClearGyroTare);
                            self.status_msg = match lang {
                                Lang::Ru => "Тара гироскопа сброшена (доступна отмена)".into(),
                                Lang::En => "Software gyro tare cleared (Undo available)".into(),
                            };
                            self.confirm_clear_tare_open = false;
                        }
                        if ui.button(Tr::Cancel.get(lang)).clicked() {
                            self.confirm_clear_tare_open = false;
                        }
                    });
                },
            );
            if modal_resp.should_close() {
                self.confirm_clear_tare_open = false;
            }
        }
    }

    fn draw_dsu_motion_card(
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
                ui.label(RichText::new(Tr::DsuTitle.get(lang)).size(14.5).strong());
                pill_badge(
                    ui,
                    palette.accent_blue.gamma_multiply(0.18),
                    palette.accent_cyan,
                    "127.0.0.1 · Zero-NVS",
                );
                if busy {
                    ui.spinner();
                }
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                let dsu_lbl = ui.label(match lang {
                    Lang::Ru => "UDP-порт:",
                    Lang::En => "UDP Port:",
                });
                ui.add(egui::DragValue::new(&mut self.dsu_port).range(1024..=65535))
                    .labelled_by(dsu_lbl.id);
                if !snap.dsu_running {
                    let btn = egui::Button::new(
                        RichText::new(Tr::StartDsuBtn.get(lang))
                            .color(palette.text_on_accent)
                            .strong(),
                    )
                    .fill(palette.accent_blue);
                    if ui.add_enabled(!busy, btn).clicked() {
                        let port = self.dsu_port;
                        let eng = engine.clone();
                        let _ = self.worker.spawn(ui.ctx(), "ds5-start-dsu", move |_| {
                            TelemetryAsyncOutcome::DsuStarted(eng.request(|reply| {
                                EngineCommand::StartDsu {
                                    port,
                                    reply: Some(reply),
                                }
                            }))
                        });
                    }
                } else if ui.button(Tr::StopDsuBtn.get(lang)).clicked() {
                    let _ = engine.send(EngineCommand::StopDsu);
                }
                ui.label(match lang {
                    Lang::Ru => format!(
                        "Клиентов: {} | Порт: {}",
                        snap.dsu_clients, snap.dsu_bound_port
                    ),
                    Lang::En => format!(
                        "Clients: {} | Bound: {}",
                        snap.dsu_clients, snap.dsu_bound_port
                    ),
                });
            });

            ui.add_space(6.0);
            // QW-UI-04: Embed live 3D Gyro Horizon HUD alongside DSU filter controls!
            ui.horizontal_wrapped(|ui| {
                draw_gyro_tilt_horizon(ui, palette, snap.imu_euler_deg);
                ui.vertical(|ui| {
                    let mut commit_imu = false;
                    ui.horizontal_wrapped(|ui| {
                        commit_imu |= ui
                            .checkbox(
                                &mut self.imu_draft.drift_calibration,
                                Tr::StationaryDriftCal.get(lang),
                            )
                            .changed();
                        commit_imu |= ui
                            .checkbox(
                                &mut self.imu_draft.one_euro_filter,
                                Tr::OneEuroFilter.get(lang),
                            )
                            .changed();
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(Tr::GyroGateLabel.get(lang));
                        let gates: [(&str, GyroActivationGate); 4] = match lang {
                            Lang::Ru => [
                                ("Всегда", GyroActivationGate::Always),
                                ("Удерж. L2", GyroActivationGate::L2Hold),
                                ("Тачпад", GyroActivationGate::TouchpadTouch),
                                ("Лепесток Edge", GyroActivationGate::EdgePaddle),
                            ],
                            Lang::En => [
                                ("Always", GyroActivationGate::Always),
                                ("L2 Hold", GyroActivationGate::L2Hold),
                                ("Touchpad", GyroActivationGate::TouchpadTouch),
                                ("Edge Paddle", GyroActivationGate::EdgePaddle),
                            ],
                        };
                        for (lbl, gate) in gates {
                            if segment_btn(
                                ui,
                                palette,
                                self.imu_draft.activation_gate == gate,
                                lbl,
                            )
                            .clicked()
                            {
                                self.imu_draft.activation_gate = gate;
                                commit_imu = true;
                            }
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        let dz_lbl = ui.label(Tr::GyroDeadzoneLabel.get(lang));
                        let dz_resp = ui
                            .add(egui::Slider::new(
                                &mut self.imu_draft.gyro_deadzone_dps,
                                0.0..=15.0,
                            ))
                            .labelled_by(dz_lbl.id);
                        commit_imu |=
                            dz_resp.drag_stopped() || (dz_resp.changed() && !dz_resp.dragged());
                    });
                    if commit_imu {
                        self.last_synced_imu = self.imu_draft;
                        let _ = engine.send(EngineCommand::SetDsuFilterConfig {
                            config: self.imu_draft,
                        });
                    }
                });
            });

            ui.add_space(4.0);
            inner_frame(palette).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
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
                    let has_nonzero_tare = snap
                        .gyro_tare_bias_dps
                        .iter()
                        .any(|v| v.is_finite() && v.abs() > 1e-6);
                    if ui
                        .add_enabled(has_nonzero_tare, egui::Button::new(Tr::GyroTareClear.get(lang)))
                        .clicked()
                    {
                        self.confirm_clear_tare_open = true;
                    }
                    if let Some(ref prev_settings) = self.undo_tare_settings.clone()
                        && ui.small_button(Tr::UndoAction.get(lang)).clicked()
                    {
                        let _ = engine.send(EngineCommand::UpdateSettings {
                            settings: Box::new(prev_settings.clone()),
                            reply: None,
                        });
                        self.undo_tare_settings = None;
                        self.status_msg = match lang {
                            Lang::Ru => "Предыдущая калибровка тары восстановлена".into(),
                            Lang::En => "Restored previous gyro tare bias".into(),
                        };
                    }
                    let bx = if snap.gyro_tare_bias_dps[0].is_finite() {
                        snap.gyro_tare_bias_dps[0]
                    } else {
                        0.0
                    };
                    let by = if snap.gyro_tare_bias_dps[1].is_finite() {
                        snap.gyro_tare_bias_dps[1]
                    } else {
                        0.0
                    };
                    let bz = if snap.gyro_tare_bias_dps[2].is_finite() {
                        snap.gyro_tare_bias_dps[2]
                    } else {
                        0.0
                    };
                    ui.label(
                        RichText::new(match lang {
                            Lang::Ru => {
                                format!("Тара: ({bx:+.3}, {by:+.3}, {bz:+.3}) град/с")
                            }
                            Lang::En => {
                                format!("Tare: ({bx:+.3}, {by:+.3}, {bz:+.3}) deg/s")
                            }
                        })
                        .monospace()
                        .size(11.0),
                    );
                });
                if snap.gyro_tare_active {
                    let prog = if snap.gyro_tare_progress.is_finite() {
                        snap.gyro_tare_progress.clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    framed_progress_bar(
                        ui,
                        palette,
                        ProgressBar::new(prog).text(match lang {
                            Lang::Ru => "Держите DualSense неподвижно на столе (2.0с)...",
                            Lang::En => "Keep DualSense flat & still on desk (2.0s)...",
                        }),
                    );
                }
            });

            if !self.status_msg.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(palette.accent_cyan, &self.status_msg);
            }
        });
    }

    fn draw_receivers_card(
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
                    RichText::new(Tr::TelemetryTitle.get(lang))
                        .size(14.0)
                        .strong(),
                );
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
                    snap.telemetry_source.as_deref().unwrap_or(match lang {
                        Lang::Ru => "ОЖИДАНИЕ",
                        Lang::En => "IDLE",
                    }),
                );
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
                    if segment_btn(ui, palette, active, src.as_str()).clicked() && !busy {
                        if active {
                            let _ = engine.send(EngineCommand::StopTelemetry);
                        } else {
                            let name = src.as_str().to_string();
                            let eng = engine.clone();
                            let _ =
                                self.worker
                                    .spawn(ui.ctx(), "ds5-start-telemetry", move |_| {
                                        TelemetryAsyncOutcome::ReceiverStarted(
                                            name,
                                            eng.request(|reply| EngineCommand::StartTelemetry {
                                                source: src,
                                                port_override: None,
                                                reply: Some(reply),
                                            }),
                                        )
                                    });
                        }
                    }
                }
            });
            ui.add_space(6.0);
            // BUG-030: dynamic `max_rpm` from `snap.telemetry_frame` + strict `is_finite()` guards!
            let speed = if snap.telemetry_speed_kmh.is_finite() {
                snap.telemetry_speed_kmh.max(0.0)
            } else {
                0.0
            };
            let rpm = if snap.telemetry_rpm.is_finite() {
                snap.telemetry_rpm.max(0.0)
            } else {
                0.0
            };
            let frame_max_rpm = snap
                .telemetry_frame
                .as_ref()
                .map(|f| f.max_rpm as f32)
                .filter(|m| m.is_finite() && *m >= 1000.0)
                .unwrap_or(self.sim_max_rpm as f32)
                .max(rpm.max(1000.0));
            let rpm_frac = (rpm / frame_max_rpm).clamp(0.0, 1.0);
            let rpm_lbl = ui.label(match lang {
                Lang::Ru => format!("Скорость: {speed:.0} км/ч | Обороты: {rpm:.0} / {frame_max_rpm:.0} RPM"),
                Lang::En => format!("Speed: {speed:.0} km/h | RPM: {rpm:.0} / {frame_max_rpm:.0}"),
            });
            let pb = framed_progress_bar(
                ui,
                palette,
                ProgressBar::new(rpm_frac)
                    .desired_height(8.0)
                    .fill(palette.accent_blue),
            )
            .labelled_by(rpm_lbl.id);
            pb.widget_info(move || {
                egui::WidgetInfo::labeled(
                    egui::Role::ProgressIndicator,
                    true,
                    format!("Engine RPM {rpm:.0} of {frame_max_rpm:.0}"),
                )
            });
        });
    }

    fn draw_simulator_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        engine: &EngineHandle,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.label(
                RichText::new(Tr::TelemetrySimTitle.get(lang))
                    .size(14.0)
                    .strong(),
            );
            let (speed_txt, brake_txt, max_rpm_txt) = match lang {
                Lang::Ru => ("км/ч", "Тормоз", "Макс. RPM"),
                Lang::En => ("km/h", "Brake", "Max RPM"),
            };
            ui.add(egui::Slider::new(&mut self.sim_speed, 0.0..=360.0).text(speed_txt));
            ui.add(egui::Slider::new(&mut self.sim_max_rpm, 3000.0..=18000.0).text(max_rpm_txt));
            if self.sim_rpm > self.sim_max_rpm {
                self.sim_rpm = self.sim_max_rpm;
            }
            ui.add(egui::Slider::new(&mut self.sim_rpm, 800.0..=self.sim_max_rpm).text("RPM"));
            ui.add(egui::Slider::new(&mut self.sim_brake, 0.0..=1.0).text(brake_txt));
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.sim_abs, "ABS (L2)");
                ui.checkbox(&mut self.sim_tc, "TC Slip (R2)");
            });
            ui.horizontal_wrapped(|ui| {
                let send_btn = egui::Button::new(
                    RichText::new(Tr::SendTelemetryFrame.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.accent_blue);
                if ui.add(send_btn).clicked() {
                    let mut frame = TelemetryFrame::inactive(TelemetrySource::Forza, "sim");
                    frame.is_race_on = true;
                    frame.speed_kmh = if self.sim_speed.is_finite() {
                        self.sim_speed
                    } else {
                        0.0
                    };
                    frame.max_rpm = if self.sim_max_rpm.is_finite() {
                        self.sim_max_rpm.max(1000.0)
                    } else {
                        8500.0
                    };
                    frame.rpm = if self.sim_rpm.is_finite() {
                        self.sim_rpm.clamp(0.0, frame.max_rpm)
                    } else {
                        0.0
                    };
                    frame.gear = 4;
                    frame.brake = if self.sim_brake.is_finite() {
                        self.sim_brake.clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    frame.abs_active = self.sim_abs;
                    frame.tc_active = self.sim_tc;
                    let _ = engine.send(EngineCommand::InjectTelemetryFrame { frame });
                }
                if ui.button(Tr::PauseTelemetryFrame.get(lang)).clicked() {
                    let frame = TelemetryFrame::inactive(TelemetrySource::Forza, "sim");
                    let _ = engine.send(EngineCommand::InjectTelemetryFrame { frame });
                }
            });
        });
    }
}
