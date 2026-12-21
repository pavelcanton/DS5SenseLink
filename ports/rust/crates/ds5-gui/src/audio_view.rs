//! Pro Tab 3 — Audio-to-Haptics Studio matching `docs/screenshots/audio_haptics.png`:
//! Live 4-ch USB WASAPI / BT 0x32 stream, QW-FEAT-01 28 Hz Subsonic HPF & 3-Band VCM EQ
//! (55/120/260 Hz), Studio DSP v2, `egui_plot` VCM Oscilloscope, 16-Band FFT, Mic DSP, and A2T.

use ds5_audio::{
    HapticsConfig, HapticsMode, LiveHapticsStatus, LiveSinkMode, MicDspConfig, MicDspProcessor,
    ProcessLoopbackMode,
};
use ds5_core::{AudioTriggerConfig, EngineCommand, EngineHandle, EngineSnapshot};
use egui::{Color32, CornerRadius, Pos2, Rect, RichText, Stroke, StrokeKind, Ui, Vec2};
use egui_plot::{Line, Plot, PlotPoints};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, pill_badge};

const BAND_LABELS: [&str; 16] = [
    "25", "40", "63", "85", "110", "140", "180", "220", "280", "350", "450", "600", "800", "1.1k",
    "1.6k", "2.4k",
];

#[derive(Default)]
pub(crate) struct AudioViewState {
    haptics_draft: HapticsConfig,
    a2t_draft: AudioTriggerConfig,
    mic_draft: MicDspConfig,
    mic_status_msg: String,
    loopback_mode: ProcessLoopbackMode,
    initialized: bool,
}

impl AudioViewState {
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        if !self.initialized {
            self.haptics_draft = snap.settings.haptics.clone();
            self.a2t_draft = snap.a2t_config.clone();
            self.initialized = true;
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                // Left Card: Live Audio-to-Haptics Stream + QW-FEAT-01 28 Hz HPF & 3-Band VCM EQ
                card_frame(palette).show(&mut cols[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(Tr::AudioHapticsTitle.get(lang))
                                .size(14.0)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (bg, fg, lbl) = if snap.haptics_status.running {
                                (palette.ok.gamma_multiply(0.18), palette.ok, "LIVE")
                            } else {
                                (palette.bg_elevated, palette.text_muted, "IDLE")
                            };
                            pill_badge(ui, bg, fg, lbl);
                        });
                    });
                    ui.add_space(4.0);

                    ui.horizontal(|ui| {
                        let start_btn = egui::Button::new(
                            RichText::new(Tr::StartHaptics.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add(start_btn).clicked() {
                            let _ = engine.send(EngineCommand::StartHaptics {
                                mode: LiveSinkMode::Auto,
                                reply: None,
                            });
                        }
                        let stop_btn = egui::Button::new(
                            RichText::new(Tr::StopHaptics.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.danger_fill);
                        if ui.add(stop_btn).clicked() {
                            let _ = engine.send(EngineCommand::StopHaptics);
                        }
                    });

                    ui.add_space(6.0);
                    let mut changed = false;
                    let cfg = &mut self.haptics_draft;
                    ui.horizontal_wrapped(|ui| {
                        changed |= ui
                            .checkbox(&mut cfg.audio_to_haptics_enabled, "Audio-to-Haptics")
                            .changed();
                        changed |= ui
                            .checkbox(&mut cfg.rumble_to_vcm_enabled, "Rumble-to-VCM")
                            .changed();
                        changed |= ui
                            .checkbox(&mut cfg.dsp_v2_enabled, "Studio DSP v2")
                            .changed();
                    });
                    // QW-FEAT-01: 28 Hz Subsonic HPF checkbox (always accessible, protects VCM voice coils!)
                    changed |= ui
                        .checkbox(&mut cfg.hpf_subsonic_enabled, Tr::SubsonicHpfLabel.get(lang))
                        .changed();

                    egui::Grid::new("audio_dsp_grid")
                        .num_columns(2)
                        .spacing([10.0, 5.0])
                        .show(ui, |ui| {
                            let x_lbl = ui.label("Crossover LPF (Hz)");
                            changed |= ui
                                .add(egui::Slider::new(&mut cfg.crossover_hz, 40.0..=500.0))
                                .labelled_by(x_lbl.id)
                                .changed();
                            ui.end_row();

                            let g_lbl = ui.label("Haptics Gain");
                            changed |= ui
                                .add(egui::Slider::new(&mut cfg.haptics_gain, 0.0..=3.0))
                                .labelled_by(g_lbl.id)
                                .changed();
                            ui.end_row();

                            ui.label("Mode");
                            ui.horizontal(|ui| {
                                if ui
                                    .selectable_label(
                                        cfg.haptics_mode == HapticsMode::Standard,
                                        "Standard",
                                    )
                                    .clicked()
                                {
                                    cfg.haptics_mode = HapticsMode::Standard;
                                    changed = true;
                                }
                                if ui
                                    .selectable_label(
                                        cfg.haptics_mode == HapticsMode::TransientCenterDuck,
                                        "Transient + Duck",
                                    )
                                    .clicked()
                                {
                                    cfg.haptics_mode = HapticsMode::TransientCenterDuck;
                                    changed = true;
                                }
                            });
                            ui.end_row();
                        });

                    ui.separator();
                    // QW-FEAT-01: Dedicated 3-Band VCM Equalizer (55 Hz Sub / 120 Hz Punch / 260 Hz Crisp)
                    ui.label(
                        RichText::new(Tr::VcmEqTitle.get(lang))
                            .color(palette.accent_cyan)
                            .strong(),
                    );
                    egui::Grid::new("vcm_eq_grid")
                        .num_columns(2)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            let sub_lbl = ui.label("Sub-Bass 55 Hz (dB)");
                            changed |= ui
                                .add(egui::Slider::new(&mut cfg.eq_sub_db, -12.0..=12.0))
                                .labelled_by(sub_lbl.id)
                                .changed();
                            ui.end_row();

                            let punch_lbl = ui.label("Impact Punch 120 Hz (dB)");
                            changed |= ui
                                .add(egui::Slider::new(&mut cfg.eq_punch_db, -12.0..=12.0))
                                .labelled_by(punch_lbl.id)
                                .changed();
                            ui.end_row();

                            let crisp_lbl = ui.label("Presence Crisp 260 Hz (dB)");
                            changed |= ui
                                .add(egui::Slider::new(&mut cfg.eq_texture_db, -12.0..=12.0))
                                .labelled_by(crisp_lbl.id)
                                .changed();
                            ui.end_row();
                        });

                    if changed {
                        let _ = engine.send(EngineCommand::UpdateHapticsConfig {
                            config: Box::new(self.haptics_draft.clone()),
                            reply: None,
                        });
                    }

                    ui.add_space(6.0);
                    // VCM Oscilloscope via egui_plot
                    let pts: PlotPoints<'_> = snap
                        .vcm_history
                        .iter()
                        .enumerate()
                        .map(|(i, &v)| [i as f64, f64::from(v)])
                        .collect();
                    Plot::new("vcm_oscilloscope")
                        .height(95.0)
                        .include_y(0.0)
                        .include_y(1.0)
                        .allow_drag(false)
                        .allow_zoom(false)
                        .allow_scroll(false)
                        .show(ui, |pui| {
                            pui.line(Line::new("VCM Peak", pts).color(palette.ds_r2_fill).width(1.8));
                        });
                });

                // Right Card: 16-Band FFT Visualizer + Mic DSP + Audio-to-Trigger
                card_frame(palette).show(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new("16-Band VCM Spectrum FFT")
                            .size(14.0)
                            .strong(),
                    );
                    draw_fft_visualizer(ui, palette, &snap.haptics_status);

                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(RichText::new(Tr::AudioTriggerTitle.get(lang)).strong());
                    let mut a2t_changed = false;
                    a2t_changed |= ui
                        .checkbox(&mut self.a2t_draft.enabled, "Enable Audio-to-Trigger Recoil")
                        .changed();
                    a2t_changed |= ui
                        .add(
                            egui::Slider::new(&mut self.a2t_draft.threshold, 0.05..=0.95)
                                .text("Threshold"),
                        )
                        .changed();
                    if a2t_changed {
                        let _ = engine.send(EngineCommand::UpdateAudioTriggerConfig {
                            config: self.a2t_draft.clone(),
                            reply: None,
                        });
                    }
                    ui.label(format!(
                        "EMA Floor: {:.3} | Fires: {}",
                        snap.a2t_ema_floor, snap.a2t_fire_count
                    ));

                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(RichText::new("Process Loopback Target").strong());
                    ui.horizontal_wrapped(|ui| {
                        let pid_lbl = ui.label("Audio PID:");
                        let selected_txt = match snap.manual_audio_pid {
                            Some(pid) => snap
                                .running_exes
                                .iter()
                                .find(|(p, _)| *p == pid)
                                .map(|(p, n)| format!("{n} (PID {p})"))
                                .unwrap_or_else(|| format!("PID {pid}")),
                            None => "Auto (System / Active Game)".to_string(),
                        };
                        egui::ComboBox::from_id_salt("audio_process_pid")
                            .selected_text(selected_txt)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(snap.manual_audio_pid.is_none(), "Auto")
                                    .clicked()
                                {
                                    let _ = engine.send(EngineCommand::SetManualAudioPid {
                                        pid: None,
                                        mode: self.loopback_mode,
                                    });
                                }
                                for (pid, exe) in snap.running_exes.iter().take(24) {
                                    let label = format!("{exe} ({pid})");
                                    if ui
                                        .selectable_label(snap.manual_audio_pid == Some(*pid), label)
                                        .clicked()
                                    {
                                        let _ = engine.send(EngineCommand::SetManualAudioPid {
                                            pid: Some(*pid),
                                            mode: self.loopback_mode,
                                        });
                                    }
                                }
                            })
                            .response
                            .labelled_by(pid_lbl.id);
                        if ui
                            .selectable_label(
                                self.loopback_mode == ProcessLoopbackMode::IncludeTree,
                                "Include",
                            )
                            .clicked()
                        {
                            self.loopback_mode = ProcessLoopbackMode::IncludeTree;
                            let _ = engine.send(EngineCommand::SetManualAudioPid {
                                pid: snap.manual_audio_pid,
                                mode: self.loopback_mode,
                            });
                        }
                        if ui
                            .selectable_label(
                                self.loopback_mode == ProcessLoopbackMode::ExcludeTree,
                                "Exclude",
                            )
                            .clicked()
                        {
                            self.loopback_mode = ProcessLoopbackMode::ExcludeTree;
                            let _ = engine.send(EngineCommand::SetManualAudioPid {
                                pid: snap.manual_audio_pid,
                                mode: self.loopback_mode,
                            });
                        }
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(RichText::new(Tr::MicDspTitle.get(lang)).strong());
                    let mut mic_changed = false;
                    ui.horizontal_wrapped(|ui| {
                        mic_changed |= ui
                            .checkbox(&mut self.mic_draft.enabled, "Enable Mic DSP")
                            .changed();
                        if ui.small_button("Speech Preset").clicked() {
                            self.mic_draft.hpf_cutoff_hz = 100.0;
                            self.mic_draft.open_threshold_db = -38.0;
                            self.mic_draft.close_threshold_db = -44.0;
                            self.mic_draft.boost_db = 6.0;
                            mic_changed = true;
                        }
                        if ui.small_button("Noise Suppress Preset").clicked() {
                            self.mic_draft.hpf_cutoff_hz = 140.0;
                            self.mic_draft.open_threshold_db = -30.0;
                            self.mic_draft.close_threshold_db = -38.0;
                            self.mic_draft.boost_db = 3.0;
                            mic_changed = true;
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        mic_changed |= ui
                            .add(
                                egui::Slider::new(&mut self.mic_draft.hpf_cutoff_hz, 40.0..=300.0)
                                    .text("HPF Hz"),
                            )
                            .changed();
                        mic_changed |= ui
                            .add(
                                egui::Slider::new(
                                    &mut self.mic_draft.open_threshold_db,
                                    -60.0..=-10.0,
                                )
                                .text("Open dBFS"),
                            )
                            .changed();
                        mic_changed |= ui
                            .add(
                                egui::Slider::new(
                                    &mut self.mic_draft.close_threshold_db,
                                    -70.0..=-15.0,
                                )
                                .text("Close dBFS"),
                            )
                            .changed();
                        mic_changed |= ui
                            .add(
                                egui::Slider::new(&mut self.mic_draft.boost_db, 0.0..=18.0)
                                    .text("Boost dB"),
                            )
                            .changed();
                    });
                    if mic_changed {
                        if self.mic_draft.close_threshold_db >= self.mic_draft.open_threshold_db {
                            self.mic_draft.close_threshold_db =
                                (self.mic_draft.open_threshold_db - 4.0).max(-70.0);
                        }
                        self.mic_status_msg = match MicDspProcessor::new(self.mic_draft.clone()) {
                            Ok(_) => format!(
                                "Mic DSP validated (HPF {:.0} Hz, gate {:.0}/{:.0} dBFS, +{:.0} dB)",
                                self.mic_draft.hpf_cutoff_hz,
                                self.mic_draft.open_threshold_db,
                                self.mic_draft.close_threshold_db,
                                self.mic_draft.boost_db
                            ),
                            Err(e) => format!("Mic DSP config error: {e}"),
                        };
                    }
                    if !self.mic_status_msg.is_empty() {
                        ui.label(
                            RichText::new(&self.mic_status_msg)
                                .color(palette.accent_cyan)
                                .size(11.0),
                        );
                    }
                    if let Some(ref err) = snap.haptics_status.last_error {
                        ui.add_space(4.0);
                        ui.colored_label(palette.warn, format!("Audio notice: {err}"));
                    }
                });
            });
        });
    }
}

fn draw_fft_visualizer(ui: &mut Ui, palette: &Palette, status: &LiveHapticsStatus) {
    let width = ui.available_width().clamp(260.0, 560.0);
    let height = 112.0_f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(9), palette.bg_input);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0, palette.border),
        StrokeKind::Inside,
    );

    let pad_x = 10.0_f32;
    let pad_top = 18.0_f32;
    let pad_bottom = 18.0_f32;
    let inner_w = (rect.width() - pad_x * 2.0).max(16.0);
    let inner_h = (rect.height() - pad_top - pad_bottom).max(16.0);
    let gap = 3.5_f32;
    let bar_w = ((inner_w - gap * 15.0) / 16.0).max(4.0);

    for (idx, &mag) in status.spectrum_16.iter().enumerate() {
        let clamped = if mag.is_finite() {
            mag.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let x0 = rect.left() + pad_x + (idx as f32) * (bar_w + gap);
        let y_bot = rect.bottom() - pad_bottom;
        let bar_h = (clamped * inner_h).max(2.0);
        let bar_rect =
            Rect::from_min_max(Pos2::new(x0, y_bot - bar_h), Pos2::new(x0 + bar_w, y_bot));

        let color = if idx < 4 {
            palette.accent_blue
        } else if idx < 10 {
            palette.accent_cyan
        } else {
            Color32::from_rgb(139, 92, 246)
        };
        painter.rect_filled(bar_rect, CornerRadius::same(2), color);

        if idx % 2 == 0 {
            painter.text(
                Pos2::new(x0 + bar_w * 0.5, rect.bottom() - 8.0),
                egui::Align2::CENTER_CENTER,
                BAND_LABELS[idx],
                egui::FontId::monospace(8.5),
                palette.text_muted,
            );
        }
    }

    painter.text(
        Pos2::new(rect.left() + 10.0, rect.top() + 9.0),
        egui::Align2::LEFT_CENTER,
        format!(
            "VCM L:{:.2} R:{:.2} | Peak:{:.2} | Frames:{}",
            status.vcm_rms_left, status.vcm_rms_right, status.vcm_peak, status.frames_processed
        ),
        egui::FontId::monospace(9.5),
        palette.text_muted,
    );
}
