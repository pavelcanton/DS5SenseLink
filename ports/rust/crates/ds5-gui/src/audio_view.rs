//! Pro Tab 3 — Audio-to-Haptics Studio (`BUG-028`, `BUG-030`, `CONCURRENCY-012`, `MATH-006`,
//! `PERF-013`, `SEC-011`, `QW-UI-02`, `QW-UI-03`):
//! - 16-Band logarithmic FFT aligned with `ds5-audio::SpectrumAnalyzer16` (`25 Hz .. 2.4 kHz`, `MATH-006`)
//! - Drag-guarded draft sliders committing once on release (`PERF-013`) and clamping `crossover_hz > hpf_cutoff_hz` (`BUG-030`)
//! - Non-blocking `ManagedWorker` for `UpdateMicDspConfig` & passive active-audio-session refresh (`CONCURRENCY-012`)
//! - Filtered searchable user-process & active-audio-session list instead of raw `.take(24)` OS boot processes (`BUG-030`)
//! - Syncs `loopback_mode` from `snap.haptics_status.loopback_mode` and shows accurate Mic DSP disabled status (`BUG-030`)
//! - Scrubs all error strings via `sanitize_ui_message` (`SEC-011`).

use std::collections::HashSet;

use ds5_audio::{
    ActiveAudioSession, ChannelTestTarget, HapticsConfig, HapticsMode, LiveHapticsStatus,
    LiveSinkMode, MicDspConfig, MicDspTelemetry, ProcessLoopbackMode, list_active_audio_sessions,
};
use ds5_core::{AudioTriggerConfig, EngineCommand, EngineHandle, EngineSnapshot};
use egui::{Color32, CornerRadius, Pos2, Rect, RichText, Stroke, StrokeKind, Ui, Vec2};
use egui_plot::{Line, Plot, PlotPoints};

use crate::human_error::{
    ManagedWorker, WorkerPoll, dispatch_settings_preserving_safety, humanize_core_error,
    sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, segment_btn, show_full_width_card};

const BAND_LABELS: [&str; 16] = [
    "25", "40", "63", "85", "110", "140", "180", "220", "280", "350", "450", "600", "800", "1.1k",
    "1.6k", "2.4k",
];

const NOISY_OS_PROCESSES: &[&str] = &[
    "system",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "spoolsv.exe",
    "conhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "dllhost.exe",
    "wudfhost.exe",
    "audiodg.exe",
    "dashost.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
];

pub(crate) fn is_system_noise_exe(exe: &str) -> bool {
    let low = exe.trim().to_ascii_lowercase();
    low.is_empty()
        || !low.ends_with(".exe")
        || NOISY_OS_PROCESSES.iter().any(|&sys| sys == low)
}

#[derive(Default)]
pub(crate) struct AudioViewState {
    haptics_draft: HapticsConfig,
    last_synced_haptics: HapticsConfig,
    a2t_draft: AudioTriggerConfig,
    last_synced_a2t: AudioTriggerConfig,
    mic_draft: MicDspConfig,
    last_synced_mic: MicDspConfig,
    mic_status_msg: String,
    sink_mode_choice: LiveSinkMode,
    loopback_mode: ProcessLoopbackMode,
    last_synced_loopback_mode: ProcessLoopbackMode,
    process_filter: String,
    active_sessions: Vec<ActiveAudioSession>,
    sessions_worker: ManagedWorker<Vec<ActiveAudioSession>>,
    mic_worker: ManagedWorker<Result<(MicDspConfig, MicDspTelemetry), ds5_core::CoreError>>,
    sessions_probed: bool,
    initialized: bool,
}

impl AudioViewState {
    pub(crate) fn clear_status_msg(&mut self) {
        self.mic_status_msg.clear();
    }

    fn sync_drafts(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        let dragging = ctx.dragged_id().is_some();
        if !self.initialized || (!dragging && snap.settings.haptics != self.last_synced_haptics) {
            self.haptics_draft = snap.settings.haptics.clone();
            self.last_synced_haptics = snap.settings.haptics.clone();
        }
        if !self.initialized || (!dragging && snap.a2t_config != self.last_synced_a2t) {
            self.a2t_draft = snap.a2t_config.clone();
            self.last_synced_a2t = snap.a2t_config.clone();
        }
        if !self.initialized || (!dragging && snap.mic_dsp_config != self.last_synced_mic) {
            self.mic_draft = snap.mic_dsp_config.clone();
            self.last_synced_mic = snap.mic_dsp_config.clone();
        }
        // BUG-030: sync loopback_mode from live engine status
        if !self.initialized || snap.haptics_status.loopback_mode != self.last_synced_loopback_mode
        {
            self.loopback_mode = snap.haptics_status.loopback_mode;
            self.last_synced_loopback_mode = snap.haptics_status.loopback_mode;
        }
        self.initialized = true;
    }

    fn poll_workers(&mut self, ctx: &egui::Context, lang: Lang) {
        if !self.sessions_probed && !self.sessions_worker.is_busy() {
            self.sessions_probed = true;
            let _ = self
                .sessions_worker
                .spawn(ctx, "ds5-audio-sessions", |_| {
                    list_active_audio_sessions(0.0005)
                });
        }
        if let WorkerPoll::Ready(list) = self.sessions_worker.poll() {
            self.active_sessions = list;
        }
        match self.mic_worker.poll() {
            WorkerPoll::Ready(Ok((cfg, telem))) => {
                // BUG-030: accurately report disabled vs active Mic DSP status!
                self.mic_status_msg = if cfg.enabled {
                    match lang {
                        Lang::Ru => format!(
                            "Mic DSP включён и сохранён (HPF {:.0} Гц, гейт {:.0}/{:.0} dBFS, +{:.0} дБ, вых {:.1} dBFS)",
                            cfg.hpf_cutoff_hz,
                            cfg.open_threshold_db,
                            cfg.close_threshold_db,
                            cfg.boost_db,
                            telem.output_rms_db,
                        ),
                        Lang::En => format!(
                            "Mic DSP active & saved (HPF {:.0} Hz, gate {:.0}/{:.0} dBFS, +{:.0} dB, out {:.1} dBFS)",
                            cfg.hpf_cutoff_hz,
                            cfg.open_threshold_db,
                            cfg.close_threshold_db,
                            cfg.boost_db,
                            telem.output_rms_db,
                        ),
                    }
                } else {
                    match lang {
                        Lang::Ru => "Mic DSP выключен (настройки сохранены)".into(),
                        Lang::En => "Mic DSP disabled (settings saved)".into(),
                    }
                };
            }
            WorkerPoll::Ready(Err(e)) => {
                self.mic_status_msg = humanize_core_error(lang, &e);
            }
            WorkerPoll::Failed(err) => {
                self.mic_status_msg = sanitize_ui_message(&err);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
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
        self.sync_drafts(ui.ctx(), snap);
        self.poll_workers(ui.ctx(), lang);

        egui::ScrollArea::vertical().show(ui, |ui| {
            if ui.available_width() >= 980.0 {
                ui.columns(2, |cols| {
                    self.draw_haptics_card(&mut cols[0], palette, lang, snap, engine);
                    self.draw_fft_and_mic_card(&mut cols[1], palette, lang, snap, engine);
                });
            } else {
                self.draw_haptics_card(ui, palette, lang, snap, engine);
                ui.add_space(8.0);
                self.draw_fft_and_mic_card(ui, palette, lang, snap, engine);
            }
        });
    }

    fn draw_haptics_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::AudioHapticsTitle.get(lang))
                        .size(14.0)
                        .strong(),
                );
                let (bg, fg, lbl) = if snap.haptics_status.running {
                    (
                        palette.ok.gamma_multiply(0.18),
                        palette.ok,
                        match lang {
                            Lang::Ru => "В ЭФИРЕ",
                            Lang::En => "LIVE",
                        },
                    )
                } else {
                    (
                        palette.bg_elevated,
                        palette.text_muted,
                        match lang {
                            Lang::Ru => "ОЖИДАНИЕ",
                            Lang::En => "IDLE",
                        },
                    )
                };
                pill_badge(ui, bg, fg, lbl);
                let sink_pill = match (snap.haptics_status.sink_mode, lang) {
                    (LiveSinkMode::Auto, Lang::Ru) => "Выход: Авто",
                    (LiveSinkMode::Auto, Lang::En) => "Sink: Auto",
                    (LiveSinkMode::Usb4Ch, _) => "USB 4-ch",
                    (LiveSinkMode::Bt0x32, _) => "BT 0x32",
                    (LiveSinkMode::Mock, Lang::Ru) => "Демо-выход",
                    (LiveSinkMode::Mock, Lang::En) => "Sink: Mock",
                };
                pill_badge(ui, palette.bg_elevated, palette.accent_cyan, sink_pill);
                if snap.haptics_status.paused || !snap.haptics_status.pause_reason.trim().is_empty()
                {
                    let reason_txt = if snap.haptics_status.pause_reason.trim().is_empty() {
                        match lang {
                            Lang::Ru => "Пауза потока".to_string(),
                            Lang::En => "Stream paused".to_string(),
                        }
                    } else {
                        sanitize_ui_message(&snap.haptics_status.pause_reason)
                    };
                    pill_badge(
                        ui,
                        palette.warn.gamma_multiply(0.18),
                        palette.warn,
                        &reason_txt,
                    );
                }
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                let start_btn = egui::Button::new(
                    RichText::new(Tr::StartHaptics.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.accent_blue);
                if ui.add(start_btn).clicked() {
                    let _ = engine.send(EngineCommand::StartHaptics {
                        mode: self.sink_mode_choice,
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
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(Tr::LiveSinkModeLabel.get(lang));
                for (mode, lbl) in [
                    (
                        LiveSinkMode::Auto,
                        match lang {
                            Lang::Ru => "Авто",
                            Lang::En => "Auto",
                        },
                    ),
                    (LiveSinkMode::Usb4Ch, "USB 4-ch"),
                    (LiveSinkMode::Bt0x32, "BT 0x32"),
                ] {
                    if segment_btn(ui, palette, self.sink_mode_choice == mode, lbl)
                        .on_hover_text(match (mode, lang) {
                            (LiveSinkMode::Auto, Lang::Ru) => {
                                "Автовыбор: 4-канальный WASAPI по USB-C или TLV 0x32 по Bluetooth"
                            }
                            (LiveSinkMode::Auto, Lang::En) => {
                                "Automatic sink selection: USB 4-ch WASAPI or Bluetooth 0x32 TLV"
                            }
                            (LiveSinkMode::Usb4Ch, Lang::Ru) => {
                                "Принудительно 4-канальный USB WASAPI (требуется USB-кабель с данными)"
                            }
                            (LiveSinkMode::Usb4Ch, Lang::En) => {
                                "Force 4-channel USB WASAPI render sink (requires data-capable USB cable)"
                            }
                            (LiveSinkMode::Bt0x32, Lang::Ru) => {
                                "Принудительно беспроводная хаптика Bluetooth 0x32 TLV (3 кГц)"
                            }
                            (LiveSinkMode::Bt0x32, Lang::En) => {
                                "Force wireless Bluetooth 0x32 TLV haptic streaming (3 kHz)"
                            }
                            (LiveSinkMode::Mock, _) => "Mock",
                        })
                        .clicked()
                    {
                        self.sink_mode_choice = mode;
                    }
                }
            });

            // 4-Channel USB + BT 0x32 Channel Test toolbar
            ui.add_space(6.0);
            inner_frame(palette).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(Tr::ChannelTestTitle.get(lang))
                            .strong()
                            .size(11.5),
                    )
                    .on_hover_text(Tr::ChannelTestHint.get(lang));
                    if snap.channel_test_busy {
                        ui.spinner();
                    }
                });
                let test_enabled = !snap.channel_test_busy && !snap.yield_state.paused;
                ui.horizontal_wrapped(|ui| {
                    let targets: [(ChannelTestTarget, &str); 5] = match lang {
                        Lang::Ru => [
                            (ChannelTestTarget::FrontLeft, "Фронт L"),
                            (ChannelTestTarget::FrontRight, "Фронт R"),
                            (ChannelTestTarget::HapticLeft, "Хаптика L"),
                            (ChannelTestTarget::HapticRight, "Хаптика R"),
                            (ChannelTestTarget::All, "Все"),
                        ],
                        Lang::En => [
                            (ChannelTestTarget::FrontLeft, "Front L"),
                            (ChannelTestTarget::FrontRight, "Front R"),
                            (ChannelTestTarget::HapticLeft, "Haptic L"),
                            (ChannelTestTarget::HapticRight, "Haptic R"),
                            (ChannelTestTarget::All, "All"),
                        ],
                    };
                    for (target, lbl) in targets {
                        let resp = ui
                            .add_enabled(test_enabled, egui::Button::new(lbl).small())
                            .on_hover_text(Tr::ChannelTestHint.get(lang))
                            .on_disabled_hover_text(match lang {
                                Lang::Ru => {
                                    "Недоступно во время паузы/авто-уступки или активного теста каналов"
                                }
                                Lang::En => {
                                    "Unavailable while bridge is paused/yielding or a channel test is running"
                                }
                            });
                        if resp.clicked() {
                            let _ = engine.send(EngineCommand::RunChannelTest {
                                target,
                                reply: None,
                            });
                        }
                    }
                });
                if let Some(ref st) = snap.last_channel_test_status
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

            ui.add_space(6.0);
            let mut commit_haptics = false;
            let cfg = &mut self.haptics_draft;
            let (a2h_lbl, r2v_lbl, dsp2_lbl) = match lang {
                Lang::Ru => ("Звук -> Хаптика", "Вибро -> VCM", "Studio DSP v2"),
                Lang::En => ("Audio-to-Haptics", "Rumble-to-VCM", "Studio DSP v2"),
            };
            ui.horizontal_wrapped(|ui| {
                commit_haptics |= ui
                    .checkbox(&mut cfg.audio_to_haptics_enabled, a2h_lbl)
                    .changed();
                commit_haptics |= ui
                    .checkbox(&mut cfg.rumble_to_vcm_enabled, r2v_lbl)
                    .changed();
                commit_haptics |= ui.checkbox(&mut cfg.dsp_v2_enabled, dsp2_lbl).changed();
            });
            ui.horizontal_wrapped(|ui| {
                commit_haptics |= ui
                    .checkbox(&mut cfg.hpf_subsonic_enabled, Tr::SubsonicHpfLabel.get(lang))
                    .changed();
                let mut hw_lpf = snap.haptic_lpf;
                if ui
                    .checkbox(&mut hw_lpf, Tr::HapticLpfToggle.get(lang))
                    .on_hover_text(Tr::HapticLpfHint.get(lang))
                    .changed()
                {
                    let _ = engine.send(EngineCommand::SetHapticLpf(hw_lpf));
                }
            });

            // BUG-030: strictly clamp `crossover_hz > hpf_cutoff_hz` so HapticsConfig::validate() never fails!
            let min_xover = (cfg.hpf_cutoff_hz + 12.0).clamp(40.0, 480.0);
            if cfg.crossover_hz < min_xover {
                cfg.crossover_hz = min_xover;
            }

            let (xover_lbl_txt, gain_lbl_txt, mode_lbl_txt, std_lbl, duck_lbl) = match lang {
                Lang::Ru => (
                    "Срез LPF (Гц)",
                    "Усиление VCM",
                    "Режим",
                    "Стандарт",
                    "Транзиенты + Duck",
                ),
                Lang::En => (
                    "Crossover LPF (Hz)",
                    "Haptics Gain",
                    "Mode",
                    "Standard",
                    "Transient + Duck",
                ),
            };
            egui::Grid::new("audio_dsp_grid")
                .num_columns(2)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    let x_lbl = ui.label(xover_lbl_txt);
                    let x_resp = ui
                        .add(egui::Slider::new(&mut cfg.crossover_hz, min_xover..=500.0))
                        .labelled_by(x_lbl.id);
                    commit_haptics |=
                        x_resp.drag_stopped() || (x_resp.changed() && !x_resp.dragged());
                    ui.end_row();

                    let g_lbl = ui.label(gain_lbl_txt);
                    let g_resp = ui
                        .add(egui::Slider::new(&mut cfg.haptics_gain, 0.0..=3.0))
                        .labelled_by(g_lbl.id);
                    commit_haptics |=
                        g_resp.drag_stopped() || (g_resp.changed() && !g_resp.dragged());
                    ui.end_row();

                    ui.label(mode_lbl_txt);
                    ui.horizontal_wrapped(|ui| {
                        if segment_btn(
                            ui,
                            palette,
                            cfg.haptics_mode == HapticsMode::Standard,
                            std_lbl,
                        )
                        .clicked()
                        {
                            cfg.haptics_mode = HapticsMode::Standard;
                            commit_haptics = true;
                        }
                        if segment_btn(
                            ui,
                            palette,
                            cfg.haptics_mode == HapticsMode::TransientCenterDuck,
                            duck_lbl,
                        )
                        .clicked()
                        {
                            cfg.haptics_mode = HapticsMode::TransientCenterDuck;
                            commit_haptics = true;
                        }
                    });
                    ui.end_row();
                });

            ui.separator();
            ui.label(
                RichText::new(Tr::VcmEqTitle.get(lang))
                    .color(palette.accent_cyan)
                    .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                let eq_presets: [(&str, f64, f64, f64); 5] = match lang {
                    Lang::Ru => [
                        ("Ровный 0 дБ", 0.0, 0.0, 0.0),
                        ("Чёткий FPS", 2.0, 5.5, 3.0),
                        ("Саб-бас", 7.5, 2.5, -1.5),
                        ("Чёткий сим", -1.0, 2.5, 6.0),
                        ("Сброс 0 дБ", 0.0, 0.0, 0.0),
                    ],
                    Lang::En => [
                        ("Flat 0 dB", 0.0, 0.0, 0.0),
                        ("Punchy FPS", 2.0, 5.5, 3.0),
                        ("Sub-Bass", 7.5, 2.5, -1.5),
                        ("Crisp Sim", -1.0, 2.5, 6.0),
                        ("Reset 0 dB", 0.0, 0.0, 0.0),
                    ],
                };
                for (lbl, sub, punch, tex) in eq_presets {
                    if ui.small_button(lbl).clicked() {
                        cfg.eq_sub_db = sub;
                        cfg.eq_punch_db = punch;
                        cfg.eq_texture_db = tex;
                        commit_haptics = true;
                    }
                }
            });
            let (eq_sub_txt, eq_punch_txt, eq_tex_txt) = match lang {
                Lang::Ru => ("Саб-бас 55 Гц (дБ)", "Удар 120 Гц (дБ)", "Текстура 260 Гц (дБ)"),
                Lang::En => (
                    "Sub-Bass 55 Hz (dB)",
                    "Impact Punch 120 Hz (dB)",
                    "Presence Crisp 260 Hz (dB)",
                ),
            };
            egui::Grid::new("vcm_eq_grid")
                .num_columns(2)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    let sub_lbl = ui.label(eq_sub_txt);
                    let r1 = ui
                        .add(egui::Slider::new(&mut cfg.eq_sub_db, -12.0..=12.0))
                        .labelled_by(sub_lbl.id);
                    commit_haptics |= r1.drag_stopped() || (r1.changed() && !r1.dragged());
                    ui.end_row();

                    let punch_lbl = ui.label(eq_punch_txt);
                    let r2 = ui
                        .add(egui::Slider::new(&mut cfg.eq_punch_db, -12.0..=12.0))
                        .labelled_by(punch_lbl.id);
                    commit_haptics |= r2.drag_stopped() || (r2.changed() && !r2.dragged());
                    ui.end_row();

                    let crisp_lbl = ui.label(eq_tex_txt);
                    let r3 = ui
                        .add(egui::Slider::new(&mut cfg.eq_texture_db, -12.0..=12.0))
                        .labelled_by(crisp_lbl.id);
                    commit_haptics |= r3.drag_stopped() || (r3.changed() && !r3.dragged());
                    ui.end_row();
                });

            if commit_haptics {
                self.last_synced_haptics = self.haptics_draft.clone();
                let _ = engine.send(EngineCommand::UpdateHapticsConfig {
                    config: Box::new(self.haptics_draft.clone()),
                    reply: None,
                });
            }

            ui.add_space(6.0);
            let pts: PlotPoints<'_> = snap
                .vcm_history
                .iter()
                .enumerate()
                .map(|(i, &v)| {
                    let clean = if v.is_finite() { v } else { 0.0 };
                    [i as f64, f64::from(clean)]
                })
                .collect();
            Plot::new("vcm_oscilloscope")
                .height(95.0)
                .width(ui.available_width().max(220.0))
                .include_y(0.0)
                .include_y(1.0)
                .allow_drag(false)
                .allow_zoom(false)
                .allow_scroll(false)
                .show(ui, |pui| {
                    pui.line(
                        Line::new("VCM Peak", pts)
                            .color(palette.ds_r2_fill)
                            .width(1.8),
                    );
                });
        });
    }

    fn build_candidate_processes(&self, snap: &EngineSnapshot) -> Vec<(u32, String, bool)> {
        let mut out: Vec<(u32, String, bool)> = Vec::new();
        let mut seen_pids = HashSet::new();
        let q = self.process_filter.trim().to_lowercase();

        // 1. Prioritize active WASAPI audio sessions first!
        for sess in &self.active_sessions {
            if sess.pid == 0 || !seen_pids.insert(sess.pid) {
                continue;
            }
            if !q.is_empty()
                && !sess.exe_name.to_lowercase().contains(&q)
                && !sess.pid.to_string().contains(&q)
            {
                continue;
            }
            out.push((sess.pid, sanitize_ui_message(&sess.exe_name), true));
        }

        // 2. Append user/game processes from `snap.running_exes`, filtering out OS boot daemons
        for (pid, exe) in snap.running_exes.iter() {
            if *pid <= 4 || is_system_noise_exe(exe) || !seen_pids.insert(*pid) {
                continue;
            }
            if !q.is_empty()
                && !exe.to_lowercase().contains(&q)
                && !pid.to_string().contains(&q)
            {
                continue;
            }
            out.push((*pid, sanitize_ui_message(exe), false));
            if out.len() >= 96 {
                break;
            }
        }
        out
    }

    fn draw_fft_and_mic_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        let mic_busy = self.mic_worker.is_busy();
        show_full_width_card(ui, palette, |ui| {
            ui.label(
                RichText::new(Tr::VcmSpectrumTitle.get(lang))
                    .size(14.0)
                    .strong(),
            );
            draw_fft_visualizer(ui, palette, &snap.haptics_status);

            ui.add_space(8.0);
            ui.separator();
            ui.label(RichText::new(Tr::AudioTriggerTitle.get(lang)).strong());
            let mut commit_a2t = false;
            commit_a2t |= ui
                .checkbox(&mut self.a2t_draft.enabled, Tr::EnableAudioTrigger.get(lang))
                .changed();
            let th_lbl = match lang {
                Lang::Ru => "Порог срабатывания",
                Lang::En => "Threshold",
            };
            let th_resp = ui.add(
                egui::Slider::new(&mut self.a2t_draft.threshold, 0.05..=0.95).text(th_lbl),
            );
            commit_a2t |= th_resp.drag_stopped() || (th_resp.changed() && !th_resp.dragged());
            if commit_a2t {
                self.last_synced_a2t = self.a2t_draft.clone();
                let _ = engine.send(EngineCommand::UpdateAudioTriggerConfig {
                    config: self.a2t_draft.clone(),
                    reply: None,
                });
            }
            let floor = if snap.a2t_ema_floor.is_finite() {
                snap.a2t_ema_floor
            } else {
                0.0
            };
            ui.label(format!(
                "EMA: {floor:.3} | {}: {}",
                if lang == Lang::Ru {
                    "Выстрелов"
                } else {
                    "Fires"
                },
                snap.a2t_fire_count
            ));

            ui.add_space(8.0);
            ui.separator();
            // BUG-030 / QW-UI-02: Filtered searchable active-audio/user-process list with capped ComboBox width!
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::ProcessLoopbackTitle.get(lang)).strong());
                let refresh_hint = Tr::RefreshAudioSessionsHint.get(lang);
                let refresh_resp = ui
                    .add_enabled(
                        !self.sessions_worker.is_busy(),
                        egui::Button::new("↻").small(),
                    )
                    .on_hover_text(refresh_hint);
                refresh_resp.widget_info(move || {
                    egui::WidgetInfo::labeled(egui::Role::Button, true, refresh_hint)
                });
                if refresh_resp.clicked() {
                    self.sessions_probed = false;
                }
                if ui
                    .small_button(Tr::ClearDeniedAudioPidsBtn.get(lang))
                    .on_hover_text(match lang {
                        Lang::Ru => {
                            "Очищает кэш процессов, отказавших в loopback-захвате, чтобы повторить попытку"
                        }
                        Lang::En => {
                            "Clears the denied process-loopback PID cache so previously blocked apps can retry"
                        }
                    })
                    .clicked()
                {
                    let _ = engine.send(EngineCommand::ClearDeniedAudioPids);
                }
            });
            let mut follow_audio = snap.settings.per_process_audio_follow;
            if ui
                .checkbox(&mut follow_audio, Tr::PerProcessAudioFollow.get(lang))
                .on_hover_text(Tr::PerProcessAudioFollowHint.get(lang))
                .changed()
            {
                let mut next = snap.settings.clone();
                next.per_process_audio_follow = follow_audio;
                dispatch_settings_preserving_safety(engine, snap, next);
            }
            let candidates = self.build_candidate_processes(snap);
            ui.horizontal_wrapped(|ui| {
                let pid_lbl = ui.label(Tr::AudioPidLabel.get(lang));
                let selected_txt = match snap.manual_audio_pid {
                    Some(pid) => snap
                        .running_exes
                        .iter()
                        .find(|(p, _)| *p == pid)
                        .map(|(p, n)| format!("{} (PID {p})", sanitize_ui_message(n)))
                        .unwrap_or_else(|| format!("PID {pid}")),
                    None => Tr::AutoSystemGameLabel.get(lang).to_string(),
                };
                let combo_w = (ui.available_width() - 180.0).clamp(130.0, 260.0);
                egui::ComboBox::from_id_salt("audio_process_pid")
                    .width(combo_w)
                    .selected_text(selected_txt)
                    .show_ui(ui, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.process_filter)
                                .hint_text(match lang {
                                    Lang::Ru => "Поиск .exe / PID...",
                                    Lang::En => "Filter .exe / PID...",
                                }),
                        );
                        ui.separator();
                        if ui
                            .selectable_label(
                                snap.manual_audio_pid.is_none(),
                                Tr::AutoSystemGameLabel.get(lang),
                            )
                            .clicked()
                        {
                            let _ = engine.send(EngineCommand::SetManualAudioPid {
                                pid: None,
                                mode: self.loopback_mode,
                            });
                        }
                        for (pid, exe, has_audio) in &candidates {
                            let tag = if *has_audio { " [AUDIO]" } else { "" };
                            let label = format!("{exe} ({pid}){tag}");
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

                if segment_btn(
                    ui,
                    palette,
                    self.loopback_mode == ProcessLoopbackMode::IncludeTree,
                    Tr::IncludeLoopback.get(lang),
                )
                .clicked()
                {
                    self.loopback_mode = ProcessLoopbackMode::IncludeTree;
                    self.last_synced_loopback_mode = self.loopback_mode;
                    let _ = engine.send(EngineCommand::SetManualAudioPid {
                        pid: snap.manual_audio_pid,
                        mode: self.loopback_mode,
                    });
                }
                if segment_btn(
                    ui,
                    palette,
                    self.loopback_mode == ProcessLoopbackMode::ExcludeTree,
                    Tr::ExcludeLoopback.get(lang),
                )
                .clicked()
                {
                    self.loopback_mode = ProcessLoopbackMode::ExcludeTree;
                    self.last_synced_loopback_mode = self.loopback_mode;
                    let _ = engine.send(EngineCommand::SetManualAudioPid {
                        pid: snap.manual_audio_pid,
                        mode: self.loopback_mode,
                    });
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.label(RichText::new(Tr::MicDspTitle.get(lang)).strong());
            let mut commit_mic = false;
            ui.horizontal_wrapped(|ui| {
                commit_mic |= ui
                    .checkbox(&mut self.mic_draft.enabled, Tr::EnableMicDsp.get(lang))
                    .changed();
                if ui.small_button(Tr::SpeechPreset.get(lang)).clicked() {
                    self.mic_draft.hpf_cutoff_hz = 100.0;
                    self.mic_draft.open_threshold_db = -38.0;
                    self.mic_draft.close_threshold_db = -44.0;
                    self.mic_draft.boost_db = 6.0;
                    commit_mic = true;
                }
                if ui.small_button(Tr::NoiseSuppressPreset.get(lang)).clicked() {
                    self.mic_draft.hpf_cutoff_hz = 140.0;
                    self.mic_draft.open_threshold_db = -30.0;
                    self.mic_draft.close_threshold_db = -38.0;
                    self.mic_draft.boost_db = 3.0;
                    commit_mic = true;
                }
                if mic_busy {
                    ui.spinner();
                }
            });
            let (hpf_txt, open_txt, close_txt, boost_txt) = match lang {
                Lang::Ru => (
                    "ФВЧ (Гц)",
                    "Порог откр. (дБFS)",
                    "Порог закр. (дБFS)",
                    "Усиление (дБ)",
                ),
                Lang::En => ("HPF Hz", "Open dBFS", "Close dBFS", "Boost dB"),
            };
            egui::Grid::new("mic_dsp_grid")
                .num_columns(2)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    let hpf_lbl = ui.label(hpf_txt);
                    let r1 = ui
                        .add(egui::Slider::new(
                            &mut self.mic_draft.hpf_cutoff_hz,
                            40.0..=300.0,
                        ))
                        .labelled_by(hpf_lbl.id);
                    commit_mic |= r1.drag_stopped() || (r1.changed() && !r1.dragged());
                    ui.end_row();

                    let open_lbl = ui.label(open_txt);
                    let r2 = ui
                        .add(egui::Slider::new(
                            &mut self.mic_draft.open_threshold_db,
                            -60.0..=-10.0,
                        ))
                        .labelled_by(open_lbl.id);
                    commit_mic |= r2.drag_stopped() || (r2.changed() && !r2.dragged());
                    ui.end_row();

                    let close_lbl = ui.label(close_txt);
                    let r3 = ui
                        .add(egui::Slider::new(
                            &mut self.mic_draft.close_threshold_db,
                            -70.0..=-15.0,
                        ))
                        .labelled_by(close_lbl.id);
                    commit_mic |= r3.drag_stopped() || (r3.changed() && !r3.dragged());
                    ui.end_row();

                    let boost_lbl = ui.label(boost_txt);
                    let r4 = ui
                        .add(egui::Slider::new(&mut self.mic_draft.boost_db, 0.0..=18.0))
                        .labelled_by(boost_lbl.id);
                    commit_mic |= r4.drag_stopped() || (r4.changed() && !r4.dragged());
                    ui.end_row();
                });

            // CONCURRENCY-012 / PERF-013: dispatch UpdateMicDspConfig off the UI thread!
            if commit_mic && !mic_busy {
                if self.mic_draft.close_threshold_db >= self.mic_draft.open_threshold_db {
                    self.mic_draft.close_threshold_db =
                        (self.mic_draft.open_threshold_db - 4.0).max(-70.0);
                }
                self.last_synced_mic = self.mic_draft.clone();
                let cfg_send = self.mic_draft.clone();
                let eng = engine.clone();
                let _ = self.mic_worker.spawn(ui.ctx(), "ds5-mic-dsp", move |_| {
                    eng.request(|reply| EngineCommand::UpdateMicDspConfig {
                        config: cfg_send.clone(),
                        reply: Some(reply),
                    })
                    .map(|telem| (cfg_send, telem))
                });
            }

            let in_db = if snap.mic_dsp_telemetry.input_rms_db.is_finite() {
                snap.mic_dsp_telemetry.input_rms_db
            } else {
                -96.0
            };
            let out_db = if snap.mic_dsp_telemetry.output_rms_db.is_finite() {
                snap.mic_dsp_telemetry.output_rms_db
            } else {
                -96.0
            };
            let gate_db = if snap.mic_dsp_telemetry.gate_gain_db.is_finite() {
                snap.mic_dsp_telemetry.gate_gain_db
            } else {
                0.0
            };
            let peak = if snap.mic_dsp_telemetry.peak_level.is_finite() {
                snap.mic_dsp_telemetry.peak_level
            } else {
                0.0
            };
            let mic_telem_line = match lang {
                Lang::Ru => format!(
                    "Mic DSP: Вход {in_db:.1} дБFS | Выход {out_db:.1} дБFS | Гейт {} ({gate_db:.1} дБ) | Пик {peak:.2}",
                    if snap.mic_dsp_telemetry.gate_open {
                        "ОТКРЫТ"
                    } else {
                        "ЗАКРЫТ"
                    },
                ),
                Lang::En => format!(
                    "Mic DSP: In {in_db:.1} dBFS | Out {out_db:.1} dBFS | Gate {} ({gate_db:.1} dB) | Peak {peak:.2}",
                    if snap.mic_dsp_telemetry.gate_open {
                        "OPEN"
                    } else {
                        "CLOSED"
                    },
                ),
            };
            ui.label(
                RichText::new(mic_telem_line)
                    .color(palette.text_muted)
                    .size(10.5),
            );
            if !self.mic_status_msg.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(&self.mic_status_msg)
                            .color(palette.accent_cyan)
                            .size(11.0),
                    )
                    .wrap(),
                );
            }
            if let Some(ref err) = snap.haptics_status.last_error {
                ui.add_space(4.0);
                ui.colored_label(palette.warn, sanitize_ui_message(err));
            }
        });
    }
}

fn draw_fft_visualizer(ui: &mut Ui, palette: &Palette, status: &LiveHapticsStatus) {
    // QW-UI-02 / QW-UI-03: scale cleanly beyond 560px and expose AccessKit Role::Image summary!
    let width = ui.available_width().max(220.0);
    let height = 114.0_f32;
    let peak = if status.vcm_peak.is_finite() {
        status.vcm_peak
    } else {
        0.0
    };
    let rms_l = if status.vcm_rms_left.is_finite() {
        status.vcm_rms_left
    } else {
        0.0
    };
    let rms_r = if status.vcm_rms_right.is_finite() {
        status.vcm_rms_right
    } else {
        0.0
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
    let frames = status.frames_processed;
    resp.widget_info(move || {
        egui::WidgetInfo::labeled(
            egui::Role::Image,
            true,
            format!("16-Band VCM FFT Spectrum: L {rms_l:.2}, R {rms_r:.2}, Peak {peak:.2}, Frames {frames}"),
        )
    });
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(9), palette.bg_input);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0, palette.border_control),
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
        format!("VCM L:{rms_l:.2} R:{rms_r:.2} | Peak:{peak:.2} | Frames:{frames}"),
        egui::FontId::monospace(9.5),
        palette.text_muted,
    );
}
