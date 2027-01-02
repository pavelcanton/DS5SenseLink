//! Pro Tab 2 — Trigger Lab & Recorder (`BUG-028`, `BUG-030`, `CONCURRENCY-012`,
//! `QW-UI-02`, `QW-UI-03`, `QW-UI-04`, `QW-UI-05`):
//! - Preserves existing `DeckOverrides` fields when clicking `Bind Edge LB` and reports `SaveProfile` errors (`BUG-030`)
//! - Faithfully handles `zones: None` presets (`racing_abs`) & extended mode parameters (`Bow`, `Galloping`, `Machine`) (`BUG-030`)
//! - Validates Session Replay JSON via `TriggerRecording::validate()` and adds `Stop Replay` CTA (`BUG-030`)
//! - Renders `self.build_effect().sample_force_curve()` across ALL modes/presets + gear-safety deferral badge (`QW-UI-04`)
//! - WCAG 2.2 keyboard-operable 10-zone bars (`Left`/`Right`/`Up`/`Down`/`Home`/`End`), >=2px focus ring,
//!   numeric `0..8` bar labels, and dashed R2 travel cues (`QW-UI-03`).

use ds5_core::trigger_fx::MAX_RECORDING_EVENTS;
use ds5_core::{
    DeckAction, EngineCommand, EngineHandle, EngineSnapshot, ReactiveTriggerConfig,
    TriggerDetentsConfig, TriggerRecording,
};
use ds5_protocol::recipes::{MAX_RECIPE_CHARS, encode_recipe};
use ds5_protocol::triggers::{
    TriggerEffect, TriggerMode, TriggerSide, trigger_preset, trigger_preset_names,
};
use egui::{CornerRadius, EventFilter, Key, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};
use egui_plot::{Line, LineStyle, Plot, PlotPoints, VLine};

use crate::dualsense_view::draw_dashed_polyline;
use crate::human_error::{
    ManagedWorker, ToastBanner, WorkerPoll, build_full_recipe_from_snapshot,
    format_panic_reset_result, humanize_core_error, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, pill_badge, segment_btn, show_full_width_card};

const MAX_REPLAY_JSON_BYTES: usize = 2 * 1024 * 1024;

enum TriggerAsyncOutcome {
    StoppedRecording(Result<TriggerRecording, ds5_core::CoreError>),
    RecipeApplied(Result<(), ds5_core::CoreError>),
    DeckOverrideSaved {
        zone: DeckZone,
        res: Result<(), ds5_core::CoreError>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum DeckZone {
    #[default]
    EdgeLeft,
    EdgeRight,
    TouchpadLeft,
    TouchpadRight,
}

impl DeckZone {
    fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Self::EdgeLeft, _) => "Edge LB",
            (Self::EdgeRight, _) => "Edge RB",
            (Self::TouchpadLeft, Lang::Ru) => "Тачпад Л",
            (Self::TouchpadLeft, Lang::En) => "Touchpad Left",
            (Self::TouchpadRight, Lang::Ru) => "Тачпад П",
            (Self::TouchpadRight, Lang::En) => "Touchpad Right",
        }
    }

    fn shift_label(self) -> &'static str {
        match self {
            Self::EdgeLeft => "edge_lb_shift",
            Self::EdgeRight => "edge_rb_shift",
            Self::TouchpadLeft => "touchpad_left_shift",
            Self::TouchpadRight => "touchpad_right_shift",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum DeckBindKind {
    #[default]
    TriggerShift,
    CycleTriggerPreset,
    Clear,
}

pub(crate) struct TriggerDesignerState {
    mode: TriggerMode,
    zones: [u8; 10],
    use_zones: bool,
    selected_zone: usize,
    start_pos: u8,
    end_pos: u8,
    strength: u8,
    snap_force: u8,
    frequency: u8,
    first_foot: u8,
    second_foot: u8,
    amplitude_a: u8,
    amplitude_b: u8,
    period: u8,
    rec_name: String,
    rec_json_buf: String,
    detents_draft: TriggerDetentsConfig,
    last_synced_detents: TriggerDetentsConfig,
    reactive_draft: ReactiveTriggerConfig,
    last_synced_reactive: ReactiveTriggerConfig,
    fx_initialized: bool,
    ab_left: String,
    ab_right: String,
    recipe_input: String,
    deck_zone: DeckZone,
    deck_bind_kind: DeckBindKind,
    edge_shift_strength: u8,
    status_msg: String,
    worker: ManagedWorker<TriggerAsyncOutcome>,
}

impl Default for TriggerDesignerState {
    fn default() -> Self {
        Self {
            mode: TriggerMode::Feedback,
            zones: [0, 1, 2, 3, 4, 5, 6, 7, 8, 8],
            use_zones: true,
            selected_zone: 0,
            start_pos: 2,
            end_pos: 6,
            strength: 6,
            snap_force: 6,
            frequency: 28,
            first_foot: 2,
            second_foot: 5,
            amplitude_a: 3,
            amplitude_b: 7,
            period: 3,
            rec_name: "lab_session".into(),
            rec_json_buf: String::new(),
            detents_draft: TriggerDetentsConfig::default(),
            last_synced_detents: TriggerDetentsConfig::default(),
            reactive_draft: ReactiveTriggerConfig::default(),
            last_synced_reactive: ReactiveTriggerConfig::default(),
            fx_initialized: false,
            ab_left: "off".into(),
            ab_right: "heavy_rifle".into(),
            recipe_input: String::new(),
            deck_zone: DeckZone::EdgeLeft,
            deck_bind_kind: DeckBindKind::TriggerShift,
            edge_shift_strength: 7,
            status_msg: String::new(),
            worker: ManagedWorker::default(),
        }
    }
}

impl TriggerDesignerState {
    pub(crate) fn clear_status_msg(&mut self) {
        self.status_msg.clear();
    }

    fn load_from_effect(&mut self, eff: &TriggerEffect) {
        self.mode = eff.mode;
        if let Some(z) = eff.zones {
            self.zones = z;
            self.use_zones = true;
        } else {
            self.use_zones = false;
            self.zones = std::array::from_fn(|idx| {
                if (idx as u8) >= eff.position {
                    eff.strength.min(8)
                } else {
                    0
                }
            });
        }
        self.start_pos = eff.position;
        self.end_pos = eff.end_position;
        self.strength = eff.strength;
        self.snap_force = eff.snap_force;
        self.frequency = eff.frequency;
        self.first_foot = eff.first_foot;
        self.second_foot = eff.second_foot;
        self.amplitude_a = eff.amplitude_a;
        self.amplitude_b = eff.amplitude_b;
        self.period = eff.period;
    }

    fn build_effect(&self) -> TriggerEffect {
        match self.mode {
            TriggerMode::Off => TriggerEffect::off(),
            TriggerMode::Feedback => {
                if self.use_zones {
                    TriggerEffect {
                        mode: TriggerMode::Feedback,
                        zones: Some(self.zones),
                        ..TriggerEffect::off()
                    }
                } else {
                    TriggerEffect {
                        mode: TriggerMode::Feedback,
                        position: self.start_pos.min(9),
                        strength: self.strength.min(8),
                        zones: None,
                        ..TriggerEffect::off()
                    }
                }
            }
            TriggerMode::Weapon => {
                let p = self.start_pos.clamp(2, 7);
                TriggerEffect {
                    mode: TriggerMode::Weapon,
                    position: p,
                    end_position: self.end_pos.clamp(p + 1, 8),
                    strength: self.strength.clamp(1, 8),
                    ..TriggerEffect::off()
                }
            }
            TriggerMode::Vibration => {
                if self.use_zones {
                    TriggerEffect {
                        mode: TriggerMode::Vibration,
                        zones: Some(self.zones),
                        frequency: self.frequency.max(1),
                        ..TriggerEffect::off()
                    }
                } else {
                    TriggerEffect {
                        mode: TriggerMode::Vibration,
                        position: self.start_pos.min(9),
                        strength: self.strength.clamp(1, 8),
                        frequency: self.frequency.max(1),
                        zones: None,
                        ..TriggerEffect::off()
                    }
                }
            }
            TriggerMode::Bow => {
                let p = self.start_pos.min(7);
                TriggerEffect {
                    mode: TriggerMode::Bow,
                    position: p,
                    end_position: self.end_pos.clamp(p + 1, 8),
                    strength: self.strength.clamp(1, 8),
                    snap_force: self.snap_force.clamp(1, 8),
                    ..TriggerEffect::off()
                }
            }
            TriggerMode::Galloping => {
                let p = self.start_pos.min(8);
                let f1 = self.first_foot.min(6);
                TriggerEffect {
                    mode: TriggerMode::Galloping,
                    position: p,
                    end_position: self.end_pos.clamp(p + 1, 9),
                    first_foot: f1,
                    second_foot: self.second_foot.clamp(f1 + 1, 7),
                    frequency: self.frequency.max(1),
                    ..TriggerEffect::off()
                }
            }
            TriggerMode::Machine => {
                let p = self.start_pos.min(8);
                TriggerEffect {
                    mode: TriggerMode::Machine,
                    position: p,
                    end_position: self.end_pos.clamp(p + 1, 9),
                    amplitude_a: self.amplitude_a.min(7),
                    amplitude_b: self.amplitude_b.clamp(1, 7),
                    frequency: self.frequency.max(1),
                    period: self.period.max(1),
                    ..TriggerEffect::off()
                }
            }
        }
    }

    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) -> Option<ToastBanner> {
        let mut toast = None;
        match self.worker.poll() {
            WorkerPoll::Ready(TriggerAsyncOutcome::StoppedRecording(Ok(rec))) => {
                if let Ok(js) = serde_json::to_string(&rec) {
                    let cnt = rec.events.len();
                    self.rec_json_buf = js;
                    self.status_msg = match lang {
                        Lang::Ru => format!("Записано событий в буфер JSON: {cnt}"),
                        Lang::En => format!("Recorded {cnt} event(s) to JSON buffer"),
                    };
                }
            }
            WorkerPoll::Ready(TriggerAsyncOutcome::StoppedRecording(Err(e)))
            | WorkerPoll::Ready(TriggerAsyncOutcome::RecipeApplied(Err(e)))
            | WorkerPoll::Ready(TriggerAsyncOutcome::DeckOverrideSaved { res: Err(e), .. }) => {
                let msg = humanize_core_error(lang, &e);
                self.status_msg = msg.clone();
                toast = Some(ToastBanner::error(msg));
            }
            WorkerPoll::Ready(TriggerAsyncOutcome::RecipeApplied(Ok(()))) => {
                let msg = match lang {
                    Lang::Ru => "DSB-рецепт применён",
                    Lang::En => "DSB recipe applied",
                };
                self.status_msg = msg.into();
                toast = Some(ToastBanner::success(msg));
            }
            WorkerPoll::Ready(TriggerAsyncOutcome::DeckOverrideSaved { zone, res: Ok(()) }) => {
                let zone_lbl = zone.label(lang);
                let msg = match lang {
                    Lang::Ru => format!(
                        "Привязка «{zone_lbl}» сохранена в профиль (остальные зоны сохранены)"
                    ),
                    Lang::En => format!(
                        "Saved release-gated '{zone_lbl}' deck override (other zones preserved)"
                    ),
                };
                self.status_msg = msg.clone();
                toast = Some(ToastBanner::success(msg));
            }
            WorkerPoll::Failed(err) => {
                let clean = sanitize_ui_message(&err);
                self.status_msg = clean.clone();
                toast = Some(ToastBanner::error(clean));
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }

        let dragging = ui.ctx().dragged_id().is_some();
        if !self.fx_initialized || (!dragging && snap.detents_config != self.last_synced_detents) {
            self.detents_draft = snap.detents_config.clone();
            self.last_synced_detents = snap.detents_config.clone();
        }
        if !self.fx_initialized || (!dragging && snap.reactive_config != self.last_synced_reactive)
        {
            self.reactive_draft = snap.reactive_config.clone();
            self.last_synced_reactive = snap.reactive_config.clone();
        }
        self.fx_initialized = true;

        egui::ScrollArea::vertical().show(ui, |ui| {
            // QW-UI-04: Gear-safety deferral badge & Disarmed Re-arm banner in Trigger Lab
            if snap.l2_deferred || snap.r2_deferred || snap.active_label == "panic_reset" {
                egui::Frame::new()
                    .fill(palette.warn.gamma_multiply(0.16))
                    .stroke(Stroke::new(1.2, palette.warn))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            if snap.l2_deferred || snap.r2_deferred {
                                pill_badge(
                                    ui,
                                    palette.warn.gamma_multiply(0.24),
                                    palette.warn,
                                    Tr::TriggerDeferredBanner.get(lang),
                                );
                            }
                            if snap.active_label == "panic_reset" {
                                pill_badge(
                                    ui,
                                    palette.danger.gamma_multiply(0.2),
                                    palette.danger,
                                    Tr::DisarmedBadge.get(lang),
                                );
                                if ui.small_button(Tr::RearmCta.get(lang)).clicked() {
                                    let _ = engine.send(EngineCommand::ClearLayer {
                                        source: ds5_core::PrioritySource::ManualLab,
                                    });
                                }
                            }
                        });
                    });
                ui.add_space(6.0);
            }

            let wide = ui.available_width() >= 980.0;
            if wide {
                ui.columns(2, |cols| {
                    self.draw_designer_card(&mut cols[0], palette, lang, engine, &mut toast);
                    self.draw_recorder_card(&mut cols[1], palette, lang, snap, engine);
                });
            } else {
                self.draw_designer_card(ui, palette, lang, engine, &mut toast);
                ui.add_space(8.0);
                self.draw_recorder_card(ui, palette, lang, snap, engine);
            }

            ui.add_space(8.0);
            if wide {
                ui.columns(2, |cols| {
                    self.draw_zone_editor_card(&mut cols[0], palette, lang, snap, engine);
                    self.draw_ab_recipe_card(&mut cols[1], palette, lang, snap, engine);
                });
            } else {
                self.draw_zone_editor_card(ui, palette, lang, snap, engine);
                ui.add_space(8.0);
                self.draw_ab_recipe_card(ui, palette, lang, snap, engine);
            }
        });
        toast
    }

    fn draw_designer_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        engine: &EngineHandle,
        toast: &mut Option<ToastBanner>,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::TriggerDesignerTitle.get(lang))
                        .size(14.0)
                        .strong(),
                );
                pill_badge(
                    ui,
                    palette.ok.gamma_multiply(0.18),
                    palette.ok,
                    Tr::FirewallBadge.get(lang),
                );
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (m, lbl) in [
                    (TriggerMode::Off, "0x05 Off"),
                    (TriggerMode::Feedback, "0x21 Feedback"),
                    (TriggerMode::Weapon, "0x25 Weapon"),
                    (TriggerMode::Vibration, "0x26 Vibration"),
                    (TriggerMode::Bow, "0x22 Bow"),
                    (TriggerMode::Galloping, "0x23 Gallop"),
                    (TriggerMode::Machine, "0x27 Machine"),
                ] {
                    if segment_btn(ui, palette, self.mode == m, lbl).clicked() {
                        self.mode = m;
                        if matches!(m, TriggerMode::Feedback | TriggerMode::Vibration) {
                            self.use_zones = true;
                        }
                    }
                }
            });

            let (
                start_2_7,
                end_3_8,
                start_0_7,
                end_1_8,
                start_0_8,
                end_1_9,
                str_1_8,
                snap_1_8,
                freq_hz,
                foot1_lbl,
                foot2_lbl,
                amp_a_lbl,
                amp_b_lbl,
                period_lbl,
            ) = match lang {
                Lang::Ru => (
                    "Начало (2..7)",
                    "Конец (3..8)",
                    "Начало (0..7)",
                    "Конец (1..8)",
                    "Начало (0..8)",
                    "Конец (1..9)",
                    "Сила (1..8)",
                    "Срыв (1..8)",
                    "Частота (Гц)",
                    "1-й толчок (0..6)",
                    "2-й толчок (1..7)",
                    "Амплитуда A (0..7)",
                    "Амплитуда B (1..7)",
                    "Период (1..20)",
                ),
                Lang::En => (
                    "Start (2..7)",
                    "End (3..8)",
                    "Start (0..7)",
                    "End (1..8)",
                    "Start (0..8)",
                    "End (1..9)",
                    "Strength (1..8)",
                    "Snap (1..8)",
                    "Frequency (Hz)",
                    "First Foot (0..6)",
                    "Second Foot (1..7)",
                    "Amp A (0..7)",
                    "Amp B (1..7)",
                    "Period (1..20)",
                ),
            };
            match self.mode {
                TriggerMode::Weapon => {
                    ui.add(egui::Slider::new(&mut self.start_pos, 2..=7).text(start_2_7));
                    if self.end_pos <= self.start_pos {
                        self.end_pos = (self.start_pos + 1).min(8);
                    }
                    ui.add(
                        egui::Slider::new(&mut self.end_pos, (self.start_pos + 1).min(8)..=8)
                            .text(end_3_8),
                    );
                    ui.add(egui::Slider::new(&mut self.strength, 1..=8).text(str_1_8));
                }
                TriggerMode::Vibration => {
                    ui.add(egui::Slider::new(&mut self.frequency, 1..=255).text(freq_hz));
                }
                TriggerMode::Bow => {
                    ui.add(egui::Slider::new(&mut self.start_pos, 0..=7).text(start_0_7));
                    if self.end_pos <= self.start_pos {
                        self.end_pos = (self.start_pos + 1).min(8);
                    }
                    ui.add(
                        egui::Slider::new(&mut self.end_pos, (self.start_pos + 1).min(8)..=8)
                            .text(end_1_8),
                    );
                    ui.add(egui::Slider::new(&mut self.strength, 1..=8).text(str_1_8));
                    ui.add(egui::Slider::new(&mut self.snap_force, 1..=8).text(snap_1_8));
                }
                TriggerMode::Galloping => {
                    ui.add(egui::Slider::new(&mut self.start_pos, 0..=8).text(start_0_8));
                    if self.end_pos <= self.start_pos {
                        self.end_pos = (self.start_pos + 1).min(9);
                    }
                    ui.add(
                        egui::Slider::new(&mut self.end_pos, (self.start_pos + 1).min(9)..=9)
                            .text(end_1_9),
                    );
                    ui.add(egui::Slider::new(&mut self.first_foot, 0..=6).text(foot1_lbl));
                    if self.second_foot <= self.first_foot {
                        self.second_foot = (self.first_foot + 1).min(7);
                    }
                    ui.add(
                        egui::Slider::new(
                            &mut self.second_foot,
                            (self.first_foot + 1).min(7)..=7,
                        )
                        .text(foot2_lbl),
                    );
                    ui.add(egui::Slider::new(&mut self.frequency, 1..=255).text(freq_hz));
                }
                TriggerMode::Machine => {
                    ui.add(egui::Slider::new(&mut self.start_pos, 0..=8).text(start_0_8));
                    if self.end_pos <= self.start_pos {
                        self.end_pos = (self.start_pos + 1).min(9);
                    }
                    ui.add(
                        egui::Slider::new(&mut self.end_pos, (self.start_pos + 1).min(9)..=9)
                            .text(end_1_9),
                    );
                    ui.add(egui::Slider::new(&mut self.amplitude_a, 0..=7).text(amp_a_lbl));
                    ui.add(egui::Slider::new(&mut self.amplitude_b, 1..=7).text(amp_b_lbl));
                    ui.add(egui::Slider::new(&mut self.frequency, 1..=255).text(freq_hz));
                    ui.add(egui::Slider::new(&mut self.period, 1..=20).text(period_lbl));
                }
                TriggerMode::Off | TriggerMode::Feedback => {}
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button(Tr::ApplyL2.get(lang)).clicked() {
                    let eff = self.build_effect();
                    let _ = engine.send(EngineCommand::ApplyManualTrigger {
                        side: TriggerSide::Left,
                        effect: eff,
                        label: "curve_designer".into(),
                        ttl_s: None,
                        reply: None,
                    });
                    self.status_msg = match lang {
                        Lang::Ru => "Кривая применена к L2".into(),
                        Lang::En => "Applied curve to L2".into(),
                    };
                }
                if ui.button(Tr::ApplyR2.get(lang)).clicked() {
                    let eff = self.build_effect();
                    let _ = engine.send(EngineCommand::ApplyManualTrigger {
                        side: TriggerSide::Right,
                        effect: eff,
                        label: "curve_designer".into(),
                        ttl_s: None,
                        reply: None,
                    });
                    self.status_msg = match lang {
                        Lang::Ru => "Кривая применена к R2".into(),
                        Lang::En => "Applied curve to R2".into(),
                    };
                }
                if ui.button(Tr::ApplyBoth.get(lang)).clicked() {
                    let eff = self.build_effect();
                    let _ = engine.send(EngineCommand::ApplyManualTrigger {
                        side: TriggerSide::Left,
                        effect: eff.clone(),
                        label: "curve_designer".into(),
                        ttl_s: None,
                        reply: None,
                    });
                    let _ = engine.send(EngineCommand::ApplyManualTrigger {
                        side: TriggerSide::Right,
                        effect: eff,
                        label: "curve_designer".into(),
                        ttl_s: None,
                        reply: None,
                    });
                    self.status_msg = match lang {
                        Lang::Ru => "Кривая применена к L2 и R2".into(),
                        Lang::En => "Applied curve to L2 + R2".into(),
                    };
                }
                // QW-UI-05 / HW-008: Instant Disarm with toast parity & send Result check!
                if ui.button(Tr::Disarm.get(lang)).clicked() {
                    let res = engine.send(EngineCommand::DisarmTriggers { reply: None });
                    let banner = format_panic_reset_result(lang, res, false);
                    self.status_msg = banner.message.clone();
                    *toast = Some(banner);
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for &name in trigger_preset_names() {
                    if ui.small_button(name).clicked()
                        && let Some(eff) = trigger_preset(name)
                    {
                        // BUG-030: load `zones: None` presets (`racing_abs`) & extended params faithfully!
                        self.load_from_effect(&eff);
                        let _ = engine.send(EngineCommand::ApplyManualTrigger {
                            side: TriggerSide::Right,
                            effect: eff,
                            label: name.into(),
                            ttl_s: None,
                            reply: None,
                        });
                        self.status_msg = match lang {
                            Lang::Ru => format!("Пресет «{name}» -> R2"),
                            Lang::En => format!("Preset '{name}' -> R2"),
                        };
                    }
                }
            });
        });
    }

    fn draw_recorder_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        let busy = self.worker.is_busy();
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::RecorderTitle.get(lang))
                        .size(14.0)
                        .strong(),
                );
                if snap.recording_active {
                    pill_badge(
                        ui,
                        palette.danger.gamma_multiply(0.2),
                        palette.danger,
                        &format!("REC ({})", snap.recording_events),
                    );
                } else if snap.replaying_active {
                    pill_badge(
                        ui,
                        palette.accent_blue.gamma_multiply(0.2),
                        palette.accent_cyan,
                        "REPLAY",
                    );
                }
            });

            // QW-UI-04: plot `self.build_effect().sample_force_curve()` (scaled 0..8) across ALL modes
            // alongside live committed L2 curve and non-color dashed R2 styling (QW-UI-03)!
            let designed_curve = self.build_effect().sample_force_curve();
            let r2_pts: PlotPoints<'_> = designed_curve
                .iter()
                .enumerate()
                .map(|(i, &unit)| [i as f64, f64::from(unit) * 8.0])
                .collect();
            let live_l2_curve = snap.left_trigger.sample_force_curve();
            let l2_pts: PlotPoints<'_> = live_l2_curve
                .iter()
                .enumerate()
                .map(|(i, &unit)| [i as f64, f64::from(unit) * 8.0])
                .collect();
            let l2_pos = (f64::from(snap.input.l2) / 255.0) * 9.0;
            let r2_pos = (f64::from(snap.input.r2) / 255.0) * 9.0;
            let (l2_curve_lbl, r2_curve_lbl, l2_trav_lbl, r2_trav_lbl) = match lang {
                Lang::Ru => (
                    "L2 активн. (сплошная)",
                    "R2 проект (пунктир)",
                    "Ход L2",
                    "Ход R2",
                ),
                Lang::En => (
                    "L2 Live (Solid)",
                    "R2 Draft (Dashed)",
                    "L2 Travel",
                    "R2 Travel",
                ),
            };
            Plot::new("trigger_force_curve_plot")
                .height(145.0)
                .width(ui.available_width().max(220.0))
                .include_x(0.0)
                .include_x(9.0)
                .include_y(0.0)
                .include_y(8.5)
                .allow_drag(false)
                .allow_zoom(false)
                .allow_scroll(false)
                .show(ui, |plot_ui| {
                    plot_ui.line(
                        Line::new(l2_curve_lbl, l2_pts)
                            .color(palette.ds_l2_fill)
                            .width(1.8),
                    );
                    plot_ui.line(
                        Line::new(r2_curve_lbl, r2_pts)
                            .color(palette.ds_r2_fill)
                            .style(LineStyle::dashed_dense())
                            .width(2.2),
                    );
                    plot_ui.vline(VLine::new(l2_trav_lbl, l2_pos).color(palette.ds_l2_fill));
                    plot_ui.vline(
                        VLine::new(r2_trav_lbl, r2_pos)
                            .color(palette.ds_r2_fill)
                            .style(LineStyle::dashed_loose()),
                    );
                });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let rec_name_lbl = ui.label(match lang {
                    Lang::Ru => "Сессия:",
                    Lang::En => "Session:",
                });
                ui.add(
                    egui::TextEdit::singleline(&mut self.rec_name)
                        .desired_width(130.0)
                        .char_limit(64),
                )
                .labelled_by(rec_name_lbl.id);
                if !snap.recording_active {
                    if ui.button(Tr::RecordStart.get(lang)).clicked() {
                        let _ = engine.send(EngineCommand::StartRecording {
                            name: self.rec_name.clone(),
                        });
                    }
                } else if ui
                    .add_enabled(!busy, egui::Button::new(Tr::RecordStop.get(lang)))
                    .clicked()
                {
                    let eng = engine.clone();
                    let _ = self.worker.spawn(ui.ctx(), "ds5-stop-rec", move |_| {
                        TriggerAsyncOutcome::StoppedRecording(
                            eng.query(|reply| EngineCommand::StopRecording { reply: Some(reply) }),
                        )
                    });
                }
                if ui
                    .add_enabled(
                        snap.has_last_recording && !snap.replaying_active,
                        egui::Button::new(Tr::RecordPlay.get(lang)),
                    )
                    .clicked()
                {
                    let _ = engine.send(EngineCommand::StartReplay { recording: None });
                }
                // BUG-030: Explicit Stop Replay button!
                if snap.replaying_active
                    && ui.button(Tr::StopReplayBtn.get(lang)).clicked()
                {
                    let _ = engine.send(EngineCommand::StopReplay);
                    self.status_msg = match lang {
                        Lang::Ru => "Повтор сессии остановлен".into(),
                        Lang::En => "Session replay stopped".into(),
                    };
                }
            });

            ui.horizontal_wrapped(|ui| {
                let rec_js_lbl = ui.label("JSON:");
                let max_w = (ui.available_width() - 180.0).clamp(100.0, 240.0);
                let events_hint = match lang {
                    Lang::Ru => format!("<= {MAX_RECORDING_EVENTS} событий"),
                    Lang::En => format!("<= {MAX_RECORDING_EVENTS} events"),
                };
                let rec_edit_resp = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.rec_json_buf)
                            .desired_width(max_w)
                            .hint_text(events_hint),
                    )
                    .labelled_by(rec_js_lbl.id);
                let rec_enter =
                    rec_edit_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if ui
                    .add_enabled(
                        !self.rec_json_buf.trim().is_empty(),
                        egui::Button::new(Tr::CopyJsonBtn.get(lang)).small(),
                    )
                    .clicked()
                {
                    ui.ctx().copy_text(self.rec_json_buf.clone());
                    self.status_msg = match lang {
                        Lang::Ru => "JSON записи скопирован".into(),
                        Lang::En => "Recording JSON copied".into(),
                    };
                }
                if ui.small_button(Tr::ImportReplayBtn.get(lang)).clicked()
                    || (rec_enter && !self.rec_json_buf.trim().is_empty())
                {
                    let raw = self.rec_json_buf.trim();
                    if raw.len() > MAX_REPLAY_JSON_BYTES {
                        self.status_msg = match lang {
                            Lang::Ru => "JSON записи превышает лимит 2 МБ".into(),
                            Lang::En => "Recording JSON exceeds 2 MiB safety limit".into(),
                        };
                    } else {
                        match serde_json::from_str::<TriggerRecording>(raw) {
                            Ok(rec) => match rec.validate() {
                                Ok(()) => {
                                    let cnt = rec.events.len();
                                    let _ = engine.send(EngineCommand::StartReplay {
                                        recording: Some(rec),
                                    });
                                    self.status_msg = match lang {
                                        Lang::Ru => format!("Импортировано и запущено событий: {cnt}"),
                                        Lang::En => format!("Imported & replaying {cnt} event(s)"),
                                    };
                                }
                                Err(e) => {
                                    self.status_msg = humanize_core_error(lang, &e);
                                }
                            },
                            Err(e) => {
                                let clean = sanitize_ui_message(&e.to_string());
                                self.status_msg = match lang {
                                    Lang::Ru => format!("Некорректный JSON записи: {clean}"),
                                    Lang::En => format!("Invalid recording JSON: {clean}"),
                                };
                            }
                        }
                    }
                }
            });
        });
    }

    fn draw_zone_editor_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        show_full_width_card(ui, palette, |ui| {
            self.draw_interactive_bars(ui, palette, snap.input.l2, snap.input.r2);
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let wall_lbl = match lang {
                    Lang::Ru => "Стена",
                    Lang::En => "Wall",
                };
                let ramp_lbl = match lang {
                    Lang::Ru => "Рампа",
                    Lang::En => "Ramp",
                };
                for (lbl, preset_zones) in [
                    (wall_lbl, [0, 0, 8, 8, 8, 8, 8, 8, 8, 8]),
                    ("FPS", [0, 0, 6, 7, 7, 2, 1, 1, 1, 1]),
                    (ramp_lbl, [0, 1, 2, 3, 4, 5, 6, 7, 8, 8]),
                    ("0", [0; 10]),
                ] {
                    if ui.small_button(lbl).clicked() {
                        self.zones = preset_zones;
                        self.use_zones = true;
                        if !matches!(self.mode, TriggerMode::Feedback | TriggerMode::Vibration) {
                            self.mode = TriggerMode::Feedback;
                        }
                    }
                }
            });
            ui.separator();
            let (det_cb_lbl, det_sl_lbl, react_cb_lbl, l2_th_lbl, r2_ads_lbl) = match lang {
                Lang::Ru => (
                    "Микро-щелчки (Detents)",
                    "Сила щелчков",
                    "Реактивный прицел (L2->R2)",
                    "Порог L2",
                    "Сила R2 ADS",
                ),
                Lang::En => (
                    "Trigger Detents",
                    "Detent Intensity",
                    "Reactive ADS (L2->R2)",
                    "L2 Thresh",
                    "R2 ADS",
                ),
            };
            let mut det_changed = false;
            ui.horizontal_wrapped(|ui| {
                det_changed |= ui
                    .checkbox(&mut self.detents_draft.enabled, det_cb_lbl)
                    .changed();
                let sl = ui.add(
                    egui::Slider::new(&mut self.detents_draft.intensity, 0.05..=1.0)
                        .text(det_sl_lbl),
                );
                det_changed |= sl.drag_stopped() || (sl.changed() && !sl.dragged());
            });
            if det_changed {
                self.last_synced_detents = self.detents_draft.clone();
                let _ = engine.send(EngineCommand::UpdateDetentsConfig {
                    config: self.detents_draft.clone(),
                });
            }
            let mut react_changed = false;
            ui.horizontal_wrapped(|ui| {
                react_changed |= ui
                    .checkbox(&mut self.reactive_draft.enabled, react_cb_lbl)
                    .changed();
                let s1 = ui.add(
                    egui::Slider::new(&mut self.reactive_draft.ads_l2_threshold, 32..=240)
                        .text(l2_th_lbl),
                );
                let s2 = ui.add(
                    egui::Slider::new(&mut self.reactive_draft.r2_ads_strength, 1..=8)
                        .text(r2_ads_lbl),
                );
                react_changed |= s1.drag_stopped()
                    || (s1.changed() && !s1.dragged())
                    || s2.drag_stopped()
                    || (s2.changed() && !s2.dragged());
            });
            if react_changed {
                self.last_synced_reactive = self.reactive_draft.clone();
                let _ = engine.send(EngineCommand::UpdateReactiveConfig {
                    config: self.reactive_draft.clone(),
                });
            }
        });
    }

    fn draw_ab_recipe_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        let busy = self.worker.is_busy();
        show_full_width_card(ui, palette, |ui| {
            ui.label(RichText::new(Tr::AbCompareTitle.get(lang)).strong());
            // QW-UI-02: cap ComboBox widths to available space so narrow 720px viewports never overflow!
            let combo_max_w = ((ui.available_width() - 120.0) * 0.45).clamp(90.0, 190.0);
            ui.horizontal_wrapped(|ui| {
                let ab_l2_lbl = ui.label("L2:");
                egui::ComboBox::from_id_salt("ab_l2")
                    .width(combo_max_w)
                    .selected_text(&self.ab_left)
                    .show_ui(ui, |ui| {
                        for &n in trigger_preset_names() {
                            ui.selectable_value(&mut self.ab_left, n.to_string(), n);
                        }
                    })
                    .response
                    .labelled_by(ab_l2_lbl.id);
                let ab_r2_lbl = ui.label("R2:");
                egui::ComboBox::from_id_salt("ab_r2")
                    .width(combo_max_w)
                    .selected_text(&self.ab_right)
                    .show_ui(ui, |ui| {
                        for &n in trigger_preset_names() {
                            ui.selectable_value(&mut self.ab_right, n.to_string(), n);
                        }
                    })
                    .response
                    .labelled_by(ab_r2_lbl.id);
                if ui.small_button("A/B").clicked() {
                    if let Some(l) = trigger_preset(&self.ab_left) {
                        let _ = engine.send(EngineCommand::ApplyManualTrigger {
                            side: TriggerSide::Left,
                            effect: l,
                            label: "ab_l".into(),
                            ttl_s: None,
                            reply: None,
                        });
                    }
                    if let Some(r) = trigger_preset(&self.ab_right) {
                        let _ = engine.send(EngineCommand::ApplyManualTrigger {
                            side: TriggerSide::Right,
                            effect: r,
                            label: "ab_r".into(),
                            ttl_s: None,
                            reply: None,
                        });
                    }
                }
            });

            ui.separator();
            let rec_lbl = ui.label(RichText::new(Tr::RecipeCodeLabel.get(lang)).strong());
            ui.horizontal_wrapped(|ui| {
                let max_w = (ui.available_width() - 180.0).clamp(110.0, 240.0);
                let recipe_resp = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.recipe_input)
                            .desired_width(max_w)
                            .char_limit(MAX_RECIPE_CHARS)
                            .hint_text("DSB2:..."),
                    )
                    .labelled_by(rec_lbl.id);
                let recipe_enter =
                    recipe_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                let apply_clicked = ui
                    .add_enabled(!busy, egui::Button::new(Tr::ApplyRecipe.get(lang)).small())
                    .on_hover_text(match lang {
                        Lang::Ru => "Применяет код рецепта DSB1/DSB2 (или нажмите Enter)",
                        Lang::En => "Applies a DSB1/DSB2 trigger recipe code (or press Enter)",
                    })
                    .clicked();
                if !busy && (apply_clicked || (recipe_enter && !self.recipe_input.trim().is_empty()))
                {
                    let code = self.recipe_input.trim().to_string();
                    let eng = engine.clone();
                    let _ = self.worker.spawn(ui.ctx(), "ds5-trig-recipe", move |_| {
                        TriggerAsyncOutcome::RecipeApplied(eng.request(|reply| {
                            EngineCommand::ApplyRecipeCode {
                                code,
                                reply: Some(reply),
                            }
                        }))
                    });
                }
                if ui.small_button(Tr::ExportBtn.get(lang)).clicked() {
                    let rec = build_full_recipe_from_snapshot(snap);
                    if let Ok(code) = encode_recipe(&rec) {
                        self.recipe_input = code.clone();
                        ui.ctx().copy_text(code);
                        self.status_msg = match lang {
                            Lang::Ru => "Рецепт DSB экспортирован в буфер обмена".into(),
                            Lang::En => "Exported DSB recipe to clipboard".into(),
                        };
                    }
                }
            });

            ui.separator();
            // Expose ALL 4 release-gated DeckOverrides zones (Touchpad L/R + Edge LB/RB) + CycleTriggerPreset,
            // preserving existing overrides on the other 3 zones!
            ui.label(RichText::new(Tr::DeckShiftTitle.get(lang)).strong())
                .on_hover_text(match lang {
                    Lang::Ru => {
                        "Работает на любом DualSense через левую/правую половину тачпада, а также на задних лепестках DualSense Edge"
                    }
                    Lang::En => {
                        "Works on any DualSense via Touchpad Left/Right clicks as well as DualSense Edge back paddles"
                    }
                });
            ui.horizontal_wrapped(|ui| {
                for zone in [
                    DeckZone::EdgeLeft,
                    DeckZone::EdgeRight,
                    DeckZone::TouchpadLeft,
                    DeckZone::TouchpadRight,
                ] {
                    if segment_btn(ui, palette, self.deck_zone == zone, zone.label(lang)).clicked() {
                        self.deck_zone = zone;
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                let (shift_lbl, cycle_lbl, clear_lbl) = match lang {
                    Lang::Ru => ("Сдвиг курков", "Цикл пресетов", "Очистить зону"),
                    Lang::En => ("Trigger Shift", "Cycle Presets", "Clear Zone"),
                };
                for (kind, lbl) in [
                    (DeckBindKind::TriggerShift, shift_lbl),
                    (DeckBindKind::CycleTriggerPreset, cycle_lbl),
                    (DeckBindKind::Clear, clear_lbl),
                ] {
                    if segment_btn(ui, palette, self.deck_bind_kind == kind, lbl).clicked() {
                        self.deck_bind_kind = kind;
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                if self.deck_bind_kind == DeckBindKind::TriggerShift {
                    let sf_lbl = match lang {
                        Lang::Ru => "Сила сдвига",
                        Lang::En => "Shift Force",
                    };
                    ui.add(egui::Slider::new(&mut self.edge_shift_strength, 1..=8).text(sf_lbl));
                }
                let bind_btn_lbl = if self.deck_zone == DeckZone::EdgeLeft
                    && self.deck_bind_kind == DeckBindKind::TriggerShift
                {
                    Tr::BindEdgeLbBtn.get(lang).to_string()
                } else {
                    let zl = self.deck_zone.label(lang);
                    match (self.deck_bind_kind, lang) {
                        (DeckBindKind::Clear, Lang::Ru) => format!("Очистить {zl}"),
                        (DeckBindKind::Clear, Lang::En) => format!("Clear {zl}"),
                        (_, Lang::Ru) => format!("Привязать {zl}"),
                        (_, Lang::En) => format!("Bind {zl}"),
                    }
                };
                if ui
                    .add_enabled(!busy, egui::Button::new(bind_btn_lbl).small())
                    .clicked()
                    && let Some(mut prof) = snap
                        .profiles
                        .iter()
                        .find(|p| p.id == snap.selected_profile_id)
                        .cloned()
                {
                    let action = match self.deck_bind_kind {
                        DeckBindKind::TriggerShift => {
                            let shift_eff = TriggerEffect {
                                mode: TriggerMode::Feedback,
                                position: 2,
                                strength: self.edge_shift_strength,
                                ..TriggerEffect::off()
                            };
                            DeckAction::TriggerShift {
                                left_trigger: Some(shift_eff.clone()),
                                right_trigger: Some(shift_eff),
                                label: self.deck_zone.shift_label().into(),
                            }
                        }
                        DeckBindKind::CycleTriggerPreset => DeckAction::CycleTriggerPreset {
                            presets: vec![
                                "default".into(),
                                "fps_shooter".into(),
                                "racing_sim".into(),
                                "bow_adventure".into(),
                            ],
                        },
                        DeckBindKind::Clear => DeckAction::None,
                    };
                    let mut overrides = prof.deck_overrides.take().unwrap_or_default();
                    match self.deck_zone {
                        DeckZone::EdgeLeft => overrides.edge_left_paddle = action,
                        DeckZone::EdgeRight => overrides.edge_right_paddle = action,
                        DeckZone::TouchpadLeft => overrides.touchpad_left_zone = action,
                        DeckZone::TouchpadRight => overrides.touchpad_right_zone = action,
                    }
                    prof.deck_overrides = Some(overrides);
                    let zone = self.deck_zone;
                    let eng = engine.clone();
                    let _ = self
                        .worker
                        .spawn(ui.ctx(), "ds5-save-deck-override", move |_| {
                            TriggerAsyncOutcome::DeckOverrideSaved {
                                zone,
                                res: eng.request(|reply| EngineCommand::SaveProfile {
                                    profile: Box::new(prof),
                                    reply: Some(reply),
                                }),
                            }
                        });
                }
            });
            if let Some(ov) = snap
                .profiles
                .iter()
                .find(|p| p.id == snap.selected_profile_id)
                .and_then(|p| p.deck_overrides.as_ref())
            {
                let active_zones: Vec<String> = [
                    (DeckZone::EdgeLeft, &ov.edge_left_paddle),
                    (DeckZone::EdgeRight, &ov.edge_right_paddle),
                    (DeckZone::TouchpadLeft, &ov.touchpad_left_zone),
                    (DeckZone::TouchpadRight, &ov.touchpad_right_zone),
                ]
                .into_iter()
                .filter_map(|(z, act)| match act {
                    DeckAction::None => None,
                    DeckAction::TriggerShift { .. } => Some(format!("{}: Shift", z.label(lang))),
                    DeckAction::CycleTriggerPreset { presets } => {
                        Some(format!("{}: Cycle({})", z.label(lang), presets.len()))
                    }
                })
                .collect();
                if !active_zones.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(active_zones.join(" · "))
                                .color(palette.text_muted)
                                .size(10.5),
                        )
                        .wrap(),
                    );
                }
            }
            if !self.status_msg.is_empty() {
                ui.add(
                    egui::Label::new(RichText::new(&self.status_msg).color(palette.accent_cyan))
                        .wrap(),
                );
            }
        });
    }

    fn draw_interactive_bars(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        l2_travel: u8,
        r2_travel: u8,
    ) {
        // QW-UI-02: scale cleanly beyond 560px when viewport width allows!
        let width = ui.available_width().max(220.0);
        let height = 142.0_f32;
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(width, height),
            Sense::click_and_drag().union(Sense::focusable_noninteractive()),
        );
        let sel_idx = self.selected_zone.min(9);
        let sel_val = self.zones[sel_idx];
        resp.widget_info(move || {
            egui::WidgetInfo::labeled(
                egui::Role::Slider,
                true,
                format!(
                    "10-zone trigger resistance editor: Zone Z{sel_idx} force {sel_val}/8 (Arrows/Home/End)"
                ),
            )
        });

        // QW-UI-03: Lock horizontal/vertical arrow keys when focused and edit selected_zone via Left/Right/Up/Down/Home/End!
        if resp.clicked() {
            resp.request_focus();
        }
        let has_focus = resp.has_focus();
        if has_focus {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    resp.id,
                    EventFilter {
                        tab: false,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: false,
                    },
                );
            });
            let mut edited = false;
            ui.input(|i| {
                if i.key_pressed(Key::ArrowLeft) {
                    self.selected_zone = self.selected_zone.saturating_sub(1);
                }
                if i.key_pressed(Key::ArrowRight) {
                    self.selected_zone = (self.selected_zone + 1).min(9);
                }
                if i.key_pressed(Key::ArrowUp) {
                    let z = &mut self.zones[self.selected_zone.min(9)];
                    *z = (*z + 1).min(8);
                    edited = true;
                }
                if i.key_pressed(Key::ArrowDown) {
                    let z = &mut self.zones[self.selected_zone.min(9)];
                    *z = z.saturating_sub(1);
                    edited = true;
                }
                if i.key_pressed(Key::Home) {
                    self.zones[self.selected_zone.min(9)] = 0;
                    edited = true;
                }
                if i.key_pressed(Key::End) {
                    self.zones[self.selected_zone.min(9)] = 8;
                    edited = true;
                }
            });
            if edited {
                self.use_zones = true;
                if !matches!(self.mode, TriggerMode::Feedback | TriggerMode::Vibration) {
                    self.mode = TriggerMode::Feedback;
                }
            }
        }

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(8), palette.bg_input);
        painter.rect_stroke(
            rect,
            CornerRadius::same(8),
            if has_focus {
                Stroke::new(2.2, palette.focus_ring)
            } else {
                Stroke::new(1.0, palette.border_control)
            },
            StrokeKind::Inside,
        );

        let inner = Rect::from_min_max(
            Pos2::new(rect.left() + 14.0, rect.top() + 20.0),
            Pos2::new(rect.right() - 14.0, rect.bottom() - 18.0),
        );
        let bar_gap = 5.0_f32;
        let bar_w = ((inner.width() - bar_gap * 9.0) / 10.0).max(8.0);

        if (resp.dragged() || resp.clicked())
            && let Some(pos) = resp.interact_pointer_pos()
        {
            let rel_x = (pos.x - inner.left()).clamp(0.0, inner.width());
            let zone_idx = ((rel_x / (bar_w + bar_gap)).floor() as usize).min(9);
            let rel_y = ((inner.bottom() - pos.y) / inner.height()).clamp(0.0, 1.0);
            self.selected_zone = zone_idx;
            self.zones[zone_idx] = (rel_y * 8.0).round() as u8;
            self.use_zones = true;
            if !matches!(self.mode, TriggerMode::Feedback | TriggerMode::Vibration) {
                self.mode = TriggerMode::Feedback;
            }
        }

        for (idx, &force) in self.zones.iter().enumerate() {
            let x0 = inner.left() + (idx as f32) * (bar_w + bar_gap);
            let h = (f32::from(force) / 8.0) * inner.height();
            let bar = Rect::from_min_max(
                Pos2::new(x0, inner.bottom() - h.max(3.0)),
                Pos2::new(x0 + bar_w, inner.bottom()),
            );
            let col = if force == 0 {
                palette.border_control.gamma_multiply(0.55)
            } else {
                palette
                    .ds_r2_fill
                    .gamma_multiply(0.52 + 0.06 * f32::from(force))
            };
            painter.rect_filled(bar, CornerRadius::same(3), col);
            if has_focus && idx == self.selected_zone.min(9) {
                let slot_rect = Rect::from_min_max(
                    Pos2::new(x0 - 1.5, inner.top() - 2.0),
                    Pos2::new(x0 + bar_w + 1.5, inner.bottom() + 1.5),
                );
                painter.rect_stroke(
                    slot_rect,
                    CornerRadius::same(4),
                    Stroke::new(2.0, palette.focus_ring),
                    StrokeKind::Outside,
                );
            }
            // QW-UI-03: Display numeric 0..8 value above each zone bar!
            painter.text(
                Pos2::new(x0 + bar_w * 0.5, rect.top() + 10.0),
                egui::Align2::CENTER_CENTER,
                format!("{force}"),
                egui::FontId::monospace(9.5),
                palette.text_primary,
            );
            painter.text(
                Pos2::new(x0 + bar_w * 0.5, rect.bottom() - 8.0),
                egui::Align2::CENTER_CENTER,
                format!("Z{idx}"),
                egui::FontId::monospace(9.0),
                palette.text_muted,
            );
        }

        // QW-UI-03: L2 solid vs R2 dashed travel cursors with explicit L2/R2 text tags!
        let l2_x = inner.left() + (f32::from(l2_travel) / 255.0) * inner.width();
        let r2_x = inner.left() + (f32::from(r2_travel) / 255.0) * inner.width();
        painter.line_segment(
            [
                Pos2::new(l2_x, inner.top()),
                Pos2::new(l2_x, inner.bottom()),
            ],
            Stroke::new(2.0, palette.ds_l2_fill),
        );
        draw_dashed_polyline(
            &painter,
            &[
                Pos2::new(r2_x, inner.top()),
                Pos2::new(r2_x, inner.bottom()),
            ],
            Stroke::new(2.2, palette.ds_r2_fill),
            5.0,
            3.0,
        );
    }
}
