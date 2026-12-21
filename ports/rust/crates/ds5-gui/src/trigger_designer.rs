//! Pro Tab 2 — Trigger Lab & Recorder matching `docs/screenshots/trigger_lab.png`:
//! Nielk1 Trigger Designer (`0xFC-0xFE blocked`), `egui_plot` 10-zone resistance curve with
//! live L2/R2 travel lines, interactive draggable 10-zone bars, Session Recorder/Replayer,
//! A/B Comparison, DSB1/DSB2 Recipe Exchange, and Edge/Touchpad Trigger Shift (QW-FEAT-02).

use ds5_core::{
    DeckAction, DeckOverrides, EngineCommand, EngineHandle, EngineSnapshot, ReactiveTriggerConfig,
    TriggerDetentsConfig, TriggerRecording,
};
use ds5_protocol::recipes::{DecodedRecipe, encode_recipe};
use ds5_protocol::triggers::{
    TriggerEffect, TriggerMode, TriggerSide, trigger_preset, trigger_preset_names,
};
use egui::{CornerRadius, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};
use egui_plot::{Line, Plot, PlotPoints, VLine};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, pill_badge};

pub(crate) struct TriggerDesignerState {
    mode: TriggerMode,
    zones: [u8; 10],
    start_pos: u8,
    end_pos: u8,
    strength: u8,
    frequency: u8,
    rec_name: String,
    rec_json_buf: String,
    detents_draft: TriggerDetentsConfig,
    reactive_draft: ReactiveTriggerConfig,
    fx_initialized: bool,
    ab_left: String,
    ab_right: String,
    recipe_input: String,
    edge_shift_strength: u8,
    status_msg: String,
}

impl Default for TriggerDesignerState {
    fn default() -> Self {
        Self {
            mode: TriggerMode::Feedback,
            zones: [0, 1, 2, 3, 4, 5, 6, 7, 8, 8],
            start_pos: 2,
            end_pos: 5,
            strength: 6,
            frequency: 28,
            rec_name: "lab_session".into(),
            rec_json_buf: String::new(),
            detents_draft: TriggerDetentsConfig::default(),
            reactive_draft: ReactiveTriggerConfig::default(),
            fx_initialized: false,
            ab_left: "off".into(),
            ab_right: "heavy_rifle".into(),
            recipe_input: String::new(),
            edge_shift_strength: 7,
            status_msg: String::new(),
        }
    }
}

impl TriggerDesignerState {
    fn build_effect(&self) -> TriggerEffect {
        match self.mode {
            TriggerMode::Off => TriggerEffect::off(),
            TriggerMode::Feedback => TriggerEffect {
                mode: TriggerMode::Feedback,
                zones: Some(self.zones),
                ..TriggerEffect::off()
            },
            TriggerMode::Weapon => TriggerEffect {
                mode: TriggerMode::Weapon,
                position: self.start_pos.clamp(2, 7),
                end_position: self.end_pos.clamp(self.start_pos.clamp(2, 7) + 1, 8),
                strength: self.strength.clamp(1, 8),
                ..TriggerEffect::off()
            },
            TriggerMode::Vibration => TriggerEffect {
                mode: TriggerMode::Vibration,
                zones: Some(self.zones),
                frequency: self.frequency.max(1),
                ..TriggerEffect::off()
            },
            _ => TriggerEffect {
                mode: self.mode,
                position: self.start_pos.min(7),
                end_position: self.end_pos.clamp(self.start_pos.min(7) + 1, 8),
                strength: self.strength.clamp(1, 8),
                frequency: self.frequency.max(1),
                ..TriggerEffect::off()
            },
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
        if !self.fx_initialized {
            self.detents_draft = snap.detents_config.clone();
            self.reactive_draft = snap.reactive_config.clone();
            self.fx_initialized = true;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.columns(2, |cols| {
                // Top-Left: Nielk1 Trigger Controls + Opcode Firewall pill
                card_frame(palette).show(&mut cols[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(Tr::TriggerDesignerTitle.get(lang))
                                .size(14.0)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            pill_badge(
                                ui,
                                palette.ok.gamma_multiply(0.18),
                                palette.ok,
                                Tr::FirewallBadge.get(lang),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.mode, TriggerMode::Off, "0x05 Off");
                        ui.selectable_value(&mut self.mode, TriggerMode::Feedback, "0x21 Feedback");
                        ui.selectable_value(&mut self.mode, TriggerMode::Weapon, "0x25 Weapon");
                        ui.selectable_value(
                            &mut self.mode,
                            TriggerMode::Vibration,
                            "0x26 Vibration",
                        );
                    });

                    if matches!(self.mode, TriggerMode::Weapon) {
                        ui.add(egui::Slider::new(&mut self.start_pos, 2..=7).text("Start (2..7)"));
                        ui.add(egui::Slider::new(&mut self.end_pos, 3..=8).text("End (3..8)"));
                        ui.add(
                            egui::Slider::new(&mut self.strength, 1..=8).text("Strength (1..8)"),
                        );
                    } else if matches!(self.mode, TriggerMode::Vibration) {
                        ui.add(
                            egui::Slider::new(&mut self.frequency, 1..=255).text("Frequency (Hz)"),
                        );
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
                            self.status_msg = "Applied curve to L2".into();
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
                            self.status_msg = "Applied curve to R2".into();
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
                            self.status_msg = "Applied curve to L2 + R2".into();
                        }
                        if ui.button(Tr::Disarm.get(lang)).clicked() {
                            let _ = engine.send(EngineCommand::DisarmTriggers { reply: None });
                            self.status_msg = "Triggers disarmed (0x05)".into();
                        }
                    });

                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        for &name in trigger_preset_names() {
                            if ui.small_button(name).clicked()
                                && let Some(eff) = trigger_preset(name)
                            {
                                self.mode = eff.mode;
                                if let Some(z) = eff.zones {
                                    self.zones = z;
                                }
                                self.start_pos = eff.position;
                                self.end_pos = eff.end_position;
                                self.strength = eff.strength;
                                self.frequency = eff.frequency;
                                let _ = engine.send(EngineCommand::ApplyManualTrigger {
                                    side: TriggerSide::Right,
                                    effect: eff,
                                    label: name.into(),
                                    ttl_s: None,
                                    reply: None,
                                });
                                self.status_msg = format!("Preset '{name}' -> R2");
                            }
                        }
                    });
                });

                // Top-Right: egui_plot 10-Zone Force Curve + Session Recorder
                card_frame(palette).show(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new(Tr::RecorderTitle.get(lang))
                            .size(14.0)
                            .strong(),
                    );
                    let r2_pts: PlotPoints<'_> = self
                        .zones
                        .iter()
                        .enumerate()
                        .map(|(i, &f)| [i as f64, f64::from(f)])
                        .collect();
                    let l2_pos = (f64::from(snap.input.l2) / 255.0) * 9.0;
                    let r2_pos = (f64::from(snap.input.r2) / 255.0) * 9.0;
                    Plot::new("trigger_force_curve_plot")
                        .height(145.0)
                        .include_x(0.0)
                        .include_x(9.0)
                        .include_y(0.0)
                        .include_y(8.5)
                        .allow_drag(false)
                        .allow_zoom(false)
                        .allow_scroll(false)
                        .show(ui, |plot_ui| {
                            plot_ui.line(
                                Line::new("R2 Force", r2_pts)
                                    .color(palette.ds_r2_fill)
                                    .width(2.2),
                            );
                            plot_ui.vline(VLine::new("L2", l2_pos).color(palette.ds_l2_fill));
                            plot_ui.vline(VLine::new("R2", r2_pos).color(palette.ds_r2_fill));
                        });

                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        let rec_name_lbl = ui.label("Session:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.rec_name)
                                .hint_text("Recording name"),
                        )
                        .labelled_by(rec_name_lbl.id);
                        if !snap.recording_active {
                            if ui.button(Tr::RecordStart.get(lang)).clicked() {
                                let _ = engine.send(EngineCommand::StartRecording {
                                    name: self.rec_name.clone(),
                                });
                            }
                        } else if ui.button(Tr::RecordStop.get(lang)).clicked()
                            && let Ok(rec) = engine
                                .query(|reply| EngineCommand::StopRecording { reply: Some(reply) })
                            && let Ok(js) = serde_json::to_string(&rec)
                        {
                            self.rec_json_buf = js;
                            self.status_msg = format!(
                                "Recorded {} event(s) to JSON buffer",
                                rec.events.len()
                            );
                        }
                        if ui
                            .add_enabled(
                                snap.has_last_recording,
                                egui::Button::new(Tr::RecordPlay.get(lang)),
                            )
                            .clicked()
                        {
                            let _ = engine.send(EngineCommand::StartReplay { recording: None });
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        let rec_js_lbl = ui.label("Session JSON:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.rec_json_buf)
                                .hint_text("Recording JSON (export/import)"),
                        )
                        .labelled_by(rec_js_lbl.id);
                        if ui
                            .add_enabled(
                                !self.rec_json_buf.trim().is_empty(),
                                egui::Button::new("Copy JSON").small(),
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(self.rec_json_buf.clone());
                            self.status_msg = "Recording JSON copied".into();
                        }
                        if ui.small_button("Import & Replay").clicked() {
                            match serde_json::from_str::<TriggerRecording>(self.rec_json_buf.trim())
                            {
                                Ok(rec) => {
                                    let cnt = rec.events.len();
                                    let _ = engine.send(EngineCommand::StartReplay {
                                        recording: Some(rec),
                                    });
                                    self.status_msg =
                                        format!("Imported & replaying {cnt} event(s)");
                                }
                                Err(e) => {
                                    self.status_msg = format!("Invalid recording JSON: {e}");
                                }
                            }
                        }
                    });
                });
            });

            ui.add_space(8.0);
            ui.columns(2, |cols| {
                // Bottom-Left: Interactive Draggable 10-Zone Bar Editor
                card_frame(palette).show(&mut cols[0], |ui| {
                    self.draw_interactive_bars(ui, palette, snap.input.l2, snap.input.r2);
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("Wall").clicked() {
                            self.zones = [0, 0, 8, 8, 8, 8, 8, 8, 8, 8];
                        }
                        if ui.small_button("FPS").clicked() {
                            self.zones = [0, 0, 6, 7, 7, 2, 1, 1, 1, 1];
                        }
                        if ui.small_button("Ramp").clicked() {
                            self.zones = [0, 1, 2, 3, 4, 5, 6, 7, 8, 8];
                        }
                        if ui.small_button("Clear (0)").clicked() {
                            self.zones = [0; 10];
                        }
                    });
                    ui.separator();
                    let mut det_changed = false;
                    ui.horizontal_wrapped(|ui| {
                        det_changed |= ui
                            .checkbox(&mut self.detents_draft.enabled, "Trigger Detents")
                            .changed();
                        det_changed |= ui
                            .add(
                                egui::Slider::new(&mut self.detents_draft.intensity, 0.05..=1.0)
                                    .text("Detent Intensity"),
                            )
                            .changed();
                    });
                    if det_changed {
                        let _ = engine.send(EngineCommand::UpdateDetentsConfig {
                            config: self.detents_draft.clone(),
                        });
                    }
                    let mut react_changed = false;
                    ui.horizontal_wrapped(|ui| {
                        react_changed |= ui
                            .checkbox(&mut self.reactive_draft.enabled, "Reactive ADS (L2->R2)")
                            .changed();
                        react_changed |= ui
                            .add(
                                egui::Slider::new(
                                    &mut self.reactive_draft.ads_l2_threshold,
                                    32..=240,
                                )
                                .text("L2 Thresh"),
                            )
                            .changed();
                        react_changed |= ui
                            .add(
                                egui::Slider::new(&mut self.reactive_draft.r2_ads_strength, 1..=8)
                                    .text("R2 ADS"),
                            )
                            .changed();
                    });
                    if react_changed {
                        let _ = engine.send(EngineCommand::UpdateReactiveConfig {
                            config: self.reactive_draft.clone(),
                        });
                    }
                });

                // Bottom-Right: A/B Compare + DSB1/DSB2 + Edge/Touchpad Trigger Shift (QW-FEAT-02)
                card_frame(palette).show(&mut cols[1], |ui| {
                    ui.label(RichText::new(Tr::AbCompareTitle.get(lang)).strong());
                    ui.horizontal_wrapped(|ui| {
                        let ab_l2_lbl = ui.label("L2:");
                        egui::ComboBox::from_id_salt("ab_l2")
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
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.recipe_input)
                                .hint_text("DSB2:..."),
                        )
                        .labelled_by(rec_lbl.id);
                        if ui.small_button(Tr::ApplyRecipe.get(lang)).clicked() {
                            match engine.request(|reply| EngineCommand::ApplyRecipeCode {
                                code: self.recipe_input.trim().to_string(),
                                reply: Some(reply),
                            }) {
                                Ok(()) => self.status_msg = "DSB recipe applied".into(),
                                Err(e) => self.status_msg = format!("Recipe error: {e}"),
                            }
                        }
                        if ui.small_button("Export").clicked() {
                            let rec = DecodedRecipe {
                                name: snap.selected_profile_id.clone(),
                                left_trigger: snap.left_trigger.clone(),
                                right_trigger: snap.right_trigger.clone(),
                                lightbar_rgb: snap.lightbar_rgb,
                                ..DecodedRecipe::default()
                            };
                            if let Ok(code) = encode_recipe(&rec) {
                                self.recipe_input = code.clone();
                                ui.ctx().copy_text(code);
                                self.status_msg = "Exported DSB recipe to clipboard".into();
                            }
                        }
                    });

                    ui.separator();
                    // QW-FEAT-02: Per-profile Edge paddle & touchpad trigger shift (Zero-SendInput)
                    ui.label(RichText::new(Tr::DeckShiftTitle.get(lang)).strong());
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Slider::new(&mut self.edge_shift_strength, 1..=8)
                                .text("Shift Force"),
                        );
                        if ui.small_button("Bind Edge LB").clicked()
                            && let Some(mut prof) = snap
                                .profiles
                                .iter()
                                .find(|p| p.id == snap.selected_profile_id)
                                .cloned()
                        {
                            let shift_eff = TriggerEffect {
                                mode: TriggerMode::Feedback,
                                position: 2,
                                strength: self.edge_shift_strength,
                                ..TriggerEffect::off()
                            };
                            prof.deck_overrides = Some(DeckOverrides {
                                edge_left_paddle: DeckAction::TriggerShift {
                                    left_trigger: Some(shift_eff.clone()),
                                    right_trigger: Some(shift_eff),
                                    label: "edge_lb_shift".into(),
                                },
                                ..DeckOverrides::default()
                            });
                            let _ = engine.send(EngineCommand::SaveProfile {
                                profile: Box::new(prof),
                                reply: None,
                            });
                            self.status_msg = "Saved release-gated Edge LB Trigger Shift".into();
                        }
                    });
                    if !self.status_msg.is_empty() {
                        ui.label(RichText::new(&self.status_msg).color(palette.accent_cyan));
                    }
                });
            });
        });
    }

    fn draw_interactive_bars(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        l2_travel: u8,
        r2_travel: u8,
    ) {
        let width = ui.available_width().clamp(280.0, 560.0);
        let height = 132.0_f32;
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(width, height), Sense::click_and_drag());
        resp.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Slider,
                true,
                "10-zone interactive trigger resistance curve editor",
            )
        });
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(8), palette.bg_input);
        painter.rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0, palette.border),
            StrokeKind::Inside,
        );

        let inner = rect.shrink2(Vec2::new(14.0, 18.0));
        let bar_gap = 5.0_f32;
        let bar_w = ((inner.width() - bar_gap * 9.0) / 10.0).max(8.0);

        if (resp.dragged() || resp.clicked())
            && let Some(pos) = resp.interact_pointer_pos()
        {
            let rel_x = (pos.x - inner.left()).clamp(0.0, inner.width());
            let zone_idx = ((rel_x / (bar_w + bar_gap)).floor() as usize).min(9);
            let rel_y = ((inner.bottom() - pos.y) / inner.height()).clamp(0.0, 1.0);
            self.zones[zone_idx] = (rel_y * 8.0).round() as u8;
        }

        for (idx, &force) in self.zones.iter().enumerate() {
            let x0 = inner.left() + (idx as f32) * (bar_w + bar_gap);
            let h = (f32::from(force) / 8.0) * inner.height();
            let bar = Rect::from_min_max(
                Pos2::new(x0, inner.bottom() - h.max(3.0)),
                Pos2::new(x0 + bar_w, inner.bottom()),
            );
            let col = if force == 0 {
                palette.border
            } else {
                palette
                    .ds_r2_fill
                    .gamma_multiply(0.45 + 0.06 * f32::from(force))
            };
            painter.rect_filled(bar, CornerRadius::same(3), col);
            painter.text(
                Pos2::new(x0 + bar_w * 0.5, rect.bottom() - 8.0),
                egui::Align2::CENTER_CENTER,
                format!("Z{idx}"),
                egui::FontId::monospace(9.0),
                palette.text_muted,
            );
        }

        let l2_x = inner.left() + (f32::from(l2_travel) / 255.0) * inner.width();
        let r2_x = inner.left() + (f32::from(r2_travel) / 255.0) * inner.width();
        painter.line_segment(
            [
                Pos2::new(l2_x, inner.top()),
                Pos2::new(l2_x, inner.bottom()),
            ],
            Stroke::new(2.0, palette.ds_l2_fill),
        );
        painter.line_segment(
            [
                Pos2::new(r2_x, inner.top()),
                Pos2::new(r2_x, inner.bottom()),
            ],
            Stroke::new(2.0, palette.ds_r2_fill),
        );
    }
}
