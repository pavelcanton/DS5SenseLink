//! True 1:1 PS5 Simple Mode layout matching `docs/screenshots/easy_mode_dark.png` & `easy_mode_light.png`.
//! Fits `1280x800` above the fold (QW-UI-03), default-open Feel Playground + 1-click Instant Feel
//! Tour (QW-UI-01), Hero Inline Blockers (QW-UI-02), and consistent L2/R2 deferral toasts (UX-004).

use std::sync::mpsc::{self, Receiver};
use std::thread;

use ds5_core::{EasyPresetId, EngineCommand, EngineHandle, EngineSnapshot, PlaygroundSensation};
use ds5_doctor::{CheckStatus, run_diagnostics};
use ds5_protocol::recipes::{DecodedRecipe, encode_recipe};
use ds5_transport::{ConnectionMode, SimulatedInputPatch};
use egui::{CornerRadius, Key, ProgressBar, RichText, Stroke, Ui};

use crate::dualsense_view::{draw_dualsense_widget, draw_preset_sparkline};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

pub(crate) struct SimpleViewState {
    playground_open: bool,
    demo_l2: u8,
    demo_r2: u8,
    recipe_paste_buf: String,
    show_paste_box: bool,
    hero_doctor_blockers: Vec<(String, String)>,
    diag_rx: Option<Receiver<Vec<(String, String)>>>,
    diag_started: bool,
}

impl Default for SimpleViewState {
    fn default() -> Self {
        Self {
            // QW-UI-01: Feel Playground auto-opened on first run.
            playground_open: true,
            demo_l2: 0,
            demo_r2: 0,
            recipe_paste_buf: String::new(),
            show_paste_box: false,
            hero_doctor_blockers: Vec::new(),
            diag_rx: None,
            diag_started: false,
        }
    }
}

pub(crate) struct SimpleViewOut {
    pub(crate) open_doctor: bool,
    pub(crate) open_games: bool,
    pub(crate) pick_zip: bool,
    pub(crate) toast: Option<String>,
}

impl SimpleViewState {
    fn poll_background_diagnostics(&mut self, ctx: &egui::Context) {
        if !self.diag_started {
            self.diag_started = true;
            let (tx, rx) = mpsc::channel();
            let ctx_bg = ctx.clone();
            if thread::Builder::new()
                .name("ds5-hero-diag".to_string())
                .spawn(move || {
                    let diag = run_diagnostics(None);
                    let blockers = diag
                        .checks
                        .into_iter()
                        .filter(|c| {
                            c.status != CheckStatus::Ok
                                && matches!(
                                    c.id.as_str(),
                                    "AUDIO_DEFAULT_HIJACK"
                                        | "DUALSENSE_HAPTICS_ENDPOINT_HEALTH"
                                        | "conflict_steam_running"
                                        | "STEAM_INPUT_CONFLICT"
                                        | "steam_input_conflict"
                                )
                        })
                        .map(|c| (c.id, c.summary))
                        .collect();
                    let _ = tx.send(blockers);
                    ctx_bg.request_repaint();
                })
                .is_ok()
            {
                self.diag_rx = Some(rx);
            }
        }
        if let Some(ref rx) = self.diag_rx
            && let Ok(blockers) = rx.try_recv()
        {
            self.hero_doctor_blockers = blockers;
            self.diag_rx = None;
        }
    }

    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) -> SimpleViewOut {
        self.poll_background_diagnostics(ui.ctx());
        let mut out = SimpleViewOut {
            open_doctor: false,
            open_games: false,
            pick_zip: false,
            toast: None,
        };

        // QW-UI-02: Hero Inline Blocker banners for HID_OPEN_BLOCKED, AUDIO_DEFAULT_HIJACK,
        // DUALSENSE_HAPTICS_ENDPOINT_HEALTH, and STEAM_INPUT_CONFLICT (zero steam:// auto-launch).
        if snap.hid_open_blocked || !self.hero_doctor_blockers.is_empty() {
            egui::Frame::new()
                .fill(palette.warn.gamma_multiply(0.18))
                .stroke(Stroke::new(1.0, palette.warn))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    if snap.hid_open_blocked {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(Tr::HeroBlockerHidTitle.get(lang))
                                    .color(palette.warn)
                                    .strong(),
                            );
                            if ui.button(Tr::HeroBlockerFixAction.get(lang)).clicked() {
                                out.open_doctor = true;
                            }
                        });
                    }
                    for (code, summary) in &self.hero_doctor_blockers {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("[{code}] {summary}"))
                                    .color(palette.warn)
                                    .strong(),
                            );
                            if ui.button(Tr::HeroBlockerFixAction.get(lang)).clicked() {
                                out.open_doctor = true;
                            }
                        });
                    }
                });
            ui.add_space(6.0);
        }

        // Two-column hero fitting comfortably inside 1280x800 above the fold; stack vertically when narrow.
        if ui.available_width() >= 760.0 {
            ui.columns(2, |cols| {
                self.draw_left_controller_card(&mut cols[0], palette, lang, snap, engine, &mut out);
                self.draw_right_feel_card(&mut cols[1], palette, lang, snap, engine, &mut out);
            });
        } else {
            self.draw_left_controller_card(ui, palette, lang, snap, engine, &mut out);
            ui.add_space(8.0);
            self.draw_right_feel_card(ui, palette, lang, snap, engine, &mut out);
        }

        ui.add_space(8.0);
        self.draw_bottom_games_mods_card(ui, palette, lang, snap, &mut out);
        out
    }

    fn draw_left_controller_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        out: &mut SimpleViewOut,
    ) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(Tr::YourDualSense.get(lang))
                        .size(15.5)
                        .strong()
                        .color(palette.text_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if snap.connected {
                        pill_badge(
                            ui,
                            palette.bg_elevated,
                            palette.ok,
                            &format!("{}%", snap.input.battery_percent),
                        );
                    } else {
                        pill_badge(
                            ui,
                            palette.warn.gamma_multiply(0.18),
                            palette.warn,
                            if lang == Lang::Ru {
                                "Отключён"
                            } else {
                                "Disconnected"
                            },
                        );
                    }
                    let mode_txt = match (snap.device.connection_mode, lang) {
                        (ConnectionMode::Mock, Lang::Ru) => "Демо-режим",
                        (ConnectionMode::Mock, Lang::En) => "Demo Mode",
                        (ConnectionMode::Usb, _) => "USB-C",
                        (ConnectionMode::Bluetooth, _) => "Bluetooth",
                    };
                    pill_badge(
                        ui,
                        palette.accent_blue.gamma_multiply(0.18),
                        palette.accent_cyan,
                        mode_txt,
                    );
                });
            });
            ui.add_space(6.0);

            draw_dualsense_widget(
                ui,
                palette,
                &snap.input,
                snap.lightbar_rgb,
                &snap.jitter,
                snap.connected,
                210.0,
            );
            ui.add_space(6.0);

            // Side-by-side L2 / R2 live progress gauges
            ui.columns(2, |c| {
                let l2_pct = f32::from(snap.input.l2) / 255.0;
                let r2_pct = f32::from(snap.input.r2) / 255.0;
                inner_frame(palette).show(&mut c[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("L2").strong().size(11.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}%", (l2_pct * 100.0).round() as u8))
                                    .monospace()
                                    .size(11.5),
                            );
                        });
                    });
                    ui.add(
                        ProgressBar::new(l2_pct)
                            .desired_height(6.0)
                            .fill(palette.ds_l2_fill),
                    );
                });
                inner_frame(palette).show(&mut c[1], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("R2").strong().size(11.5));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}%", (r2_pct * 100.0).round() as u8))
                                    .monospace()
                                    .size(11.5),
                            );
                        });
                    });
                    ui.add(
                        ProgressBar::new(r2_pct)
                            .desired_height(6.0)
                            .fill(palette.ds_r2_fill),
                    );
                });
            });

            if snap.device.connection_mode == ConnectionMode::Mock {
                ui.add_space(6.0);
                inner_frame(palette).show(ui, |ui| {
                    ui.label(
                        RichText::new(Tr::DemoModeTitle.get(lang))
                            .strong()
                            .size(12.0),
                    );
                    let mut changed = false;
                    let mut l2_val = snap.input.l2;
                    let mut r2_val = snap.input.r2;
                    ui.horizontal_wrapped(|ui| {
                        let l2_lbl = ui.label("L2");
                        let l2_resp = ui
                            .add(egui::Slider::new(&mut l2_val, 0..=255).show_value(false))
                            .labelled_by(l2_lbl.id);
                        changed |= l2_resp.changed();
                        let r2_lbl = ui.label("R2");
                        let r2_resp = ui
                            .add(egui::Slider::new(&mut r2_val, 0..=255).show_value(false))
                            .labelled_by(r2_lbl.id);
                        changed |= r2_resp.changed();
                    });
                    self.demo_l2 = l2_val;
                    self.demo_r2 = r2_val;
                    if changed {
                        let _ = engine.send(EngineCommand::SimulateMockInput {
                            patch: SimulatedInputPatch {
                                l2: Some(self.demo_l2),
                                r2: Some(self.demo_r2),
                                ..SimulatedInputPatch::default()
                            },
                        });
                    }
                });
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let dongle_txt = if snap.ds5_dongle.detected {
                    "DS5Dongle: OK (RO)"
                } else if lang == Lang::Ru {
                    "DS5Dongle: не обнаружен"
                } else {
                    "DS5Dongle: not detected"
                };
                pill_badge(ui, palette.bg_elevated, palette.text_muted, dongle_txt);

                // Single Simple-mode Panic Reset button (QW-UI-03: not duplicated in topbar!)
                let panic_btn = egui::Button::new(
                    RichText::new(Tr::PanicReset.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.danger_fill);
                if ui.add(panic_btn).clicked() {
                    let _ = engine.send(EngineCommand::DisarmTriggers { reply: None });
                    out.toast = Some(if lang == Lang::Ru {
                        "Стоп-сброс: курки 0x05 Off, моторы 0, хаптика остановлена".into()
                    } else {
                        "Panic Reset: L2/R2 disarmed (0x05 Off), motors 0, haptics stopped".into()
                    });
                }
            });
        });
    }

    fn draw_right_feel_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        out: &mut SimpleViewOut,
    ) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(Tr::FeelAutomationTitle.get(lang))
                        .size(15.5)
                        .strong()
                        .color(palette.text_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    pill_badge(
                        ui,
                        palette.accent_blue.gamma_multiply(0.18),
                        palette.accent_cyan,
                        &snap.easy_mode.preset.as_str().to_uppercase(),
                    );
                });
            });
            ui.add_space(4.0);

            // Auto-adapt toggle row
            let mut auto_adapt = snap.easy_mode.auto_adapt;
            if ui
                .checkbox(&mut auto_adapt, Tr::AutoAdaptGames.get(lang))
                .changed()
            {
                let mut next = snap.easy_mode.clone();
                next.auto_adapt = auto_adapt;
                let _ = engine.send(EngineCommand::SetEasyState {
                    state: next,
                    reply: None,
                });
            }

            ui.add_space(4.0);
            // 5 Visual Preset Cards with Sparklines: Full-width Auto + 2x2 grid (fits 1280x800, QW-UI-03)
            draw_preset_tile(
                ui,
                palette,
                PresetTileSpec {
                    selected: snap.easy_mode.preset == EasyPresetId::Auto,
                    title: Tr::PresetAuto.get(lang),
                    desc: Tr::PresetAutoDesc.get(lang),
                    l2_curve: &[0.0, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.0],
                    r2_curve: &[0.0, 0.5, 1.0, 2.0, 3.0, 3.5, 4.0, 4.5, 5.0, 5.0],
                },
                || {
                    let _ = engine.send(EngineCommand::SetEasyPreset {
                        preset: EasyPresetId::Auto,
                        reply: None,
                    });
                },
            );
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                draw_preset_tile(
                    &mut cols[0],
                    palette,
                    PresetTileSpec {
                        selected: snap.easy_mode.preset == EasyPresetId::Fps,
                        title: Tr::PresetFps.get(lang),
                        desc: Tr::PresetFpsDesc.get(lang),
                        l2_curve: &[0.0, 0.0, 4.0, 4.0, 4.0, 4.0, 4.0, 4.0, 4.0, 4.0],
                        r2_curve: &[0.0, 0.0, 7.0, 7.0, 7.0, 7.0, 1.0, 1.0, 1.0, 1.0],
                    },
                    || {
                        let _ = engine.send(EngineCommand::SetEasyPreset {
                            preset: EasyPresetId::Fps,
                            reply: None,
                        });
                    },
                );
                draw_preset_tile(
                    &mut cols[1],
                    palette,
                    PresetTileSpec {
                        selected: snap.easy_mode.preset == EasyPresetId::Race,
                        title: Tr::PresetRace.get(lang),
                        desc: Tr::PresetRaceDesc.get(lang),
                        l2_curve: &[0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 8.0],
                        r2_curve: &[0.0, 0.0, 0.0, 2.0, 6.0, 4.0, 6.0, 4.0, 6.0, 4.0],
                    },
                    || {
                        let _ = engine.send(EngineCommand::SetEasyPreset {
                            preset: EasyPresetId::Race,
                            reply: None,
                        });
                    },
                );
            });
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                draw_preset_tile(
                    &mut cols[0],
                    palette,
                    PresetTileSpec {
                        selected: snap.easy_mode.preset == EasyPresetId::Story,
                        title: Tr::PresetStory.get(lang),
                        desc: Tr::PresetStoryDesc.get(lang),
                        l2_curve: &[0.0, 0.0, 3.0, 4.0, 4.0, 5.0, 5.0, 5.0, 5.0, 5.0],
                        r2_curve: &[0.0, 1.0, 4.0, 5.0, 6.0, 6.0, 2.0, 2.0, 2.0, 2.0],
                    },
                    || {
                        let _ = engine.send(EngineCommand::SetEasyPreset {
                            preset: EasyPresetId::Story,
                            reply: None,
                        });
                    },
                );
                draw_preset_tile(
                    &mut cols[1],
                    palette,
                    PresetTileSpec {
                        selected: snap.easy_mode.preset == EasyPresetId::Eco,
                        title: Tr::PresetEco.get(lang),
                        desc: Tr::PresetEcoDesc.get(lang),
                        l2_curve: &[0.0; 10],
                        r2_curve: &[0.0; 10],
                    },
                    || {
                        let _ = engine.send(EngineCommand::SetEasyPreset {
                            preset: EasyPresetId::Eco,
                            reply: None,
                        });
                    },
                );
            });

            ui.add_space(6.0);
            // Dual Trigger / Haptics Strength sliders
            let mut trig_pct = snap.easy_mode.trigger_strength_pct;
            let mut hap_pct = snap.easy_mode.haptics_strength_pct;
            let mut sliders_changed = false;
            ui.columns(2, |cols| {
                let trig_lbl = cols[0]
                    .horizontal(|ui| {
                        let lbl = ui.label(RichText::new(Tr::TriggerStrength.get(lang)).size(11.5));
                        ui.label(RichText::new(format!("{trig_pct}%")).monospace().strong());
                        lbl.id
                    })
                    .inner;
                sliders_changed |= cols[0]
                    .add(egui::Slider::new(&mut trig_pct, 0..=100).show_value(false))
                    .labelled_by(trig_lbl)
                    .changed();

                let hap_lbl = cols[1]
                    .horizontal(|ui| {
                        let lbl = ui.label(RichText::new(Tr::HapticsStrength.get(lang)).size(11.5));
                        ui.label(RichText::new(format!("{hap_pct}%")).monospace().strong());
                        lbl.id
                    })
                    .inner;
                sliders_changed |= cols[1]
                    .add(egui::Slider::new(&mut hap_pct, 0..=100).show_value(false))
                    .labelled_by(hap_lbl)
                    .changed();
            });
            if sliders_changed {
                let mut next = snap.easy_mode.clone();
                next.trigger_strength_pct = trig_pct;
                next.haptics_strength_pct = hap_pct;
                let _ = engine.send(EngineCommand::SetEasyState {
                    state: next,
                    reply: None,
                });
            }

            ui.add_space(6.0);
            // Primary CTA: 1-Click Instant Feel Tour (QW-UI-01) + Couch Control toggle
            ui.horizontal_wrapped(|ui| {
                let tour_btn = egui::Button::new(
                    RichText::new(Tr::InstantFeelTour.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.accent_blue);
                if ui.add(tour_btn).clicked()
                    && let Ok(outcome) = engine.query(|reply| EngineCommand::TriggerPlayground {
                        sensation: PlaygroundSensation::InstantFeelTour,
                        reply: Some(reply),
                    })
                {
                    out.toast = Some(format_playground_toast(lang, &outcome));
                }

                let mut couch = snap.settings.couch_control_enabled;
                if ui
                    .toggle_value(&mut couch, Tr::CouchControl.get(lang))
                    .clicked()
                {
                    let mut next = snap.settings.clone();
                    next.couch_control_enabled = couch;
                    let _ = engine.send(EngineCommand::UpdateSettings {
                        settings: Box::new(next),
                        reply: None,
                    });
                }
            });

            ui.add_space(4.0);
            // Default-Open Feel Playground Drawer (QW-UI-01 + UX-004)
            egui::CollapsingHeader::new(
                RichText::new(Tr::PlaygroundTitle.get(lang))
                    .color(palette.accent_cyan)
                    .strong(),
            )
            .default_open(self.playground_open)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (tr_key, sens) in [
                        (Tr::PlaygroundWeapon, PlaygroundSensation::Weapon),
                        (Tr::PlaygroundBow, PlaygroundSensation::BowRamp),
                        (Tr::PlaygroundAbs, PlaygroundSensation::AbsBrake),
                        (Tr::PlaygroundRain, PlaygroundSensation::RainVcm),
                        (Tr::PlaygroundStop, PlaygroundSensation::Stop),
                    ] {
                        if ui.button(tr_key.get(lang)).clicked()
                            && let Ok(outcome) =
                                engine.query(|reply| EngineCommand::TriggerPlayground {
                                    sensation: sens,
                                    reply: Some(reply),
                                })
                        {
                            out.toast = Some(format_playground_toast(lang, &outcome));
                        }
                    }
                });
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::ShareRecipeTitle.get(lang)).size(11.5));
                if ui.small_button(Tr::CopyRecipeCode.get(lang)).clicked() {
                    let rec = DecodedRecipe {
                        name: snap.selected_profile_id.clone(),
                        left_trigger: snap.left_trigger.clone(),
                        right_trigger: snap.right_trigger.clone(),
                        lightbar_rgb: snap.lightbar_rgb,
                        ..DecodedRecipe::default()
                    };
                    if let Ok(code) = encode_recipe(&rec) {
                        ui.ctx().copy_text(code.clone());
                        out.toast = Some(if lang == Lang::Ru {
                            format!("Рецепт скопирован: {code}")
                        } else {
                            format!("Recipe copied: {code}")
                        });
                    }
                }
                if ui.small_button(Tr::PasteRecipeCode.get(lang)).clicked() {
                    self.show_paste_box = !self.show_paste_box;
                }
            });
            if self.show_paste_box {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recipe_paste_buf)
                            .hint_text("DSB2:..."),
                    );
                    if ui.small_button(Tr::ApplyRecipe.get(lang)).clicked() {
                        match engine.request(|reply| EngineCommand::ApplyRecipeCode {
                            code: self.recipe_paste_buf.trim().to_string(),
                            reply: Some(reply),
                        }) {
                            Ok(()) => {
                                out.toast = Some(if lang == Lang::Ru {
                                    "Рецепт применён".into()
                                } else {
                                    "Recipe applied".into()
                                });
                                self.show_paste_box = false;
                            }
                            Err(e) => out.toast = Some(format!("{e}")),
                        }
                    }
                });
            }
        });
    }

    fn draw_bottom_games_mods_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        out: &mut SimpleViewOut,
    ) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::MyGamesModsTitle.get(lang))
                        .size(14.5)
                        .strong(),
                );
                if let Some(ref game) = snap.detected_game {
                    pill_badge(ui, palette.ok.gamma_multiply(0.18), palette.ok, &game.title);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(Tr::ChooseZipFile.get(lang)).clicked() {
                        out.pick_zip = true;
                    }
                    if ui.button(Tr::ScanLaunchers.get(lang)).clicked() {
                        out.open_games = true;
                    }
                });
            });
        });
    }
}

struct PresetTileSpec<'a> {
    selected: bool,
    title: &'a str,
    desc: &'a str,
    l2_curve: &'a [f32; 10],
    r2_curve: &'a [f32; 10],
}

fn draw_preset_tile(
    ui: &mut Ui,
    palette: &Palette,
    spec: PresetTileSpec<'_>,
    on_click: impl FnOnce(),
) {
    let tile_id = ui.make_persistent_id(("preset_tile", spec.title));
    let has_focus = ui.memory(|m| m.has_focus(tile_id));
    let fill = if spec.selected {
        palette.accent_blue.gamma_multiply(0.18)
    } else {
        palette.bg_elevated
    };
    let stroke = if has_focus {
        Stroke::new(2.0, palette.accent_cyan)
    } else if spec.selected {
        Stroke::new(1.5, palette.accent_blue)
    } else {
        Stroke::new(1.0, palette.border)
    };
    let frame_out = egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(9))
        .inner_margin(egui::Margin::symmetric(9, 6))
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            ui.set_min_width(avail_w);
            let inline_sparkline = avail_w >= 260.0;
            if inline_sparkline {
                ui.horizontal(|ui| {
                    let text_w = (avail_w - 108.0).max(110.0);
                    ui.allocate_ui(egui::vec2(text_w, 0.0), |ui| {
                        ui.vertical(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(spec.title).strong().size(12.5))
                                    .wrap(),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(spec.desc)
                                        .color(palette.text_muted)
                                        .size(10.5),
                                )
                                .wrap(),
                            );
                        });
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        draw_preset_sparkline(ui, palette, spec.l2_curve, spec.r2_curve);
                    });
                });
            } else {
                ui.vertical(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(spec.title).strong().size(12.5)).wrap(),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(spec.desc)
                                .color(palette.text_muted)
                                .size(10.5),
                        )
                        .wrap(),
                    );
                    ui.add_space(2.0);
                    draw_preset_sparkline(ui, palette, spec.l2_curve, spec.r2_curve);
                });
            }
        });
    let resp = ui.interact(frame_out.response.rect, tile_id, egui::Sense::click());
    resp.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, true, spec.selected, spec.title)
    });
    let key_activate = resp.has_focus()
        && ui.input(|i| i.key_pressed(Key::Enter) || i.key_pressed(Key::Space));
    if resp.clicked() || key_activate {
        on_click();
    }
}

fn format_playground_toast(lang: Lang, outcome: &ds5_core::PlaygroundOutcome) -> String {
    if outcome.applied {
        if lang == Lang::Ru {
            "Полигон ощущений активирован (6с, безопасные опкоды)".into()
        } else {
            "Feel Playground active (6s safe official preview)".into()
        }
    } else if outcome.l2_deferred || outcome.r2_deferred {
        let which = match (outcome.l2_deferred, outcome.r2_deferred) {
            (true, true) => "L2 & R2",
            (true, false) => "L2",
            (false, true) => "R2",
            (false, false) => "trigger",
        };
        if lang == Lang::Ru {
            format!(
                "Отложено для защиты редуктора: отпустите {which} ({})",
                outcome.reason
            )
        } else {
            format!("Gear-safety deferred: release {which} ({})", outcome.reason)
        }
    } else if lang == Lang::Ru {
        format!("Полигон недоступен: {}", outcome.reason)
    } else {
        format!("Feel Playground unavailable: {}", outcome.reason)
    }
}
