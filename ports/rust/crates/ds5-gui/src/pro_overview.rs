//! Pro Tab 1 — Controller & Link Overview matching `docs/screenshots/overview.png` +
//! `power_deck_multipad.png`: Interactive DualSense, 3D Gyro, HID HEX, Dual USB/BT Link,
//! Lightbar/Rumble, Mock Simulator, Power Guardian, Hardware Deck, and Multi-Pad P1-P4.

use ds5_core::{DynamicLightbarMode, EngineCommand, EngineHandle, EngineSnapshot, PrioritySource};
use ds5_protocol::constants::MuteLedMode;
use ds5_protocol::reports::OutputCommand;
use ds5_transport::{ConnectionMode, SimulatedInputPatch};
use egui::{RichText, Ui};

use crate::dualsense_view::{draw_dualsense_widget, draw_gyro_tilt_horizon};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

pub(crate) struct ProOverviewState {
    rgb_draft: [u8; 3],
    motor_l: u8,
    motor_r: u8,
    mute_led: u8,
    player_leds: u8,
    mock_l2: u8,
    mock_r2: u8,
}

impl Default for ProOverviewState {
    fn default() -> Self {
        Self {
            rgb_draft: [0, 112, 243],
            motor_l: 0,
            motor_r: 0,
            mute_led: 0,
            player_leds: 4,
            mock_l2: 0,
            mock_r2: 0,
        }
    }
}

impl ProOverviewState {
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) -> Option<String> {
        let mut toast = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            if ui.available_width() >= 960.0 {
                ui.columns(2, |cols| {
                    self.draw_left_card(&mut cols[0], palette, lang, snap);
                    self.draw_right_card(&mut cols[1], palette, lang, snap, engine, &mut toast);
                });
            } else {
                self.draw_left_card(ui, palette, lang, snap);
                ui.add_space(8.0);
                self.draw_right_card(ui, palette, lang, snap, engine, &mut toast);
            }
        });
        toast
    }

    fn draw_left_card(&self, ui: &mut Ui, palette: &Palette, lang: Lang, snap: &EngineSnapshot) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::TabOverview.get(lang)).size(15.0).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    pill_badge(
                        ui,
                        palette.bg_elevated,
                        palette.accent_cyan,
                        &snap.device.product_name,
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
                215.0,
            );

            ui.add_space(6.0);
            let game_lbl = snap
                .detected_game
                .as_ref()
                .map(|g| g.title.as_str())
                .unwrap_or("—");
            if ui.available_width() >= 440.0 {
                ui.columns(4, |mc| {
                    metric_tile(&mut mc[0], palette, "TX", &snap.tx_count.to_string());
                    metric_tile(
                        &mut mc[1],
                        palette,
                        "L2 / R2",
                        &format!("{} / {}", snap.input.l2, snap.input.r2),
                    );
                    metric_tile(&mut mc[2], palette, "Layer", snap.active_source.as_str());
                    metric_tile(&mut mc[3], palette, "Game", game_lbl);
                });
            } else {
                ui.columns(2, |mc| {
                    metric_tile(&mut mc[0], palette, "TX", &snap.tx_count.to_string());
                    metric_tile(
                        &mut mc[1],
                        palette,
                        "L2 / R2",
                        &format!("{} / {}", snap.input.l2, snap.input.r2),
                    );
                });
                ui.add_space(4.0);
                ui.columns(2, |mc| {
                    metric_tile(&mut mc[0], palette, "Layer", snap.active_source.as_str());
                    metric_tile(&mut mc[1], palette, "Game", game_lbl);
                });
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                draw_gyro_tilt_horizon(ui, palette, snap.imu_euler_deg);
                ui.add_space(6.0);
                inner_frame(palette).show(ui, |ui| {
                    ui.label(
                        RichText::new("HID TX HEX")
                            .color(palette.text_muted)
                            .size(10.5),
                    );
                    let hex = if snap.last_tx_hex.is_empty() {
                        "—"
                    } else {
                        &snap.last_tx_hex
                    };
                    ui.add(egui::Label::new(RichText::new(hex).monospace().size(10.0)).wrap());
                });
            });
        });
    }

    fn draw_right_card(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        toast: &mut Option<String>,
    ) {
        card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(if lang == Lang::Ru {
                        "Двойное подключение (USB-C / Bluetooth)"
                    } else {
                        "Dual Link (USB-C / Bluetooth)"
                    })
                    .size(14.5)
                    .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("USB").clicked() {
                        let _ = engine.send(EngineCommand::ReconnectHardware {
                            prefer_mock: false,
                            wire_mode: ConnectionMode::Usb,
                            reply: None,
                        });
                    }
                    if ui.small_button("Mock BT").clicked() {
                        let _ = engine.send(EngineCommand::ReconnectHardware {
                            prefer_mock: true,
                            wire_mode: ConnectionMode::Bluetooth,
                            reply: None,
                        });
                    }
                    if ui.small_button("Mock USB").clicked() {
                        let _ = engine.send(EngineCommand::ReconnectHardware {
                            prefer_mock: true,
                            wire_mode: ConnectionMode::Usb,
                            reply: None,
                        });
                    }
                });
            });
            ui.add_space(6.0);

            // Lightbar RGB + Dynamic LED Mode + Rumble
            ui.horizontal_wrapped(|ui| {
                ui.label("Lightbar RGB:");
                ui.color_edit_button_srgb(&mut self.rgb_draft);
                for (lbl, mode) in [
                    ("Static", DynamicLightbarMode::Static),
                    ("Bat", DynamicLightbarMode::Battery),
                    ("Audio", DynamicLightbarMode::AudioPulse),
                    ("Heat", DynamicLightbarMode::TriggerHeat),
                    ("RGB", DynamicLightbarMode::Rainbow),
                ] {
                    if ui.selectable_label(snap.led_mode == mode, lbl).clicked() {
                        let _ = engine.send(EngineCommand::SetLedMode {
                            mode,
                            rgb: Some(self.rgb_draft),
                        });
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::Slider::new(&mut self.motor_l, 0..=255).text("Rumble L"));
                ui.add(egui::Slider::new(&mut self.motor_r, 0..=255).text("Rumble R"));
            });
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::Slider::new(&mut self.player_leds, 0..=31).text("LEDs"));
                ui.add(egui::Slider::new(&mut self.mute_led, 0..=2).text("Mute LED"));
                if ui.button(Tr::ApplyLedRumble.get(lang)).clicked() {
                    let mut cmd = OutputCommand::new();
                    cmd.lightbar_rgb = Some(self.rgb_draft);
                    cmd.motor_left = self.motor_l;
                    cmd.motor_right = self.motor_r;
                    cmd.enable_rumble = self.motor_l > 0 || self.motor_r > 0;
                    cmd.player_leds = Some(self.player_leds);
                    cmd.mute_led = Some(match self.mute_led {
                        1 => MuteLedMode::On,
                        2 => MuteLedMode::Pulse,
                        _ => MuteLedMode::Off,
                    });
                    let _ = engine.send(EngineCommand::ApplyManualCommand {
                        source: PrioritySource::ManualLab,
                        command: Box::new(cmd),
                        label: "overview_manual".into(),
                        ttl_s: None,
                        restore_previous: false,
                        reply: None,
                    });
                    *toast = Some("Manual LED/Rumble applied".into());
                }
            });

            ui.separator();
            // Multi-Pad P1-P4
            ui.horizontal_wrapped(|ui| {
                ui.strong(Tr::MultiPadTitle.get(lang));
                for st in &snap.pad_slots {
                    let lbl = format!(
                        "{:?} ({})",
                        st.slot,
                        if st.connected { "ON" } else { "OFF" }
                    );
                    if ui
                        .selectable_label(snap.active_slot == st.slot, lbl)
                        .clicked()
                    {
                        let _ = engine.send(EngineCommand::SelectPadSlot { slot: st.slot });
                    }
                }
                if ui.small_button("Scan P2-P4").clicked() {
                    let _ = engine.send(EngineCommand::RefreshMultiPad);
                }
            });

            ui.separator();
            // Hardware Deck & Power Guardian
            ui.strong(Tr::HardwareDeckTitle.get(lang));
            let mut sys_vol = snap.hardware_deck.system_master_volume;
            if ui
                .add(egui::Slider::new(&mut sys_vol, 0.0..=1.0).text("Windows Master Vol"))
                .changed()
            {
                let _ = engine.send(EngineCommand::SetSystemVolume { level: sys_vol });
            }
            let mut spk = snap.hardware_deck.speaker_volume;
            let mut hp = snap.hardware_deck.headphone_volume;
            let mut mic = snap.hardware_deck.mic_volume;
            let mut audio_changed = false;
            ui.horizontal_wrapped(|ui| {
                audio_changed |= ui
                    .add(egui::Slider::new(&mut spk, 0..=255).text("Spk"))
                    .changed();
                audio_changed |= ui
                    .add(egui::Slider::new(&mut hp, 0..=127).text("HP"))
                    .changed();
                audio_changed |= ui
                    .add(egui::Slider::new(&mut mic, 0..=64).text("Mic"))
                    .changed();
            });
            if audio_changed {
                let _ = engine.send(EngineCommand::SetControllerAudio {
                    speaker: Some(spk),
                    headphone: Some(hp),
                    mic: Some(mic),
                    mic_muted: None,
                    led_brightness: None,
                });
            }

            ui.separator();
            // Power Guardian & Eco Battery controls
            ui.strong(if lang == Lang::Ru {
                "Power Guardian и Эко-режим батареи"
            } else {
                "Power Guardian & Eco Battery"
            });
            let mut next_settings = snap.settings.clone();
            let mut pg_changed = false;
            ui.horizontal_wrapped(|ui| {
                pg_changed |= ui
                    .checkbox(
                        &mut next_settings.power_guardian_enabled,
                        if lang == Lang::Ru {
                            "Power Guardian"
                        } else {
                            "Enable Power Guardian"
                        },
                    )
                    .changed();
                pg_changed |= ui
                    .checkbox(
                        &mut next_settings.eco_battery_enabled,
                        if lang == Lang::Ru {
                            "Эко при низком заряде"
                        } else {
                            "Eco Battery Saver"
                        },
                    )
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                pg_changed |= ui
                    .add(
                        egui::Slider::new(&mut next_settings.power_idle_dim_s, 30..=1800)
                            .text("Dim (s)"),
                    )
                    .changed();
                pg_changed |= ui
                    .add(
                        egui::Slider::new(&mut next_settings.power_idle_disarm_s, 60..=3600)
                            .text("Disarm (s)"),
                    )
                    .changed();
            });
            if pg_changed {
                let _ = engine.send(EngineCommand::UpdateSettings {
                    settings: Box::new(next_settings),
                    reply: None,
                });
            }

            // Mock Input Simulator
            if snap.device.connection_mode == ConnectionMode::Mock {
                ui.separator();
                let mut changed = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label("Mock:");
                    changed |= ui
                        .add(egui::Slider::new(&mut self.mock_l2, 0..=255).text("L2"))
                        .changed();
                    changed |= ui
                        .add(egui::Slider::new(&mut self.mock_r2, 0..=255).text("R2"))
                        .changed();
                });
                if changed {
                    let _ = engine.send(EngineCommand::SimulateMockInput {
                        patch: SimulatedInputPatch {
                            l2: Some(self.mock_l2),
                            r2: Some(self.mock_r2),
                            ..SimulatedInputPatch::default()
                        },
                    });
                }
            }
        });
    }
}

fn metric_tile(ui: &mut Ui, palette: &Palette, label: &str, value: &str) {
    inner_frame(palette).show(ui, |ui| {
        ui.label(RichText::new(label).color(palette.text_muted).size(10.5));
        ui.label(RichText::new(value).strong().size(13.0));
    });
}
