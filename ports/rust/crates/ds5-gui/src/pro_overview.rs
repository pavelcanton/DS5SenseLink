//! Pro Tab 1 — Controller & Link Overview (`BUG-028`, `BUG-029`, `PERF-013`, `QW-UI-01`,
//! `QW-UI-02`, `QW-UI-03`, `QW-FEAT-04`):
//! - Preserves active `ManualLab` trigger curves and NEVER bypasses `panic_reset` when clicking
//!   `Apply LED & Rumble` (`BUG-029`)
//! - Applies Lightbar RGB edits immediately, resyncs RGB draft on external snapshot changes, and
//!   labels the Lightbar color well for AccessKit (`BUG-029`, `QW-UI-03`)
//! - Enforces `power_idle_dim_s < power_idle_disarm_s` with drag-guarded commit-on-release (`PERF-013`)
//! - Surfaces read-only DS5Dongle firmware/RSSI/warnings & BDM board revision (`QW-FEAT-04`)
//! - 100% localized RU/EN labels with framed `segment_btn` chips (`BUG-028`, `QW-UI-01`).

use ds5_core::{DynamicLightbarMode, EngineCommand, EngineHandle, EngineSnapshot, PrioritySource};
use ds5_protocol::constants::MuteLedMode;
use ds5_protocol::reports::OutputCommand;
use ds5_transport::{ConnectionMode, SimulatedInputPatch};
use egui::{RichText, Ui};

use crate::dualsense_view::{DualSenseWidgetSpec, draw_dualsense_widget, draw_gyro_tilt_horizon};
use crate::human_error::{
    ToastBanner, dispatch_settings_preserving_safety, format_dongle_firmware,
    localize_dongle_warning, localize_priority_source, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, segment_btn, show_full_width_card};

pub(crate) struct ProOverviewState {
    rgb_draft: [u8; 3],
    last_synced_rgb: [u8; 3],
    motor_l: u8,
    motor_r: u8,
    mute_led: u8,
    player_leds: u8,
    sys_vol_draft: f32,
    last_synced_sys_vol: f32,
    spk_draft: u8,
    hp_draft: u8,
    mic_draft: u8,
    last_synced_audio: (u8, u8, u8),
    dim_s_draft: u32,
    disarm_s_draft: u32,
    last_synced_power: (u32, u32),
    mock_l2: u8,
    mock_r2: u8,
    initialized: bool,
}

impl Default for ProOverviewState {
    fn default() -> Self {
        Self {
            rgb_draft: [0, 112, 243],
            last_synced_rgb: [0, 112, 243],
            motor_l: 0,
            motor_r: 0,
            mute_led: 0,
            player_leds: 4,
            sys_vol_draft: 1.0,
            last_synced_sys_vol: 1.0,
            spk_draft: 192,
            hp_draft: 96,
            mic_draft: 48,
            last_synced_audio: (192, 96, 48),
            dim_s_draft: 180,
            disarm_s_draft: 300,
            last_synced_power: (180, 300),
            mock_l2: 0,
            mock_r2: 0,
            initialized: false,
        }
    }
}

impl ProOverviewState {
    fn sync_drafts(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        let dragging = ctx.dragged_id().is_some();
        if !self.initialized || (!dragging && snap.led_base_rgb != self.last_synced_rgb) {
            self.rgb_draft = snap.led_base_rgb;
            self.last_synced_rgb = snap.led_base_rgb;
        }
        if !self.initialized
            || (!dragging
                && (snap.hardware_deck.system_master_volume - self.last_synced_sys_vol).abs()
                    > 1e-4)
        {
            self.sys_vol_draft = snap.hardware_deck.system_master_volume;
            self.last_synced_sys_vol = snap.hardware_deck.system_master_volume;
        }
        let cur_aud = (
            snap.hardware_deck.speaker_volume,
            snap.hardware_deck.headphone_volume,
            snap.hardware_deck.mic_volume,
        );
        if !self.initialized || (!dragging && cur_aud != self.last_synced_audio) {
            self.spk_draft = cur_aud.0;
            self.hp_draft = cur_aud.1;
            self.mic_draft = cur_aud.2;
            self.last_synced_audio = cur_aud;
        }
        let cur_pwr = (
            snap.settings.power_idle_dim_s,
            snap.settings.power_idle_disarm_s,
        );
        if !self.initialized || (!dragging && cur_pwr != self.last_synced_power) {
            self.dim_s_draft = cur_pwr.0;
            self.disarm_s_draft = cur_pwr.1.max(cur_pwr.0 + 10);
            self.last_synced_power = cur_pwr;
        }
        self.initialized = true;
    }

    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) -> Option<ToastBanner> {
        self.sync_drafts(ui.ctx(), snap);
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
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(Tr::TabOverview.get(lang)).size(15.0).strong());
                pill_badge(
                    ui,
                    palette.bg_elevated,
                    palette.accent_cyan,
                    &sanitize_ui_message(&snap.device.product_name),
                );
                if let Some(ref bdm) = snap.board_revision {
                    pill_badge(
                        ui,
                        palette.bg_elevated,
                        palette.text_muted,
                        &bdm.bdm_revision,
                    );
                }
            });
            ui.add_space(6.0);

            draw_dualsense_widget(
                ui,
                palette,
                DualSenseWidgetSpec {
                    lang,
                    input: &snap.input,
                    lightbar_rgb: snap.lightbar_rgb,
                    jitter: &snap.jitter,
                    connected: snap.connected,
                    compact_height: 215.0,
                },
            );

            ui.add_space(6.0);
            let game_lbl = snap
                .detected_game
                .as_ref()
                .map(|g| sanitize_ui_message(&g.title))
                .unwrap_or_else(|| "—".to_string());
            let layer_lbl = localize_priority_source(lang, snap.active_source);
            let game_hdr = match lang {
                Lang::Ru => "Игра",
                Lang::En => "Game",
            };
            if ui.available_width() >= 440.0 {
                ui.columns(4, |mc| {
                    metric_tile(&mut mc[0], palette, "TX", &snap.tx_count.to_string());
                    metric_tile(
                        &mut mc[1],
                        palette,
                        "L2 / R2",
                        &format!("{} / {}", snap.input.l2, snap.input.r2),
                    );
                    metric_tile(&mut mc[2], palette, Tr::LayerLabel.get(lang), layer_lbl);
                    metric_tile(&mut mc[3], palette, game_hdr, &game_lbl);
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
                    metric_tile(&mut mc[0], palette, Tr::LayerLabel.get(lang), layer_lbl);
                    metric_tile(&mut mc[1], palette, game_hdr, &game_lbl);
                });
            }

            // QW-FEAT-04: Read-only DS5Dongle & BDM firmware telemetry tile
            if snap.ds5_dongle.detected || snap.board_revision.is_some() {
                ui.add_space(6.0);
                inner_frame(palette).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if snap.ds5_dongle.detected {
                        let fw = format_dongle_firmware(&snap.ds5_dongle.firmware_version);
                        let rssi_str = snap
                            .ds5_dongle
                            .rssi_dbm
                            .map(|r| format!(" · RSSI {r} dBm"))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!(
                                "{}: {fw}{rssi_str}",
                                Tr::Ds5DongleTitle.get(lang)
                            ))
                            .strong()
                            .size(11.5),
                        );
                        for code in &snap.ds5_dongle.warnings {
                            ui.colored_label(
                                palette.warn,
                                format!("• {}", localize_dongle_warning(lang, code)),
                            );
                        }
                    }
                    if let Some(ref bdm) = snap.board_revision
                        && let Some(ref adv) = bdm.firmware_advisory
                    {
                        ui.colored_label(palette.warn, sanitize_ui_message(adv));
                    }
                });
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                draw_gyro_tilt_horizon(ui, palette, snap.imu_euler_deg);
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
        toast: &mut Option<ToastBanner>,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::DualLinkTitle.get(lang))
                        .size(14.5)
                        .strong(),
                );
                let mock_bt_lbl = match lang {
                    Lang::Ru => "Демо BT",
                    Lang::En => "Mock BT",
                };
                let mock_usb_lbl = match lang {
                    Lang::Ru => "Демо USB",
                    Lang::En => "Mock USB",
                };
                if ui.small_button("USB-C").clicked() {
                    let _ = engine.send(EngineCommand::ReconnectHardware {
                        prefer_mock: false,
                        wire_mode: ConnectionMode::Usb,
                        reply: None,
                    });
                }
                if ui.small_button(mock_bt_lbl).clicked() {
                    let _ = engine.send(EngineCommand::ReconnectHardware {
                        prefer_mock: true,
                        wire_mode: ConnectionMode::Bluetooth,
                        reply: None,
                    });
                }
                if ui.small_button(mock_usb_lbl).clicked() {
                    let _ = engine.send(EngineCommand::ReconnectHardware {
                        prefer_mock: true,
                        wire_mode: ConnectionMode::Usb,
                        reply: None,
                    });
                }
            });
            ui.add_space(6.0);

            // BUG-029 / QW-UI-01 / QW-UI-03: Lightbar RGB color well with explicit AccessKit label,
            // immediate apply on edit, and framed `segment_btn` chips!
            ui.horizontal_wrapped(|ui| {
                let rgb_lbl = ui.label(Tr::LightbarRgbLabel.get(lang));
                let color_resp = ui
                    .color_edit_button_srgb(&mut self.rgb_draft)
                    .labelled_by(rgb_lbl.id);
                let [cr, cg, cb] = self.rgb_draft;
                color_resp.widget_info(move || {
                    egui::WidgetInfo::labeled(
                        egui::Role::Button,
                        true,
                        format!("Lightbar RGB color #{cr:02X}{cg:02X}{cb:02X}"),
                    )
                });
                if color_resp.changed() {
                    self.last_synced_rgb = self.rgb_draft;
                    let _ = engine.send(EngineCommand::SetLedMode {
                        mode: snap.led_mode,
                        rgb: Some(self.rgb_draft),
                    });
                }
                let modes: [(&str, DynamicLightbarMode); 5] = match lang {
                    Lang::Ru => [
                        ("Статика", DynamicLightbarMode::Static),
                        ("Заряд", DynamicLightbarMode::Battery),
                        ("Звук", DynamicLightbarMode::AudioPulse),
                        ("Накал", DynamicLightbarMode::TriggerHeat),
                        ("Радуга", DynamicLightbarMode::Rainbow),
                    ],
                    Lang::En => [
                        ("Static", DynamicLightbarMode::Static),
                        ("Bat", DynamicLightbarMode::Battery),
                        ("Audio", DynamicLightbarMode::AudioPulse),
                        ("Heat", DynamicLightbarMode::TriggerHeat),
                        ("RGB", DynamicLightbarMode::Rainbow),
                    ],
                };
                for (lbl, mode) in modes {
                    if segment_btn(ui, palette, snap.led_mode == mode, lbl).clicked() {
                        let _ = engine.send(EngineCommand::SetLedMode {
                            mode,
                            rgb: Some(self.rgb_draft),
                        });
                    }
                }
            });

            let (rum_l_lbl, rum_r_lbl, leds_lbl, mute_lbl) = match lang {
                Lang::Ru => ("Вибро L", "Вибро R", "Индикаторы", "LED Микр."),
                Lang::En => ("Rumble L", "Rumble R", "LEDs", "Mute LED"),
            };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().slider_width = 76.0;
                ui.add(egui::Slider::new(&mut self.motor_l, 0..=255).text(rum_l_lbl));
                ui.add(egui::Slider::new(&mut self.motor_r, 0..=255).text(rum_r_lbl));
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().slider_width = 76.0;
                ui.add(egui::Slider::new(&mut self.player_leds, 0..=31).text(leds_lbl));
                ui.add(egui::Slider::new(&mut self.mute_led, 0..=2).text(mute_lbl));
                if ui.button(Tr::ApplyLedRumble.get(lang)).clicked() {
                    // BUG-029: NEVER bypass active Panic Reset (`panic_reset`), and preserve active
                    // `ManualLab` L2/R2 trigger curves so Trigger Lab edits are never wiped!
                    if snap.active_label == "panic_reset" {
                        *toast = Some(ToastBanner::warn(match lang {
                            Lang::Ru => {
                                "Активен Стоп-сброс (0x05): сначала снимите блокировку курков («Включить снова»)"
                            }
                            Lang::En => {
                                "Panic Reset is active: re-arm triggers first before sending Rumble/LED overrides"
                            }
                        }));
                    } else {
                        let mut cmd = OutputCommand::new();
                        if snap.active_source == PrioritySource::ManualLab {
                            cmd.left_trigger = Some(snap.left_trigger.clone());
                            cmd.right_trigger = Some(snap.right_trigger.clone());
                            cmd.allow_unofficial_triggers = snap.left_trigger.mode.is_unofficial()
                                || snap.right_trigger.mode.is_unofficial();
                        }
                        cmd.lightbar_rgb = Some(self.rgb_draft);
                        cmd.motor_left = self.motor_l;
                        cmd.motor_right = self.motor_r;
                        cmd.enable_rumble = true;
                        cmd.player_leds = Some(self.player_leds);
                        cmd.mute_led = Some(match self.mute_led {
                            1 => MuteLedMode::On,
                            2 => MuteLedMode::Pulse,
                            _ => MuteLedMode::Off,
                        });
                        let _ = engine.send(EngineCommand::SetLedMode {
                            mode: snap.led_mode,
                            rgb: Some(self.rgb_draft),
                        });
                        let _ = engine.send(EngineCommand::ApplyManualCommand {
                            source: PrioritySource::ManualLab,
                            command: Box::new(cmd),
                            label: "overview_manual".into(),
                            ttl_s: None,
                            restore_previous: false,
                            reply: None,
                        });
                        *toast = Some(ToastBanner::success(match lang {
                            Lang::Ru => "LED и вибрация применены (кривые курков сохранены)",
                            Lang::En => "LED & Rumble applied (trigger curves preserved)",
                        }));
                    }
                }
            });

            ui.separator();
            // Multi-Pad P1-P4
            ui.horizontal_wrapped(|ui| {
                ui.strong(Tr::MultiPadTitle.get(lang));
                for st in &snap.pad_slots {
                    let state_word = match (st.connected, lang) {
                        (true, Lang::Ru) => "ВКЛ",
                        (false, Lang::Ru) => "ВЫКЛ",
                        (true, Lang::En) => "ON",
                        (false, Lang::En) => "OFF",
                    };
                    let lbl = format!("{:?} ({state_word})", st.slot);
                    if segment_btn(ui, palette, snap.active_slot == st.slot, &lbl).clicked() {
                        let _ = engine.send(EngineCommand::SelectPadSlot { slot: st.slot });
                    }
                }
                if ui.small_button(Tr::ScanMultiPadBtn.get(lang)).clicked() {
                    let _ = engine.send(EngineCommand::RefreshMultiPad);
                }
            });

            ui.separator();
            // Hardware Deck (commit on release to avoid per-frame COM/HID thrashing, PERF-013)
            ui.strong(Tr::HardwareDeckTitle.get(lang));
            let sys_resp = ui.add(
                egui::Slider::new(&mut self.sys_vol_draft, 0.0..=1.0)
                    .text(Tr::WindowsMasterVol.get(lang)),
            );
            if sys_resp.drag_stopped() || (sys_resp.changed() && !sys_resp.dragged()) {
                self.last_synced_sys_vol = self.sys_vol_draft;
                let _ = engine.send(EngineCommand::SetSystemVolume {
                    level: self.sys_vol_draft,
                });
            }
            let (spk_lbl, hp_lbl, mic_lbl) = match lang {
                Lang::Ru => ("Динамик", "Наушники", "Микрофон"),
                Lang::En => ("Spk", "HP", "Mic"),
            };
            let mut commit_audio = false;
            let deck_slider_w = (ui.available_width() - 165.0).clamp(90.0, 210.0);
            egui::Grid::new("hardware_deck_audio_grid")
                .num_columns(2)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.spacing_mut().slider_width = deck_slider_w;
                    let l1 = ui.label(spk_lbl);
                    let r1 = ui
                        .add(egui::Slider::new(&mut self.spk_draft, 0..=255))
                        .labelled_by(l1.id);
                    commit_audio |= r1.drag_stopped() || (r1.changed() && !r1.dragged());
                    ui.end_row();

                    let l2 = ui.label(hp_lbl);
                    let r2 = ui
                        .add(egui::Slider::new(&mut self.hp_draft, 0..=127))
                        .labelled_by(l2.id);
                    commit_audio |= r2.drag_stopped() || (r2.changed() && !r2.dragged());
                    ui.end_row();

                    let l3 = ui.label(mic_lbl);
                    let r3 = ui
                        .add(egui::Slider::new(&mut self.mic_draft, 0..=64))
                        .labelled_by(l3.id);
                    commit_audio |= r3.drag_stopped() || (r3.changed() && !r3.dragged());
                    ui.end_row();
                });
            if commit_audio {
                self.last_synced_audio = (self.spk_draft, self.hp_draft, self.mic_draft);
                let _ = engine.send(EngineCommand::SetControllerAudio {
                    speaker: Some(self.spk_draft),
                    headphone: Some(self.hp_draft),
                    mic: Some(self.mic_draft),
                    mic_muted: None,
                    led_brightness: None,
                });
            }

            ui.separator();
            // BUG-029 / PERF-013: Power Guardian with strict `dim < disarm` coupling & commit-on-release!
            ui.strong(Tr::PowerGuardianTitle.get(lang));
            let mut pg_enabled = snap.settings.power_guardian_enabled;
            let mut eco_enabled = snap.settings.eco_battery_enabled;
            let mut commit_pg = false;
            ui.horizontal_wrapped(|ui| {
                commit_pg |= ui
                    .checkbox(&mut pg_enabled, Tr::EnablePowerGuardian.get(lang))
                    .changed();
                commit_pg |= ui
                    .checkbox(&mut eco_enabled, Tr::EcoBatterySaver.get(lang))
                    .changed();
            });
            let dim_resp = ui.add(
                egui::Slider::new(&mut self.dim_s_draft, 30..=1800)
                    .text(Tr::DimIdleSec.get(lang)),
            );
            if self.disarm_s_draft <= self.dim_s_draft {
                self.disarm_s_draft = (self.dim_s_draft + 15).min(3600);
            }
            let disarm_min = (self.dim_s_draft + 10).min(3590);
            let disarm_resp = ui.add(
                egui::Slider::new(&mut self.disarm_s_draft, disarm_min..=3600)
                    .text(Tr::DisarmIdleSec.get(lang)),
            );
            if self.disarm_s_draft <= self.dim_s_draft {
                self.dim_s_draft = self.disarm_s_draft.saturating_sub(10).max(30);
            }
            commit_pg |= dim_resp.drag_stopped()
                || (dim_resp.changed() && !dim_resp.dragged())
                || disarm_resp.drag_stopped()
                || (disarm_resp.changed() && !disarm_resp.dragged());
            if commit_pg {
                self.last_synced_power = (self.dim_s_draft, self.disarm_s_draft);
                let mut next_settings = snap.settings.clone();
                next_settings.power_guardian_enabled = pg_enabled;
                next_settings.eco_battery_enabled = eco_enabled;
                next_settings.power_idle_dim_s = self.dim_s_draft;
                next_settings.power_idle_disarm_s = self.disarm_s_draft.max(self.dim_s_draft + 10);
                dispatch_settings_preserving_safety(engine, snap, next_settings);
            }

            // Mock Input Simulator
            if snap.device.connection_mode == ConnectionMode::Mock {
                ui.separator();
                self.mock_l2 = snap.input.l2;
                self.mock_r2 = snap.input.r2;
                let mut changed = false;
                ui.label(RichText::new(Tr::DemoModeBadge.get(lang)).strong().size(11.5));
                if ui.available_width() >= 280.0 {
                    ui.columns(2, |cols| {
                        let w0 = (cols[0].available_width() - 68.0).clamp(80.0, 180.0);
                        cols[0].horizontal(|ui| {
                            ui.spacing_mut().slider_width = w0;
                            let l2_lbl = ui.label("L2");
                            changed |= ui
                                .add(egui::Slider::new(&mut self.mock_l2, 0..=255))
                                .labelled_by(l2_lbl.id)
                                .changed();
                        });
                        let w1 = (cols[1].available_width() - 68.0).clamp(80.0, 180.0);
                        cols[1].horizontal(|ui| {
                            ui.spacing_mut().slider_width = w1;
                            let r2_lbl = ui.label("R2");
                            changed |= ui
                                .add(egui::Slider::new(&mut self.mock_r2, 0..=255))
                                .labelled_by(r2_lbl.id)
                                .changed();
                        });
                    });
                } else {
                    let w = (ui.available_width() - 80.0).clamp(80.0, 180.0);
                    egui::Grid::new("overview_mock_sliders_grid")
                        .num_columns(2)
                        .spacing([8.0, 4.0])
                        .show(ui, |ui| {
                            ui.spacing_mut().slider_width = w;
                            let l2_lbl = ui.label("L2");
                            changed |= ui
                                .add(egui::Slider::new(&mut self.mock_l2, 0..=255))
                                .labelled_by(l2_lbl.id)
                                .changed();
                            ui.end_row();
                            let r2_lbl = ui.label("R2");
                            changed |= ui
                                .add(egui::Slider::new(&mut self.mock_r2, 0..=255))
                                .labelled_by(r2_lbl.id)
                                .changed();
                            ui.end_row();
                        });
                }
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
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(label).color(palette.text_muted).size(10.5));
        ui.add(egui::Label::new(RichText::new(value).strong().size(13.0)).truncate());
    });
}
