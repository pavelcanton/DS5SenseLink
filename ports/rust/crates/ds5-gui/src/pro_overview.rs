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
use egui::{Key, RichText, Ui};

use crate::dualsense_view::{DualSenseWidgetSpec, draw_dualsense_widget, draw_gyro_tilt_horizon};
use crate::human_error::{
    ToastBanner, dispatch_settings_preserving_safety, format_dongle_firmware,
    humanize_core_error, localize_connection_mode, localize_dongle_warning,
    localize_priority_source, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, segment_btn, show_full_width_card};
use crate::{HotkeyStatus, HotkeyStatusReaderFn};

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
    mic_muted_draft: bool,
    led_brightness_draft: u8,
    last_synced_audio: (u8, u8, u8, bool, u8),
    dim_s_draft: u32,
    disarm_s_draft: u32,
    eco_thresh_draft: u8,
    bt_auto_off_draft: u16,
    last_synced_power: (u32, u32, u8, u16),
    hk_cycle_draft: String,
    hk_pause_draft: String,
    last_synced_hotkeys: (String, String),
    hotkey_status_static: Option<HotkeyStatus>,
    hotkey_status_reader: Option<HotkeyStatusReaderFn>,
    mock_l2: u8,
    mock_r2: u8,
    initialized: bool,
}

impl Default for ProOverviewState {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl ProOverviewState {
    pub(crate) fn new(
        hotkey_status_static: Option<HotkeyStatus>,
        hotkey_status_reader: Option<HotkeyStatusReaderFn>,
    ) -> Self {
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
            mic_muted_draft: false,
            led_brightness_draft: 0,
            last_synced_audio: (192, 96, 48, false, 0),
            dim_s_draft: 180,
            disarm_s_draft: 300,
            eco_thresh_draft: 20,
            bt_auto_off_draft: 0,
            last_synced_power: (180, 300, 20, 0),
            hk_cycle_draft: "Ctrl+Alt+F9".into(),
            hk_pause_draft: "Ctrl+Alt+F10".into(),
            last_synced_hotkeys: ("Ctrl+Alt+F9".into(), "Ctrl+Alt+F10".into()),
            hotkey_status_static,
            hotkey_status_reader,
            mock_l2: 0,
            mock_r2: 0,
            initialized: false,
        }
    }

    fn current_hotkey_status(&self) -> Option<HotkeyStatus> {
        if let Some(ref reader) = self.hotkey_status_reader {
            Some(reader())
        } else {
            self.hotkey_status_static.clone()
        }
    }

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
            snap.hardware_deck.mic_muted,
            snap.hardware_deck.led_brightness.min(2),
        );
        if !self.initialized || (!dragging && cur_aud != self.last_synced_audio) {
            self.spk_draft = cur_aud.0;
            self.hp_draft = cur_aud.1;
            self.mic_draft = cur_aud.2;
            self.mic_muted_draft = cur_aud.3;
            self.led_brightness_draft = cur_aud.4;
            self.last_synced_audio = cur_aud;
        }
        let cur_pwr = (
            snap.settings.power_idle_dim_s,
            snap.settings.power_idle_disarm_s,
            snap.settings.eco_battery_threshold_pct.clamp(5, 50),
            snap.settings.bt_auto_off_minutes.min(120),
        );
        if !self.initialized || (!dragging && cur_pwr != self.last_synced_power) {
            self.dim_s_draft = cur_pwr.0;
            self.disarm_s_draft = cur_pwr.1.max(cur_pwr.0 + 10);
            self.eco_thresh_draft = cur_pwr.2;
            self.bt_auto_off_draft = cur_pwr.3;
            self.last_synced_power = cur_pwr;
        }
        let cur_hk = (
            snap.settings.hotkey_cycle_preset.clone(),
            snap.settings.hotkey_toggle_pause.clone(),
        );
        if !self.initialized || cur_hk != self.last_synced_hotkeys {
            self.hk_cycle_draft = cur_hk.0.clone();
            self.hk_pause_draft = cur_hk.1.clone();
            self.last_synced_hotkeys = cur_hk;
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

            // QW-FEAT-04: Read-only DS5Dongle & BDM firmware advisory tile (never renders an empty frame!)
            if snap.ds5_dongle.detected
                || snap
                    .board_revision
                    .as_ref()
                    .is_some_and(|b| b.firmware_advisory.is_some())
            {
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
                if ui
                    .small_button("USB-C")
                    .on_hover_text(match lang {
                        Lang::Ru => "Подключить реальный DualSense по кабелю USB-C",
                        Lang::En => "Reconnect physical DualSense over USB-C",
                    })
                    .clicked()
                {
                    let _ = engine.send(EngineCommand::ReconnectHardware {
                        prefer_mock: false,
                        wire_mode: ConnectionMode::Usb,
                        reply: None,
                    });
                }
                if ui
                    .small_button("Bluetooth")
                    .on_hover_text(match lang {
                        Lang::Ru => "Подключить реальный DualSense по Bluetooth",
                        Lang::En => "Reconnect physical DualSense over Bluetooth",
                    })
                    .clicked()
                {
                    let _ = engine.send(EngineCommand::ReconnectHardware {
                        prefer_mock: false,
                        wire_mode: ConnectionMode::Bluetooth,
                        reply: None,
                    });
                }
                let is_bt_mode = snap.device.connection_mode == ConnectionMode::Bluetooth
                    || (snap.device.connection_mode == ConnectionMode::Mock
                        && snap.device.path.ends_with("/bluetooth"));
                let can_disconnect_bt = is_bt_mode && snap.connected && !snap.bt_disconnect_busy;
                if ui
                    .add_enabled(
                        can_disconnect_bt,
                        egui::Button::new(Tr::DisconnectBtBtn.get(lang)).small(),
                    )
                    .on_hover_text(Tr::DisconnectBtHint.get(lang))
                    .on_disabled_hover_text(match lang {
                        Lang::Ru => "Доступно при активном Bluetooth-подключении",
                        Lang::En => "Available while connected over Bluetooth",
                    })
                    .clicked()
                {
                    let _ = engine.send(EngineCommand::DisconnectBluetooth { reply: None });
                }
                if snap.bt_disconnect_busy {
                    ui.spinner();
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
            if let Some(ref bt_st) = snap.last_bt_disconnect_status
                && !bt_st.trim().is_empty()
            {
                ui.add(
                    egui::Label::new(
                        RichText::new(sanitize_ui_message(bt_st))
                            .color(palette.accent_cyan)
                            .size(10.5),
                    )
                    .wrap(),
                );
            }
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
                Lang::En => ("Rumble L", "Rumble R", "Player LEDs", "Mute LED"),
            };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().slider_width = 76.0;
                ui.add(egui::Slider::new(&mut self.motor_l, 0..=255).text(rum_l_lbl));
                ui.add(egui::Slider::new(&mut self.motor_r, 0..=255).text(rum_r_lbl));
            });
            ui.horizontal_wrapped(|ui| {
                let pl_lbl = ui.label(leds_lbl);
                let current_pl_label = player_leds_label(self.player_leds, lang);
                egui::ComboBox::from_id_salt("overview_player_leds")
                    .width(120.0)
                    .selected_text(current_pl_label)
                    .show_ui(ui, |ui| {
                        for mask in [0x00u8, 0x04, 0x0A, 0x15, 0x1B, 0x1F] {
                            ui.selectable_value(
                                &mut self.player_leds,
                                mask,
                                player_leds_label(mask, lang),
                            );
                        }
                    })
                    .response
                    .labelled_by(pl_lbl.id);

                ui.label(mute_lbl);
                let mute_opts: [(u8, &str); 3] = match lang {
                    Lang::Ru => [(0, "Выкл"), (1, "Горит"), (2, "Пульс")],
                    Lang::En => [(0, "Off"), (1, "On"), (2, "Pulse")],
                };
                for (val, lbl) in mute_opts {
                    if segment_btn(ui, palette, self.mute_led == val, lbl).clicked() {
                        self.mute_led = val;
                    }
                }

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
            // Multi-Pad P1-P4 with detailed per-slot readout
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
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                for st in &snap.pad_slots {
                    let detail = if st.connected {
                        let mode = localize_connection_mode(lang, st.connection_mode);
                        let chg = if st.charging { "+" } else { "" };
                        let edge = if st.is_edge { " · Edge" } else { "" };
                        let prof = if st.profile_id.is_empty() {
                            "—".to_string()
                        } else {
                            sanitize_ui_message(&st.profile_id)
                        };
                        format!(
                            "{:?}: {mode} · {}%{chg}{edge} · {prof}",
                            st.slot, st.battery_percent
                        )
                    } else {
                        match lang {
                            Lang::Ru => format!("{:?}: свободен", st.slot),
                            Lang::En => format!("{:?}: empty", st.slot),
                        }
                    };
                    let fg = if st.connected {
                        if snap.active_slot == st.slot {
                            palette.accent_cyan
                        } else {
                            palette.ok
                        }
                    } else {
                        palette.text_muted
                    };
                    pill_badge(ui, palette.bg_elevated, fg, &detail);
                }
            });

            ui.separator();
            // Hardware Deck (commit on release to avoid per-frame COM/HID thrashing, PERF-013)
            ui.strong(Tr::HardwareDeckTitle.get(lang));
            ui.horizontal_wrapped(|ui| {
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
                let mut sys_muted = snap.hardware_deck.system_master_muted;
                if ui
                    .checkbox(&mut sys_muted, Tr::SystemMuteToggle.get(lang))
                    .changed()
                {
                    let _ = engine.send(EngineCommand::SetSystemMute { muted: sys_muted });
                }
            });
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
            ui.horizontal_wrapped(|ui| {
                commit_audio |= ui
                    .checkbox(&mut self.mic_muted_draft, Tr::MicMuteToggle.get(lang))
                    .changed();
                ui.label(Tr::LedBrightnessLabel.get(lang));
                let bright_opts: [(u8, &str); 3] = match lang {
                    Lang::Ru => [(0, "Ярко"), (1, "Средне"), (2, "Тускло")],
                    Lang::En => [(0, "High"), (1, "Medium"), (2, "Low")],
                };
                for (val, lbl) in bright_opts {
                    if segment_btn(ui, palette, self.led_brightness_draft == val, lbl).clicked() {
                        self.led_brightness_draft = val;
                        commit_audio = true;
                    }
                }
            });
            if commit_audio {
                self.last_synced_audio = (
                    self.spk_draft,
                    self.hp_draft,
                    self.mic_draft,
                    self.mic_muted_draft,
                    self.led_brightness_draft,
                );
                let _ = engine.send(EngineCommand::SetControllerAudio {
                    speaker: Some(self.spk_draft),
                    headphone: Some(self.hp_draft),
                    mic: Some(self.mic_draft),
                    mic_muted: Some(self.mic_muted_draft),
                    led_brightness: Some(self.led_brightness_draft),
                });
            }

            ui.separator();
            // BUG-029 / PERF-013: Power Guardian, Battery LED, 5-LED Fuel Bar, Eco Threshold & BT Auto-Off
            ui.strong(Tr::PowerGuardianTitle.get(lang));
            let mut pg_enabled = snap.settings.power_guardian_enabled;
            let mut eco_enabled = snap.settings.eco_battery_enabled;
            let mut bat_led = snap.settings.battery_led_indicator;
            let mut bat_player_leds = snap.settings.battery_player_leds;
            let mut commit_pg = false;
            ui.horizontal_wrapped(|ui| {
                commit_pg |= ui
                    .checkbox(&mut pg_enabled, Tr::EnablePowerGuardian.get(lang))
                    .changed();
                commit_pg |= ui
                    .checkbox(&mut eco_enabled, Tr::EcoBatterySaver.get(lang))
                    .changed();
            });
            ui.horizontal_wrapped(|ui| {
                commit_pg |= ui
                    .checkbox(&mut bat_led, Tr::BatteryLedIndicator.get(lang))
                    .on_hover_text(Tr::BatteryLedIndicatorHint.get(lang))
                    .changed();
                commit_pg |= ui
                    .checkbox(&mut bat_player_leds, Tr::BatteryPlayerLeds.get(lang))
                    .on_hover_text(Tr::BatteryPlayerLedsHint.get(lang))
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
            let eco_resp = ui.add(
                egui::Slider::new(&mut self.eco_thresh_draft, 5..=50)
                    .text(Tr::EcoThresholdPct.get(lang)),
            );
            let bt_off_resp = ui.add(
                egui::Slider::new(&mut self.bt_auto_off_draft, 0..=120)
                    .text(Tr::BtAutoOffMin.get(lang)),
            );
            commit_pg |= dim_resp.drag_stopped()
                || (dim_resp.changed() && !dim_resp.dragged())
                || disarm_resp.drag_stopped()
                || (disarm_resp.changed() && !disarm_resp.dragged())
                || eco_resp.drag_stopped()
                || (eco_resp.changed() && !eco_resp.dragged())
                || bt_off_resp.drag_stopped()
                || (bt_off_resp.changed() && !bt_off_resp.dragged());
            if commit_pg {
                self.last_synced_power = (
                    self.dim_s_draft,
                    self.disarm_s_draft,
                    self.eco_thresh_draft,
                    self.bt_auto_off_draft,
                );
                let mut next_settings = snap.settings.clone();
                next_settings.power_guardian_enabled = pg_enabled;
                next_settings.eco_battery_enabled = eco_enabled;
                next_settings.battery_led_indicator = bat_led;
                next_settings.battery_player_leds = bat_player_leds;
                next_settings.eco_battery_threshold_pct = self.eco_thresh_draft;
                next_settings.bt_auto_off_minutes = self.bt_auto_off_draft;
                next_settings.power_idle_dim_s = self.dim_s_draft;
                next_settings.power_idle_disarm_s = self.disarm_s_draft.max(self.dim_s_draft + 10);
                dispatch_settings_preserving_safety(engine, snap, next_settings);
            }

            ui.separator();
            // Global Hotkeys Live Editor
            self.draw_global_hotkeys_section(ui, palette, lang, snap, engine, toast);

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

    fn draw_global_hotkeys_section(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        toast: &mut Option<ToastBanner>,
    ) {
        ui.horizontal_wrapped(|ui| {
            ui.strong(Tr::GlobalHotkeysTitle.get(lang));
            let mut hk_enabled = snap.settings.hotkeys_enabled;
            if ui
                .checkbox(&mut hk_enabled, Tr::EnableGlobalHotkeys.get(lang))
                .on_hover_text(match lang {
                    Lang::Ru => {
                        "Системные горячие клавиши Windows (работают поверх игр, без хуков клавиатуры)"
                    }
                    Lang::En => {
                        "Windows RegisterHotKey bindings (work in-game with zero keyboard hooks)"
                    }
                })
                .changed()
            {
                let mut next = snap.settings.clone();
                next.hotkeys_enabled = hk_enabled;
                dispatch_settings_preserving_safety(engine, snap, next);
            }
        });
        let field_w = (ui.available_width() - 170.0).clamp(110.0, 190.0);
        let mut submit_hotkeys = false;
        egui::Grid::new("global_hotkeys_grid")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                let c_lbl = ui.label(Tr::HotkeyCyclePresetLabel.get(lang));
                let c_resp = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.hk_cycle_draft)
                            .desired_width(field_w)
                            .char_limit(48)
                            .hint_text("Ctrl+Alt+F9"),
                    )
                    .labelled_by(c_lbl.id);
                submit_hotkeys |= c_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                ui.end_row();

                let p_lbl = ui.label(Tr::HotkeyTogglePauseLabel.get(lang));
                let p_resp = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.hk_pause_draft)
                            .desired_width(field_w)
                            .char_limit(48)
                            .hint_text("Ctrl+Alt+F10"),
                    )
                    .labelled_by(p_lbl.id);
                submit_hotkeys |= p_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                ui.end_row();
            });
        ui.horizontal_wrapped(|ui| {
            if ui
                .small_button(Tr::ApplyHotkeysBtn.get(lang))
                .on_hover_text(match lang {
                    Lang::Ru => "Сохраняет комбинации и перезагружает глобальные клавиши",
                    Lang::En => "Saves hotkey bindings and reloads OS global hotkey registration",
                })
                .clicked()
                || submit_hotkeys
            {
                let mut next = snap.settings.clone();
                next.hotkey_cycle_preset = self.hk_cycle_draft.trim().to_string();
                next.hotkey_toggle_pause = self.hk_pause_draft.trim().to_string();
                match next.validate() {
                    Ok(()) => {
                        self.last_synced_hotkeys = (
                            next.hotkey_cycle_preset.clone(),
                            next.hotkey_toggle_pause.clone(),
                        );
                        dispatch_settings_preserving_safety(engine, snap, next);
                        *toast = Some(ToastBanner::success(match lang {
                            Lang::Ru => "Горячие клавиши обновлены",
                            Lang::En => "Global hotkey bindings updated",
                        }));
                    }
                    Err(e) => {
                        *toast = Some(ToastBanner::error(humanize_core_error(lang, &e)));
                    }
                }
            }
            if let Some(st) = self.current_hotkey_status() {
                let status_txt = if !st.enabled {
                    match lang {
                        Lang::Ru => "Статус ОС: выключены".to_string(),
                        Lang::En => "OS Status: disabled".to_string(),
                    }
                } else {
                    let cyc = if st.cycle_preset_registered { "OK" } else { "—" };
                    let pau = if st.toggle_pause_registered { "OK" } else { "—" };
                    match lang {
                        Lang::Ru => format!("Пресет: {cyc} · Пауза: {pau}"),
                        Lang::En => format!("Preset: {cyc} · Pause: {pau}"),
                    }
                };
                let fg = if !st.enabled {
                    palette.text_muted
                } else if st.cycle_preset_registered && st.toggle_pause_registered {
                    palette.ok
                } else {
                    palette.warn
                };
                pill_badge(ui, palette.bg_elevated, fg, &status_txt);
            }
        });
    }
}

fn player_leds_label(mask: u8, lang: Lang) -> &'static str {
    match (mask, lang) {
        (0x00, Lang::Ru) => "Выкл (0)",
        (0x00, Lang::En) => "Off (0)",
        (0x04, _) => "P1 (•)",
        (0x0A, _) => "P2 (••)",
        (0x15, _) => "P3 (•••)",
        (0x1B, _) => "P4 (••••)",
        (0x1F, Lang::Ru) => "Все 5 (•••••)",
        (0x1F, Lang::En) => "All 5 (•••••)",
        (_, Lang::Ru) => "Свой шаблон",
        (_, Lang::En) => "Custom",
    }
}

fn metric_tile(ui: &mut Ui, palette: &Palette, label: &str, value: &str) {
    inner_frame(palette).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(label).color(palette.text_muted).size(10.5));
        ui.add(egui::Label::new(RichText::new(value).strong().size(13.0)).truncate());
    });
}
