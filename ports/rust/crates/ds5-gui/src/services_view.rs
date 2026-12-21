//! Pro Tabs 7 & 8 — DSX UDP 6969 + Read-Only F8 Wiretap (`docs/screenshots/dsx_udp.png`)
//! and Opt-in OBS `/overlay` Server + BUG-031 Validated URL Builder + DS5Dongle Buyers Guide.

use std::sync::mpsc::{self, Receiver};
use std::thread;

use ds5_core::{AppSettings, EngineCommand, EngineHandle, EngineSnapshot};
use ds5_overlay::{
    OverlayServerHandle, VALID_OVERLAY_LAYOUTS, VALID_OVERLAY_THEMES, build_overlay_url,
};
use ds5_protocol::constants::DUALSENSE_PID;
use ds5_protocol::hardware::decode_board_revision;
use egui::{RichText, Ui};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

pub(crate) struct ServicesViewState {
    dsx_port: u16,
    dsx_ttl_draft: f64,
    last_synced_dsx_ttl: f64,
    dsx_test_json: String,
    overlay_port: u16,
    last_synced_overlay_port: u16,
    overlay_theme: String,
    last_synced_ui_theme: String,
    overlay_layout: String,
    show_triggers: bool,
    show_haptics: bool,
    show_gyro: bool,
    show_battery: bool,
    show_pad: bool,
    show_exe: bool,
    guide_serial_input: String,
    status_msg: String,
    overlay_job_rx: Option<Receiver<String>>,
}

impl Default for ServicesViewState {
    fn default() -> Self {
        Self {
            dsx_port: 6969,
            dsx_ttl_draft: 5.0,
            last_synced_dsx_ttl: 5.0,
            dsx_test_json: r#"{"instructions":[{"type":1,"parameters":[0,2,2,0,0,0,0,0,0,0,0]}]}"#
                .into(),
            overlay_port: 8765,
            last_synced_overlay_port: 8765,
            overlay_theme: "dark".into(),
            last_synced_ui_theme: "dark".into(),
            overlay_layout: "full".into(),
            show_triggers: true,
            show_haptics: true,
            show_gyro: true,
            show_battery: true,
            show_pad: false,
            show_exe: false,
            guide_serial_input: String::new(),
            status_msg: String::new(),
            overlay_job_rx: None,
        }
    }
}

impl ServicesViewState {
    pub(crate) fn from_settings(settings: &AppSettings) -> Self {
        let theme = if settings.ui_theme.eq_ignore_ascii_case("light") {
            "light".to_string()
        } else {
            "dark".to_string()
        };
        let ttl = settings.dsx_ttl_seconds.clamp(0.0, 3600.0);
        Self {
            dsx_ttl_draft: ttl,
            last_synced_dsx_ttl: ttl,
            overlay_port: settings.overlay_port,
            last_synced_overlay_port: settings.overlay_port,
            overlay_theme: theme.clone(),
            last_synced_ui_theme: theme,
            ..Self::default()
        }
    }

    /// W5-1-F03: keep `dsx_ttl_draft`, `overlay_port`, and `overlay_theme` in sync when
    /// `EngineSnapshot` changes externally (e.g. `ctl backup import` or `UpdateSettings`).
    fn sync_from_snapshot(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        if ctx.dragged_id().is_some() {
            return;
        }
        let snap_ttl = snap.settings.dsx_ttl_seconds.clamp(0.0, 3600.0);
        if (snap_ttl - self.last_synced_dsx_ttl).abs() > 1e-6 {
            self.dsx_ttl_draft = snap_ttl;
            self.last_synced_dsx_ttl = snap_ttl;
        }
        if snap.settings.overlay_port != self.last_synced_overlay_port {
            self.overlay_port = snap.settings.overlay_port;
            self.last_synced_overlay_port = snap.settings.overlay_port;
        }
        let snap_theme = if snap.settings.ui_theme.eq_ignore_ascii_case("light") {
            "light"
        } else {
            "dark"
        };
        if snap_theme != self.last_synced_ui_theme {
            self.overlay_theme = snap_theme.to_string();
            self.last_synced_ui_theme = snap_theme.to_string();
        }
    }

    pub(crate) fn draw_dsx_tab(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
    ) {
        self.sync_from_snapshot(ui.ctx(), snap);
        egui::ScrollArea::vertical().show(ui, |ui| {
            card_frame(palette).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(Tr::DsxTitle.get(lang)).size(14.5).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(
                            ui,
                            if snap.dsx_running {
                                palette.ok.gamma_multiply(0.18)
                            } else {
                                palette.bg_elevated
                            },
                            if snap.dsx_running {
                                palette.ok
                            } else {
                                palette.text_muted
                            },
                            if snap.dsx_running {
                                "ACTIVE"
                            } else {
                                "STOPPED"
                            },
                        );
                    });
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let port_lbl = ui.label("UDP Port:");
                    ui.add(egui::DragValue::new(&mut self.dsx_port).range(1024..=65535))
                        .labelled_by(port_lbl.id);
                    if !snap.dsx_running {
                        let btn = egui::Button::new(
                            RichText::new("Start DSX :6969")
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add(btn).clicked() {
                            match engine.request(|reply| EngineCommand::StartDsx {
                                port: self.dsx_port,
                                reply: Some(reply),
                            }) {
                                Ok(p) => {
                                    self.status_msg = format!("DSX UDP listening 127.0.0.1:{p}")
                                }
                                Err(e) => self.status_msg = format!("DSX error: {e}"),
                            }
                        }
                    } else if ui.button("Stop DSX").clicked() {
                        let _ = engine.send(EngineCommand::StopDsx);
                    }
                    let ttl_lbl = ui.label("TTL (s):");
                    if ui
                        .add(
                            egui::DragValue::new(&mut self.dsx_ttl_draft)
                                .speed(0.5)
                                .range(0.0..=3600.0),
                        )
                        .labelled_by(ttl_lbl.id)
                        .changed()
                    {
                        let _ = engine.send(EngineCommand::SetDsxTtl {
                            ttl_seconds: self.dsx_ttl_draft,
                        });
                    }
                });
                ui.label(format!(
                    "RX: {} | Rejected: {} | Firewall Blocked (0xFC-0xFE): {} | Rate-limited: {}",
                    snap.dsx_packets_rx,
                    snap.dsx_packets_rejected,
                    snap.dsx_blocked_opcodes,
                    snap.dsx_rate_limited
                ));
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let dsx_lbl = ui.label("DSX JSON:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.dsx_test_json)
                            .hint_text("DSX JSON payload"),
                    )
                    .labelled_by(dsx_lbl.id);
                    if ui.small_button("Send Test JSON").clicked() {
                        match engine.request(|reply| EngineCommand::SendDsxTestPacket {
                            packet_json: self.dsx_test_json.clone(),
                            reply: Some(reply),
                        }) {
                            Ok(()) => self.status_msg = "DSX test packet sent".into(),
                            Err(e) => self.status_msg = format!("DSX test error: {e}"),
                        }
                    }
                });
            });

            ui.add_space(8.0);
            card_frame(palette).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(Tr::WiretapTitle.get(lang))
                            .size(14.0)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Clear").clicked() {
                            let _ = engine.send(EngineCommand::ClearWiretap);
                        }
                    });
                });
                egui::ScrollArea::vertical()
                    .id_salt("wiretap_scroll")
                    .max_height(260.0)
                    .show(ui, |ui| {
                        for entry in snap.wiretap.iter().rev() {
                            ui.label(
                                RichText::new(format!(
                                    "#{} [{}] {} — {}",
                                    entry.seq, entry.channel, entry.summary, entry.detail
                                ))
                                .monospace()
                                .size(10.5),
                            );
                        }
                    });
            });

            if !self.status_msg.is_empty() {
                ui.colored_label(palette.accent_cyan, &self.status_msg);
            }
        });
    }

    pub(crate) fn draw_overlay_and_guide(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        overlay: &OverlayServerHandle,
    ) {
        self.sync_from_snapshot(ui.ctx(), snap);
        if let Some(ref rx) = self.overlay_job_rx
            && let Ok(msg) = rx.try_recv()
        {
            self.status_msg = msg;
            self.overlay_job_rx = None;
        }
        let ov_busy = self.overlay_job_rx.is_some();
        egui::ScrollArea::vertical().show(ui, |ui| {
            let ov_st = overlay.status();
            card_frame(palette).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(Tr::ObsOverlayTitle.get(lang))
                            .size(14.5)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(
                            ui,
                            if ov_st.running {
                                palette.ok.gamma_multiply(0.18)
                            } else {
                                palette.bg_elevated
                            },
                            if ov_st.running {
                                palette.ok
                            } else {
                                palette.text_muted
                            },
                            if ov_st.running {
                                "LISTENING"
                            } else {
                                "OFF (0 SOCKETS)"
                            },
                        );
                    });
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let ov_port_lbl = ui.label("127.0.0.1 Port:");
                    ui.add(egui::DragValue::new(&mut self.overlay_port).range(1024..=65535))
                        .labelled_by(ov_port_lbl.id);
                    if ov_st.running {
                        if ui
                            .add_enabled(!ov_busy, egui::Button::new(Tr::OverlayStop.get(lang)))
                            .clicked()
                        {
                            let ov = overlay.clone();
                            let ctx_bg = ui.ctx().clone();
                            let (tx, rx) = mpsc::channel();
                            self.status_msg = "Stopping OBS overlay...".into();
                            if thread::Builder::new()
                                .name("ds5-ov-stop".to_string())
                                .spawn(move || {
                                    ov.stop();
                                    let _ = tx.send("OBS overlay stopped (0 open sockets)".into());
                                    ctx_bg.request_repaint();
                                })
                                .is_ok()
                            {
                                self.overlay_job_rx = Some(rx);
                            }
                        }
                    } else {
                        let btn = egui::Button::new(
                            RichText::new(Tr::OverlayStart.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add_enabled(!ov_busy, btn).clicked() {
                            let ov = overlay.clone();
                            let eng = engine.clone();
                            let port = self.overlay_port;
                            let ctx_bg = ui.ctx().clone();
                            let (tx, rx) = mpsc::channel();
                            self.status_msg = format!("Starting OBS overlay on 127.0.0.1:{port}...");
                            if thread::Builder::new()
                                .name("ds5-ov-start".to_string())
                                .spawn(move || {
                                    let msg = match ov.start(port, eng) {
                                        Ok(p) => format!("OBS overlay active at 127.0.0.1:{p}"),
                                        Err(e) => format!("Overlay error: {e}"),
                                    };
                                    let _ = tx.send(msg);
                                    ctx_bg.request_repaint();
                                })
                                .is_ok()
                            {
                                self.overlay_job_rx = Some(rx);
                            }
                        }
                    }
                });

                ui.add_space(6.0);
                // BUG-031: Validated OBS URL builder with `?show=<sections>,pad` and `?show_exe=1`
                ui.horizontal_wrapped(|ui| {
                    ui.label("Theme:");
                    for &t in VALID_OVERLAY_THEMES {
                        ui.selectable_value(&mut self.overlay_theme, t.to_string(), t);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Layout:");
                    for &l in VALID_OVERLAY_LAYOUTS {
                        ui.selectable_value(&mut self.overlay_layout, l.to_string(), l);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.show_triggers, "triggers");
                    ui.checkbox(&mut self.show_haptics, "haptics");
                    ui.checkbox(&mut self.show_gyro, "gyro");
                    ui.checkbox(&mut self.show_battery, "battery");
                    ui.checkbox(&mut self.show_pad, "pad");
                    ui.checkbox(&mut self.show_exe, Tr::OverlayShowExe.get(lang));
                });

                let mut sections = Vec::new();
                if self.show_triggers {
                    sections.push("triggers");
                }
                if self.show_haptics {
                    sections.push("haptics");
                }
                if self.show_gyro {
                    sections.push("gyro");
                }
                if self.show_battery {
                    sections.push("battery");
                }
                if self.show_pad {
                    sections.push("pad");
                }
                let eff_port = if ov_st.running {
                    ov_st.port
                } else {
                    self.overlay_port
                };
                let url_res = build_overlay_url(
                    eff_port,
                    &self.overlay_theme,
                    &self.overlay_layout,
                    lang.code(),
                    if sections.is_empty() {
                        None
                    } else {
                        Some(&sections)
                    },
                    self.show_exe,
                );
                match url_res {
                    Ok(url) => {
                        inner_frame(palette).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(&url).monospace().size(11.0));
                                if ui.small_button(Tr::CopyOverlayUrl.get(lang)).clicked() {
                                    ui.ctx().copy_text(url.clone());
                                    self.status_msg = "OBS overlay URL copied".into();
                                }
                            });
                        });
                    }
                    Err(e) => {
                        ui.colored_label(palette.danger, format!("URL validation error: {e}"));
                    }
                }
            });

            ui.add_space(8.0);
            card_frame(palette).show(ui, |ui| {
                ui.label(
                    RichText::new(Tr::BuyersGuideTitle.get(lang))
                        .size(14.5)
                        .strong(),
                );
                ui.add_space(4.0);
                let guide_items: [(&str, &str); 3] = match lang {
                    Lang::Ru => [
                        (
                            "USB-C напрямую (максимальное качество)",
                            "Полная 4-кан. WASAPI VCM аудио-хаптика + 1000 Гц HID + авто-уступка нативным портам Sony.",
                        ),
                        (
                            "Bluetooth 5.x + BT 0x32 хаптика",
                            "Беспроводные адаптивные курки + 3000 Гц BT 0x32 TLV хаптика + 800 Гц гироскоп.",
                        ),
                        (
                            "DS5Dongle (RP2040/ESP32 — только чтение)",
                            "Беспроводной USB-мост DualSense. DS5SenseLink определяет DS5Dongle строго Read-Only и НИКОГДА не прошивает EEPROM/NVS.",
                        ),
                    ],
                    Lang::En => [
                        (
                            "USB-C Direct (Best Quality)",
                            "Full 4-ch WASAPI VCM Audio-to-Haptics + 1000 Hz HID + native Sony PC ports auto-yield.",
                        ),
                        (
                            "Bluetooth 5.x + BT 0x32 Haptics",
                            "Wireless adaptive triggers + 3000 Hz BT 0x32 TLV audio-haptics + 800 Hz ACL motion.",
                        ),
                        (
                            "DS5Dongle (RP2040/ESP32 — Strictly Read-Only)",
                            "Wireless USB-class DualSense bridge. DS5SenseLink detects DS5Dongle read-only and NEVER flashes EEPROM/NVS.",
                        ),
                    ],
                };
                for (title, body) in guide_items {
                    inner_frame(palette).show(ui, |ui| {
                        ui.strong(title);
                        ui.label(RichText::new(body).color(palette.text_muted).size(11.5));
                    });
                    ui.add_space(4.0);
                }

                ui.separator();
                let ser_lbl = ui.label(RichText::new(match lang {
                    Lang::Ru => "Определение ревизии платы BDM по серийному номеру (Read-Only):",
                    Lang::En => "Board Revision (BDM-010..060) Serial Lookup (Read-Only):",
                }).strong());
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.guide_serial_input)
                            .hint_text("e.g. F423... (2nd digit = BDM rev)"),
                    )
                    .labelled_by(ser_lbl.id);
                    if let Some(summary) = lookup_bdm_from_serial(&self.guide_serial_input) {
                        pill_badge(
                            ui,
                            palette.accent_blue.gamma_multiply(0.18),
                            palette.accent_cyan,
                            &summary,
                        );
                    }
                });
            });

            if !self.status_msg.is_empty() {
                ui.colored_label(palette.accent_cyan, &self.status_msg);
            }
        });
    }
}

fn lookup_bdm_from_serial(serial: &str) -> Option<String> {
    let trimmed = serial.trim();
    let second = trimmed.chars().nth(1)?;
    let hw_code: u32 = match second {
        '1' => 0x03,
        '2' => 0x04,
        '3' => 0x05,
        '4' => 0x06,
        '5' => 0x07,
        '6' => 0x09,
        _ => return Some("Unknown serial prefix (expected 2nd char 1..6)".into()),
    };
    let info = decode_board_revision(hw_code << 8, DUALSENSE_PID, 0x0402);
    Some(format!(
        "{} · LED: {:?}",
        info.bdm_revision, info.player_led_layout
    ))
}
