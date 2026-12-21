//! Pro Tabs 7 & 8 — DSX UDP 6969 + Read-Only F8 Wiretap (`docs/screenshots/dsx_udp.png`)
//! and Opt-in OBS `/overlay` Server + BUG-031 Validated URL Builder + DS5Dongle Buyers Guide.

use ds5_core::{AppSettings, EngineCommand, EngineHandle, EngineSnapshot};
use ds5_overlay::{
    OverlayServerHandle, VALID_OVERLAY_LAYOUTS, VALID_OVERLAY_THEMES, build_overlay_url,
};
use egui::{RichText, Ui};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, inner_frame, pill_badge};

pub(crate) struct ServicesViewState {
    dsx_port: u16,
    dsx_ttl_draft: f64,
    dsx_test_json: String,
    overlay_port: u16,
    overlay_theme: String,
    overlay_layout: String,
    show_triggers: bool,
    show_haptics: bool,
    show_gyro: bool,
    show_battery: bool,
    show_pad: bool,
    show_exe: bool,
    status_msg: String,
}

impl Default for ServicesViewState {
    fn default() -> Self {
        Self {
            dsx_port: 6969,
            dsx_ttl_draft: 5.0,
            dsx_test_json: r#"{"instructions":[{"type":1,"parameters":[0,2,2,0,0,0,0,0,0,0,0]}]}"#
                .into(),
            overlay_port: 8765,
            overlay_theme: "dark".into(),
            overlay_layout: "full".into(),
            show_triggers: true,
            show_haptics: true,
            show_gyro: true,
            show_battery: true,
            show_pad: false,
            show_exe: false,
            status_msg: String::new(),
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
        Self {
            dsx_ttl_draft: settings.dsx_ttl_seconds.clamp(1.0, 30.0),
            overlay_port: settings.overlay_port,
            overlay_theme: theme,
            ..Self::default()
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
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.dsx_test_json)
                            .hint_text("DSX JSON payload"),
                    );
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
        engine: &EngineHandle,
        overlay: &OverlayServerHandle,
    ) {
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
                        if ui.button(Tr::OverlayStop.get(lang)).clicked() {
                            overlay.stop();
                            self.status_msg = "OBS overlay stopped (0 open sockets)".into();
                        }
                    } else {
                        let btn = egui::Button::new(
                            RichText::new(Tr::OverlayStart.get(lang))
                                .color(palette.text_on_accent)
                                .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add(btn).clicked() {
                            match overlay.start(self.overlay_port, engine.clone()) {
                                Ok(p) => {
                                    self.status_msg =
                                        format!("OBS overlay active at 127.0.0.1:{p}")
                                }
                                Err(e) => self.status_msg = format!("Overlay error: {e}"),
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
                for (title, body) in [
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
                ] {
                    inner_frame(palette).show(ui, |ui| {
                        ui.strong(title);
                        ui.label(RichText::new(body).color(palette.text_muted).size(11.5));
                    });
                    ui.add_space(4.0);
                }
            });

            if !self.status_msg.is_empty() {
                ui.colored_label(palette.accent_cyan, &self.status_msg);
            }
        });
    }
}
