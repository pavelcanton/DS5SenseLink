//! Pro Tabs 7 & 8 — DSX UDP 6969 + Read-Only F8 Wiretap & Opt-in OBS `/overlay` + Buyers Guide
//! (`BUG-028`, `BUG-030`, `CONCURRENCY-012`, `PERF-013`, `SEC-011`, `QW-UI-01`, `QW-UI-02`, `QW-FEAT-04`):
//! - DSX TTL `(0, 0.001)` gap guard (`0.0` or `>= 0.001`), dynamic DSX port title/button label,
//!   and separate `dsx_status_msg` vs `overlay_status_msg` (`BUG-030`)
//! - Explicit validation notice when all OBS `?show=` sections are unchecked (`BUG-030`) and
//!   full-width wrapped OBS URL (`QW-UI-02`)
//! - Strict DualSense BDM serial validation (Sony CFI alphanumeric serial format, length 8..=20) (`BUG-030`)
//! - Read-only DS5Dongle live telemetry, all 6 localized warnings, and Pico 2 W BOOTSEL UF2 guide (`QW-FEAT-04`)
//! - Non-blocking `ManagedWorker` for DSX start/test and OBS start/stop (`CONCURRENCY-012`).

use ds5_core::{AppSettings, EngineCommand, EngineHandle, EngineSnapshot};
use ds5_overlay::{
    OverlayServerHandle, VALID_OVERLAY_LAYOUTS, VALID_OVERLAY_THEMES, build_overlay_url,
};
use ds5_protocol::constants::DUALSENSE_PID;
use ds5_protocol::hardware::{PlayerLedLayout, decode_board_revision};
use egui::{Key, RichText, Ui};

use crate::human_error::{
    ManagedWorker, WorkerPoll, format_dongle_firmware, humanize_core_error,
    humanize_overlay_error, localize_dongle_warning, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, inner_frame, pill_badge, segment_btn, show_full_width_card};

enum DsxAsyncOutcome {
    Started(Result<u16, ds5_core::CoreError>),
    TestSent(Result<(), ds5_core::CoreError>),
}

pub(crate) struct ServicesViewState {
    dsx_port: u16,
    dsx_ttl_draft: f64,
    last_synced_dsx_ttl: f64,
    dsx_test_json: String,
    dsx_status_msg: String,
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
    overlay_status_msg: String,
    dsx_worker: ManagedWorker<DsxAsyncOutcome>,
    overlay_worker: ManagedWorker<String>,
}

impl Default for ServicesViewState {
    fn default() -> Self {
        Self {
            dsx_port: 6969,
            dsx_ttl_draft: 5.0,
            last_synced_dsx_ttl: 5.0,
            dsx_test_json: r#"{"instructions":[{"type":1,"parameters":[0,2,2,0,0,0,0,0,0,0,0]}]}"#
                .into(),
            dsx_status_msg: String::new(),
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
            overlay_status_msg: String::new(),
            dsx_worker: ManagedWorker::default(),
            overlay_worker: ManagedWorker::default(),
        }
    }
}

/// BUG-030: Enforce valid `AppSettings::validate()` DSX TTL domain (`0.0` disabled, or `0.001..=3600.0`).
fn normalize_dsx_ttl(raw: f64) -> f64 {
    if !raw.is_finite() || raw <= 0.0 {
        0.0
    } else if raw < 0.001 {
        0.001
    } else {
        raw.min(3600.0)
    }
}

impl ServicesViewState {
    pub(crate) fn clear_status_msgs(&mut self) {
        self.dsx_status_msg.clear();
        self.overlay_status_msg.clear();
    }

    pub(crate) fn from_settings(settings: &AppSettings) -> Self {
        let theme = if settings.ui_theme.eq_ignore_ascii_case("light") {
            "light".to_string()
        } else {
            "dark".to_string()
        };
        let ttl = normalize_dsx_ttl(settings.dsx_ttl_seconds);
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

    fn sync_from_snapshot(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        if ctx.dragged_id().is_some() {
            return;
        }
        let snap_ttl = normalize_dsx_ttl(snap.settings.dsx_ttl_seconds);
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
        match self.dsx_worker.poll() {
            WorkerPoll::Ready(DsxAsyncOutcome::Started(Ok(p))) => {
                self.dsx_status_msg = match lang {
                    Lang::Ru => format!("DSX UDP слушает 127.0.0.1:{p}"),
                    Lang::En => format!("DSX UDP listening on 127.0.0.1:{p}"),
                };
            }
            WorkerPoll::Ready(DsxAsyncOutcome::TestSent(Ok(()))) => {
                self.dsx_status_msg = match lang {
                    Lang::Ru => "Тестовый пакет DSX отправлен".into(),
                    Lang::En => "DSX test packet sent".into(),
                };
            }
            WorkerPoll::Ready(DsxAsyncOutcome::Started(Err(e)))
            | WorkerPoll::Ready(DsxAsyncOutcome::TestSent(Err(e))) => {
                self.dsx_status_msg = humanize_core_error(lang, &e);
            }
            WorkerPoll::Failed(err) => {
                self.dsx_status_msg = sanitize_ui_message(&err);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }

        let dsx_busy = self.dsx_worker.is_busy();
        let display_port = if snap.dsx_running && snap.dsx_bound_port > 0 {
            snap.dsx_bound_port
        } else {
            self.dsx_port
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            show_full_width_card(ui, palette, |ui| {
                ui.horizontal_wrapped(|ui| {
                    // BUG-030: dynamic DSX port in header & button instead of hardcoded `:6969`!
                    ui.label(
                        RichText::new(format!(
                            "{} (127.0.0.1:{display_port})",
                            Tr::DsxTitle.get(lang)
                        ))
                        .size(14.5)
                        .strong(),
                    );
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
                        match (snap.dsx_running, lang) {
                            (true, Lang::Ru) => "АКТИВЕН",
                            (false, Lang::Ru) => "ОСТАНОВЛЕН",
                            (true, Lang::En) => "ACTIVE",
                            (false, Lang::En) => "STOPPED",
                        },
                    );
                    if dsx_busy {
                        ui.spinner();
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let port_lbl = ui.label(match lang {
                        Lang::Ru => "UDP-порт:",
                        Lang::En => "UDP Port:",
                    });
                    ui.add(egui::DragValue::new(&mut self.dsx_port).range(1024..=65535))
                        .labelled_by(port_lbl.id);
                    if !snap.dsx_running {
                        let btn = egui::Button::new(
                            RichText::new(format!(
                                "{} :{}",
                                Tr::StartDsxBtn.get(lang),
                                self.dsx_port
                            ))
                            .color(palette.text_on_accent)
                            .strong(),
                        )
                        .fill(palette.accent_blue);
                        if ui.add_enabled(!dsx_busy, btn).clicked() {
                            let port = self.dsx_port;
                            let eng = engine.clone();
                            let _ = self.dsx_worker.spawn(ui.ctx(), "ds5-start-dsx", move |_| {
                                DsxAsyncOutcome::Started(eng.request(|reply| {
                                    EngineCommand::StartDsx {
                                        port,
                                        reply: Some(reply),
                                    }
                                }))
                            });
                        }
                    } else if ui.button(Tr::StopDsxBtn.get(lang)).clicked() {
                        let _ = engine.send(EngineCommand::StopDsx);
                    }
                    let ttl_lbl = ui.label(match lang {
                        Lang::Ru => "TTL (с):",
                        Lang::En => "TTL (s):",
                    });
                    let ttl_resp = ui
                        .add(
                            egui::DragValue::new(&mut self.dsx_ttl_draft)
                                .speed(0.25)
                                .range(0.0..=3600.0),
                        )
                        .labelled_by(ttl_lbl.id);
                    if ttl_resp.drag_stopped() || (ttl_resp.changed() && !ttl_resp.dragged()) {
                        let clean_ttl = normalize_dsx_ttl(self.dsx_ttl_draft);
                        self.dsx_ttl_draft = clean_ttl;
                        self.last_synced_dsx_ttl = clean_ttl;
                        let _ = engine.send(EngineCommand::SetDsxTtl {
                            ttl_seconds: clean_ttl,
                        });
                    }
                });
                ui.label(match lang {
                    Lang::Ru => format!(
                        "Принято: {} | Отклонено: {} | Файрвол (0xFC-0xFE): {} | Лимит: {}",
                        snap.dsx_packets_rx,
                        snap.dsx_packets_rejected,
                        snap.dsx_blocked_opcodes,
                        snap.dsx_rate_limited
                    ),
                    Lang::En => format!(
                        "RX: {} | Rejected: {} | Firewall (0xFC-0xFE): {} | Rate-limited: {}",
                        snap.dsx_packets_rx,
                        snap.dsx_packets_rejected,
                        snap.dsx_blocked_opcodes,
                        snap.dsx_rate_limited
                    ),
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let dsx_lbl = ui.label("DSX JSON:");
                    let max_w = (ui.available_width() - 210.0).clamp(130.0, 420.0);
                    let dsx_edit_resp = ui
                        .add(
                            egui::TextEdit::singleline(&mut self.dsx_test_json)
                                .desired_width(max_w)
                                .char_limit(4096),
                        )
                        .labelled_by(dsx_lbl.id);
                    let enter_submit = dsx_edit_resp.lost_focus()
                        && ui.input(|i| i.key_pressed(Key::Enter));
                    let send_clicked = ui
                        .add_enabled(
                            !dsx_busy,
                            egui::Button::new(Tr::SendTestJsonBtn.get(lang)).small(),
                        )
                        .on_hover_text(match lang {
                            Lang::Ru => "Отправляет тестовый пакет DSX на локальный приёмник (можно нажать Enter)",
                            Lang::En => "Sends a test DSX JSON packet to the local receiver (or press Enter)",
                        })
                        .clicked();
                    if !dsx_busy && (send_clicked || enter_submit) {
                        let payload = self.dsx_test_json.clone();
                        let eng = engine.clone();
                        let _ = self.dsx_worker.spawn(ui.ctx(), "ds5-dsx-test", move |_| {
                            DsxAsyncOutcome::TestSent(eng.request(|reply| {
                                EngineCommand::SendDsxTestPacket {
                                    packet_json: payload,
                                    reply: Some(reply),
                                }
                            }))
                        });
                    }
                });
            });

            ui.add_space(8.0);
            show_full_width_card(ui, palette, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(Tr::WiretapTitle.get(lang))
                            .size(14.0)
                            .strong(),
                    );
                    if ui.small_button(Tr::ClearBtn.get(lang)).clicked() {
                        let _ = engine.send(EngineCommand::ClearWiretap);
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("wiretap_scroll")
                    .max_height(260.0)
                    .show(ui, |ui| {
                        for entry in snap.wiretap.iter().rev() {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "#{} [{}] {} — {}",
                                        entry.seq,
                                        sanitize_ui_message(&entry.channel),
                                        sanitize_ui_message(&entry.summary),
                                        sanitize_ui_message(&entry.detail)
                                    ))
                                    .monospace()
                                    .size(10.5),
                                )
                                .wrap(),
                            );
                        }
                    });
            });

            if !self.dsx_status_msg.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(palette.accent_cyan, &self.dsx_status_msg);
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
        match self.overlay_worker.poll() {
            WorkerPoll::Ready(msg) | WorkerPoll::Failed(msg) => {
                self.overlay_status_msg = sanitize_ui_message(&msg);
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }
        let ov_busy = self.overlay_worker.is_busy();
        egui::ScrollArea::vertical().show(ui, |ui| {
            let ov_st = overlay.status();
            show_full_width_card(ui, palette, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(Tr::ObsOverlayTitle.get(lang))
                            .size(14.5)
                            .strong(),
                    );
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
                        match (ov_st.running, lang) {
                            (true, Lang::Ru) => "СЛУШАЕТ",
                            (false, Lang::Ru) => "ВЫКЛ (0 СОКЕТОВ)",
                            (true, Lang::En) => "LISTENING",
                            (false, Lang::En) => "OFF (0 SOCKETS)",
                        },
                    );
                    if ov_busy {
                        ui.spinner();
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let ov_port_lbl = ui.label(match lang {
                        Lang::Ru => "Порт 127.0.0.1:",
                        Lang::En => "127.0.0.1 Port:",
                    });
                    ui.add(egui::DragValue::new(&mut self.overlay_port).range(1024..=65535))
                        .labelled_by(ov_port_lbl.id);
                    if ov_st.running {
                        if ui
                            .add_enabled(!ov_busy, egui::Button::new(Tr::OverlayStop.get(lang)))
                            .clicked()
                        {
                            let ov = overlay.clone();
                            self.overlay_status_msg = match lang {
                                Lang::Ru => "Остановка OBS-оверлея...".into(),
                                Lang::En => "Stopping OBS overlay...".into(),
                            };
                            let _ = self.overlay_worker.spawn(ui.ctx(), "ds5-ov-stop", move |_| {
                                ov.stop();
                                match lang {
                                    Lang::Ru => "OBS-оверлей остановлен (0 открытых сокетов)".into(),
                                    Lang::En => "OBS overlay stopped (0 open sockets)".into(),
                                }
                            });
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
                            self.overlay_status_msg = format!("127.0.0.1:{port}...");
                            let _ =
                                self.overlay_worker
                                    .spawn(ui.ctx(), "ds5-ov-start", move |_| {
                                        match ov.start(port, eng) {
                                            Ok(p) => match lang {
                                                Lang::Ru => {
                                                    format!("OBS-оверлей активен на 127.0.0.1:{p}")
                                                }
                                                Lang::En => {
                                                    format!("OBS overlay active at 127.0.0.1:{p}")
                                                }
                                            },
                                            Err(e) => humanize_overlay_error(lang, &e),
                                        }
                                    });
                        }
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(match lang {
                        Lang::Ru => "Тема:",
                        Lang::En => "Theme:",
                    });
                    for &t in VALID_OVERLAY_THEMES {
                        if segment_btn(ui, palette, self.overlay_theme == t, t).clicked() {
                            self.overlay_theme = t.to_string();
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(match lang {
                        Lang::Ru => "Макет:",
                        Lang::En => "Layout:",
                    });
                    for &l in VALID_OVERLAY_LAYOUTS {
                        if segment_btn(ui, palette, self.overlay_layout == l, l).clicked() {
                            self.overlay_layout = l.to_string();
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let (t_lbl, h_lbl, g_lbl, b_lbl, p_lbl) = match lang {
                        Lang::Ru => ("Курки", "Хаптика", "Гироскоп", "Батарея", "Геймпад"),
                        Lang::En => ("triggers", "haptics", "gyro", "battery", "pad"),
                    };
                    ui.checkbox(&mut self.show_triggers, t_lbl);
                    ui.checkbox(&mut self.show_haptics, h_lbl);
                    ui.checkbox(&mut self.show_gyro, g_lbl);
                    ui.checkbox(&mut self.show_battery, b_lbl);
                    ui.checkbox(&mut self.show_pad, p_lbl);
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

                // BUG-030 / QW-UI-02: Never silently pass `None` when the user unchecked all sections!
                // And wrap the full OBS URL inside a full-width column so narrow viewports never overflow.
                if sections.is_empty() {
                    ui.colored_label(
                        palette.warn,
                        Tr::OverlaySelectAtLeastOneSection.get(lang),
                    );
                } else {
                    let eff_port = if ov_st.running && ov_st.port > 0 {
                        ov_st.port
                    } else {
                        self.overlay_port
                    };
                    match build_overlay_url(
                        eff_port,
                        &self.overlay_theme,
                        &self.overlay_layout,
                        lang.code(),
                        Some(sections.as_slice()),
                        self.show_exe,
                    ) {
                        Ok(url) => {
                            inner_frame(palette).show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.add(
                                    egui::Label::new(RichText::new(&url).monospace().size(11.0))
                                        .wrap(),
                                );
                                if ui.small_button(Tr::CopyOverlayUrl.get(lang)).clicked() {
                                    ui.ctx().copy_text(url.clone());
                                    self.overlay_status_msg = match lang {
                                        Lang::Ru => "URL для OBS скопирован".into(),
                                        Lang::En => "OBS overlay URL copied".into(),
                                    };
                                }
                            });
                        }
                        Err(e) => {
                            ui.colored_label(palette.danger, humanize_overlay_error(lang, &e));
                        }
                    }
                }
            });

            ui.add_space(8.0);
            self.draw_buyers_and_dongle_guide(ui, palette, lang, snap);

            if !self.overlay_status_msg.is_empty() {
                ui.add_space(4.0);
                ui.colored_label(palette.accent_cyan, &self.overlay_status_msg);
            }
        });
    }

    fn draw_buyers_and_dongle_guide(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
    ) {
        show_full_width_card(ui, palette, |ui| {
            ui.label(
                RichText::new(Tr::BuyersGuideTitle.get(lang))
                    .size(14.5)
                    .strong(),
            );
            ui.add_space(4.0);

            // QW-FEAT-04: Live read-only DS5Dongle telemetry + 6 localized conflict warnings + Pico 2 W BOOTSEL guidance
            inner_frame(palette).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.strong(Tr::Ds5DongleTitle.get(lang));
                    if snap.ds5_dongle.detected {
                        let fw = format_dongle_firmware(&snap.ds5_dongle.firmware_version);
                        pill_badge(ui, palette.ok.gamma_multiply(0.18), palette.ok, &fw);
                        if let Some(rssi) = snap.ds5_dongle.rssi_dbm {
                            pill_badge(
                                ui,
                                palette.bg_card,
                                palette.accent_cyan,
                                &format!("RSSI {rssi} dBm"),
                            );
                        }
                    } else {
                        pill_badge(
                            ui,
                            palette.bg_card,
                            palette.text_muted,
                            match lang {
                                Lang::Ru => "Не подключён (0xF7/0xF8/0xF9 RO)",
                                Lang::En => "Not detected (0xF7/0xF8/0xF9 RO)",
                            },
                        );
                    }
                });
                for code in &snap.ds5_dongle.warnings {
                    ui.colored_label(
                        palette.warn,
                        format!("• {}", localize_dongle_warning(lang, code)),
                    );
                }
                ui.label(
                    RichText::new(match lang {
                        Lang::Ru => {
                            "Pico 2 W / RP2350 & RP2040 BOOTSEL: для обновления прошивки зажмите кнопку BOOTSEL при подключении USB и скопируйте официальный .uf2 на диск RPI-RP2 / RP2350. DS5SenseLink читает только отчёты 0xF7/0xF8/0xF9 и НИКОГДА не отправляет команды записи флеш-памяти (0xF6/0xFA/0xFB)."
                        }
                        Lang::En => {
                            "Pico 2 W / RP2350 & RP2040 BOOTSEL: to update dongle firmware, hold BOOTSEL while plugging in USB and copy the official .uf2 onto the RPI-RP2 / RP2350 drive. DS5SenseLink reads 0xF7/0xF8/0xF9 strictly read-only and NEVER sends flash-write reports (0xF6/0xFA/0xFB)."
                        }
                    })
                    .color(palette.text_muted)
                    .size(11.0),
                );
            });
            ui.add_space(4.0);

            let guide_items: [(&str, &str); 2] = match lang {
                Lang::Ru => [
                    (
                        "USB-C напрямую (максимальное качество — кабель с линиями данных USB 2.0+)",
                        "Полная 4-кан. WASAPI VCM аудио-хаптика + 1000 Гц HID + авто-уступка нативным портам Sony. Зарядные кабели без линий данных не создают аудиоустройство DualSense.",
                    ),
                    (
                        "Bluetooth 5.x + BT 0x32 хаптика",
                        "Беспроводные адаптивные курки + 3000 Гц BT 0x32 TLV хаптика + 800 Гц гироскоп.",
                    ),
                ],
                Lang::En => [
                    (
                        "USB-C Direct (Best Quality — data-capable USB-C cable required)",
                        "Full 4-ch WASAPI VCM Audio-to-Haptics + 1000 Hz HID + native Sony PC ports auto-yield. Charge-only USB cables omit the DualSense WASAPI audio endpoint.",
                    ),
                    (
                        "Bluetooth 5.x + BT 0x32 Haptics",
                        "Wireless adaptive triggers + 3000 Hz BT 0x32 TLV audio-haptics + 800 Hz ACL motion.",
                    ),
                ],
            };
            for (title, body) in guide_items {
                inner_frame(palette).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.strong(title);
                    ui.add(
                        egui::Label::new(RichText::new(body).color(palette.text_muted).size(11.5))
                            .wrap(),
                    );
                });
                ui.add_space(4.0);
            }

            ui.separator();
            let ser_lbl = ui.label(
                RichText::new(match lang {
                    Lang::Ru => "Определение ревизии платы BDM по серийному номеру (Read-Only):",
                    Lang::En => "Board Revision (BDM-010..060) Serial Lookup (Read-Only):",
                })
                .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.guide_serial_input)
                        .desired_width(210.0)
                        .char_limit(24)
                        .hint_text("e.g. G223001A123456789"),
                )
                .labelled_by(ser_lbl.id);
                if let Some((ok, summary)) = lookup_bdm_from_serial(&self.guide_serial_input, lang)
                {
                    let fg = if ok {
                        palette.accent_cyan
                    } else {
                        palette.warn
                    };
                    pill_badge(ui, fg.gamma_multiply(0.18), fg, &summary);
                }
            });
        });
    }
}

/// BUG-030: Strict Sony DualSense 17-char (tolerating 11..=20 alphanumeric) serial lookup
/// so arbitrary 2-character typos like `"a1"` are never misclassified as BDM-010!
fn lookup_bdm_from_serial(serial: &str, lang: Lang) -> Option<(bool, String)> {
    let cleaned: String = serial
        .trim()
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.len() < 11
        || cleaned.len() > 20
        || !cleaned.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some((
            false,
            match lang {
                Lang::Ru => "Введите полный серийный номер DualSense (17 символов на задней панели)".into(),
                Lang::En => "Enter full DualSense serial number (11-20 alphanumeric chars)".into(),
            },
        ));
    }
    let mut chars = cleaned.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if !first.is_ascii_alphanumeric() {
        return None;
    }
    let hw_code: u32 = match second {
        '1' => 0x03,
        '2' => 0x04,
        '3' => 0x05,
        '4' => 0x06,
        '5' => 0x07,
        '6' => 0x09,
        _ => {
            return Some((
                false,
                match lang {
                    Lang::Ru => "Неизвестный код ревизии (2-й символ должен быть 1..6)".into(),
                    Lang::En => "Unknown revision digit (expected 2nd char 1..6)".into(),
                },
            ));
        }
    };
    let info = decode_board_revision(hw_code << 8, DUALSENSE_PID, 0x0402);
    let led_layout_txt = match (info.player_led_layout, lang) {
        (PlayerLedLayout::Full, Lang::Ru) => "Стандартный (BDM-010 / Edge)",
        (PlayerLedLayout::Full, Lang::En) => "Standard (BDM-010 / Edge)",
        (PlayerLedLayout::Mirrored, Lang::Ru) => "Зеркальный (BDM-020..060)",
        (PlayerLedLayout::Mirrored, Lang::En) => "Mirrored (BDM-020..060)",
    };
    Some((
        true,
        match lang {
            Lang::Ru => format!("{} · Индикаторы LED: {led_layout_txt}", info.bdm_revision),
            Lang::En => format!("{} · Player LEDs: {led_layout_txt}", info.bdm_revision),
        },
    ))
}
