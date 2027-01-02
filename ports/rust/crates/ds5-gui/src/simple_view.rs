//! True 1:1 PS5 Simple Mode layout (`BUG-028`, `BUG-029`, `CONCURRENCY-012`, `HW-008`,
//! `PERF-013`, `QW-UI-01..06`, `QW-FEAT-04`):
//! - Clears recipe `ManualLab` override when switching Easy Presets / Trigger Strength (`BUG-029`)
//! - Distinguishes `outcome.reason == "stopped"` in Playground (`BUG-029`)
//! - Non-blocking `ManagedWorker` for Playground, Recipe Paste, Reconnect, and Hero Diagnostics (`CONCURRENCY-012`)
//! - Drag-guarded draft sliders committing once on release (`PERF-013`)
//! - Checks `engine.send(DisarmTriggers)` Result before Panic Reset toast (`HW-008`)
//! - Gated Steam Input Hero warning, Pause/Resume + `Alt+P`, Connect CTA, Disarmed Re-arm,
//!   gear-safety deferral banner, and localized read-only DS5Dongle telemetry (`QW-UI-05/06`, `QW-FEAT-04`).

use std::path::PathBuf;
use std::sync::Arc;

use ds5_core::{
    EasyPresetId, EngineCommand, EngineHandle, EngineSnapshot, PlaygroundOutcome,
    PlaygroundSensation, PrioritySource, YieldReason,
};
use ds5_doctor::{
    CheckStatus, DiagnosticOptions, RuntimeDiagnosticContext, Win32ProcessWindowProbe,
    run_diagnostics_with_runtime,
};
use ds5_protocol::recipes::{MAX_RECIPE_CHARS, encode_recipe};
use ds5_transport::{ConnectionMode, SimulatedInputPatch};
use egui::{CornerRadius, Key, Modifiers, ProgressBar, RichText, Stroke, Ui};

use crate::AutostartController;
use crate::dualsense_view::{DualSenseWidgetSpec, draw_dualsense_widget, draw_preset_sparkline};
use crate::human_error::{
    ManagedWorker, ToastBanner, WorkerPoll, build_full_recipe_from_snapshot,
    dispatch_settings_preserving_safety, format_dongle_firmware, format_panic_reset_result,
    format_playground_outcome, humanize_core_error, localize_dongle_warning,
    lookup_steam_app_id_for_game, sanitize_ui_message,
};
use crate::i18n::{Lang, Tr};
use crate::theme::{
    Palette, framed_progress_bar, paint_focus_ring_if_focused, pill_badge, segment_btn,
    show_full_width_card, show_full_width_inner,
};

#[derive(Debug, Clone)]
struct HeroBlockerItem {
    id: String,
    summary: String,
    is_audio: bool,
}

enum SimpleAsyncResult {
    Playground(PlaygroundOutcome),
    RecipeApplied(Result<(), ds5_core::CoreError>),
    Reconnected(Result<String, ds5_core::CoreError>),
}

pub(crate) struct SimpleViewState {
    demo_l2: u8,
    demo_r2: u8,
    trig_pct_draft: u8,
    hap_pct_draft: u8,
    last_synced_trig_pct: u8,
    last_synced_hap_pct: u8,
    sliders_initialized: bool,
    recipe_paste_buf: String,
    show_paste_box: bool,
    hero_doctor_blockers: Vec<HeroBlockerItem>,
    diag_worker: ManagedWorker<Vec<HeroBlockerItem>>,
    action_worker: ManagedWorker<SimpleAsyncResult>,
    diag_started: bool,
    last_diag_hid_blocked: bool,
    last_diag_connected: bool,
    data_dir_override: Option<PathBuf>,
    autostart_controller: Option<Arc<dyn AutostartController>>,
    autostart_enabled: bool,
}

impl Default for SimpleViewState {
    fn default() -> Self {
        Self::new(None, None)
    }
}

pub(crate) struct SimpleViewOut {
    pub(crate) open_doctor: bool,
    pub(crate) open_audio: bool,
    pub(crate) open_games: bool,
    pub(crate) pick_zip: bool,
    pub(crate) toast: Option<ToastBanner>,
}

fn is_transient_manual_label(label: &str) -> bool {
    matches!(
        label,
        "panic_reset" | "actuator_bench" | "playground" | "hardware_deck" | "replay"
    )
}

/// BUG-029: When an applied DSB recipe holds `PrioritySource::ManualLab`, switching Easy Presets
/// or Trigger Strength in Simple Mode must clear that sticky `ManualLab` override first!
fn clear_recipe_override_if_active(snap: &EngineSnapshot, engine: &EngineHandle) {
    if snap.active_source == PrioritySource::ManualLab
        && !is_transient_manual_label(&snap.active_label)
    {
        let _ = engine.send(EngineCommand::ClearLayer {
            source: PrioritySource::ManualLab,
        });
    }
}

impl SimpleViewState {
    pub(crate) fn new(
        data_dir_override: Option<PathBuf>,
        autostart_controller: Option<Arc<dyn AutostartController>>,
    ) -> Self {
        let autostart_enabled = autostart_controller
            .as_ref()
            .and_then(|c| c.is_enabled().ok())
            .unwrap_or(false);
        Self {
            demo_l2: 0,
            demo_r2: 0,
            trig_pct_draft: 80,
            hap_pct_draft: 80,
            last_synced_trig_pct: 80,
            last_synced_hap_pct: 80,
            sliders_initialized: false,
            recipe_paste_buf: String::new(),
            show_paste_box: false,
            hero_doctor_blockers: Vec::new(),
            diag_worker: ManagedWorker::default(),
            action_worker: ManagedWorker::default(),
            diag_started: false,
            last_diag_hid_blocked: false,
            last_diag_connected: false,
            data_dir_override,
            autostart_controller,
            autostart_enabled,
        }
    }

    pub(crate) fn invalidate_diagnostics(&mut self) {
        self.diag_started = false;
    }

    fn poll_background_diagnostics(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        let state_changed = self.last_diag_hid_blocked != snap.hid_open_blocked
            || self.last_diag_connected != snap.connected;
        if (!self.diag_started || state_changed) && !self.diag_worker.is_busy() {
            self.diag_started = true;
            self.last_diag_hid_blocked = snap.hid_open_blocked;
            self.last_diag_connected = snap.connected;
            let hid_blocked = snap.hid_open_blocked;
            let rt_ctx = RuntimeDiagnosticContext::from_snapshot(snap);
            let dir_override = self.data_dir_override.clone();
            let _ = self.diag_worker.spawn(ctx, "ds5-hero-diag", move |_| {
                let diag = run_diagnostics_with_runtime(
                    &Win32ProcessWindowProbe,
                    DiagnosticOptions {
                        data_dir_override: dir_override.as_deref(),
                        hid_open_blocked: hid_blocked,
                    },
                    Some(&rt_ctx),
                );
                diag.checks
                    .into_iter()
                    .filter(|c| {
                        c.status != CheckStatus::Ok
                            && matches!(
                                c.id.as_str(),
                                "AUDIO_DEFAULT_HIJACK"
                                    | "DUALSENSE_HAPTICS_ENDPOINT_HEALTH"
                                    | "USB_SILENT_AUDIO_CABLE"
                                    | "conflict_steam_running"
                                    | "STEAM_INPUT_CONFLICT"
                                    | "steam_input_conflict"
                            )
                    })
                    .map(|c| {
                        let is_audio = matches!(
                            c.id.as_str(),
                            "AUDIO_DEFAULT_HIJACK"
                                | "DUALSENSE_HAPTICS_ENDPOINT_HEALTH"
                                | "USB_SILENT_AUDIO_CABLE"
                        );
                        HeroBlockerItem {
                            id: c.id,
                            summary: sanitize_ui_message(&c.summary),
                            is_audio,
                        }
                    })
                    .collect()
            });
        }
        if let WorkerPoll::Ready(blockers) = self.diag_worker.poll() {
            self.hero_doctor_blockers = blockers;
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
        self.poll_background_diagnostics(ui.ctx(), snap);
        let mut out = SimpleViewOut {
            open_doctor: false,
            open_audio: false,
            open_games: false,
            pick_zip: false,
            toast: None,
        };

        // Poll async Simple Mode commands (Playground / Recipe Paste / Connect)
        match self.action_worker.poll() {
            WorkerPoll::Ready(SimpleAsyncResult::Playground(outcome)) => {
                out.toast = Some(format_playground_outcome(lang, &outcome));
            }
            WorkerPoll::Ready(SimpleAsyncResult::RecipeApplied(res)) => match res {
                Ok(()) => {
                    self.show_paste_box = false;
                    out.toast = Some(ToastBanner::success(match lang {
                        Lang::Ru => "Рецепт курков применён",
                        Lang::En => "Trigger recipe applied",
                    }));
                }
                Err(e) => {
                    out.toast = Some(ToastBanner::error(humanize_core_error(lang, &e)));
                }
            },
            WorkerPoll::Ready(SimpleAsyncResult::Reconnected(res)) => match res {
                Ok(summary) => {
                    self.invalidate_diagnostics();
                    out.toast = Some(ToastBanner::success(sanitize_ui_message(&summary)));
                }
                Err(e) => {
                    out.toast = Some(ToastBanner::warn(humanize_core_error(lang, &e)));
                }
            },
            WorkerPoll::Failed(err) => {
                out.toast = Some(ToastBanner::error(err));
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }

        // QW-UI-06: Alt+P toggles Pause/Resume in Simple Mode
        if ui
            .ctx()
            .input_mut(|i| i.consume_key(Modifiers::ALT, Key::P))
        {
            let _ = engine.send(EngineCommand::SetManualPause {
                paused: !snap.yield_state.paused,
            });
        }

        // Sync strength slider drafts when not actively dragging (PERF-013)
        let dragging = ui.ctx().dragged_id().is_some();
        if !self.sliders_initialized
            || (!dragging
                && (snap.easy_mode.trigger_strength_pct != self.last_synced_trig_pct
                    || snap.easy_mode.haptics_strength_pct != self.last_synced_hap_pct))
        {
            self.trig_pct_draft = snap.easy_mode.trigger_strength_pct;
            self.hap_pct_draft = snap.easy_mode.haptics_strength_pct;
            self.last_synced_trig_pct = snap.easy_mode.trigger_strength_pct;
            self.last_synced_hap_pct = snap.easy_mode.haptics_strength_pct;
            self.sliders_initialized = true;
        }

        // BUG-029 / QW-UI-06: Surface Engine Pause / Auto-Yield banner + 1-click Resume in Simple Mode
        if snap.yield_state.paused {
            egui::Frame::new()
                .fill(palette.warn.gamma_multiply(0.18))
                .stroke(Stroke::new(1.2, palette.warn))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let title = if snap.yield_state.reason == YieldReason::ManualPause {
                            Tr::ManualPausedBanner.get(lang)
                        } else {
                            Tr::YieldPausedBanner.get(lang)
                        };
                        pill_badge(ui, palette.warn.gamma_multiply(0.22), palette.warn, title);
                        if let Some(ref game_title) = snap.yield_state.game_title
                            && !game_title.trim().is_empty()
                        {
                            ui.label(
                                RichText::new(sanitize_ui_message(game_title))
                                    .color(palette.text_primary)
                                    .size(12.0),
                            );
                        }
                        if ui.button(Tr::Resume.get(lang)).clicked() {
                            let _ = engine.send(EngineCommand::SetManualPause { paused: false });
                        }
                    });
                });
            ui.add_space(6.0);
        }

        // QW-UI-04: Gear-Safety Deferral amber banner whenever L2 or R2 is mid-pull deferred
        if snap.l2_deferred || snap.r2_deferred {
            let which = match (snap.l2_deferred, snap.r2_deferred) {
                (true, true) => "L2 & R2",
                (true, false) => "L2",
                (false, true) => "R2",
                (false, false) => "",
            };
            egui::Frame::new()
                .fill(palette.warn.gamma_multiply(0.18))
                .stroke(Stroke::new(1.2, palette.warn))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        pill_badge(ui, palette.warn.gamma_multiply(0.24), palette.warn, which);
                        ui.label(
                            RichText::new(Tr::TriggerDeferredBanner.get(lang))
                                .color(palette.warn)
                                .strong(),
                        );
                    });
                });
            ui.add_space(6.0);
        }

        // QW-UI-06: Gate `conflict_steam_running` warning to `hid_open_blocked` OR active Steam game
        // (eliminating false-alarm Steam warnings when Steam is merely open in background while idle).
        let active_steam_app = lookup_steam_app_id_for_game(snap.detected_game.as_ref());
        let visible_blockers: Vec<&HeroBlockerItem> = self
            .hero_doctor_blockers
            .iter()
            .filter(|b| {
                let is_steam = b.id.eq_ignore_ascii_case("conflict_steam_running")
                    || b.id.eq_ignore_ascii_case("steam_input_conflict");
                if is_steam {
                    snap.hid_open_blocked || active_steam_app.is_some()
                } else {
                    true
                }
            })
            .collect();

        if snap.hid_open_blocked || !visible_blockers.is_empty() {
            egui::Frame::new()
                .fill(palette.warn.gamma_multiply(0.16))
                .stroke(Stroke::new(1.2, palette.warn))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if snap.hid_open_blocked {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(Tr::HeroBlockerHidTitle.get(lang))
                                    .color(palette.warn)
                                    .strong(),
                            );
                            if let Some(appid) = active_steam_app {
                                pill_badge(
                                    ui,
                                    palette.bg_elevated,
                                    palette.accent_cyan,
                                    &format!("Steam AppID {appid}"),
                                );
                            }
                            if ui.button(Tr::HeroBlockerFixAction.get(lang)).clicked() {
                                out.open_doctor = true;
                            }
                        });
                    }
                    for b in visible_blockers {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(&b.summary)
                                    .color(palette.warn)
                                    .strong(),
                            );
                            if b.is_audio
                                && ui.small_button(Tr::HeroOpenAudioTabAction.get(lang)).clicked()
                            {
                                out.open_audio = true;
                            }
                            if ui.small_button(Tr::HeroBlockerFixAction.get(lang)).clicked() {
                                out.open_doctor = true;
                            }
                        });
                    }
                });
            ui.add_space(6.0);
        }

        // QW-UI-02 / BUG-029: Responsive 2-column hero at >= 900px so 860px/720px viewports never squeeze recipe paste!
        if ui.available_width() >= 900.0 {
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
        let busy = self.action_worker.is_busy();
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::YourDualSense.get(lang))
                        .size(15.5)
                        .strong()
                        .color(palette.text_primary),
                );
                let mode_txt = match snap.device.connection_mode {
                    ConnectionMode::Mock => Tr::DemoModeBadge.get(lang),
                    ConnectionMode::Usb => "USB-C",
                    ConnectionMode::Bluetooth => "Bluetooth",
                };
                pill_badge(
                    ui,
                    palette.accent_blue.gamma_multiply(0.18),
                    palette.accent_cyan,
                    mode_txt,
                );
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
                        Tr::DisconnectedBadge.get(lang),
                    );
                }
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
                    compact_height: 205.0,
                },
            );
            ui.add_space(6.0);

            // Side-by-side L2 / R2 live progress gauges with explicit AccessKit labels (QW-UI-03)
            let (l2_gauge_lbl, r2_gauge_lbl) = match lang {
                Lang::Ru => ("L2 (сплошная)", "R2 (пунктир)"),
                Lang::En => ("L2 (Solid)", "R2 (Dashed)"),
            };
            ui.columns(2, |c| {
                let l2_pct = f32::from(snap.input.l2) / 255.0;
                let l2_num = (l2_pct * 100.0).round() as u8;
                let r2_pct = f32::from(snap.input.r2) / 255.0;
                let r2_num = (r2_pct * 100.0).round() as u8;
                show_full_width_inner(&mut c[0], palette, |ui| {
                    let lbl_id = ui
                        .horizontal(|ui| {
                            let l = ui.label(RichText::new(l2_gauge_lbl).strong().size(11.5));
                            ui.label(RichText::new(format!("{l2_num}%")).monospace().size(11.5));
                            l.id
                        })
                        .inner;
                    let pb = framed_progress_bar(
                        ui,
                        palette,
                        ProgressBar::new(l2_pct)
                            .desired_height(7.0)
                            .fill(palette.ds_l2_fill),
                    )
                    .labelled_by(lbl_id);
                    pb.widget_info(move || {
                        egui::WidgetInfo::labeled(
                            egui::Role::ProgressIndicator,
                            true,
                            format!("L2 trigger travel {l2_num}%"),
                        )
                    });
                });
                show_full_width_inner(&mut c[1], palette, |ui| {
                    let lbl_id = ui
                        .horizontal(|ui| {
                            let r = ui.label(RichText::new(r2_gauge_lbl).strong().size(11.5));
                            ui.label(RichText::new(format!("{r2_num}%")).monospace().size(11.5));
                            r.id
                        })
                        .inner;
                    let pb = framed_progress_bar(
                        ui,
                        palette,
                        ProgressBar::new(r2_pct)
                            .desired_height(7.0)
                            .fill(palette.ds_r2_fill),
                    )
                    .labelled_by(lbl_id);
                    pb.widget_info(move || {
                        egui::WidgetInfo::labeled(
                            egui::Role::ProgressIndicator,
                            true,
                            format!("R2 trigger travel {r2_num}%"),
                        )
                    });
                });
            });

            // QW-UI-06: When disconnected or in Mock fallback, offer a clear 1-click Connect DualSense CTA
            if snap.device.connection_mode == ConnectionMode::Mock || !snap.connected {
                ui.add_space(6.0);
                show_full_width_inner(ui, palette, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(Tr::DemoModeTitle.get(lang))
                                .strong()
                                .size(12.0),
                        );
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(Tr::ConnectDualSenseCta.get(lang)).small(),
                            )
                            .clicked()
                        {
                            let eng = engine.clone();
                            let _ =
                                self.action_worker
                                    .spawn(ui.ctx(), "ds5-simple-connect", move |_| {
                                        SimpleAsyncResult::Reconnected(eng.request(|reply| {
                                            EngineCommand::ReconnectHardware {
                                                prefer_mock: false,
                                                wire_mode: ConnectionMode::Usb,
                                                reply: Some(reply),
                                            }
                                        }))
                                    });
                        }
                    });
                    if snap.device.connection_mode == ConnectionMode::Mock {
                        let mut changed = false;
                        let mut l2_val = snap.input.l2;
                        let mut r2_val = snap.input.r2;
                        ui.add_space(4.0);
                        if ui.available_width() >= 280.0 {
                            ui.columns(2, |cols| {
                                let track_w = (cols[0].available_width() - 36.0).clamp(90.0, 220.0);
                                cols[0].horizontal(|ui| {
                                    ui.spacing_mut().slider_width = track_w;
                                    let l2_lbl = ui.label(RichText::new("L2").strong());
                                    if ui
                                        .add(
                                            egui::Slider::new(&mut l2_val, 0..=255)
                                                .show_value(false),
                                        )
                                        .labelled_by(l2_lbl.id)
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                });
                                let r_track_w =
                                    (cols[1].available_width() - 36.0).clamp(90.0, 220.0);
                                cols[1].horizontal(|ui| {
                                    ui.spacing_mut().slider_width = r_track_w;
                                    let r2_lbl = ui.label(RichText::new("R2").strong());
                                    if ui
                                        .add(
                                            egui::Slider::new(&mut r2_val, 0..=255)
                                                .show_value(false),
                                        )
                                        .labelled_by(r2_lbl.id)
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                });
                            });
                        } else {
                            let track_w = (ui.available_width() - 40.0).clamp(90.0, 220.0);
                            egui::Grid::new("simple_demo_sliders_grid")
                                .num_columns(2)
                                .spacing([8.0, 4.0])
                                .show(ui, |ui| {
                                    ui.spacing_mut().slider_width = track_w;
                                    let l2_lbl = ui.label(RichText::new("L2").strong());
                                    if ui
                                        .add(
                                            egui::Slider::new(&mut l2_val, 0..=255)
                                                .show_value(false),
                                        )
                                        .labelled_by(l2_lbl.id)
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                    ui.end_row();
                                    let r2_lbl = ui.label(RichText::new("R2").strong());
                                    if ui
                                        .add(
                                            egui::Slider::new(&mut r2_val, 0..=255)
                                                .show_value(false),
                                        )
                                        .labelled_by(r2_lbl.id)
                                        .changed()
                                    {
                                        changed = true;
                                    }
                                    ui.end_row();
                                });
                        }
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
                    }
                });
            }

            // QW-FEAT-04: Read-only DS5Dongle firmware, RSSI & localized conflict warnings
            ui.add_space(6.0);
            let dongle_txt = if snap.ds5_dongle.detected {
                let fw = format_dongle_firmware(&snap.ds5_dongle.firmware_version);
                match snap.ds5_dongle.rssi_dbm {
                    Some(rssi) => format!("DS5Dongle: {fw} ({rssi} dBm RO)"),
                    None => format!("DS5Dongle: {fw} (RO)"),
                }
            } else if lang == Lang::Ru {
                "DS5Dongle: не подключён".to_string()
            } else {
                "DS5Dongle: not detected".to_string()
            };
            ui.horizontal_wrapped(|ui| {
                let d_fg = if !snap.ds5_dongle.warnings.is_empty() {
                    palette.warn
                } else if snap.ds5_dongle.detected {
                    palette.ok
                } else {
                    palette.text_muted
                };
                pill_badge(ui, palette.bg_elevated, d_fg, &dongle_txt);

                // QW-UI-06: Compact Pause/Resume toggle in Simple Mode controller action row
                let pause_lbl = if snap.yield_state.paused {
                    format!("{} (Alt+P)", Tr::Resume.get(lang))
                } else {
                    format!("{} (Alt+P)", Tr::Pause.get(lang))
                };
                if segment_btn(ui, palette, snap.yield_state.paused, &pause_lbl).clicked() {
                    let _ = engine.send(EngineCommand::SetManualPause {
                        paused: !snap.yield_state.paused,
                    });
                }

                // Single Simple-mode Panic Reset CTA — strictly instant, 0 modals, checks send() Result (HW-008)!
                let panic_btn = egui::Button::new(
                    RichText::new(Tr::PanicReset.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.danger_fill);
                let panic_resp = ui
                    .add(panic_btn)
                    .on_hover_text(Tr::PanicResetHint.get(lang));
                paint_focus_ring_if_focused(ui, palette, &panic_resp);
                if panic_resp.clicked() {
                    let res = engine.send(EngineCommand::DisarmTriggers { reply: None });
                    out.toast = Some(format_panic_reset_result(lang, res, false));
                }
            });

            // QW-UI-05: Explicit Disarmed badge + 1-click Re-arm after Panic Reset
            if snap.active_label == "panic_reset" {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    pill_badge(
                        ui,
                        palette.danger.gamma_multiply(0.18),
                        palette.danger,
                        Tr::DisarmedBadge.get(lang),
                    );
                    if ui.small_button(Tr::RearmCta.get(lang)).clicked() {
                        let _ = engine.send(EngineCommand::SetEasyPreset {
                            preset: snap.easy_mode.preset,
                            reply: None,
                        });
                    }
                });
            }

            if !snap.ds5_dongle.warnings.is_empty() {
                ui.add_space(4.0);
                for code in &snap.ds5_dongle.warnings {
                    ui.colored_label(
                        palette.warn,
                        format!("• {}", localize_dongle_warning(lang, code)),
                    );
                }
            }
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
        let busy = self.action_worker.is_busy();
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::FeelAutomationTitle.get(lang))
                        .size(15.5)
                        .strong()
                        .color(palette.text_primary),
                );
                let preset_pill = match snap.easy_mode.preset {
                    EasyPresetId::Auto => Tr::PresetAuto.get(lang),
                    EasyPresetId::Fps => Tr::PresetFps.get(lang),
                    EasyPresetId::Race => Tr::PresetRace.get(lang),
                    EasyPresetId::Story => Tr::PresetStory.get(lang),
                    EasyPresetId::Eco => Tr::PresetEco.get(lang),
                };
                pill_badge(
                    ui,
                    palette.accent_blue.gamma_multiply(0.18),
                    palette.accent_cyan,
                    preset_pill,
                );
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                let mut auto_adapt = snap.easy_mode.auto_adapt;
                if ui
                    .checkbox(&mut auto_adapt, Tr::AutoAdaptGames.get(lang))
                    .on_hover_text(Tr::AutoAdaptHint.get(lang))
                    .changed()
                {
                    let mut next = snap.easy_mode.clone();
                    next.auto_adapt = auto_adapt;
                    let _ = engine.send(EngineCommand::SetEasyState {
                        state: next,
                        reply: None,
                    });
                }

                let has_autostart = self.autostart_controller.is_some();
                let mut start_win = self.autostart_enabled;
                let auto_resp = ui
                    .add_enabled(
                        has_autostart,
                        egui::Checkbox::new(&mut start_win, Tr::StartWithWindows.get(lang)),
                    )
                    .on_hover_text(Tr::StartWithWindowsHint.get(lang))
                    .on_disabled_hover_text(match lang {
                        Lang::Ru => "Автозапуск с Windows доступен в настольном приложении",
                        Lang::En => "Start with Windows is available in the Windows desktop app",
                    });
                if auto_resp.changed()
                    && let Some(ref ctrl) = self.autostart_controller
                {
                    match ctrl.set_enabled(start_win) {
                        Ok(actual) => {
                            self.autostart_enabled = actual;
                            out.toast = Some(ToastBanner::success(match (lang, actual) {
                                (Lang::Ru, true) => "Автозапуск с Windows включён",
                                (Lang::Ru, false) => "Автозапуск с Windows выключен",
                                (Lang::En, true) => "Start with Windows enabled",
                                (Lang::En, false) => "Start with Windows disabled",
                            }));
                        }
                        Err(e) => {
                            let clean = sanitize_ui_message(&e);
                            out.toast = Some(ToastBanner::error(match lang {
                                Lang::Ru => format!("Ошибка автозапуска Windows: {clean}"),
                                Lang::En => format!("Windows autostart error: {clean}"),
                            }));
                        }
                    }
                }
            });

            ui.add_space(4.0);
            // 5 Visual Preset Cards with Sparklines — BUG-029: clear recipe ManualLab override on preset click!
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
                    clear_recipe_override_if_active(snap, engine);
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
                        clear_recipe_override_if_active(snap, engine);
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
                        clear_recipe_override_if_active(snap, engine);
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
                        clear_recipe_override_if_active(snap, engine);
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
                        clear_recipe_override_if_active(snap, engine);
                        let _ = engine.send(EngineCommand::SetEasyPreset {
                            preset: EasyPresetId::Eco,
                            reply: None,
                        });
                    },
                );
            });

            ui.add_space(6.0);
            // PERF-013: Drag-guarded draft sliders committing disk persistence once on release / keyboard edit!
            let mut commit_sliders = false;
            ui.columns(2, |cols| {
                let trig_lbl = cols[0]
                    .horizontal(|ui| {
                        let lbl =
                            ui.label(RichText::new(Tr::TriggerStrength.get(lang)).size(11.5));
                        ui.label(
                            RichText::new(format!("{}%", self.trig_pct_draft))
                                .monospace()
                                .strong(),
                        );
                        lbl.id
                    })
                    .inner;
                let t_resp = cols[0]
                    .add(egui::Slider::new(&mut self.trig_pct_draft, 0..=100).show_value(false))
                    .labelled_by(trig_lbl);
                commit_sliders |=
                    t_resp.drag_stopped() || (t_resp.changed() && !t_resp.dragged());

                let hap_lbl = cols[1]
                    .horizontal(|ui| {
                        let lbl =
                            ui.label(RichText::new(Tr::HapticsStrength.get(lang)).size(11.5));
                        ui.label(
                            RichText::new(format!("{}%", self.hap_pct_draft))
                                .monospace()
                                .strong(),
                        );
                        lbl.id
                    })
                    .inner;
                let h_resp = cols[1]
                    .add(egui::Slider::new(&mut self.hap_pct_draft, 0..=100).show_value(false))
                    .labelled_by(hap_lbl);
                commit_sliders |=
                    h_resp.drag_stopped() || (h_resp.changed() && !h_resp.dragged());
            });
            if commit_sliders {
                clear_recipe_override_if_active(snap, engine);
                self.last_synced_trig_pct = self.trig_pct_draft;
                self.last_synced_hap_pct = self.hap_pct_draft;
                let mut next = snap.easy_mode.clone();
                next.trigger_strength_pct = self.trig_pct_draft;
                next.haptics_strength_pct = self.hap_pct_draft;
                let _ = engine.send(EngineCommand::SetEasyState {
                    state: next,
                    reply: None,
                });
            }

            ui.add_space(6.0);
            // Primary CTA: 1-Click Instant Feel Tour + framed Couch Control segment button (QW-UI-01)
            ui.horizontal_wrapped(|ui| {
                let tour_btn = egui::Button::new(
                    RichText::new(Tr::InstantFeelTour.get(lang))
                        .color(palette.text_on_accent)
                        .strong(),
                )
                .fill(palette.accent_blue)
                .min_size(egui::vec2(0.0, 26.0));
                let tour_resp = ui.add_enabled(!busy, tour_btn);
                paint_focus_ring_if_focused(ui, palette, &tour_resp);
                if tour_resp.clicked() {
                    let eng = engine.clone();
                    let _ = self
                        .action_worker
                        .spawn(ui.ctx(), "ds5-playground-tour", move |_| {
                            match eng.query(|reply| EngineCommand::TriggerPlayground {
                                sensation: PlaygroundSensation::InstantFeelTour,
                                reply: Some(reply),
                            }) {
                                Ok(o) => SimpleAsyncResult::Playground(o),
                                Err(e) => SimpleAsyncResult::RecipeApplied(Err(e)),
                            }
                        });
                }

                let couch = snap.settings.couch_control_enabled;
                if segment_btn(ui, palette, couch, Tr::CouchControl.get(lang)).clicked() {
                    let mut next = snap.settings.clone();
                    next.couch_control_enabled = !couch;
                    dispatch_settings_preserving_safety(engine, snap, next);
                }
            });

            ui.add_space(4.0);
            // BUG-029: Honor & persist `snap.easy_mode.first_run_playground_open` with stable `id_salt`!
            let header_resp = egui::CollapsingHeader::new(
                RichText::new(Tr::PlaygroundTitle.get(lang))
                    .color(palette.accent_cyan)
                    .strong(),
            )
            .id_salt("simple_feel_playground_drawer")
            .default_open(snap.easy_mode.first_run_playground_open)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (tr_key, sens) in [
                        (Tr::PlaygroundWeapon, PlaygroundSensation::Weapon),
                        (Tr::PlaygroundBow, PlaygroundSensation::BowRamp),
                        (Tr::PlaygroundAbs, PlaygroundSensation::AbsBrake),
                        (Tr::PlaygroundRain, PlaygroundSensation::RainVcm),
                        (Tr::PlaygroundStop, PlaygroundSensation::Stop),
                    ] {
                        if ui
                            .add_enabled(!busy, egui::Button::new(tr_key.get(lang)))
                            .clicked()
                        {
                            let eng = engine.clone();
                            let _ = self.action_worker.spawn(
                                ui.ctx(),
                                "ds5-playground-btn",
                                move |_| match eng.query(|reply| {
                                    EngineCommand::TriggerPlayground {
                                        sensation: sens,
                                        reply: Some(reply),
                                    }
                                }) {
                                    Ok(o) => SimpleAsyncResult::Playground(o),
                                    Err(e) => SimpleAsyncResult::RecipeApplied(Err(e)),
                                },
                            );
                        }
                    }
                });
            });
            if header_resp.header_response.clicked() {
                let is_open = header_resp.body_returned.is_some();
                if is_open != snap.easy_mode.first_run_playground_open {
                    let mut next = snap.easy_mode.clone();
                    next.first_run_playground_open = is_open;
                    let _ = engine.send(EngineCommand::SetEasyState {
                        state: next,
                        reply: None,
                    });
                }
            }

            ui.add_space(4.0);
            let share_lbl = ui.horizontal_wrapped(|ui| {
                let l = ui.label(RichText::new(Tr::ShareRecipeTitle.get(lang)).size(11.5));
                if ui.small_button(Tr::CopyRecipeCode.get(lang)).clicked() {
                    let rec = build_full_recipe_from_snapshot(snap);
                    if let Ok(code) = encode_recipe(&rec) {
                        ui.ctx().copy_text(code.clone());
                        out.toast = Some(ToastBanner::success(match lang {
                            Lang::Ru => format!("Рецепт скопирован: {code}"),
                            Lang::En => format!("Recipe copied: {code}"),
                        }));
                    }
                }
                if ui.small_button(Tr::PasteRecipeCode.get(lang)).clicked() {
                    self.show_paste_box = !self.show_paste_box;
                }
                l.id
            });
            // BUG-029 / QW-UI-02 / QW-UI-03: Bounded width, char_limit(MAX_RECIPE_CHARS), & AccessKit labelled_by
            if self.show_paste_box {
                ui.horizontal_wrapped(|ui| {
                    let max_w = (ui.available_width() - 125.0).clamp(110.0, 260.0);
                    let paste_resp = ui
                        .add(
                            egui::TextEdit::singleline(&mut self.recipe_paste_buf)
                                .desired_width(max_w)
                                .char_limit(MAX_RECIPE_CHARS)
                                .hint_text("DSB2:..."),
                        )
                        .labelled_by(share_lbl.inner);
                    let paste_enter =
                        paste_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    let apply_clicked = ui
                        .add_enabled(!busy, egui::Button::new(Tr::ApplyRecipe.get(lang)).small())
                        .on_hover_text(match lang {
                            Lang::Ru => "Применяет вставленный код рецепта (или нажмите Enter)",
                            Lang::En => "Applies the pasted trigger recipe code (or press Enter)",
                        })
                        .clicked();
                    if !busy
                        && (apply_clicked
                            || (paste_enter && !self.recipe_paste_buf.trim().is_empty()))
                    {
                        let code = self.recipe_paste_buf.trim().to_string();
                        let eng = engine.clone();
                        let _ =
                            self.action_worker
                                .spawn(ui.ctx(), "ds5-simple-recipe", move |_| {
                                    SimpleAsyncResult::RecipeApplied(eng.request(|reply| {
                                        EngineCommand::ApplyRecipeCode {
                                            code,
                                            reply: Some(reply),
                                        }
                                    }))
                                });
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
        // BUG-029 / QW-UI-02: clean left-to-right horizontal_wrapped without right_to_left overlap at 720/860px!
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::MyGamesModsTitle.get(lang))
                        .size(14.5)
                        .strong(),
                );
                if let Some(ref game) = snap.detected_game {
                    pill_badge(
                        ui,
                        palette.ok.gamma_multiply(0.18),
                        palette.ok,
                        &sanitize_ui_message(&game.title),
                    );
                }
                if ui.button(Tr::ScanLaunchers.get(lang)).clicked() {
                    out.open_games = true;
                }
                if ui.button(Tr::ChooseZipFile.get(lang)).clicked() {
                    out.pick_zip = true;
                }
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
        Stroke::new(2.2, palette.focus_ring)
    } else if spec.selected {
        Stroke::new(1.6, palette.accent_blue)
    } else {
        Stroke::new(1.0, palette.border_control)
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
                    let text_w = (avail_w - 108.0).max(100.0);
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
