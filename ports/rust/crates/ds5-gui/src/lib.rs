#![forbid(unsafe_code)]

//! True 1:1 PS5-styled native egui 0.38.1 Studio for DS5SenseLink v1.0 (Layer 4).
//! Supports Simple & 9-tab Pro Studio modes, instant RU/EN i18n, PS5 Dark/Light theme (WCAG AA),
//! Curved Bezier DualSense vector silhouette, `egui_plot` Trigger Curve & VCM Oscilloscope,
//! 3-Band VCM EQ + 28 Hz HPF, 16-band FFT, 2s Desk Gyro Tare, Health/Circularity Lab,
//! Games & Mod Hub, System Doctor, DSX/OBS, AccessKit UIA, and wgpu/glow/software fallback.

mod audio_view;
mod doctor_view;
mod dualsense_view;
mod games_mods;
mod health_lab;
pub mod i18n;
mod pro_overview;
mod services_view;
mod simple_view;
mod telemetry_view;
pub mod theme;
mod trigger_designer;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_overlay::OverlayServerHandle;
use egui::{CornerRadius, Key, Modifiers, RichText, Stroke, Ui};
use thiserror::Error;

pub use i18n::{Lang, Tr};
pub use theme::{StudioTheme, configure_cyrillic_fonts};

/// Bundled project LICENSE, Apache-2.0 NOTICE & Third-Party Licenses accessible offline (LEGAL-001).
pub const BUNDLED_LICENSE_TEXT: &str = include_str!("../../../LICENSE");
pub const BUNDLED_NOTICE_TEXT: &str = include_str!("../../../NOTICE");
pub const BUNDLED_THIRD_PARTY_LICENSES: &str = include_str!("../../../THIRD_PARTY_LICENSES.txt");

#[derive(Debug, Error)]
pub enum GuiError {
    #[error("failed to start native GUI window: {0}")]
    WindowLaunch(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RendererChoice {
    #[default]
    Auto,
    Wgpu,
    Glow,
    Software,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StudioTab {
    #[default]
    Overview,
    Triggers,
    Audio,
    Telemetry,
    GamesProfiles,
    ModHub,
    Dsx,
    OverlayGuide,
    DoctorHealth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiMode {
    #[default]
    Simple,
    Pro,
}

/// Optional native Win32 file picker hook injected by `ds5-app` (keeps `ds5-gui` 100% unsafe-free).
pub type ZipFilePickerFn = Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>;

/// Launch parameters for `run_studio_app` (narrow parameter object — zero too_many_arguments).
pub struct StudioLaunchConfig {
    pub engine: EngineHandle,
    pub overlay: OverlayServerHandle,
    pub show_request: Arc<AtomicBool>,
    pub shutdown_request: Arc<AtomicBool>,
    pub renderer: RendererChoice,
    pub zip_picker: Option<ZipFilePickerFn>,
}

/// Public stateful Studio root (usable both in live `eframe::run_native` and headless `egui_kittest`).
pub struct StudioApp {
    engine: EngineHandle,
    overlay: OverlayServerHandle,
    show_request: Arc<AtomicBool>,
    shutdown_request: Arc<AtomicBool>,
    zip_picker: Option<ZipFilePickerFn>,
    theme: StudioTheme,
    lang: Lang,
    ui_mode: UiMode,
    last_settings_ui_mode: String,
    active_tab: StudioTab,
    simple_view: simple_view::SimpleViewState,
    pro_overview: pro_overview::ProOverviewState,
    trigger_designer: trigger_designer::TriggerDesignerState,
    audio_view: audio_view::AudioViewState,
    telemetry_view: telemetry_view::TelemetryViewState,
    games_mods: games_mods::GamesModsState,
    services_view: services_view::ServicesViewState,
    doctor: doctor_view::DoctorViewState,
    licenses_modal_open: bool,
    status_toast: Option<String>,
    renderer_banner: Option<String>,
    repaint_stop: Arc<AtomicBool>,
    repaint_watcher: Option<JoinHandle<()>>,
}

impl StudioApp {
    /// Construct a `StudioApp` bound to an `EngineHandle` (also used by `egui_kittest` & screenshot tour).
    pub fn new_for_context(
        ctx: &egui::Context,
        cfg: StudioLaunchConfig,
        renderer_banner: Option<String>,
    ) -> Self {
        theme::configure_cyrillic_fonts(ctx);
        let snap = cfg.engine.snapshot();
        let theme = if snap.settings.ui_theme.eq_ignore_ascii_case("light") {
            StudioTheme::Ps5Light
        } else {
            StudioTheme::Ps5Dark
        };
        theme.apply(ctx);
        let lang = if snap.settings.language.eq_ignore_ascii_case("en") {
            Lang::En
        } else {
            Lang::Ru
        };
        let ui_mode = if snap.settings.ui_mode.eq_ignore_ascii_case("pro") {
            UiMode::Pro
        } else {
            UiMode::Simple
        };
        let services_view = services_view::ServicesViewState::from_settings(&snap.settings);

        Self {
            engine: cfg.engine,
            overlay: cfg.overlay,
            show_request: cfg.show_request,
            shutdown_request: cfg.shutdown_request,
            zip_picker: cfg.zip_picker,
            theme,
            lang,
            ui_mode,
            last_settings_ui_mode: snap.settings.ui_mode.clone(),
            active_tab: StudioTab::Overview,
            simple_view: simple_view::SimpleViewState::default(),
            pro_overview: pro_overview::ProOverviewState::default(),
            trigger_designer: trigger_designer::TriggerDesignerState::default(),
            audio_view: audio_view::AudioViewState::default(),
            telemetry_view: telemetry_view::TelemetryViewState::default(),
            games_mods: games_mods::GamesModsState::default(),
            services_view,
            doctor: doctor_view::DoctorViewState::default(),
            licenses_modal_open: false,
            status_toast: None,
            renderer_banner,
            repaint_stop: Arc::new(AtomicBool::new(false)),
            repaint_watcher: None,
        }
    }

    /// Starts an event-driven snapshot/IPC repaint watcher for live native windows so idle GUI
    /// consumes ~0% GPU and <1% CPU instead of spinning at 60 FPS when nothing changes.
    fn start_repaint_watcher(&mut self, ctx: egui::Context) {
        if self.repaint_watcher.is_some() {
            return;
        }
        let mut rx = self.engine.subscribe();
        let mut prev = Arc::clone(&rx.borrow_and_update());
        let stop = Arc::clone(&self.repaint_stop);
        let show_req = Arc::clone(&self.show_request);
        let shut_req = Arc::clone(&self.shutdown_request);
        if let Ok(jh) = thread::Builder::new()
            .name("ds5-gui-repaint".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    if show_req.load(Ordering::Acquire) || shut_req.load(Ordering::Acquire) {
                        ctx.request_repaint();
                    } else if rx.has_changed().unwrap_or(false) {
                        let next = Arc::clone(&rx.borrow_and_update());
                        if snapshot_ui_changed(&prev, &next) {
                            ctx.request_repaint();
                        }
                        prev = next;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            })
        {
            self.repaint_watcher = Some(jh);
        }
    }

    /// Programmatically switch theme, language, mode, and tab (used by headless QA & screenshot tour).
    pub fn configure_view(
        &mut self,
        ctx: &egui::Context,
        theme: StudioTheme,
        lang: Lang,
        ui_mode: UiMode,
        tab: StudioTab,
    ) {
        self.theme = theme;
        self.theme.apply(ctx);
        if self.lang != lang {
            self.status_toast = None;
        }
        self.lang = lang;
        self.ui_mode = ui_mode;
        self.active_tab = tab;
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        // BUG-018: Physical Shift+Escape or Alt+0 triggers atomic Panic Reset regardless of keyboard layout.
        let panic_triggered = ctx.input_mut(|i| {
            i.consume_key(Modifiers::SHIFT, Key::Escape) || i.consume_key(Modifiers::ALT, Key::Num0)
        });
        if panic_triggered {
            let _ = self
                .engine
                .send(EngineCommand::DisarmTriggers { reply: None });
            self.status_toast = Some(if self.lang == Lang::Ru {
                "Стоп-сброс выполнен (Shift+Esc): курки 0x05 Off, моторы 0, хаптика остановлена"
                    .into()
            } else {
                "Panic Reset executed (Shift+Esc): L2/R2=0x05 Off, motors=0, haptics stopped".into()
            });
        }
        if self.ui_mode == UiMode::Pro {
            let tab_keys = [
                (Key::Num1, StudioTab::Overview),
                (Key::Num2, StudioTab::Triggers),
                (Key::Num3, StudioTab::Audio),
                (Key::Num4, StudioTab::Telemetry),
                (Key::Num5, StudioTab::GamesProfiles),
                (Key::Num6, StudioTab::ModHub),
                (Key::Num7, StudioTab::Dsx),
                (Key::Num8, StudioTab::OverlayGuide),
                (Key::Num9, StudioTab::DoctorHealth),
            ];
            ctx.input_mut(|i| {
                for (k, tab) in tab_keys {
                    if i.consume_key(Modifiers::ALT, k) {
                        self.active_tab = tab;
                    }
                }
            });
        }
    }

    fn draw_top_bar(&mut self, ui: &mut Ui, snap: &EngineSnapshot, palette: &theme::Palette) {
        let ctx = ui.ctx().clone();
        let narrow = ui.available_width() < 1020.0;
        egui::Panel::top("ds5_top_bar")
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.0, palette.border))
                    .inner_margin(egui::Margin::symmetric(12, 7)),
            )
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    // Glowing PS5 brand dot + title + version pill
                    let (orb_rect, _) =
                        ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                    ui.painter()
                        .circle_filled(orb_rect.center(), 6.5, palette.accent_blue);
                    ui.painter()
                        .circle_filled(orb_rect.center(), 3.0, palette.accent_cyan);
                    ui.label(
                        RichText::new(Tr::AppTitle.get(self.lang))
                            .size(16.0)
                            .strong()
                            .color(palette.text_primary),
                    );
                    theme::pill_badge(ui, palette.bg_elevated, palette.text_muted, "v1.0.0");

                    // Status pills strictly in Pro mode (shown inline on wide screens, separate row on narrow)
                    if self.ui_mode == UiMode::Pro && !narrow {
                        ui.add_space(6.0);
                        draw_pro_status_pills(ui, snap, palette, self.lang);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Licenses button
                        if ui.small_button(Tr::LicensesBtn.get(self.lang)).clicked() {
                            self.licenses_modal_open = true;
                        }
                        // Instant RU / EN toggle
                        if ui.small_button(self.lang.code().to_uppercase()).clicked() {
                            self.lang = self.lang.toggle();
                            self.status_toast = None;
                            let mut next = snap.settings.clone();
                            next.language = self.lang.code().to_string();
                            let _ = self.engine.send(EngineCommand::UpdateSettings {
                                settings: Box::new(next),
                                reply: None,
                            });
                        }
                        // Instant Dark / Light toggle (UX-007 zero transition lag!)
                        let theme_lbl = match self.theme {
                            StudioTheme::Ps5Dark => "Light",
                            StudioTheme::Ps5Light => "Dark",
                        };
                        if ui.small_button(theme_lbl).clicked() {
                            self.theme = self.theme.toggle();
                            self.theme.apply(&ctx);
                            let mut next = snap.settings.clone();
                            next.ui_theme = self.theme.as_setting_str().to_string();
                            let _ = self.engine.send(EngineCommand::UpdateSettings {
                                settings: Box::new(next),
                                reply: None,
                            });
                        }
                        // Pro-only Panic Reset + Pause/Resume in topbar (QW-UI-03: Simple mode keeps single Panic CTA in Hero)
                        if self.ui_mode == UiMode::Pro {
                            let panic_btn = egui::Button::new(
                                RichText::new(Tr::PanicReset.get(self.lang))
                                    .color(palette.text_on_accent)
                                    .size(11.5)
                                    .strong(),
                            )
                            .fill(palette.danger_fill);
                            if ui.add(panic_btn).clicked() {
                                let _ = self
                                    .engine
                                    .send(EngineCommand::DisarmTriggers { reply: None });
                            }
                            let pause_lbl = if snap.yield_state.paused {
                                Tr::Resume.get(self.lang)
                            } else {
                                Tr::Pause.get(self.lang)
                            };
                            if ui.small_button(pause_lbl).clicked() {
                                let _ = self.engine.send(EngineCommand::SetManualPause {
                                    paused: !snap.yield_state.paused,
                                });
                            }
                        }
                        // Segmented Simple / Pro pill toggle (WCAG >= 4.5:1 instant swap, UX-007)
                        let pro_btn = mode_segment_btn(
                            palette,
                            self.ui_mode == UiMode::Pro,
                            Tr::ModePro.get(self.lang),
                        );
                        if ui.add(pro_btn).clicked() {
                            self.ui_mode = UiMode::Pro;
                            self.last_settings_ui_mode = "pro".to_string();
                            let mut next = snap.settings.clone();
                            next.ui_mode = "pro".to_string();
                            let _ = self.engine.send(EngineCommand::UpdateSettings {
                                settings: Box::new(next),
                                reply: None,
                            });
                        }
                        let simple_btn = mode_segment_btn(
                            palette,
                            self.ui_mode == UiMode::Simple,
                            Tr::ModeSimple.get(self.lang),
                        );
                        if ui.add(simple_btn).clicked() {
                            self.ui_mode = UiMode::Simple;
                            self.last_settings_ui_mode = "simple".to_string();
                            let mut next = snap.settings.clone();
                            next.ui_mode = "simple".to_string();
                            let _ = self.engine.send(EngineCommand::UpdateSettings {
                                settings: Box::new(next),
                                reply: None,
                            });
                        }
                    });
                });

                if self.ui_mode == UiMode::Pro && narrow {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        draw_pro_status_pills(ui, snap, palette, self.lang);
                    });
                }

                // Pro Mode 9-tab bar: single row at >=1100px, wraps cleanly on narrow 860/960px viewports (W5-3-F03)
                if self.ui_mode == UiMode::Pro {
                    ui.add_space(5.0);
                    ui.horizontal_wrapped(|ui| {
                        for (tab, tr_key) in [
                            (StudioTab::Overview, Tr::TabOverview),
                            (StudioTab::Triggers, Tr::TabTriggers),
                            (StudioTab::Audio, Tr::TabAudio),
                            (StudioTab::Telemetry, Tr::TabTelemetry),
                            (StudioTab::GamesProfiles, Tr::TabGamesProfiles),
                            (StudioTab::ModHub, Tr::TabModHub),
                            (StudioTab::Dsx, Tr::TabDsx),
                            (StudioTab::OverlayGuide, Tr::TabOverlayGuide),
                            (StudioTab::DoctorHealth, Tr::TabDoctorHealth),
                        ] {
                            let active = self.active_tab == tab;
                            let btn = mode_segment_btn(palette, active, tr_key.get(self.lang));
                            if ui.add(btn).clicked() {
                                self.active_tab = tab;
                            }
                        }
                    });
                }
            });
    }

    fn draw_toast_banner(&mut self, ui: &mut Ui, palette: &theme::Palette) {
        let mut clear_toast = false;
        if let Some(ref msg) = self.status_toast {
            // UX-001: wrapping alert banner keeping Dismiss button strictly inside viewport width!
            egui::Frame::new()
                .fill(palette.accent_blue.gamma_multiply(0.16))
                .stroke(Stroke::new(1.0, palette.accent_blue))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let max_text_w = (ui.available_width() - 88.0).max(120.0);
                        ui.allocate_ui(egui::vec2(max_text_w, 0.0), |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(msg).color(palette.text_primary).size(12.0),
                                )
                                .wrap(),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button(Tr::Dismiss.get(self.lang)).clicked() {
                                clear_toast = true;
                            }
                        });
                    });
                });
            ui.add_space(6.0);
        }
        if clear_toast {
            self.status_toast = None;
        }
    }

    fn draw_licenses_modal(&mut self, ctx: &egui::Context, palette: &theme::Palette) {
        if !self.licenses_modal_open {
            return;
        }
        let mut open = self.licenses_modal_open;
        egui::Window::new(Tr::LicensesModalTitle.get(self.lang))
            .open(&mut open)
            .default_size([720.0, 480.0])
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(
                        "Apache-2.0 NOTICE & Third-Party OSS Attributions (Zero _MEI dependency)",
                    )
                    .color(palette.accent_cyan)
                    .strong(),
                );
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(BUNDLED_LICENSE_TEXT).monospace().size(10.5),
                        )
                        .wrap(),
                    );
                    ui.separator();
                    ui.add(
                        egui::Label::new(RichText::new(BUNDLED_NOTICE_TEXT).monospace().size(10.5))
                            .wrap(),
                    );
                    ui.separator();
                    ui.add(
                        egui::Label::new(
                            RichText::new(BUNDLED_THIRD_PARTY_LICENSES)
                                .monospace()
                                .size(10.0),
                        )
                        .wrap(),
                    );
                });
            });
        self.licenses_modal_open = open;
    }

    /// Core frame UI renderer (invoked by both `eframe::App::ui` and headless `egui_kittest`).
    pub fn render_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.handle_shortcuts(&ctx);
        let snap = self.engine.snapshot();
        if snap.settings.ui_mode != self.last_settings_ui_mode {
            self.last_settings_ui_mode = snap.settings.ui_mode.clone();
            self.ui_mode = if snap.settings.ui_mode.eq_ignore_ascii_case("pro") {
                UiMode::Pro
            } else {
                UiMode::Simple
            };
        }
        if self.shutdown_request.load(Ordering::Acquire) || !snap.running {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.show_request.swap(false, Ordering::AcqRel) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        let palette = self.theme.palette();
        self.draw_top_bar(ui, &snap, &palette);

        let mut pick_zip_requested = false;
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .inner_margin(egui::Margin::symmetric(14, 10)),
            )
            .show(ui, |ui| {
                if let Some(ref banner) = self.renderer_banner {
                    ui.colored_label(palette.warn, banner);
                    ui.add_space(4.0);
                }
                self.draw_toast_banner(ui, &palette);

                match self.ui_mode {
                    UiMode::Simple => {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            let res =
                                self.simple_view
                                    .draw(ui, &palette, self.lang, &snap, &self.engine);
                            if let Some(t) = res.toast {
                                self.status_toast = Some(t);
                            }
                            if res.open_doctor {
                                self.ui_mode = UiMode::Pro;
                                self.active_tab = StudioTab::DoctorHealth;
                            } else if res.open_games {
                                self.ui_mode = UiMode::Pro;
                                self.active_tab = StudioTab::GamesProfiles;
                            }
                            if res.pick_zip {
                                pick_zip_requested = true;
                            }
                        });
                    }
                    UiMode::Pro => match self.active_tab {
                        StudioTab::Overview => {
                            if let Some(t) =
                                self.pro_overview
                                    .draw(ui, &palette, self.lang, &snap, &self.engine)
                            {
                                self.status_toast = Some(t);
                            }
                        }
                        StudioTab::Triggers => {
                            self.trigger_designer.draw(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                            );
                        }
                        StudioTab::Audio => {
                            self.audio_view
                                .draw(ui, &palette, self.lang, &snap, &self.engine);
                        }
                        StudioTab::Telemetry => {
                            self.telemetry_view
                                .draw(ui, &palette, self.lang, &snap, &self.engine);
                        }
                        StudioTab::GamesProfiles => {
                            self.games_mods.draw_games_and_profiles(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                            );
                        }
                        StudioTab::ModHub => {
                            self.games_mods.draw_mod_hub(
                                ui,
                                &palette,
                                self.lang,
                                &mut pick_zip_requested,
                            );
                        }
                        StudioTab::Dsx => {
                            self.services_view.draw_dsx_tab(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                            );
                        }
                        StudioTab::OverlayGuide => {
                            self.services_view.draw_overlay_and_guide(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                                &self.overlay,
                            );
                        }
                        StudioTab::DoctorHealth => {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                self.doctor.draw(
                                    ui,
                                    &palette,
                                    self.lang,
                                    &snap,
                                    &self.engine,
                                    &mut self.licenses_modal_open,
                                );
                                ui.add_space(8.0);
                                let mut note = String::new();
                                health_lab::draw_health_lab(
                                    ui,
                                    &palette,
                                    self.lang,
                                    &snap,
                                    &self.engine,
                                    &mut note,
                                );
                                if !note.is_empty() {
                                    self.status_toast = Some(note);
                                }
                            });
                        }
                    },
                }
            });

        if pick_zip_requested
            && let Some(ref picker) = self.zip_picker
            && let Some(path) = picker()
        {
            self.games_mods.set_selected_zip(path);
            self.ui_mode = UiMode::Pro;
            self.active_tab = StudioTab::ModHub;
        }

        self.draw_licenses_modal(&ctx, &palette);
    }
}

impl Drop for StudioApp {
    fn drop(&mut self) {
        self.repaint_stop.store(true, Ordering::Release);
        if let Some(jh) = self.repaint_watcher.take() {
            let _ = jh.join();
        }
    }
}

impl eframe::App for StudioApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
        let snap = self.engine.snapshot();
        // Event-driven repaints via `start_repaint_watcher`: only request continuous animation frames
        // when a real-time waveform, calibration bar, or recording/replay is actively running.
        let needs_animation = snap.haptics_status.running
            || snap.gyro_tare_active
            || snap.recording_active
            || snap.replaying_active;
        if needs_animation {
            ui.ctx().request_repaint_after(Duration::from_millis(33));
        }
    }
}

fn draw_pro_status_pills(
    ui: &mut Ui,
    snap: &EngineSnapshot,
    palette: &theme::Palette,
    lang: Lang,
) {
    let link_bg = if snap.connected {
        palette.ok.gamma_multiply(0.18)
    } else {
        palette.warn.gamma_multiply(0.18)
    };
    let link_fg = if snap.connected {
        palette.ok
    } else {
        palette.warn
    };
    theme::pill_badge(
        ui,
        link_bg,
        link_fg,
        &format!(
            "{}: {}",
            Tr::LinkStatus.get(lang),
            if snap.connected {
                snap.device.connection_mode.as_str().to_uppercase()
            } else {
                "OFFLINE".to_string()
            }
        ),
    );
    theme::pill_badge(
        ui,
        palette.bg_elevated,
        palette.accent_cyan,
        &format!(
            "{}: {}",
            Tr::LayerLabel.get(lang),
            snap.active_source.as_str()
        ),
    );
    let bat_val = if snap.connected {
        format!("{}%", snap.input.battery_percent)
    } else {
        "—".to_string()
    };
    theme::pill_badge(
        ui,
        palette.bg_elevated,
        palette.text_primary,
        &format!("{}: {}", Tr::Battery.get(lang), bat_val),
    );
}

fn snapshot_ui_changed(prev: &EngineSnapshot, next: &EngineSnapshot) -> bool {
    prev.running != next.running
        || prev.connected != next.connected
        || prev.hid_open_blocked != next.hid_open_blocked
        || prev.tx_count != next.tx_count
        || prev.input != next.input
        || prev.active_source != next.active_source
        || prev.active_label != next.active_label
        || prev.selected_profile_id != next.selected_profile_id
        || prev.profiles != next.profiles
        || prev.lightbar_rgb != next.lightbar_rgb
        || prev.led_mode != next.led_mode
        || prev.easy_mode != next.easy_mode
        || prev.settings != next.settings
        || prev.haptics_status.running != next.haptics_status.running
        || prev.haptics_status.frames_processed != next.haptics_status.frames_processed
        || prev.a2t_config != next.a2t_config
        || prev.detents_config != next.detents_config
        || prev.reactive_config != next.reactive_config
        || prev.mic_dsp_config != next.mic_dsp_config
        || prev.mic_dsp_telemetry != next.mic_dsp_telemetry
        || prev.dsu_running != next.dsu_running
        || prev.dsu_clients != next.dsu_clients
        || prev.dsx_running != next.dsx_running
        || prev.dsx_packets_rx != next.dsx_packets_rx
        || prev.overlay_running != next.overlay_running
        || prev.overlay_port != next.overlay_port
        || prev.detected_game != next.detected_game
        || prev.yield_state.paused != next.yield_state.paused
        || prev.gyro_tare_active != next.gyro_tare_active
        || prev.recording_active != next.recording_active
        || prev.replaying_active != next.replaying_active
        || prev.wiretap.len() != next.wiretap.len()
        || prev.telemetry_source != next.telemetry_source
        || prev.last_error != next.last_error
}

fn mode_segment_btn<'a>(
    palette: &theme::Palette,
    selected: bool,
    label: &'a str,
) -> egui::Button<'a> {
    if selected {
        egui::Button::new(
            RichText::new(label)
                .color(palette.text_on_accent)
                .strong()
                .size(12.0),
        )
        .fill(palette.accent_blue)
        .stroke(Stroke::new(1.0, palette.accent_blue))
    } else {
        egui::Button::new(RichText::new(label).color(palette.text_primary).size(12.0))
            .fill(palette.bg_elevated)
            .stroke(Stroke::new(1.0, palette.border))
    }
}

fn build_native_options(renderer: RendererChoice) -> eframe::NativeOptions {
    let chosen_renderer = match renderer {
        RendererChoice::Glow => eframe::Renderer::Glow,
        RendererChoice::Auto | RendererChoice::Wgpu | RendererChoice::Software => {
            eframe::Renderer::Wgpu
        }
    };
    let mut opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("DS5SenseLink v1.0 — Native Rust DualSense Studio")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([860.0, 600.0]),
        renderer: chosen_renderer,
        ..Default::default()
    };
    if renderer == RendererChoice::Software
        && let eframe::egui_wgpu::WgpuSetup::CreateNew(ref mut create_new) =
            opts.wgpu_options.wgpu_setup
    {
        create_new.power_preference = wgpu::PowerPreference::LowPower;
        create_new.native_adapter_selector = Some(Arc::new(|adapters, _surface| {
            adapters
                .iter()
                .find(|a| a.get_info().device_type == wgpu::DeviceType::Cpu)
                .or_else(|| adapters.first())
                .cloned()
                .ok_or_else(|| "no wgpu software/CPU adapter available".to_string())
        }));
    }
    opts
}

/// Launch the native PS5-styled egui Studio window with graceful `wgpu` -> `glow` -> WARP software fallback.
pub fn run_studio_app(cfg: StudioLaunchConfig) -> Result<(), GuiError> {
    let attempts: Vec<(RendererChoice, Option<String>)> = match cfg.renderer {
        RendererChoice::Auto => vec![
            (RendererChoice::Wgpu, None),
            (
                RendererChoice::Glow,
                Some("Fallback renderer active: OpenGL (glow)".into()),
            ),
            (
                RendererChoice::Software,
                Some("Fallback renderer active: WARP software GPU".into()),
            ),
        ],
        explicit => vec![(explicit, None)],
    };

    let mut last_err = String::new();
    for (choice, banner) in attempts {
        let options = build_native_options(choice);
        let engine = cfg.engine.clone();
        let overlay = cfg.overlay.clone();
        let show_req = Arc::clone(&cfg.show_request);
        let shut_req = Arc::clone(&cfg.shutdown_request);
        let picker = cfg.zip_picker.clone();
        let banner_clone = banner.clone();
        let res = eframe::run_native(
            "DS5SenseLink",
            options,
            Box::new(move |cc| {
                let mut app = StudioApp::new_for_context(
                    &cc.egui_ctx,
                    StudioLaunchConfig {
                        engine,
                        overlay,
                        show_request: show_req,
                        shutdown_request: shut_req,
                        renderer: choice,
                        zip_picker: picker,
                    },
                    banner_clone,
                );
                app.start_repaint_watcher(cc.egui_ctx.clone());
                Ok(Box::new(app))
            }),
        );
        match res {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    Err(GuiError::WindowLaunch(last_err))
}
