#![forbid(unsafe_code)]

//! True 1:1 PS5-styled native egui 0.38.1 Studio for DS5SenseLink v1.0 (Layer 4).
//! Hardened for Wave D (`BUG-027..031`, `CONCURRENCY-011/012`, `PERF-008/013/014/017`,
//! `HW-008`, `SEC-011`, `MATH-022`, `TEST-013`, `QW-UI-01..06`, `QW-FEAT-01/04`).

mod audio_view;
mod doctor_view;
mod dualsense_view;
mod games_mods;
mod health_lab;
pub mod human_error;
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
use std::time::{Duration, Instant};

use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_mods::HttpFetcher;
use ds5_overlay::OverlayServerHandle;
use ds5_safety::paths::resolve_user_data_dir;
use egui::{CornerRadius, Key, Modifiers, RichText, Stroke, Ui};
use thiserror::Error;

use crate::human_error::{
    ManagedWorker, ToastBanner, ToastSeverity, WorkerPoll, dispatch_settings_preserving_safety,
    format_panic_reset_result, localize_connection_mode, localize_priority_source,
    sanitize_ui_message,
};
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

/// Launch parameters for `run_studio_app` (100% source-compatible with `ds5-app`).
pub struct StudioLaunchConfig {
    pub engine: EngineHandle,
    pub overlay: OverlayServerHandle,
    pub show_request: Arc<AtomicBool>,
    pub shutdown_request: Arc<AtomicBool>,
    pub renderer: RendererChoice,
    pub zip_picker: Option<ZipFilePickerFn>,
}

/// Hermetic dependency-injection seams for `StudioApp` (`TEST-013`, `BUG-027`) so tests never
/// touch host `%LOCALAPPDATA%` or make live internet requests, while supporting `--tray` hide-on-close.
#[derive(Clone, Default)]
pub struct GuiEnv {
    pub data_dir: Option<PathBuf>,
    pub http_fetcher: Option<Arc<dyn HttpFetcher>>,
    pub tray_close_to_background: bool,
}

/// Public stateful Studio root (usable both in live `eframe::run_native` and headless `egui_kittest`).
pub struct StudioApp {
    engine: EngineHandle,
    overlay: OverlayServerHandle,
    show_request: Arc<AtomicBool>,
    shutdown_request: Arc<AtomicBool>,
    renderer: RendererChoice,
    zip_picker: Option<ZipFilePickerFn>,
    zip_worker: ManagedWorker<Option<PathBuf>>,
    tray_close_to_background: bool,
    theme: StudioTheme,
    lang: Lang,
    ui_mode: UiMode,
    last_settings_ui_mode: String,
    last_settings_theme: String,
    last_settings_lang: String,
    last_observed_error: Option<String>,
    active_tab: StudioTab,
    simple_view: simple_view::SimpleViewState,
    pro_overview: pro_overview::ProOverviewState,
    trigger_designer: trigger_designer::TriggerDesignerState,
    audio_view: audio_view::AudioViewState,
    telemetry_view: telemetry_view::TelemetryViewState,
    games_mods: games_mods::GamesModsState,
    services_view: services_view::ServicesViewState,
    doctor: doctor_view::DoctorViewState,
    health_lab: health_lab::HealthLabState,
    licenses_modal_open: bool,
    status_toast: Option<ToastBanner>,
    renderer_banner: Option<String>,
    repaint_stop: Arc<AtomicBool>,
    repaint_watcher: Option<JoinHandle<()>>,
    repaint_thread_handle: Option<thread::Thread>,
}

fn detect_tray_flag_from_cli() -> bool {
    let mut args = std::env::args().skip(1);
    let Some(first) = args.next() else {
        // Default `DS5SenseLink.exe` (no subcommand) launches with `enable_tray: true` in `ds5-app`
        return true;
    };
    if first == "--tray" || first == "--minimized" {
        return true;
    }
    if first == "serve" {
        return args.any(|a| a == "--tray" || a == "--minimized");
    }
    false
}

impl StudioApp {
    /// Construct a `StudioApp` bound to an `EngineHandle` (100% source-compatible with `ds5-app`).
    pub fn new_for_context(
        ctx: &egui::Context,
        cfg: StudioLaunchConfig,
        renderer_banner: Option<String>,
    ) -> Self {
        let env = GuiEnv {
            data_dir: None,
            http_fetcher: None,
            tray_close_to_background: false,
        };
        Self::new_with_env(ctx, cfg, renderer_banner, env)
    }

    /// Construct a `StudioApp` with explicit hermetic `GuiEnv` injection (`TEST-013`).
    pub fn new_with_env(
        ctx: &egui::Context,
        cfg: StudioLaunchConfig,
        renderer_banner: Option<String>,
        env: GuiEnv,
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

        let effective_data_dir = env
            .data_dir
            .or_else(|| resolve_user_data_dir(false).ok());
        let simple_view = simple_view::SimpleViewState::new(effective_data_dir.clone());
        let doctor = doctor_view::DoctorViewState::new(effective_data_dir.clone());
        let games_mods =
            games_mods::GamesModsState::new_with_env(effective_data_dir, env.http_fetcher);

        Self {
            engine: cfg.engine,
            overlay: cfg.overlay,
            show_request: cfg.show_request,
            shutdown_request: cfg.shutdown_request,
            renderer: cfg.renderer,
            zip_picker: cfg.zip_picker,
            zip_worker: ManagedWorker::default(),
            tray_close_to_background: env.tray_close_to_background,
            theme,
            lang,
            ui_mode,
            last_settings_ui_mode: snap.settings.ui_mode.clone(),
            last_settings_theme: snap.settings.ui_theme.clone(),
            last_settings_lang: snap.settings.language.clone(),
            last_observed_error: snap.last_error.clone(),
            active_tab: StudioTab::Overview,
            simple_view,
            pro_overview: pro_overview::ProOverviewState::default(),
            trigger_designer: trigger_designer::TriggerDesignerState::default(),
            audio_view: audio_view::AudioViewState::default(),
            telemetry_view: telemetry_view::TelemetryViewState::default(),
            games_mods,
            services_view,
            doctor,
            health_lab: health_lab::HealthLabState::default(),
            licenses_modal_open: false,
            status_toast: None,
            renderer_banner: renderer_banner.map(|b| sanitize_ui_message(&b)),
            repaint_stop: Arc::new(AtomicBool::new(false)),
            repaint_watcher: None,
            repaint_thread_handle: None,
        }
    }

    /// Starts an event-driven snapshot/IPC repaint watcher (`BUG-027`, `PERF-008`, `PERF-014`):
    /// - Blocks on `thread::park_timeout(Duration::from_millis(250))` (4 Hz max fallback check, zero 50ms spin!)
    ///   and wakes promptly on `stop` / `Drop` via `Thread::unpark()`.
    /// - Treats `rx.has_changed() == Err(_)` (watch sender dropped on engine shutdown) as an
    ///   immediate `ctx.request_repaint()` wakeup + exit!
    /// - Ignores non-visual per-tick `InputState::seq` / `sensor_timestamp` so `--renderer software`
    ///   (DX12 WARP) holds <= 1% CPU when idle!
    pub fn start_repaint_watcher(&mut self, ctx: egui::Context) {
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
                        if shut_req.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    match rx.has_changed() {
                        Ok(true) => {
                            let next = Arc::clone(&rx.borrow_and_update());
                            if snapshot_ui_changed(&prev, &next) {
                                ctx.request_repaint();
                            }
                            let still_running = next.running;
                            prev = next;
                            if !still_running {
                                ctx.request_repaint();
                                break;
                            }
                        }
                        Ok(false) => {}
                        // BUG-027: watch channel closed -> wake viewport immediately and exit!
                        Err(_) => {
                            ctx.request_repaint();
                            break;
                        }
                    }
                    thread::park_timeout(Duration::from_millis(250));
                }
            })
        {
            self.repaint_thread_handle = Some(jh.thread().clone());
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
        let snap = self.engine.snapshot();
        self.last_settings_theme = snap.settings.ui_theme.clone();
        self.last_settings_lang = snap.settings.language.clone();
        self.last_settings_ui_mode = snap.settings.ui_mode.clone();
    }

    /// CONCURRENCY-011 + BUG-027: Viewport lifecycle logic executed by `eframe::App::logic` on EVERY
    /// tick even when the window is minimized or hidden to tray (when `eframe::App::ui` is skipped!).
    pub fn process_viewport_lifecycle(&mut self, ctx: &egui::Context) -> bool {
        let snap = self.engine.snapshot();
        let shutting_down = self.shutdown_request.load(Ordering::Acquire) || !snap.running;
        if shutting_down {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return true;
        }
        if self.show_request.swap(false, Ordering::AcqRel) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        // BUG-027: When launched with `--tray`, clicking the window [X] button (`close_requested()`)
        // hides the Studio viewport cleanly to the background tray instead of killing the daemon!
        if self.tray_close_to_background && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        false
    }

    fn sync_external_settings(&mut self, ctx: &egui::Context, snap: &EngineSnapshot) {
        if snap.settings.ui_mode != self.last_settings_ui_mode {
            self.last_settings_ui_mode = snap.settings.ui_mode.clone();
            self.ui_mode = if snap.settings.ui_mode.eq_ignore_ascii_case("pro") {
                UiMode::Pro
            } else {
                UiMode::Simple
            };
        }
        // BUG-027: resync `self.theme` and `self.lang` when `snap.settings` changes externally!
        if snap.settings.ui_theme != self.last_settings_theme {
            self.last_settings_theme = snap.settings.ui_theme.clone();
            let next_theme = if snap.settings.ui_theme.eq_ignore_ascii_case("light") {
                StudioTheme::Ps5Light
            } else {
                StudioTheme::Ps5Dark
            };
            if self.theme != next_theme {
                self.theme = next_theme;
                self.theme.apply(ctx);
            }
        }
        if snap.settings.language != self.last_settings_lang {
            self.last_settings_lang = snap.settings.language.clone();
            let next_lang = if snap.settings.language.eq_ignore_ascii_case("en") {
                Lang::En
            } else {
                Lang::Ru
            };
            if self.lang != next_lang {
                self.lang = next_lang;
                self.status_toast = None;
            }
        }
        // QW-UI-05: surface `snap.last_error` transitions as a sticky Warn/Error toast!
        if snap.last_error != self.last_observed_error {
            self.last_observed_error = snap.last_error.clone();
            if let Some(ref err) = snap.last_error
                && !err.trim().is_empty()
            {
                self.status_toast = Some(ToastBanner::warn(err));
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let panic_triggered = ctx.input_mut(|i| {
            i.consume_key(Modifiers::SHIFT, Key::Escape) || i.consume_key(Modifiers::ALT, Key::Num0)
        });
        if panic_triggered {
            // BUG-027 / HW-008: inspect `engine.send()` Result before showing Panic Reset confirmation!
            let res = self
                .engine
                .send(EngineCommand::DisarmTriggers { reply: None });
            self.status_toast = Some(format_panic_reset_result(self.lang, res, true));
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

    fn draw_top_bar_controls(&mut self, ui: &mut Ui, snap: &EngineSnapshot, palette: &theme::Palette) {
        let ctx = ui.ctx().clone();
        // QW-UI-03: Logical left-to-right keyboard Tab order across Simple/Pro, Pause, Panic, Theme, Lang, Licenses!
        if theme::segment_btn(
            ui,
            palette,
            self.ui_mode == UiMode::Simple,
            Tr::ModeSimple.get(self.lang),
        )
        .clicked()
        {
            self.ui_mode = UiMode::Simple;
            self.last_settings_ui_mode = "simple".to_string();
            let cur = self.engine.snapshot();
            let mut next = cur.settings.clone();
            next.ui_mode = "simple".to_string();
            dispatch_settings_preserving_safety(&self.engine, &cur, next);
        }
        if theme::segment_btn(
            ui,
            palette,
            self.ui_mode == UiMode::Pro,
            Tr::ModePro.get(self.lang),
        )
        .clicked()
        {
            self.ui_mode = UiMode::Pro;
            self.last_settings_ui_mode = "pro".to_string();
            let cur = self.engine.snapshot();
            let mut next = cur.settings.clone();
            next.ui_mode = "pro".to_string();
            dispatch_settings_preserving_safety(&self.engine, &cur, next);
        }

        if self.ui_mode == UiMode::Pro {
            let pause_lbl = if snap.yield_state.paused {
                Tr::Resume.get(self.lang)
            } else {
                Tr::Pause.get(self.lang)
            };
            if theme::segment_btn(ui, palette, snap.yield_state.paused, pause_lbl).clicked() {
                let _ = self.engine.send(EngineCommand::SetManualPause {
                    paused: !snap.yield_state.paused,
                });
            }
            let panic_btn = egui::Button::new(
                RichText::new(Tr::PanicReset.get(self.lang))
                    .color(palette.text_on_accent)
                    .size(11.5)
                    .strong(),
            )
            .fill(palette.danger_fill)
            .min_size(egui::vec2(0.0, 26.0));
            let panic_resp = ui.add(panic_btn);
            theme::paint_focus_ring_if_focused(ui, palette, &panic_resp);
            if panic_resp.clicked() {
                let res = self
                    .engine
                    .send(EngineCommand::DisarmTriggers { reply: None });
                self.status_toast = Some(format_panic_reset_result(self.lang, res, false));
            }
        }

        let theme_lbl = match self.theme {
            StudioTheme::Ps5Dark => Tr::ThemeSwitchToLight.get(self.lang),
            StudioTheme::Ps5Light => Tr::ThemeSwitchToDark.get(self.lang),
        };
        if ui.small_button(theme_lbl).clicked() {
            self.theme = self.theme.toggle();
            self.theme.apply(&ctx);
            self.last_settings_theme = self.theme.as_setting_str().to_string();
            let cur = self.engine.snapshot();
            let mut next = cur.settings.clone();
            next.ui_theme = self.last_settings_theme.clone();
            dispatch_settings_preserving_safety(&self.engine, &cur, next);
        }

        if ui
            .small_button(self.lang.code().to_uppercase())
            .clicked()
        {
            self.lang = self.lang.toggle();
            self.status_toast = None;
            self.last_settings_lang = self.lang.code().to_string();
            let cur = self.engine.snapshot();
            let mut next = cur.settings.clone();
            next.language = self.last_settings_lang.clone();
            dispatch_settings_preserving_safety(&self.engine, &cur, next);
        }

        if ui.small_button(Tr::LicensesBtn.get(self.lang)).clicked() {
            self.licenses_modal_open = true;
        }
    }

    fn draw_top_bar(&mut self, ui: &mut Ui, snap: &EngineSnapshot, palette: &theme::Palette) {
        egui::Panel::top("ds5_top_bar")
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.0, palette.border))
                    .inner_margin(egui::Margin::symmetric(12, 7)),
            )
            .show(ui, |ui| {
                // QW-UI-02: Evaluate inner available width inside top panel margin; Russian Pro
                // labels require >= 1300px for 1-row layout, while EN/Simple wrap cleanly below 1160px.
                let wrap_threshold = if self.ui_mode == UiMode::Pro && self.lang == Lang::Ru {
                    1300.0
                } else {
                    1160.0
                };
                let narrow = ui.available_width() < wrap_threshold;
                if narrow {
                    ui.horizontal_wrapped(|ui| {
                        draw_brand_cluster(ui, palette, self.lang);
                        self.draw_top_bar_controls(ui, snap, palette);
                    });
                    if self.ui_mode == UiMode::Pro {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            draw_pro_status_pills(ui, snap, palette, self.lang);
                        });
                    }
                } else {
                    ui.horizontal(|ui| {
                        draw_brand_cluster(ui, palette, self.lang);
                        if self.ui_mode == UiMode::Pro {
                            ui.add_space(6.0);
                            draw_pro_status_pills(ui, snap, palette, self.lang);
                        }
                        let right_reserve = match (self.ui_mode, self.lang) {
                            (UiMode::Pro, Lang::Ru) => 640.0_f32,
                            (UiMode::Pro, Lang::En) => 520.0_f32,
                            (UiMode::Simple, Lang::Ru) => 360.0_f32,
                            (UiMode::Simple, Lang::En) => 330.0_f32,
                        };
                        let spacer = (ui.available_width() - right_reserve).max(4.0);
                        ui.add_space(spacer);
                        self.draw_top_bar_controls(ui, snap, palette);
                    });
                }

                // Pro Mode 9-tab bar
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
                            if theme::segment_btn(ui, palette, active, tr_key.get(self.lang))
                                .clicked()
                            {
                                self.active_tab = tab;
                            }
                        }
                    });
                }
            });
    }

    fn draw_toast_banner(&mut self, ui: &mut Ui, palette: &theme::Palette) {
        let now = Instant::now();
        if let Some(ref toast) = self.status_toast
            && toast.is_expired(now)
        {
            self.status_toast = None;
            return;
        }
        let mut clear_toast = false;
        if let Some(ref toast) = self.status_toast {
            if let Some(rem) = toast.remaining_auto_dismiss(now) {
                ui.ctx().request_repaint_after(rem);
            }
            let (accent, badge) = match toast.severity {
                ToastSeverity::Info => (palette.accent_blue, "INFO"),
                ToastSeverity::Success => (palette.ok, "OK"),
                ToastSeverity::Warn => (palette.warn, "WARN"),
                ToastSeverity::Error => (palette.danger, "ERR"),
            };
            egui::Frame::new()
                .fill(accent.gamma_multiply(0.16))
                .stroke(Stroke::new(1.2, accent))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        theme::pill_badge(ui, accent.gamma_multiply(0.22), accent, badge);
                        let max_text_w = (ui.available_width() - 96.0).max(110.0);
                        ui.allocate_ui(egui::vec2(max_text_w, 0.0), |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&toast.message)
                                        .color(palette.text_primary)
                                        .size(12.0),
                                )
                                .wrap(),
                            );
                        });
                        if ui.small_button(Tr::Dismiss.get(self.lang)).clicked() {
                            clear_toast = true;
                        }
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
        // QW-UI-02 / QW-UI-03: Focus-trapped `egui::Modal` with Esc dismissal and viewport size clamping!
        let screen = ctx.content_rect();
        let max_w = (screen.width() - 40.0).clamp(280.0, 720.0);
        let max_h = (screen.height() - 90.0).clamp(180.0, 460.0);
        let mut close_clicked = false;
        let modal_resp = egui::Modal::new(egui::Id::unique("ds5_licenses_modal")).show(ctx, |ui| {
            ui.set_max_width(max_w);
            ui.horizontal(|ui| {
                ui.strong(Tr::LicensesModalTitle.get(self.lang));
                if ui.small_button(Tr::Dismiss.get(self.lang)).clicked() {
                    close_clicked = true;
                }
            });
            ui.label(
                RichText::new("Apache-2.0 NOTICE & Third-Party OSS Attributions (Offline)")
                    .color(palette.accent_cyan)
                    .strong(),
            );
            egui::ScrollArea::vertical()
                .max_height(max_h)
                .show(ui, |ui| {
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
        if close_clicked || modal_resp.should_close() {
            self.licenses_modal_open = false;
        }
    }

    /// Core frame UI renderer (invoked by both `eframe::App::ui` and headless `egui_kittest`).
    pub fn render_ui(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        if self.process_viewport_lifecycle(&ctx) {
            return;
        }
        self.handle_shortcuts(&ctx);

        // CONCURRENCY-012: Poll async Win32 ZIP file picker off the egui UI thread!
        if let WorkerPoll::Ready(Some(path)) = self.zip_worker.poll() {
            self.games_mods.set_selected_zip(path);
            self.ui_mode = UiMode::Pro;
            self.active_tab = StudioTab::ModHub;
        }

        let snap = self.engine.snapshot();
        self.sync_external_settings(&ctx, &snap);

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
                            let res = self.simple_view.draw(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                            );
                            if let Some(t) = res.toast {
                                self.status_toast = Some(t);
                            }
                            if res.open_doctor {
                                self.ui_mode = UiMode::Pro;
                                self.active_tab = StudioTab::DoctorHealth;
                            } else if res.open_audio {
                                self.ui_mode = UiMode::Pro;
                                self.active_tab = StudioTab::Audio;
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
                            if let Some(t) = self.pro_overview.draw(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                            ) {
                                self.status_toast = Some(t);
                            }
                        }
                        StudioTab::Triggers => {
                            if let Some(t) = self.trigger_designer.draw(
                                ui,
                                &palette,
                                self.lang,
                                &snap,
                                &self.engine,
                            ) {
                                self.status_toast = Some(t);
                            }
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
                                let diag_updated = self.doctor.draw(
                                    ui,
                                    &palette,
                                    self.lang,
                                    &snap,
                                    &self.engine,
                                    &mut self.licenses_modal_open,
                                );
                                if diag_updated {
                                    self.simple_view.invalidate_diagnostics();
                                }
                                ui.add_space(8.0);
                                let mut note = None;
                                self.health_lab.draw(
                                    ui,
                                    &palette,
                                    self.lang,
                                    &snap,
                                    &self.engine,
                                    &mut note,
                                );
                                if let Some(msg) = note {
                                    self.status_toast = Some(ToastBanner::info(msg));
                                }
                            });
                        }
                    },
                }
            });

        // CONCURRENCY-012: Run modal Win32 `zip_picker` on a managed STA/worker thread so the egui UI never freezes!
        if pick_zip_requested
            && !self.zip_worker.is_busy()
            && let Some(picker) = self.zip_picker.clone()
        {
            let _ = self
                .zip_worker
                .spawn(&ctx, "ds5-zip-picker", move |_| picker());
        }

        self.draw_licenses_modal(&ctx, &palette);
    }
}

impl Drop for StudioApp {
    fn drop(&mut self) {
        self.repaint_stop.store(true, Ordering::Release);
        if let Some(th) = self.repaint_thread_handle.take() {
            th.unpark();
        }
        if let Some(jh) = self.repaint_watcher.take() {
            let _ = jh.join();
        }
    }
}

impl eframe::App for StudioApp {
    /// CONCURRENCY-011: Executed by eframe 0.38.1 BEFORE `ui()`, even when minimized or hidden to tray!
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let _ = self.process_viewport_lifecycle(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
        let snap = self.engine.snapshot();
        // PERF-008: Never spin continuous repaints when idle! Under `--renderer software` (WARP),
        // throttle active waveform animations to 100 ms (10 FPS) instead of 33 ms so CPU stays minimal.
        let needs_animation = snap.haptics_status.running
            || snap.gyro_tare_active
            || snap.recording_active
            || snap.replaying_active;
        if needs_animation {
            let interval = if self.renderer == RendererChoice::Software {
                Duration::from_millis(100)
            } else {
                Duration::from_millis(33)
            };
            ui.ctx().request_repaint_after(interval);
        }
    }
}

fn draw_brand_cluster(ui: &mut Ui, palette: &theme::Palette, _lang: Lang) {
    let (orb_rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
    ui.painter()
        .circle_filled(orb_rect.center(), 6.5, palette.accent_blue);
    ui.painter()
        .circle_filled(orb_rect.center(), 3.0, palette.accent_cyan);
    ui.label(
        RichText::new("DS5SenseLink")
            .size(16.0)
            .strong()
            .color(palette.text_primary),
    );
    theme::pill_badge(ui, palette.bg_elevated, palette.text_muted, "v1.0.0");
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
    let conn_txt = if snap.connected {
        localize_connection_mode(lang, snap.device.connection_mode).to_uppercase()
    } else {
        Tr::OfflineBadge.get(lang).to_string()
    };
    theme::pill_badge(
        ui,
        link_bg,
        link_fg,
        &format!("{}: {conn_txt}", Tr::LinkStatus.get(lang)),
    );
    theme::pill_badge(
        ui,
        palette.bg_elevated,
        palette.accent_cyan,
        &format!(
            "{}: {}",
            Tr::LayerLabel.get(lang),
            localize_priority_source(lang, snap.active_source)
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
        &format!("{}: {bat_val}", Tr::Battery.get(lang)),
    );
}

/// PERF-008: Compares only visual `InputState` fields (ignoring 125 Hz `seq` and `sensor_timestamp`
/// counters and +/-1 LSB sensor noise) so an idle controller never triggers 125 FPS WARP CPU storms!
fn visual_input_changed(a: &ds5_protocol::reports::InputState, b: &ds5_protocol::reports::InputState) -> bool {
    a.lx.abs_diff(b.lx) > 1
        || a.ly.abs_diff(b.ly) > 1
        || a.rx.abs_diff(b.rx) > 1
        || a.ry.abs_diff(b.ry) > 1
        || a.l2 != b.l2
        || a.r2 != b.r2
        || a.dpad != b.dpad
        || a.buttons_0 != b.buttons_0
        || a.buttons_1 != b.buttons_1
        || a.buttons_2 != b.buttons_2
        || a.touch_0 != b.touch_0
        || a.touch_1 != b.touch_1
        || a.battery_percent != b.battery_percent
        || a.battery_status != b.battery_status
        || a.headphones_connected != b.headphones_connected
        || a.mic_connected != b.mic_connected
        || a.mic_muted != b.mic_muted
        || a.usb_data != b.usb_data
        || a.usb_power != b.usb_power
}

/// BUG-027 / PERF-008 / PERF-014 / QW-UI-04 / QW-FEAT-04:
/// Exhaustive visual delta detector across all GUI-rendered `EngineSnapshot` fields:
/// - Uses O(1) `SharedList::ptr_eq` fast paths on `profiles`, `profile_ids`, `auto_chains`,
///   `running_exes`, and `wiretap` (plus `wiretap.last().map(|w| w.seq)` so updates never freeze
///   once the ring buffer caps at 48 entries!).
/// - Diffs `l2_deferred`, `r2_deferred`, `ds5_dongle`, `board_revision`, `hardware_deck`, `pad_slots`,
///   `health`, `imu_euler_deg`, `telemetry_rpm/speed_kmh`, `gyro_tare_*`, and `last_tx_hex`.
pub fn snapshot_ui_changed(prev: &EngineSnapshot, next: &EngineSnapshot) -> bool {
    let wiretap_prev_seq = prev.wiretap.last().map(|w| w.seq);
    let wiretap_next_seq = next.wiretap.last().map(|w| w.seq);
    let euler_changed = prev
        .imu_euler_deg
        .iter()
        .zip(next.imu_euler_deg.iter())
        .any(|(a, b)| a.is_finite() != b.is_finite() || (a - b).abs() >= 0.5);

    prev.running != next.running
        || prev.connected != next.connected
        || prev.hid_open_blocked != next.hid_open_blocked
        || prev.tx_count != next.tx_count
        || prev.last_tx_hex != next.last_tx_hex
        || visual_input_changed(&prev.input, &next.input)
        || prev.device != next.device
        || prev.board_revision != next.board_revision
        || prev.ds5_dongle != next.ds5_dongle
        || prev.edge_telemetry != next.edge_telemetry
        || prev.l2_deferred != next.l2_deferred
        || prev.r2_deferred != next.r2_deferred
        || prev.left_trigger != next.left_trigger
        || prev.right_trigger != next.right_trigger
        || prev.motor_left != next.motor_left
        || prev.motor_right != next.motor_right
        || prev.active_source != next.active_source
        || prev.active_label != next.active_label
        || prev.selected_profile_id != next.selected_profile_id
        || !prev.profile_ids.ptr_eq(&next.profile_ids)
        || !prev.profiles.ptr_eq(&next.profiles)
        || !prev.auto_chains.ptr_eq(&next.auto_chains)
        || !prev.running_exes.ptr_eq(&next.running_exes)
        || prev.lightbar_rgb != next.lightbar_rgb
        || prev.led_base_rgb != next.led_base_rgb
        || prev.led_mode != next.led_mode
        || prev.easy_mode != next.easy_mode
        || prev.settings != next.settings
        || prev.hardware_deck != next.hardware_deck
        || prev.active_slot != next.active_slot
        || prev.pad_slots != next.pad_slots
        || prev.power_action != next.power_action
        || prev.yield_state != next.yield_state
        || prev.haptics_status.running != next.haptics_status.running
        || prev.haptics_status.paused != next.haptics_status.paused
        || prev.haptics_status.frames_processed != next.haptics_status.frames_processed
        || prev.haptics_status.loopback_mode != next.haptics_status.loopback_mode
        || prev.haptics_status.last_error != next.haptics_status.last_error
        || prev.manual_audio_pid != next.manual_audio_pid
        || prev.a2t_config != next.a2t_config
        || prev.a2t_fire_count != next.a2t_fire_count
        || prev.detents_config != next.detents_config
        || prev.reactive_config != next.reactive_config
        || prev.reactive_ads_active != next.reactive_ads_active
        || prev.deck_shift_active != next.deck_shift_active
        || prev.mic_dsp_config != next.mic_dsp_config
        || prev.mic_dsp_telemetry != next.mic_dsp_telemetry
        || prev.dsu_running != next.dsu_running
        || prev.dsu_bound_port != next.dsu_bound_port
        || prev.dsu_clients != next.dsu_clients
        || prev.gyro_tare_active != next.gyro_tare_active
        || (prev.gyro_tare_progress - next.gyro_tare_progress).abs() > 1e-3
        || prev.gyro_tare_bias_dps != next.gyro_tare_bias_dps
        || prev.dsx_running != next.dsx_running
        || prev.dsx_bound_port != next.dsx_bound_port
        || prev.dsx_packets_rx != next.dsx_packets_rx
        || prev.dsx_packets_rejected != next.dsx_packets_rejected
        || prev.dsx_blocked_opcodes != next.dsx_blocked_opcodes
        || prev.dsx_rate_limited != next.dsx_rate_limited
        || prev.overlay_running != next.overlay_running
        || prev.overlay_port != next.overlay_port
        || prev.detected_game != next.detected_game
        || prev.recording_active != next.recording_active
        || prev.recording_events != next.recording_events
        || prev.replaying_active != next.replaying_active
        || prev.has_last_recording != next.has_last_recording
        || wiretap_prev_seq != wiretap_next_seq
        || prev.wiretap.len() != next.wiretap.len()
        || prev.telemetry_source != next.telemetry_source
        || (prev.telemetry_rpm - next.telemetry_rpm).abs() >= 1.0
        || (prev.telemetry_speed_kmh - next.telemetry_speed_kmh).abs() >= 0.5
        || euler_changed
        || prev.health.left_stick.sectors_hit != next.health.left_stick.sectors_hit
        || prev.health.right_stick.sectors_hit != next.health.right_stick.sectors_hit
        || prev.health.left_stick.grade != next.health.left_stick.grade
        || prev.health.right_stick.grade != next.health.right_stick.grade
        || prev.jitter.sample_count != next.jitter.sample_count
        || prev.last_error != next.last_error
}

/// QW-UI-02 + BUG-027:
/// - `inner_size([1180.0, 660.0])`, `min_inner_size([720.0, 460.0])`, `with_clamp_size_to_monitor_size(true)`
/// - `RendererChoice::Software` selects strictly `DeviceType::Cpu` compatible with `surface`
///   (NEVER falling back via `.or_else(|| adapters.first())` to a broken hardware GPU!).
pub fn build_native_options(renderer: RendererChoice) -> eframe::NativeOptions {
    let chosen_renderer = match renderer {
        RendererChoice::Glow => eframe::Renderer::Glow,
        RendererChoice::Auto | RendererChoice::Wgpu | RendererChoice::Software => {
            eframe::Renderer::Wgpu
        }
    };
    let mut opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("DS5SenseLink v1.0 — Native Rust DualSense Studio")
            .with_inner_size([1180.0, 660.0])
            .with_min_inner_size([720.0, 460.0])
            .with_clamp_size_to_monitor_size(true),
        renderer: chosen_renderer,
        ..Default::default()
    };
    if renderer == RendererChoice::Software
        && let eframe::egui_wgpu::WgpuSetup::CreateNew(ref mut create_new) =
            opts.wgpu_options.wgpu_setup
    {
        create_new.power_preference = wgpu::PowerPreference::LowPower;
        create_new.native_adapter_selector = Some(Arc::new(|adapters, surface| {
            select_software_cpu_adapter(adapters, surface)
        }));
    }
    opts
}

fn select_software_cpu_adapter(
    adapters: &[wgpu::Adapter],
    surface: Option<&wgpu::Surface<'_>>,
) -> Result<wgpu::Adapter, String> {
    adapters
        .iter()
        .find(|a| {
            a.get_info().device_type == wgpu::DeviceType::Cpu
                && surface.is_none_or(|s| a.is_surface_supported(s))
        })
        .cloned()
        .ok_or_else(|| {
            "no surface-compatible wgpu DeviceType::Cpu (WARP) software adapter available"
                .to_string()
        })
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

    let tray_close = detect_tray_flag_from_cli();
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
                let mut app = StudioApp::new_with_env(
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
                    GuiEnv {
                        data_dir: None,
                        http_fetcher: None,
                        tray_close_to_background: tray_close,
                    },
                );
                app.start_repaint_watcher(cc.egui_ctx.clone());
                Ok(Box::new(app))
            }),
        );
        match res {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = sanitize_ui_message(&e.to_string());
            }
        }
    }
    Err(GuiError::WindowLaunch(last_err))
}
