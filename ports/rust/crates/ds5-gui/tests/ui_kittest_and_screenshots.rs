use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ds5_core::{EngineCommand, EngineConfig, EngineRuntime};
use ds5_overlay::OverlayServerHandle;
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use ds5_gui::{
    GuiEnv, Lang, RendererChoice, StudioApp, StudioLaunchConfig, StudioTab, StudioTheme, UiMode,
    configure_cyrillic_fonts,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_test_runtime()
-> Result<(tempfile::TempDir, EngineRuntime, StudioLaunchConfig), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut cfg = EngineConfig {
        data_dir: Some(tmp.path().to_path_buf()),
        ..EngineConfig::default()
    };
    cfg.release_safe_gate = true;
    let runtime = EngineRuntime::start(mock, cfg, None, None)?;
    let engine = runtime.handle();
    let _ = engine.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            lx: Some(156),
            ly: Some(108),
            rx: Some(132),
            ry: Some(120),
            l2: Some(148),
            r2: Some(212),
            ..SimulatedInputPatch::default()
        },
    });
    let overlay = OverlayServerHandle::new();
    let launch = StudioLaunchConfig {
        engine,
        overlay,
        show_request: Arc::new(AtomicBool::new(false)),
        shutdown_request: Arc::new(AtomicBool::new(false)),
        renderer: RendererChoice::Auto,
        zip_picker: None,
    };
    Ok((tmp, runtime, launch))
}

fn image_luma_stats(rgba: &[u8]) -> (f64, f64) {
    if rgba.len() < 4 {
        return (0.0, 0.0);
    }
    let count = (rgba.len() / 4) as f64;
    let mut sum = 0.0;
    let mut sum_sq = 0.0;
    for px in rgba.as_chunks::<4>().0 {
        let luma =
            0.2126 * f64::from(px[0]) + 0.7152 * f64::from(px[1]) + 0.0722 * f64::from(px[2]);
        sum += luma;
        sum_sq += luma * luma;
    }
    let mean = sum / count;
    let var = (sum_sq / count - mean * mean).max(0.0);
    (mean, var.sqrt())
}

#[test]
fn kittest_headless_views_and_zero_missing_glyphs() -> TestResult {
    let (tmp, mut runtime, launch) = make_test_runtime()?;
    let init_ctx = egui::Context::default();
    let app = StudioApp::new_with_env(
        &init_ctx,
        launch,
        None,
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            ..GuiEnv::default()
        },
    );

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(true)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);

    // Step across Simple Dark/Light RU/EN and all 9 Pro tabs, asserting zero missing glyphs (egui_kittest panics on tofu!).
    for (theme, lang, mode, tab) in [
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            StudioTheme::Ps5Light,
            Lang::Ru,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::En,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            StudioTheme::Ps5Light,
            Lang::En,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Overview,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Triggers,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Audio,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Telemetry,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::GamesProfiles,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::ModHub,
        ),
        (StudioTheme::Ps5Dark, Lang::Ru, UiMode::Pro, StudioTab::Dsx),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::OverlayGuide,
        ),
        (
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::DoctorHealth,
        ),
    ] {
        let ctx = harness.ctx.clone();
        harness
            .state_mut()
            .configure_view(&ctx, theme, lang, mode, tab);
        harness.run_steps(2);
    }

    runtime.stop();
    Ok(())
}

#[test]
fn kittest_wgpu_render_all_views_and_optional_screenshot_dump() -> TestResult {
    let dump_dir: Option<PathBuf> = std::env::var_os("DS5_DUMP_SCREENSHOTS_DIR").map(PathBuf::from);
    if let Some(ref dir) = dump_dir {
        std::fs::create_dir_all(dir)?;
    }

    let (tmp, mut runtime, launch) = make_test_runtime()?;
    let init_ctx = egui::Context::default();
    let app = StudioApp::new_with_env(
        &init_ctx,
        launch,
        None,
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            ..GuiEnv::default()
        },
    );

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_pixels_per_point(1.0)
        .with_render_cursor(false)
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .wgpu()
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);

    let shots: [(&str, StudioTheme, Lang, UiMode, StudioTab); 12] = [
        (
            "01_simple_dark_ru_100dpi.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            "02_simple_light_ru_100dpi.png",
            StudioTheme::Ps5Light,
            Lang::Ru,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            "03_simple_dark_en_100dpi.png",
            StudioTheme::Ps5Dark,
            Lang::En,
            UiMode::Simple,
            StudioTab::Overview,
        ),
        (
            "05_pro_overview_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Overview,
        ),
        (
            "06_pro_triggers_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Triggers,
        ),
        (
            "07_pro_audio_haptics_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Audio,
        ),
        (
            "08_pro_telemetry_dsu_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Telemetry,
        ),
        (
            "09_pro_games_profiles_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::GamesProfiles,
        ),
        (
            "10_pro_mod_hub_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::ModHub,
        ),
        (
            "11_pro_dsx_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::Dsx,
        ),
        (
            "12_pro_overlay_guide_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::OverlayGuide,
        ),
        (
            "13_pro_doctor_health_dark.png",
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::DoctorHealth,
        ),
    ];

    let mut dark_mean = 0.0;
    let mut light_mean = 0.0;

    for (filename, theme, lang, mode, tab) in shots {
        let ctx = harness.ctx.clone();
        harness
            .state_mut()
            .configure_view(&ctx, theme, lang, mode, tab);
        harness.run_steps(2);
        let img = harness
            .render()
            .map_err(|e| format!("render {filename}: {e}"))?;
        let (mean, std_dev) = image_luma_stats(img.as_raw());
        if img.width() != 1280 || img.height() != 800 {
            return Err(format!(
                "{filename}: unexpected size {}x{}",
                img.width(),
                img.height()
            )
            .into());
        }
        if std_dev < 2.0 {
            return Err(
                format!("{filename}: rendered frame looks blank (std_dev={std_dev:.2})").into(),
            );
        }
        if filename == "01_simple_dark_ru_100dpi.png" {
            dark_mean = mean;
        } else if filename == "02_simple_light_ru_100dpi.png" {
            light_mean = mean;
        }
        if let Some(ref dir) = dump_dir {
            img.save(dir.join(filename))?;
        }
    }

    if light_mean <= dark_mean + 80.0 {
        return Err(format!(
            "Light theme luminance ({light_mean:.1}) did not clearly exceed Dark theme ({dark_mean:.1})"
        )
        .into());
    }

    // 150% DPI scaling check (1280x800 logical -> 1920x1200 physical)
    let (tmp2, mut runtime2, launch2) = make_test_runtime()?;
    let init_ctx2 = egui::Context::default();
    let app2 = StudioApp::new_with_env(
        &init_ctx2,
        launch2,
        None,
        GuiEnv {
            data_dir: Some(tmp2.path().to_path_buf()),
            ..GuiEnv::default()
        },
    );
    let mut harness_150 = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_pixels_per_point(1.5)
        .with_render_cursor(false)
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .wgpu()
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app2);
    harness_150.run_steps(2);
    let img_150 = harness_150
        .render()
        .map_err(|e| format!("render 150% DPI: {e}"))?;
    let (_, std_150) = image_luma_stats(img_150.as_raw());
    if img_150.width() != 1920 || img_150.height() != 1200 || std_150 < 2.0 {
        return Err(format!(
            "150% DPI screenshot invalid: {}x{}, std_dev={std_150:.2}",
            img_150.width(),
            img_150.height()
        )
        .into());
    }
    if let Some(ref dir) = dump_dir {
        img_150.save(dir.join("04_simple_dark_ru_150dpi.png"))?;
    }

    runtime2.stop();
    runtime.stop();
    Ok(())
}

#[test]
fn kittest_interactive_controls_shortcuts_and_modals_boost_gui_coverage() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb).with_hid_open_blocked(true));
    let mut cfg = EngineConfig {
        data_dir: Some(tmp.path().to_path_buf()),
        ..EngineConfig::default()
    };
    cfg.release_safe_gate = true;
    let mut runtime = EngineRuntime::start(mock, cfg, None, None)?;
    let engine = runtime.handle();
    let _ = engine.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            lx: Some(180),
            ly: Some(80),
            rx: Some(100),
            ry: Some(160),
            l2: Some(180),
            r2: Some(220),
            buttons_0: Some(0xF0),
            buttons_1: Some(0xFF),
            buttons_2: Some(0xC3),
            ..SimulatedInputPatch::default()
        },
    });
    let overlay = OverlayServerHandle::new();
    let show_req = Arc::new(AtomicBool::new(true));
    let shutdown_req = Arc::new(AtomicBool::new(false));
    let dummy_zip = tmp.path().join("demo.zip");
    std::fs::write(
        &dummy_zip,
        b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    )?;
    let zip_clone = dummy_zip.clone();
    let launch = StudioLaunchConfig {
        engine: engine.clone(),
        overlay,
        show_request: Arc::clone(&show_req),
        shutdown_request: Arc::clone(&shutdown_req),
        renderer: RendererChoice::Software,
        zip_picker: Some(Arc::new(move || Some(zip_clone.clone()))),
    };
    let init_ctx = egui::Context::default();
    let app = StudioApp::new_with_env(
        &init_ctx,
        launch,
        Some("Fallback renderer active: WARP software GPU".into()),
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            ..GuiEnv::default()
        },
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);

    // 1. Simple Mode with hid_open_blocked Hero inline blocker + show_request + renderer banner in Light/Dark + RU/EN
    for (theme, lang) in [
        (StudioTheme::Ps5Dark, Lang::Ru),
        (StudioTheme::Ps5Light, Lang::En),
    ] {
        let ctx = harness.ctx.clone();
        harness
            .state_mut()
            .configure_view(&ctx, theme, lang, UiMode::Simple, StudioTab::Overview);
        harness.run_steps(2);
    }

    // 1b. Open & dismiss focus-trapped Licenses modal, then click interactive Simple Mode controls
    //     with strict non-vacuous selector checks (TEST-013: zero silent no-op selectors!)
    let lic_btn = harness
        .query_by_label("Licenses")
        .ok_or("Licenses button missing")?;
    lic_btn.click();
    harness.run_steps(2);
    harness.key_press(egui::Key::Escape);
    harness.run_steps(2);

    // Let initial async mock-input snapshot & background hero diagnostics settle before coordinate clicks.
    for _ in 0..10 {
        harness.run_steps(1);
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    harness.run_steps(2);

    for label in ["FPS Shooter", "Racing", "Story", "Eco"] {
        let node = harness
            .query_all_by_label_contains(label)
            .next()
            .ok_or_else(|| format!("Simple Mode control '{label}' did not match"))?;
        node.click();
        harness.run_steps(2);
    }

    // Wait briefly so async `SetEasyPreset` deferral (`l2_deferred`/`r2_deferred`) renders before
    // clicking Feel Playground controls, and target buttons via AccessKit `Action::Click` so an
    // async toast/banner shift never mis-clicks the `Feel Playground` CollapsingHeader above `Weapon`.
    for _ in 0..10 {
        harness.run_steps(1);
        let s = engine.snapshot();
        if s.l2_deferred || s.r2_deferred {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    harness.run_steps(2);

    for label in [
        "Weapon",
        "Bow",
        "ABS",
        "Rain VCM",
        "Stop",
        "Copy Code",
        "Paste Code",
    ] {
        let node = harness
            .query_all_by_label_contains(label)
            .next()
            .ok_or_else(|| format!("Simple Mode control '{label}' did not match"))?;
        node.click_accesskit();
        harness.run_steps(2);
    }

    // 2. Trigger Shift+Escape Panic Reset shortcut & Pro Alt+1..9 tab navigation shortcuts
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Overview,
    );
    harness.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::Escape);
    harness.run_steps(2);
    for key in [
        egui::Key::Num1,
        egui::Key::Num2,
        egui::Key::Num3,
        egui::Key::Num4,
        egui::Key::Num5,
        egui::Key::Num6,
        egui::Key::Num7,
        egui::Key::Num8,
        egui::Key::Num9,
    ] {
        harness.key_press_modifiers(egui::Modifiers::ALT, key);
        harness.run_steps(1);
    }

    // 3. Pro Light Mode across all 9 tabs + click primary action controls on Triggers / ModHub / DoctorHealth
    for tab in [
        StudioTab::Overview,
        StudioTab::Triggers,
        StudioTab::Audio,
        StudioTab::Telemetry,
        StudioTab::GamesProfiles,
        StudioTab::ModHub,
        StudioTab::Dsx,
        StudioTab::OverlayGuide,
        StudioTab::DoctorHealth,
    ] {
        let ctx = harness.ctx.clone();
        harness
            .state_mut()
            .configure_view(&ctx, StudioTheme::Ps5Light, Lang::En, UiMode::Pro, tab);
        harness.run_steps(2);
        if tab == StudioTab::Triggers {
            for lbl in ["Apply L2", "Disarm Both (0x05)", "Record", "0"] {
                let n = harness
                    .query_by_label(lbl)
                    .ok_or_else(|| format!("Triggers control '{lbl}' did not match"))?;
                n.click();
                harness.run_steps(1);
            }
        } else if tab == StudioTab::ModHub {
            for lbl in ["Validate", "Choose .zip File", "Install ZIP"] {
                let n = harness
                    .query_by_label(lbl)
                    .ok_or_else(|| format!("ModHub control '{lbl}' did not match"))?;
                n.click();
                harness.run_steps(2);
            }
        } else if tab == StudioTab::DoctorHealth {
            // Wait deterministically for initial Doctor scan to finish so Copy buttons are enabled (BUG-030)
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while harness.query_by_label("Re-run Checks").is_none()
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
                harness.run_steps(1);
            }
            for lbl in [
                "Copy JSON (Zero-PII)",
                "Copy Markdown (Zero-PII)",
                "Re-run Checks",
            ] {
                let n = harness
                    .query_by_label(lbl)
                    .ok_or_else(|| format!("DoctorHealth control '{lbl}' did not match"))?;
                n.click();
                harness.run_steps(1);
            }
        }
    }

    // 4. Exercise shutdown viewport close path cleanly
    shutdown_req.store(true, std::sync::atomic::Ordering::Release);
    harness.run_steps(1);
    runtime.stop();
    Ok(())
}
