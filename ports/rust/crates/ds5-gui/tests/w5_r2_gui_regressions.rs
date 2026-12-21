use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ds5_core::{EngineConfig, EngineRuntime};
use ds5_gui::{
    Lang, RendererChoice, StudioApp, StudioLaunchConfig, StudioTab, StudioTheme, UiMode,
    configure_cyrillic_fonts,
};
use ds5_overlay::OverlayServerHandle;
use ds5_transport::{ConnectionMode, MockTransport};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn max_node_right_x(harness: &Harness<'_, StudioApp>) -> f64 {
    let ppp = f64::from(harness.ctx.pixels_per_point().max(1.0));
    let mut max_x = 0.0_f64;
    let mut stack = vec![harness.kittest_state().root()];
    while let Some(node) = stack.pop() {
        if let Some(b) = node.bounding_box()
            && b.x1.is_finite()
        {
            let logical_x1 = b.x1 / ppp;
            if logical_x1 > max_x {
                max_x = logical_x1;
            }
        }
        for child in node.children() {
            stack.push(child);
        }
    }
    max_x
}

#[test]
fn w5_r2_pro_audio_mic_dsp_fits_viewport_and_persists_to_disk() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let engine = rt.handle();
    let init_ctx = egui::Context::default();
    let mut app = StudioApp::new_for_context(
        &init_ctx,
        StudioLaunchConfig {
            engine: engine.clone(),
            overlay: OverlayServerHandle::new(),
            show_request: Arc::new(AtomicBool::new(false)),
            shutdown_request: Arc::new(AtomicBool::new(false)),
            renderer: RendererChoice::Auto,
            zip_picker: None,
        },
        None,
    );
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::Audio,
    );

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // W5-1-F02 / W5-3-F01: Mic DSP sliders must fit strictly inside 1280px viewport!
    let right_x = max_node_right_x(&harness);
    assert!(
        right_x <= 1282.0,
        "Pro Audio tab must not overflow 1280px viewport (max AccessKit x1={right_x:.1})"
    );

    // W5-1-F01: Clicking Noise Suppress Preset must persist Mic DSP config into settings.json!
    if let Some(btn) = harness.query_by_label_contains("Noise Suppress") {
        btn.click();
    } else if let Some(btn) = harness.query_by_label_contains("Шумоподав") {
        btn.click();
    } else {
        return Err("Noise Suppress preset button not found in Pro Audio tab".into());
    }
    harness.run_steps(2);
    std::thread::sleep(Duration::from_millis(80));
    rt.stop();

    let settings_raw = fs::read_to_string(tmp.path().join("settings.json"))
        .map_err(|e| format!("settings.json must be written when Mic DSP preset changes: {e}"))?;
    assert!(
        settings_raw.contains("mic_dsp") && settings_raw.contains("140.0"),
        "settings.json must persist updated mic_dsp config (140 Hz HPF), got: {settings_raw}"
    );
    Ok(())
}

#[test]
fn w5_r2_pro_tabs_fit_narrow_860x600_without_horizontal_overflow() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let init_ctx = egui::Context::default();
    let app = StudioApp::new_for_context(
        &init_ctx,
        StudioLaunchConfig {
            engine: rt.handle(),
            overlay: OverlayServerHandle::new(),
            show_request: Arc::new(AtomicBool::new(false)),
            shutdown_request: Arc::new(AtomicBool::new(false)),
            renderer: RendererChoice::Auto,
            zip_picker: None,
        },
        None,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(860.0, 600.0))
        .with_pixels_per_point(1.5)
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);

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
        harness.state_mut().configure_view(
            &ctx,
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            tab,
        );
        harness.run_steps(2);
        let right_x = max_node_right_x(&harness);
        let max_allowed = 860.0 + 4.0;
        assert!(
            right_x <= max_allowed,
            "Pro tab {tab:?} overflowed narrow 860x600@150% viewport: max_x={right_x:.1} > {max_allowed:.1}"
        );
    }

    // Pro topbar Pause/Resume toggle must flip engine yield_state.paused
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Overview,
    );
    harness.run_steps(2);
    let pause_btn = harness
        .query_by_label("Pause")
        .ok_or("Pro topbar Pause button must exist in Overview tab")?;
    pause_btn.click();
    harness.run_steps(2);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        rt.handle().snapshot().yield_state.paused,
        "Clicking Pro topbar Pause must pause engine"
    );

    rt.stop();
    Ok(())
}
