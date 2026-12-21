use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ds5_core::{EngineConfig, EngineRuntime};
use ds5_gui::{Lang, RendererChoice, StudioApp, StudioLaunchConfig, StudioTab, StudioTheme, UiMode, configure_cyrillic_fonts};
use ds5_overlay::OverlayServerHandle;
use ds5_transport::{ConnectionMode, MockTransport};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

fn relative_luminance(c: egui::Color32) -> f64 {
    fn ch(v: u8) -> f64 {
        let s = f64::from(v) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
}

fn contrast_ratio(a: egui::Color32, b: egui::Color32) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn composite_over(fg: egui::Color32, bg: egui::Color32) -> egui::Color32 {
    let a = f32::from(fg.a()) / 255.0;
    let inv = 1.0 - a;
    egui::Color32::from_rgb(
        (f32::from(fg.r()) * a + f32::from(bg.r()) * inv).round() as u8,
        (f32::from(fg.g()) * a + f32::from(bg.g()) * inv).round() as u8,
        (f32::from(fg.b()) * a + f32::from(bg.b()) * inv).round() as u8,
    )
}

#[test]
fn w5_r1_wcag_palette_contrast_and_preset_cards_focusable_buttons() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Verify W5-3-F02 WCAG 2.2 AA ratios
    let dark = StudioTheme::Ps5Dark.palette();
    let dark_danger_pill_bg = composite_over(dark.danger.gamma_multiply(0.18), dark.bg_card);
    assert!(
        contrast_ratio(dark.danger, dark.bg_card) >= 4.5,
        "Ps5Dark danger on bg_card must be >= 4.5:1, got {:.2}",
        contrast_ratio(dark.danger, dark.bg_card)
    );
    assert!(
        contrast_ratio(dark.danger, dark_danger_pill_bg) >= 4.5,
        "Ps5Dark danger on tinted pill must be >= 4.5:1, got {:.2}",
        contrast_ratio(dark.danger, dark_danger_pill_bg)
    );
    let light = StudioTheme::Ps5Light.palette();
    let light_ok_pill_bg = composite_over(light.ok.gamma_multiply(0.18), light.bg_card);
    assert!(
        contrast_ratio(light.ok, light_ok_pill_bg) >= 4.5,
        "Ps5Light ok on tinted pill must be >= 4.5:1, got {:.2}",
        contrast_ratio(light.ok, light_ok_pill_bg)
    );

    // 2. Verify W5-1-F01: Simple Mode preset cards are accessible Button controls invokable via AccessKit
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
    let launch = StudioLaunchConfig {
        engine: engine.clone(),
        overlay: OverlayServerHandle::new(),
        show_request: Arc::new(AtomicBool::new(false)),
        shutdown_request: Arc::new(AtomicBool::new(false)),
        renderer: RendererChoice::Auto,
        zip_picker: None,
    };
    let init_ctx = egui::Context::default();
    let mut app = StudioApp::new_for_context(&init_ctx, launch, None);
    app.configure_view(&init_ctx, StudioTheme::Ps5Dark, Lang::En, UiMode::Simple, StudioTab::Overview);

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.step();

    // Must be queryable by Button role (not just static Text)!
    let fps_btn = harness.query_by_role_and_label(egui::accesskit::Role::Button, "FPS Shooter");
    assert!(
        fps_btn.is_some(),
        "Simple Mode 'FPS Shooter' preset card must expose AccessKit Role::Button"
    );
    rt.stop();
    Ok(())
}
