use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use ds5_audio::MicDspConfig;
use ds5_core::{
    AudioTriggerConfig, EasyPresetId, EngineCommand, EngineConfig, EngineHandle, EngineRuntime,
    EngineSnapshot,
};
use ds5_gui::{
    GuiEnv, Lang, RendererChoice, StudioApp, StudioLaunchConfig, StudioTab, StudioTheme, UiMode,
    configure_cyrillic_fonts,
};
use ds5_overlay::OverlayServerHandle;
use ds5_transport::{ConnectionMode, MockTransport};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_app(
    data_dir: &std::path::Path,
) -> Result<(EngineRuntime, StudioApp, egui::Context), Box<dyn std::error::Error>> {
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(data_dir.to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let init_ctx = egui::Context::default();
    let launch = StudioLaunchConfig {
        engine: rt.handle(),
        overlay: OverlayServerHandle::new(),
        show_request: Arc::new(AtomicBool::new(false)),
        shutdown_request: Arc::new(AtomicBool::new(false)),
        renderer: RendererChoice::Auto,
        zip_picker: None,
    };
    let app = if std::env::var_os("DUALSENSE_DATA_DIR").is_some() {
        StudioApp::new_for_context(&init_ctx, launch, None)
    } else {
        StudioApp::new_with_env(
            &init_ctx,
            launch,
            None,
            GuiEnv {
                data_dir: Some(data_dir.to_path_buf()),
                ..GuiEnv::default()
            },
        )
    };
    Ok((rt, app, init_ctx))
}

fn wait_engine_until(
    harness: Option<&mut Harness<'_, StudioApp>>,
    engine: &EngineHandle,
    mut pred: impl FnMut(&EngineSnapshot) -> bool,
) -> Arc<EngineSnapshot> {
    let mut h_opt = harness;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(ref mut h) = h_opt {
            h.run_steps(1);
        }
        let snap = engine.snapshot();
        if pred(&snap) || Instant::now() >= deadline {
            return snap;
        }
        std::thread::sleep(Duration::from_millis(8));
    }
}

fn rect_overlap_area(
    a: accesskit::Rect,
    b: accesskit::Rect,
) -> f64 {
    let dx = (a.x1.min(b.x1) - a.x0.max(b.x0)).max(0.0);
    let dy = (a.y1.min(b.y1) - a.y0.max(b.y0)).max(0.0);
    dx * dy
}

fn collect_all_labels(harness: &Harness<'_, StudioApp>) -> Vec<(String, accesskit::Rect)> {
    let mut out = Vec::new();
    let mut stack = vec![harness.kittest_state().root()];
    while let Some(node) = stack.pop() {
        if let Some(lbl) = node.value().or_else(|| node.label())
            && let Some(rect) = node.bounding_box()
        {
            out.push((lbl.to_string(), rect));
        }
        for child in node.children() {
            stack.push(child);
        }
    }
    out
}

#[test]
fn w5_1_f01_reset_bundled_deletes_synced_catalogs_from_disk() -> TestResult {
    // Isolate DUALSENSE_DATA_DIR via subprocess re-exec (zero unsafe set_var, zero pollution of %LOCALAPPDATA%).
    if std::env::var_os("DS5_W5_1_F01_CHILD").is_none() {
        let tmp = tempfile::tempdir()?;
        let cat_dir = tmp.path().join("catalogs");
        fs::create_dir_all(&cat_dir)?;
        fs::write(
            cat_dir.join("games_catalog.json"),
            serde_json::to_string_pretty(&serde_json::json!([{
                "id": "synced_sentinel_game",
                "title": "Synced Sentinel Game",
                "exe_names": ["sentinel.exe"],
                "profile_id": "default",
                "category": "Test",
                "passthrough_mode": "profile"
            }]))?,
        )?;
        fs::write(
            cat_dir.join("mods_catalog.json"),
            serde_json::to_string_pretty(&serde_json::json!([{
                "id": "synced_sentinel_mod",
                "name": "Synced Sentinel Mod",
                "version": "1.0.0",
                "bridge_mode": "dsx_udp",
                "games": ["synced_sentinel_game"]
            }]))?,
        )?;

        let status = Command::new(std::env::current_exe()?)
            .env("DUALSENSE_DATA_DIR", tmp.path())
            .env("DS5_W5_1_F01_CHILD", "1")
            .args([
                "--exact",
                "w5_1_f01_reset_bundled_deletes_synced_catalogs_from_disk",
                "--nocapture",
            ])
            .status()?;
        assert!(
            status.success(),
            "child test for W5-1-F01 failed with status {status}"
        );
        return Ok(());
    }

    let data_dir = std::path::PathBuf::from(
        std::env::var_os("DUALSENSE_DATA_DIR").ok_or("DUALSENSE_DATA_DIR missing in child")?,
    );
    let cat_dir = data_dir.join("catalogs");
    assert!(cat_dir.join("games_catalog.json").is_file());

    let (mut rt, mut app, init_ctx) = make_app(&data_dir)?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::GamesProfiles,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // Pre-condition: synced sentinel game loaded from disk!
    assert!(
        harness.query_by_label_contains("Synced Sentinel Game").is_some(),
        "Synced Sentinel Game should initially appear from persisted catalogs/games_catalog.json"
    );

    // Click Reset Bundled -> confirm destructive dialog (QW-UI-05)!
    let reset_btn = harness
        .query_by_label("Reset Bundled")
        .ok_or("Reset Bundled button not found")?;
    reset_btn.click();
    harness.run_steps(2);
    let confirm_btn = harness
        .query_by_label("Confirm & Apply")
        .ok_or("Confirm & Apply modal button not found for Reset Bundled")?;
    confirm_btn.click();
    harness.run_steps(2);
    rt.stop();

    // W5-1-F01: Persisted synced catalog files MUST be removed from disk!
    assert!(
        !cat_dir.join("games_catalog.json").exists(),
        "Reset Bundled must delete persisted catalogs/games_catalog.json from disk"
    );
    assert!(
        !cat_dir.join("mods_catalog.json").exists(),
        "Reset Bundled must delete persisted catalogs/mods_catalog.json from disk"
    );

    // Simulate app restart: freshly created StudioApp must NOT resurrect Synced Sentinel Game!
    let (mut rt2, mut app2, init_ctx2) = make_app(&data_dir)?;
    app2.configure_view(
        &init_ctx2,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::GamesProfiles,
    );
    let mut harness2 = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app2);
    harness2.run_steps(2);
    assert!(
        harness2.query_by_label_contains("Synced Sentinel Game").is_none(),
        "Synced Sentinel Game must NOT resurrect after restart following Reset Bundled"
    );
    rt2.stop();
    Ok(())
}

#[test]
fn w5_1_f02_audio_view_resyncs_drafts_on_external_engine_updates() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, init_ctx) = make_app(tmp.path())?;
    let engine = rt.handle();
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Audio,
    );

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    // Initial hydration (sets AudioViewState::initialized = true with default values)
    harness.run_steps(2);

    // Simulate external change (e.g. `ctl easy preset eco` + `ctl backup import` changing haptics & mic_dsp)
    engine.request(|reply| EngineCommand::SetEasyPreset {
        preset: EasyPresetId::Eco,
        reply: Some(reply),
    })?;
    let mut custom_haptics = engine.snapshot().settings.haptics.clone();
    custom_haptics.haptics_gain = 1.85;
    custom_haptics.crossover_hz = 220.0;
    engine.request(|reply| EngineCommand::UpdateHapticsConfig {
        config: Box::new(custom_haptics),
        reply: Some(reply),
    })?;
    let custom_mic = MicDspConfig {
        enabled: true,
        hpf_cutoff_hz: 175.0,
        boost_db: 9.0,
        ..Default::default()
    };
    engine.request(|reply| EngineCommand::UpdateMicDspConfig {
        config: custom_mic,
        reply: Some(reply),
    })?;
    let custom_a2t = AudioTriggerConfig {
        enabled: false,
        threshold: 0.62,
        ..AudioTriggerConfig::default()
    };
    engine.request(|reply| EngineCommand::UpdateAudioTriggerConfig {
        config: custom_a2t,
        reply: Some(reply),
    })?;

    let pre_snap = engine.snapshot();
    let pre_hpf = pre_snap.settings.haptics.hpf_subsonic_enabled;
    let pre_mic_en = pre_snap.settings.mic_dsp.enabled;
    let pre_a2t_en = pre_snap.a2t_config.enabled;

    // Toggle ONE unrelated checkbox in each section (`28 Hz` HPF, `Enable Mic DSP`, `Enable Audio-to-Trigger Recoil`)!
    let hpf_cb = harness
        .query_by_label_contains("28 Hz")
        .ok_or("28 Hz Subsonic HPF checkbox not found")?;
    hpf_cb.click();
    harness.run_steps(2);

    let mic_cb = harness
        .query_by_label("Enable Mic DSP")
        .ok_or("Enable Mic DSP checkbox not found")?;
    mic_cb.click();
    harness.run_steps(2);

    let a2t_cb = harness
        .query_by_label("Enable Audio-to-Trigger Recoil")
        .ok_or("Enable Audio-to-Trigger Recoil checkbox not found")?;
    a2t_cb.click();
    let final_snap = wait_engine_until(Some(&mut harness), &engine, |s| {
        s.settings.haptics.hpf_subsonic_enabled != pre_hpf
            && s.settings.mic_dsp.enabled != pre_mic_en
            && s.a2t_config.enabled != pre_a2t_en
    });
    rt.stop();

    // Non-vacuous check: clicks MUST have actually toggled each checkbox!
    assert_ne!(
        final_snap.settings.haptics.hpf_subsonic_enabled, pre_hpf,
        "28 Hz Subsonic HPF checkbox click must actually toggle hpf_subsonic_enabled"
    );
    assert_ne!(
        final_snap.settings.mic_dsp.enabled, pre_mic_en,
        "Enable Mic DSP checkbox click must actually toggle mic_dsp.enabled"
    );
    assert_ne!(
        final_snap.a2t_config.enabled, pre_a2t_en,
        "Enable Audio-to-Trigger Recoil checkbox click must actually toggle a2t_config.enabled"
    );

    assert!(
        (final_snap.settings.haptics.haptics_gain - 1.85).abs() < 1e-3,
        "W5-1-F02: toggling HPF checkbox must NOT clobber external haptics_gain=1.85 (got {})",
        final_snap.settings.haptics.haptics_gain
    );
    assert!(
        (final_snap.settings.haptics.crossover_hz - 220.0).abs() < 1e-3,
        "W5-1-F02: toggling HPF checkbox must NOT clobber external crossover_hz=220.0 (got {})",
        final_snap.settings.haptics.crossover_hz
    );
    assert!(
        (final_snap.settings.mic_dsp.hpf_cutoff_hz - 175.0).abs() < 1e-3,
        "W5-1-F02: toggling Enable Mic DSP must NOT clobber external mic hpf_cutoff_hz=175.0 (got {})",
        final_snap.settings.mic_dsp.hpf_cutoff_hz
    );
    assert!(
        (final_snap.settings.mic_dsp.boost_db - 9.0).abs() < 1e-3,
        "W5-1-F02: toggling Enable Mic DSP must NOT clobber external mic boost_db=9.0 (got {})",
        final_snap.settings.mic_dsp.boost_db
    );
    assert!(
        (final_snap.a2t_config.threshold - 0.62).abs() < 1e-3,
        "W5-1-F02: toggling A2T enabled must NOT clobber external a2t threshold=0.62 (got {})",
        final_snap.a2t_config.threshold
    );
    Ok(())
}

#[test]
fn w5_1_f03_services_view_resyncs_on_external_settings_update() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, init_ctx) = make_app(tmp.path())?;
    let engine = rt.handle();
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::OverlayGuide,
    );

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // Externally update overlay_port & dsx_ttl_seconds via UpdateSettings (as backup import would).
    let mut settings = engine.snapshot().settings.clone();
    settings.overlay_port = 18765;
    settings.dsx_ttl_seconds = 14.0;
    engine.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(settings),
        reply: Some(reply),
    })?;
    wait_engine_until(None, &engine, |s| s.settings.overlay_port == 18765);
    harness.run_steps(2);

    let labels = collect_all_labels(&harness);
    let has_new_port = labels.iter().any(|(t, _)| t.contains("18765"));

    // Also switch to DSX tab and verify dsx_ttl_draft resynced to 14!
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Dsx,
    );
    harness.run_steps(2);
    let dsx_labels = collect_all_labels(&harness);
    let has_new_ttl = dsx_labels.iter().any(|(t, _)| t == "14" || t == "14.0");
    rt.stop();

    assert!(
        has_new_port,
        "W5-1-F03: Overlay tab must resync overlay_port=18765 from updated EngineSnapshot"
    );
    assert!(
        has_new_ttl,
        "W5-1-F03: DSX tab must resync dsx_ttl_draft=14 from updated EngineSnapshot (labels={:?})",
        dsx_labels.iter().map(|(l, _)| l).collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn w5_3_f01_cyrillic_clone_active_creates_distinct_profiles_without_overwrite() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, init_ctx) = make_app(tmp.path())?;
    let engine = rt.handle();
    let initial_count = engine.snapshot().profiles.len();

    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::GamesProfiles,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    for ru_name in ["Шутер", "Гонки"] {
        let input = harness
            .query_by_label(ds5_gui::Tr::NewCloneProfileLabel.get(Lang::Ru))
            .ok_or("New / Clone Profile input not found")?;
        input.click();
        input.type_text(ru_name);
        harness.run_steps(1);
        let clone_btn = harness
            .query_by_label(ds5_gui::Tr::CloneActiveBtn.get(Lang::Ru))
            .ok_or("Clone Active button not found")?;
        clone_btn.click();
        for _ in 0..15 {
            harness.run_steps(1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let snap = engine.snapshot();
    rt.stop();

    assert_eq!(
        snap.profiles.len(),
        initial_count + 2,
        "W5-3-F01: cloning 'Шутер' and 'Гонки' must create 2 distinct profiles, not overwrite '_____' (profiles={:?})",
        snap.profiles
            .iter()
            .map(|p| (&p.id, &p.name))
            .collect::<Vec<_>>()
    );
    let p_shooter = snap.profiles.iter().find(|p| p.name == "Шутер");
    let p_racing = snap.profiles.iter().find(|p| p.name == "Гонки");
    assert!(
        p_shooter.is_some() && p_racing.is_some(),
        "Both 'Шутер' and 'Гонки' profiles must survive cloning"
    );
    if let (Some(a), Some(b)) = (p_shooter, p_racing) {
        assert_ne!(a.id, b.id, "Cloned Cyrillic profile IDs must be distinct");
        assert!(
            !a.id.chars().all(|c| c == '_') && !b.id.chars().all(|c| c == '_'),
            "Slugs should not degenerate into all underscores: '{}' vs '{}'",
            a.id,
            b.id
        );
    }
    Ok(())
}

#[test]
fn w5_3_f02_long_profile_title_never_overlaps_activate_or_delete_buttons() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, _unused_app, init_ctx) = make_app(tmp.path())?;
    let engine = rt.handle();

    let base = engine
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("default profile missing")?;

    let mut long_en = base.clone();
    long_en.id = "long_title_en".into();
    long_en.name =
        "Very Long Racing Endurance Adaptive Trigger Profile With Maximum 78 Char Title".into();
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(long_en),
        reply: Some(reply),
    })?;

    let mut long_ru = base;
    long_ru.id = "long_title_ru".into();
    long_ru.name =
        "Максимально Длинный Русский Профиль Адаптивных Курков И Хаптики DualSense Edge".into();
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(long_ru),
        reply: Some(reply),
    })?;
    wait_engine_until(None, &engine, |s| {
        s.profiles.iter().any(|p| p.id == "long_title_ru")
    });

    for (size, ppp) in [
        (egui::vec2(1280.0, 800.0), 1.0_f32),
        (egui::vec2(1280.0, 800.0), 1.5_f32),
        (egui::vec2(860.0, 600.0), 1.5_f32),
    ] {
        let mut harness = Harness::builder()
            .with_size(size)
            .with_pixels_per_point(ppp)
            .with_context_setup(configure_cyrillic_fonts)
            .with_accessibility_check(false)
            .build_ui_state(
                |ui, state: &mut StudioApp| state.render_ui(ui),
                StudioApp::new_with_env(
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
                    GuiEnv {
                        data_dir: Some(tmp.path().to_path_buf()),
                        ..GuiEnv::default()
                    },
                ),
            );
        let ctx = harness.ctx.clone();
        harness.state_mut().configure_view(
            &ctx,
            StudioTheme::Ps5Dark,
            Lang::Ru,
            UiMode::Pro,
            StudioTab::GamesProfiles,
        );
        harness.run_steps(2);

        let all = collect_all_labels(&harness);
        for needle in ["Very Long Racing Endurance", "Максимально Длинный Русский"] {
            let (_, title_rect) = all
                .iter()
                .find(|(lbl, _)| lbl.contains(needle))
                .ok_or_else(|| format!("long profile title '{needle}' not found"))?;

            for (lbl, rect) in &all {
                if matches!(
                    lbl.as_str(),
                    "Activate" | "Delete" | "ACTIVE" | "Активировать" | "Удалить" | "АКТИВЕН"
                ) {
                    let area = rect_overlap_area(*title_rect, *rect);
                    assert!(
                        area <= 0.01,
                        "W5-3-F02: '{needle}' overlaps '{lbl}' by {area:.1} px^2 at size={size:?} ppp={ppp} (title={title_rect:?}, btn={rect:?})"
                    );
                }
            }
        }
    }

    rt.stop();
    Ok(())
}

#[test]
fn w5_3_f03_language_toggle_clears_stale_localized_toast() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, init_ctx) = make_app(tmp.path())?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Simple,
        StudioTab::Overview,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // Trigger Russian Panic Reset toast via Shift+Esc
    harness.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::Escape);
    harness.run_steps(2);
    assert!(
        harness.query_by_label_contains("Стоп-сброс выполнен").is_some(),
        "Expected Russian panic toast before language toggle"
    );

    // Toggle RU -> EN
    let lang_btn = harness
        .query_by_label("RU")
        .ok_or("RU language toggle button not found")?;
    lang_btn.click();
    harness.run_steps(2);

    assert!(
        harness.query_by_label_contains("Стоп-сброс выполнен").is_none(),
        "W5-3-F03: stale Russian toast must not persist after switching UI language to EN"
    );
    rt.stop();
    Ok(())
}
