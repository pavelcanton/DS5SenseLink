use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ds5_audio::HapticsMode;
use ds5_core::{
    DynamicLightbarMode, EngineCommand, EngineConfig, EngineHandle, EngineRuntime, EngineSnapshot,
    ReactiveTriggerConfig, TriggerDetentsConfig,
};
use ds5_gui::human_error::{
    build_full_recipe_from_snapshot, format_dongle_firmware, sanitize_version_label,
    validated_mod_page_url,
};
use ds5_gui::{
    GuiEnv, Lang, RendererChoice, StudioApp, StudioLaunchConfig, StudioTab, StudioTheme, Tr,
    UiMode, configure_cyrillic_fonts, snapshot_ui_changed,
};
use ds5_mods::ModCatalogEntry;
use ds5_overlay::OverlayServerHandle;
use ds5_protocol::recipes::{decode_recipe, encode_recipe};
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestAppBundle {
    rt: EngineRuntime,
    app: StudioApp,
    ctx: egui::Context,
    shut_req: Arc<AtomicBool>,
}

fn make_app_with_mode(
    tmp: &tempfile::TempDir,
    mode: ConnectionMode,
    tray_close_to_background: bool,
) -> Result<TestAppBundle, Box<dyn std::error::Error>> {
    let mock = Arc::new(MockTransport::new(mode));
    let rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let init_ctx = egui::Context::default();
    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));
    let app = StudioApp::new_with_env(
        &init_ctx,
        StudioLaunchConfig {
            engine: rt.handle(),
            overlay: OverlayServerHandle::new(),
            show_request: Arc::clone(&show_req),
            shutdown_request: Arc::clone(&shut_req),
            renderer: RendererChoice::Auto,
            zip_picker: None,
        },
        None,
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            http_fetcher: None,
            tray_close_to_background,
        },
    );
    Ok(TestAppBundle {
        rt,
        app,
        ctx: init_ctx,
        shut_req,
    })
}

fn wait_until(
    engine: &EngineHandle,
    mut pred: impl FnMut(&EngineSnapshot) -> bool,
) -> Arc<EngineSnapshot> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let snap = engine.snapshot();
        if pred(&snap) || Instant::now() >= deadline {
            return snap;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn collect_texts(harness: &Harness<'_, StudioApp>) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![harness.kittest_state().root()];
    while let Some(node) = stack.pop() {
        if let Some(lbl) = node.value().or_else(|| node.label()) {
            out.push(lbl.to_string());
        }
        for child in node.children() {
            stack.push(child);
        }
    }
    out
}

fn max_logical_right_x(harness: &Harness<'_, StudioApp>) -> f64 {
    let ppp = f64::from(harness.ctx.pixels_per_point().max(1.0));
    let mut max_x = 0.0_f64;
    let mut stack = vec![harness.kittest_state().root()];
    while let Some(node) = stack.pop() {
        if let Some(b) = node.bounding_box()
            && b.x1.is_finite()
        {
            let lx = b.x1 / ppp;
            if lx > max_x {
                max_x = lx;
            }
        }
        for child in node.children() {
            stack.push(child);
        }
    }
    max_x
}

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

#[test]
fn p0_event_driven_repaint_watcher_wakes_immediately_paces_bursts_and_is_idle_silent() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let TestAppBundle {
        mut rt,
        mut app,
        ctx,
        ..
    } = make_app_with_mode(&tmp, ConnectionMode::Mock, false)?;
    let engine = rt.handle();

    // Let initial boot snapshots settle before attaching repaint counter.
    std::thread::sleep(Duration::from_millis(60));

    let repaints = Arc::new(AtomicUsize::new(0));
    let pending_frame = Arc::new(AtomicBool::new(false));
    let repaints_cb = Arc::clone(&repaints);
    let pending_cb = Arc::clone(&pending_frame);
    ctx.set_request_repaint_callback(move |_info| {
        repaints_cb.fetch_add(1, Ordering::AcqRel);
        pending_cb.store(true, Ordering::Release);
    });

    // Helper mimicking eframe consuming a requested frame so egui re-arms request_repaint_callback.
    let pump_if_requested = |ctx: &egui::Context, flag: &AtomicBool| {
        if flag.swap(false, Ordering::AcqRel) {
            let mut out = ctx.run_ui(egui::RawInput::default(), |_| {});
            out.textures_delta.clear();
        }
    };

    app.start_repaint_watcher(ctx.clone());

    // 1. Idle period: zero visual changes -> zero repaints (PERF-008 / PERF-014)!
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(
        repaints.load(Ordering::Acquire),
        0,
        "PERF-008/PERF-014: idle controller must emit 0 repaints"
    );

    // 2. Single-step trigger change (l2: 0 -> 1) must wake event-driven watcher far below old 250 ms poll lag!
    let t0 = Instant::now();
    engine.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            l2: Some(1),
            ..SimulatedInputPatch::default()
        },
    })?;
    let deadline = Instant::now() + Duration::from_millis(120);
    while repaints.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let first_wake_ms = t0.elapsed().as_millis();
    assert!(
        repaints.load(Ordering::Acquire) >= 1,
        "l2 0->1 must wake repaint watcher immediately"
    );
    assert!(
        first_wake_ms < 80,
        "Event-driven repaint watcher should wake rapidly (got {first_wake_ms} ms; old polling lag was 250 ms)"
    );
    pump_if_requested(&ctx, &pending_frame);

    // 3. Sustained high-frequency burst (50 rapid trigger updates) must be paced <= 60 Hz
    //    (coalesced cleanly, never flooding 1:1) while still emitting trailing repaint for l2=250.
    std::thread::sleep(Duration::from_millis(25));
    pump_if_requested(&ctx, &pending_frame);
    let before_burst = repaints.load(Ordering::Acquire);
    let burst_start = Instant::now();
    for step in 1u8..=50 {
        let _ = engine.send(EngineCommand::SimulateMockInput {
            patch: SimulatedInputPatch {
                l2: Some(step.saturating_mul(5)),
                ..SimulatedInputPatch::default()
            },
        });
        if step % 5 == 0 {
            std::thread::sleep(Duration::from_millis(4));
        }
        pump_if_requested(&ctx, &pending_frame);
    }
    wait_until(&engine, |s| s.input.l2 == 250);
    let settle_until = Instant::now() + Duration::from_millis(45);
    while Instant::now() < settle_until {
        pump_if_requested(&ctx, &pending_frame);
        std::thread::sleep(Duration::from_millis(2));
    }
    let burst_elapsed_ms = burst_start.elapsed().as_millis() as usize;
    let burst_repaints = repaints.load(Ordering::Acquire) - before_burst;
    let max_60hz_frames = (burst_elapsed_ms / 16) + 3;
    assert!(
        burst_repaints >= 2 && burst_repaints <= max_60hz_frames && burst_repaints < 40,
        "Sustained 50-update burst ({burst_elapsed_ms} ms) must pace <= 60 Hz (got {burst_repaints} repaints, ceiling={max_60hz_frames})"
    );

    // 4. Stopping engine wakes watcher immediately and Drop joins cleanly.
    pump_if_requested(&ctx, &pending_frame);
    let before_stop = repaints.load(Ordering::Acquire);
    rt.stop();
    let stop_deadline = Instant::now() + Duration::from_millis(120);
    while repaints.load(Ordering::Acquire) == before_stop && Instant::now() < stop_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        repaints.load(Ordering::Acquire) > before_stop,
        "Engine shutdown must wake repaint watcher immediately"
    );
    drop(app);
    Ok(())
}

#[test]
fn p0_visual_input_and_snapshot_ui_changed_exhaustive_audit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let TestAppBundle { mut rt, .. } = make_app_with_mode(&tmp, ConnectionMode::Mock, false)?;
    let base = (*rt.handle().snapshot()).clone();

    // 1. Every single step 0..=255 of L2 and R2 must trigger repaint (zero deadband!).
    for val in 0u8..255 {
        let mut a = base.clone();
        let mut b = base.clone();
        a.input.l2 = val;
        b.input.l2 = val + 1;
        assert!(
            snapshot_ui_changed(&a, &b),
            "L2 step {val}->{} must trigger repaint",
            val + 1
        );

        let mut c = base.clone();
        let mut d = base.clone();
        c.input.r2 = val;
        d.input.r2 = val + 1;
        assert!(
            snapshot_ui_changed(&c, &d),
            "R2 step {val}->{} must trigger repaint",
            val + 1
        );
    }

    // 2. Trigger actuator feedback status bytes, sticks, buttons, dpad, touchpad, gyro, accel, euler, haptics RMS/FFT!
    let mut l2_fb = base.clone();
    l2_fb.input.l2_feedback_status = base.input.l2_feedback_status.wrapping_add(1);
    assert!(snapshot_ui_changed(&base, &l2_fb), "l2_feedback_status must trigger repaint");

    let mut r2_fb = base.clone();
    r2_fb.input.r2_feedback_status = base.input.r2_feedback_status.wrapping_add(1);
    assert!(snapshot_ui_changed(&base, &r2_fb), "r2_feedback_status must trigger repaint");

    let mut stick = base.clone();
    stick.input.lx = base.input.lx.saturating_add(2);
    assert!(snapshot_ui_changed(&base, &stick), "stick delta must trigger repaint");

    let mut btn = base.clone();
    btn.input.buttons_0 ^= 0x20;
    assert!(snapshot_ui_changed(&base, &btn), "button press must trigger repaint");

    let mut gyro = base.clone();
    gyro.input.gyro[0] = base.input.gyro[0].saturating_add(120);
    assert!(snapshot_ui_changed(&base, &gyro), "gyro movement must trigger repaint");

    let mut accel = base.clone();
    accel.input.accel[1] = base.input.accel[1].saturating_add(256);
    assert!(snapshot_ui_changed(&base, &accel), "accel movement must trigger repaint");

    let mut euler = base.clone();
    euler.imu_euler_deg[0] += 0.6;
    assert!(snapshot_ui_changed(&base, &euler), "euler tilt must trigger repaint");

    let mut rms = base.clone();
    rms.haptics_status.vcm_rms_left = 0.25;
    assert!(snapshot_ui_changed(&base, &rms), "haptics VCM RMS must trigger repaint");

    let mut fft = base.clone();
    fft.haptics_status.spectrum_16[4] = 0.42;
    assert!(snapshot_ui_changed(&base, &fft), "haptics FFT spectrum must trigger repaint");

    // 3. Idle tick: seq + sensor_timestamp + steady jitter sample_count must NOT trigger repaint!
    let mut steady_a = base.clone();
    steady_a.jitter.sample_count = 100;
    steady_a.jitter.polling_hz = 250.1;
    steady_a.jitter.p99_us = 4100;
    let mut steady_b = steady_a.clone();
    steady_b.input.seq = steady_b.input.seq.wrapping_add(1);
    steady_b.input.sensor_timestamp = steady_b.input.sensor_timestamp.wrapping_add(4000);
    steady_b.jitter.sample_count = 101;
    steady_b.jitter.polling_hz = 250.2;
    steady_b.jitter.p99_us = 4110;
    assert!(
        !snapshot_ui_changed(&steady_a, &steady_b),
        "PERF-008: idle seq/timestamp/steady-jitter ticks must emit 0 repaints"
    );

    rt.stop();
    Ok(())
}

#[test]
fn bug1_ctl_stop_emits_close_without_cancel_close_even_in_tray_mode() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let TestAppBundle {
        mut rt,
        mut app,
        ctx,
        shut_req,
    } = make_app_with_mode(&tmp, ConnectionMode::Mock, true)?;

    // 1. In tray mode while running, window [X] (`close_requested = true`) hides to tray with CancelClose + Visible(false).
    let mut raw_close_x = egui::RawInput::default();
    raw_close_x
        .viewports
        .entry(egui::ViewportId::ROOT)
        .or_default()
        .events
        .push(egui::ViewportEvent::Close);
    let mut out_tray = ctx.run_ui(raw_close_x.clone(), |ui| {
        assert!(!app.process_viewport_lifecycle(ui.ctx()));
    });
    out_tray.textures_delta.clear();
    let tray_cmds = &out_tray.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(
        tray_cmds.contains(&egui::ViewportCommand::CancelClose)
            && tray_cmds.contains(&egui::ViewportCommand::Visible(false)),
        "Tray [X] while running must emit CancelClose + Visible(false), got {tray_cmds:?}"
    );
    assert!(
        !tray_cmds.contains(&egui::ViewportCommand::Close),
        "Tray [X] while running must NOT emit Close"
    );

    // 2. When `shutdown_request` (`ctl stop`) is set, emit ONLY `Close` and NEVER `CancelClose`!
    shut_req.store(true, Ordering::Release);
    let mut out_stop = ctx.run_ui(raw_close_x, |ui| {
        assert!(app.process_viewport_lifecycle(ui.ctx()));
    });
    out_stop.textures_delta.clear();
    let stop_cmds = &out_stop.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(
        stop_cmds.contains(&egui::ViewportCommand::Close),
        "ctl stop must emit ViewportCommand::Close, got {stop_cmds:?}"
    );
    assert!(
        !stop_cmds.contains(&egui::ViewportCommand::CancelClose),
        "BUG-1 regression: ctl stop must NEVER emit ViewportCommand::CancelClose before Close! got {stop_cmds:?}"
    );

    // 3. Also verify `!snap.running` path with `shutdown_request = false`.
    shut_req.store(false, Ordering::Release);
    rt.stop();
    let mut out_stopped_engine = ctx.run_ui(egui::RawInput::default(), |ui| {
        assert!(app.process_viewport_lifecycle(ui.ctx()));
    });
    out_stopped_engine.textures_delta.clear();
    let eng_cmds = &out_stopped_engine.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(eng_cmds.contains(&egui::ViewportCommand::Close));
    assert!(!eng_cmds.contains(&egui::ViewportCommand::CancelClose));
    Ok(())
}

#[test]
fn bug2_ds5_dongle_firmware_never_renders_double_v() {
    assert_eq!(format_dongle_firmware("v0.8.0"), "v0.8.0");
    assert_eq!(format_dongle_firmware("V0.8.0"), "v0.8.0");
    assert_eq!(format_dongle_firmware("0.8.0"), "v0.8.0");
    assert_eq!(format_dongle_firmware("vv0.8.0"), "v0.8.0");
    assert_eq!(format_dongle_firmware("1.4.5.2"), "v1.4.5.2");
    assert_eq!(format_dongle_firmware(""), "RO");
}

#[test]
fn bug3_mod_hub_preserves_four_part_version_1_4_5_2_without_ip_redaction() -> TestResult {
    assert_eq!(sanitize_version_label("1.4.5.2"), "1.4.5.2");
    assert_eq!(sanitize_version_label("v0.8.4\r\n"), "v0.8.4");
    assert_eq!(sanitize_version_label("2.1.0-rc.1"), "2.1.0-rc.1");
    let scrubbed = sanitize_version_label(r"C:\Users\Will\Desktop\bad");
    assert!(
        !scrubbed.contains("Will"),
        "Free-text path in version field must still be PII-scrubbed, got '{scrubbed}'"
    );

    // UI verification in Mod Hub for bundled `dualsense4GTA5 (Legacy)` ("1.4.5.2")!
    let tmp = tempfile::tempdir()?;
    let TestAppBundle {
        mut rt,
        mut app,
        ctx: init_ctx,
        ..
    } = make_app_with_mode(&tmp, ConnectionMode::Mock, false)?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    let search = harness
        .query_by_label_contains("Mod Hub Catalog")
        .ok_or("Mod Hub search missing")?;
    search.click();
    search.type_text("dualsense4GTA5");
    harness.run_steps(2);

    let texts = collect_texts(&harness);
    assert!(
        texts.iter().any(|t| t.contains("1.4.5.2")),
        "Mod Hub must display 1.4.5.2 verbatim, got: {texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t.contains("<ip>")),
        "BUG-3 regression: Mod Hub must NOT over-redact 1.4.5.2 into <ip>: {texts:?}"
    );
    rt.stop();
    Ok(())
}

#[test]
fn bug4_mock_mode_l2_r2_sliders_have_generous_track_width() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let TestAppBundle {
        mut rt,
        mut app,
        ctx: init_ctx,
        ..
    } = make_app_with_mode(&tmp, ConnectionMode::Mock, false)?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Simple,
        StudioTab::Overview,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    for slider_lbl in ["L2", "R2"] {
        let node = harness
            .query_by_role_and_label(egui::accesskit::Role::Slider, slider_lbl)
            .ok_or_else(|| format!("Mock-mode {slider_lbl} slider missing in Simple Mode"))?;
        let rect = node.rect();
        let width = rect.width();
        assert!(
            width >= 80.0,
            "BUG-4 regression: Mock-mode {slider_lbl} slider collapsed to width {width:.1} px (expected >= 80 px)"
        );
    }

    rt.stop();
    Ok(())
}

#[test]
fn polish_language_switch_clears_trigger_lab_notice_and_fixes_ru_leaks_and_1180_layout()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let TestAppBundle {
        mut rt,
        mut app,
        ctx: init_ctx,
        ..
    } = make_app_with_mode(&tmp, ConnectionMode::Mock, false)?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::Triggers,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // 1. Export recipe in RU Trigger Lab -> Russian notice appears -> switch to EN -> zero Cyrillic leaks!
    let export_btn = harness
        .query_by_label(Tr::ExportBtn.get(Lang::Ru))
        .ok_or("RU Export button missing")?;
    export_btn.click();
    harness.run_steps(2);
    assert!(
        collect_texts(&harness)
            .iter()
            .any(|t| t.contains("Рецепт DSB экспортирован")),
        "Expected Russian recipe export notice before language switch"
    );

    let lang_btn = harness
        .query_by_label("RU")
        .ok_or("Top-bar RU language switch button missing")?;
    lang_btn.click();
    harness.run_steps(2);
    let en_texts = collect_texts(&harness);
    assert!(
        !en_texts.iter().any(|t| has_cyrillic(t)),
        "Switching RU->EN in Trigger Lab must clear Cyrillic export notice, leaked: {:?}",
        en_texts
            .iter()
            .filter(|t| has_cyrillic(t))
            .collect::<Vec<_>>()
    );

    // 2. Check RU Simple Mode & RU Pro Audio & RU Licenses modal for zero leaked English strings!
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Simple,
        StudioTab::Overview,
    );
    harness.run_steps(2);
    let simple_ru = collect_texts(&harness);
    assert!(simple_ru.iter().any(|t| t.contains("L2 (сплошная)")));
    assert!(simple_ru.iter().any(|t| t.contains("R2 (пунктир)")));
    for forbidden in ["L2 (Solid)", "R2 (Dashed)", "Bat:", "AUTO"] {
        assert!(
            !simple_ru.iter().any(|t| t == forbidden || t.contains(forbidden)),
            "RU Simple Mode leaked English string '{forbidden}': {simple_ru:?}"
        );
    }

    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::Audio,
    );
    harness.run_steps(2);
    let audio_ru = collect_texts(&harness);
    assert!(audio_ru.iter().any(|t| t.contains("ФВЧ (Гц)")));
    for forbidden in ["HPF Hz", "Open dBFS", "Close dBFS", "Boost dB"] {
        assert!(
            !audio_ru.iter().any(|t| t.contains(forbidden)),
            "RU Audio Mic DSP leaked English label '{forbidden}'"
        );
    }

    // 3. Check RU Licenses modal subtitle is localized
    let lic_btn = harness
        .query_by_label(Tr::LicensesBtn.get(Lang::Ru))
        .ok_or("RU Licenses button missing")?;
    lic_btn.click();
    harness.run_steps(2);
    let lic_ru = collect_texts(&harness);
    assert!(
        lic_ru
            .iter()
            .any(|t| t.contains("лицензии сторонних библиотек")),
        "RU Licenses modal subtitle must be localized"
    );
    harness.key_press(egui::Key::Escape);
    harness.run_steps(2);

    // 4. Verify Pro Overview at default 1180x660 in BOTH RU and EN fits cleanly without right-edge overflow!
    for lang in [Lang::Ru, Lang::En] {
        let ctx = harness.ctx.clone();
        harness.state_mut().configure_view(
            &ctx,
            StudioTheme::Ps5Dark,
            lang,
            UiMode::Pro,
            StudioTab::Overview,
        );
        harness.run_steps(2);
        let rx = max_logical_right_x(&harness);
        assert!(
            rx <= 1181.0,
            "Pro Overview ({lang:?}) overflowed 1180px width: max_x={rx:.1}"
        );
    }

    rt.stop();
    Ok(())
}

#[test]
fn parity_custom_scan_dirs_per_game_yield_nexus_page_btn_and_full_dsb2_recipe_export() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let TestAppBundle {
        mut rt,
        mut app,
        ctx: init_ctx,
        ..
    } = make_app_with_mode(&tmp, ConnectionMode::Mock, false)?;
    let engine = rt.handle();

    // 1. Custom Scan Dirs editor + Per-Game Yield toggle in Tab 5 (Games & Profiles)
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::GamesProfiles,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // Enter valid local directory (`D:\Games`) -> persisted to settings.custom_scan_dirs!
    let custom_dir_str = r"D:\Games".to_string();
    let scan_input = harness
        .query_by_label(Tr::CustomScanDirsLabel.get(Lang::En))
        .ok_or("Custom scan dirs input missing")?;
    scan_input.click();
    scan_input.type_text(&custom_dir_str);
    harness.run_steps(1);
    harness
        .query_by_label(Tr::AddScanDirBtn.get(Lang::En))
        .ok_or("Add Folder button missing")?
        .click();
    harness.run_steps(2);
    let snap_after_add = wait_until(&engine, |s| {
        s.settings
            .custom_scan_dirs
            .iter()
            .any(|d| d == &custom_dir_str)
    });
    assert_eq!(
        snap_after_add.settings.custom_scan_dirs,
        vec![custom_dir_str]
    );

    // Remove the added custom scan dir via UI Remove button
    harness.run_steps(2);
    let rm_btn = harness
        .query_by_label_contains("Remove ")
        .ok_or("Custom scan dir Remove button missing")?;
    rm_btn.click();
    harness.run_steps(2);
    let snap_after_rm = wait_until(&engine, |s| s.settings.custom_scan_dirs.is_empty());
    assert!(snap_after_rm.settings.custom_scan_dirs.is_empty());

    // Reject UNC network path cleanly (input was cleared after successful Add above)
    let scan_input = harness
        .query_by_label(Tr::CustomScanDirsLabel.get(Lang::En))
        .ok_or("Custom scan dirs input missing")?;
    scan_input.click();
    scan_input.type_text(r"\\evil-server\share");
    harness.run_steps(1);
    harness
        .query_by_label(Tr::AddScanDirBtn.get(Lang::En))
        .ok_or("Add Folder button missing")?
        .click();
    harness.run_steps(2);
    assert!(
        engine.snapshot().settings.custom_scan_dirs.is_empty(),
        "UNC path must be rejected from custom_scan_dirs"
    );

    // Per-Game Yield toggle for Red Dead Redemption 2 (`rdr2` is in default direct_hid_yield_games)
    assert!(
        engine
            .snapshot()
            .settings
            .direct_hid_yield_games
            .iter()
            .any(|g| g == "rdr2")
    );
    let g_search = harness
        .query_by_label_contains("Games Catalog")
        .ok_or("Games search input missing")?;
    g_search.click();
    g_search.type_text("Red Dead Redemption 2");
    harness.run_steps(2);
    let yield_cb = harness
        .query_by_label_contains("Yield HID (rdr2)")
        .ok_or("RDR2 Yield HID toggle missing")?;
    yield_cb.click();
    harness.run_steps(2);
    let snap_no_yield = wait_until(&engine, |s| {
        !s.settings
            .direct_hid_yield_games
            .iter()
            .any(|g| g == "rdr2")
    });
    assert!(
        !snap_no_yield
            .settings
            .direct_hid_yield_games
            .iter()
            .any(|g| g == "rdr2"),
        "Unchecking RDR2 Yield HID must remove 'rdr2' from settings.direct_hid_yield_games"
    );
    let yield_cb2 = harness
        .query_by_label_contains("Yield HID (rdr2)")
        .ok_or("RDR2 Yield HID toggle missing on re-enable")?;
    yield_cb2.click();
    harness.run_steps(2);
    let snap_re_yield = wait_until(&engine, |s| {
        s.settings
            .direct_hid_yield_games
            .iter()
            .any(|g| g == "rdr2")
    });
    assert!(
        snap_re_yield
            .settings
            .direct_hid_yield_games
            .iter()
            .any(|g| g == "rdr2"),
        "Re-checking RDR2 Yield HID must restore 'rdr2' in settings.direct_hid_yield_games"
    );

    // 2. Clickable "Open NexusMods Page" button & strict HTTPS validation
    let evil_entry: ModCatalogEntry = serde_json::from_value(serde_json::json!({
        "id": "bad",
        "name": "Evil",
        "version": "1.0.0",
        "bridge_mode": "dsx_udp",
        "games": [],
        "page_url": "javascript:alert(1)",
        "requires_manual_exec": true
    }))?;
    assert!(validated_mod_page_url(&evil_entry).is_none());

    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    harness.run_steps(2);
    let m_search = harness
        .query_by_label_contains("Mod Hub Catalog")
        .ok_or("Mod Hub search input missing")?;
    m_search.click();
    m_search.type_text("nexus_cp2077_4156");
    harness.run_steps(2);
    let nexus_btn = harness
        .query_all_by_label_contains("Open NexusMods Page (")
        .next()
        .ok_or("Clickable Open NexusMods Page button missing in Mod Hub")?;
    nexus_btn.click();
    harness.run_steps(2);
    assert!(
        collect_texts(&harness)
            .iter()
            .any(|t| t.contains("https://www.nexusmods.com/")),
        "Clicking Open NexusMods Page must trigger safe https://www.nexusmods.com/ launch"
    );

    // 3. Full DSB2 Recipe Export (`player_leds`, `mute_led`, `preserve_audio_haptics`, mixer extras,
    //    and DSB2 `v2_overrides`: `lm`, `td`, `rt`, `hd`) + round-trip decode & engine application!
    let mut prof = engine
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("default profile missing")?;
    prof.id = "full_export_test".into();
    prof.name = "Full Export Test".into();
    prof.player_leds = 0x1F;
    prof.mute_led = 2;
    prof.preserve_audio_haptics = false;
    prof.speaker_volume = Some(144);
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(prof),
        reply: Some(reply),
    })?;
    engine.request(|reply| EngineCommand::SelectProfile {
        profile_id: "full_export_test".into(),
        reply: Some(reply),
    })?;
    engine.send(EngineCommand::SetLedMode {
        mode: DynamicLightbarMode::Rainbow,
        rgb: Some([255, 64, 128]),
    })?;
    engine.send(EngineCommand::UpdateDetentsConfig {
        config: TriggerDetentsConfig {
            enabled: true,
            stops: vec![48, 128, 210],
            intensity: 0.7,
        },
    })?;
    engine.send(EngineCommand::UpdateReactiveConfig {
        config: ReactiveTriggerConfig {
            enabled: true,
            ads_l2_threshold: 110,
            r2_ads_strength: 8,
            r2_hip_strength: 0,
            min_bt_interval_s: 0.25,
        },
    })?;
    let mut hcfg = engine.snapshot().settings.haptics.clone();
    hcfg.haptics_gain = 1.75;
    hcfg.haptics_mode = HapticsMode::TransientCenterDuck;
    engine.request(|reply| EngineCommand::UpdateHapticsConfig {
        config: Box::new(hcfg),
        reply: Some(reply),
    })?;

    let rich_snap = wait_until(&engine, |s| {
        s.selected_profile_id == "full_export_test"
            && s.led_mode == DynamicLightbarMode::Rainbow
            && s.detents_config.enabled
            && s.reactive_config.enabled
            && (s.settings.haptics.haptics_gain - 1.75).abs() < 1e-3
    });

    let exported = build_full_recipe_from_snapshot(&rich_snap);
    let code = encode_recipe(&exported)?;
    assert!(
        code.starts_with("DSB2:"),
        "Full recipe with active DSB2 overrides must export as DSB2:, got: {code}"
    );
    let decoded = decode_recipe(&code)?;
    assert_eq!(decoded.player_leds, 0x1F);
    assert_eq!(decoded.mute_led, 2);
    assert!(!decoded.preserve_audio_haptics);
    assert_eq!(decoded.extras.get("speaker_volume"), Some(&144));
    assert_eq!(
        decoded.v2_overrides.get("lm").and_then(|v| v.as_str()),
        Some("rainbow")
    );
    assert!(decoded.v2_overrides.contains_key("td"));
    assert!(decoded.v2_overrides.contains_key("rt"));
    assert!(decoded.v2_overrides.contains_key("hd"));

    // Round-trip apply the exported DSB2 recipe right back through EngineCommand::ApplyRecipeCode!
    engine.request(|reply| EngineCommand::ApplyRecipeCode {
        code,
        reply: Some(reply),
    })?;

    rt.stop();
    Ok(())
}
