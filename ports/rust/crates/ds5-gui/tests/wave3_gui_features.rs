use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ds5_core::{
    DeckAction, DeckOverrides, EngineCommand, EngineConfig, EngineHandle, EngineRuntime,
    EngineSnapshot, ProfileConfig,
};
use ds5_gui::{
    AutostartController, GuiEnv, HotkeyStatus, Lang, RendererChoice, StudioApp, StudioLaunchConfig,
    StudioPlatformHooks, StudioTab, StudioTheme, Tr, UiMode, configure_cyrillic_fonts,
    snapshot_ui_changed,
};
use ds5_overlay::OverlayServerHandle;
use ds5_protocol::hardware::{BoardRevisionInfo, PlayerLedLayout};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_transport::{
    BtDisconnectBackend, BtDisconnectError, BtDisconnectOutcome, ConnectionMode, MockTransport,
};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn linearize_srgb(c: u8) -> f64 {
    let v = f64::from(c) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(c: egui::Color32) -> f64 {
    0.2126 * linearize_srgb(c.r())
        + 0.7152 * linearize_srgb(c.g())
        + 0.0722 * linearize_srgb(c.b())
}

fn contrast_ratio(a: egui::Color32, b: egui::Color32) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

struct MockAutostart {
    enabled: AtomicBool,
    fail_next: AtomicBool,
    set_calls: AtomicUsize,
}

impl MockAutostart {
    fn new(initial: bool) -> Self {
        Self {
            enabled: AtomicBool::new(initial),
            fail_next: AtomicBool::new(false),
            set_calls: AtomicUsize::new(0),
        }
    }
}

impl AutostartController for MockAutostart {
    fn is_enabled(&self) -> Result<bool, String> {
        Ok(self.enabled.load(Ordering::Acquire))
    }

    fn set_enabled(&self, enabled: bool) -> Result<bool, String> {
        self.set_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_next.swap(false, Ordering::AcqRel) {
            return Err("mock registry access denied".into());
        }
        self.enabled.store(enabled, Ordering::Release);
        Ok(enabled)
    }
}

struct MockBtBackend;

impl BtDisconnectBackend for MockBtBackend {
    fn disconnect_bt_device(
        &self,
        _bth_addr: u64,
    ) -> Result<BtDisconnectOutcome, BtDisconnectError> {
        Ok(BtDisconnectOutcome {
            masked_mac: "02:11:22:**:**:**".into(),
            radios_tried: 1,
        })
    }
}

fn make_app_with_hooks(
    tmp: &tempfile::TempDir,
    mode: ConnectionMode,
    hooks: StudioPlatformHooks,
) -> Result<(EngineRuntime, StudioApp, egui::Context), Box<dyn std::error::Error>> {
    let mock = Arc::new(MockTransport::new(mode));
    let rt = EngineRuntime::start_with_bt_backend(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
        Arc::new(MockBtBackend),
    )?;
    let init_ctx = egui::Context::default();
    let app = StudioApp::new_with_hooks(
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
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            http_fetcher: None,
            tray_close_to_background: false,
        },
        hooks,
    );
    Ok((rt, app, init_ctx))
}

fn step_async(harness: &mut Harness<'_, StudioApp>, steps: usize) {
    for _ in 0..steps {
        std::thread::sleep(Duration::from_millis(20));
        harness.run_steps(1);
    }
}

fn wait_until(
    engine: &EngineHandle,
    mut pred: impl FnMut(&EngineSnapshot) -> bool,
) -> Arc<EngineSnapshot> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let snap = engine.snapshot();
        if pred(&snap) || Instant::now() >= deadline {
            return snap;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn wave3_slider_rail_and_progress_track_contrast_in_dark_and_light() {
    for theme in [StudioTheme::Ps5Dark, StudioTheme::Ps5Light] {
        let ctx = egui::Context::default();
        theme.apply(&ctx);
        let p = theme.palette();
        let vis = &ctx.global_style().visuals;

        // 0% slider rail uses `widgets.inactive.bg_fill`; buttons keep `weak_bg_fill = p.bg_elevated`
        assert_eq!(
            vis.widgets.inactive.weak_bg_fill, p.bg_elevated,
            "{theme:?}: weak_bg_fill must stay bg_elevated for buttons"
        );
        let rail = vis.widgets.inactive.bg_fill;
        let cr_card = contrast_ratio(rail, p.bg_card);
        let cr_elev = contrast_ratio(rail, p.bg_elevated);
        let cr_text = contrast_ratio(p.text_primary, rail);
        assert!(
            cr_card >= 3.0,
            "{theme:?}: slider rail vs bg_card must be >= 3.0:1, got {cr_card:.2}"
        );
        assert!(
            cr_elev >= 3.0,
            "{theme:?}: slider rail vs inner_frame (bg_elevated) must be >= 3.0:1, got {cr_elev:.2}"
        );
        assert!(
            cr_text >= 4.5,
            "{theme:?}: text_primary over inactive.bg_fill must be >= 4.5:1, got {cr_text:.2}"
        );

        // ProgressBar / TextEdit border contrast over extreme_bg_color
        let border_on_extreme = contrast_ratio(p.border_control, vis.extreme_bg_color);
        assert!(
            border_on_extreme >= 3.0,
            "{theme:?}: border_control vs extreme_bg_color must be >= 3.0:1, got {border_on_extreme:.2}"
        );
    }
}

#[test]
fn wave3_simple_mode_autostart_toggle_and_error_toast() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let auto_ctrl = Arc::new(MockAutostart::new(false));
    let hooks = StudioPlatformHooks {
        autostart_controller: Some(Arc::clone(&auto_ctrl) as Arc<dyn AutostartController>),
        ..StudioPlatformHooks::default()
    };
    let (mut rt, mut app, init_ctx) = make_app_with_hooks(&tmp, ConnectionMode::Usb, hooks)?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Simple,
        StudioTab::Overview,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 720.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Simple,
        StudioTab::Overview,
    );
    harness.run_steps(2);

    let cb = harness
        .query_by_label(Tr::StartWithWindows.get(Lang::En))
        .ok_or("Start with Windows checkbox missing")?;
    cb.click();
    harness.run_steps(2);
    assert!(auto_ctrl.enabled.load(Ordering::Acquire));
    assert_eq!(auto_ctrl.set_calls.load(Ordering::Acquire), 1);

    // Trigger failure path and ensure error toast renders cleanly without panicking
    auto_ctrl.fail_next.store(true, Ordering::Release);
    harness
        .query_by_label(Tr::StartWithWindows.get(Lang::En))
        .ok_or("Start with Windows checkbox missing on second click")?
        .click();
    harness.run_steps(2);
    assert!(
        harness
            .query_by_label_contains("Windows autostart error")
            .is_some(),
        "Autostart error toast must surface cleanly"
    );

    rt.stop();
    Ok(())
}

#[test]
fn wave3_pro_overview_bt_disconnect_power_hotkeys_and_no_empty_dongle_frame() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let hk_state = Arc::new(Mutex::new(HotkeyStatus {
        enabled: true,
        cycle_preset_registered: true,
        toggle_pause_registered: false,
    }));
    let hk_reader_state = Arc::clone(&hk_state);
    let hooks = StudioPlatformHooks {
        hotkey_status_reader: Some(Arc::new(move || {
            hk_reader_state
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default()
        })),
        ..StudioPlatformHooks::default()
    };
    let (mut rt, app, _init_ctx) = make_app_with_hooks(&tmp, ConnectionMode::Bluetooth, hooks)?;
    let engine = rt.handle();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Overview,
    );
    harness.run_steps(2);

    // Empty dongle/advisory frame fix: neither DS5Dongle title nor advisory should render when absent
    assert!(
        harness
            .query_by_label_contains(Tr::Ds5DongleTitle.get(Lang::En))
            .is_none(),
        "DS5Dongle inner_frame must NOT render when no dongle is detected"
    );

    // Multi-Pad P1-P4 detail readout visible
    assert!(
        harness.query_by_label_contains("P2: empty").is_some(),
        "Multi-Pad P2-P4 slot detail badge should be rendered"
    );

    // Real Bluetooth reconnect button + Disconnect BT button visible
    assert!(harness.query_by_label("Bluetooth").is_some());
    let disc_btn = harness
        .query_by_label(Tr::DisconnectBtBtn.get(Lang::En))
        .ok_or("Disconnect BT button missing")?;
    disc_btn.click();
    step_async(&mut harness, 8);
    let snap_after_bt = wait_until(&engine, |s| s.last_bt_disconnect_status.is_some());
    assert!(
        snap_after_bt.last_bt_disconnect_status.is_some(),
        "DisconnectBluetooth should populate last_bt_disconnect_status"
    );
    // Re-layout after `last_bt_disconnect_status` banner renders so subsequent click coords stay aligned.
    harness.run_steps(2);

    // Toggle Power, Battery LED, Hotkeys & Hardware Deck controls, waiting for each
    // async `UpdateSettings` commit to propagate before the next checkbox clones `snap.settings`.
    type SnapCheck = (&'static str, fn(&ds5_core::EngineSnapshot) -> bool);
    let checks: &[SnapCheck] = &[
        (Tr::BatteryLedIndicator.get(Lang::En), |s| {
            s.settings.battery_led_indicator
        }),
        (Tr::BatteryPlayerLeds.get(Lang::En), |s| {
            s.settings.battery_player_leds
        }),
        (Tr::EnableGlobalHotkeys.get(Lang::En), |s| {
            s.settings.hotkeys_enabled
        }),
        (Tr::SystemMuteToggle.get(Lang::En), |s| {
            s.hardware_deck.system_master_muted
        }),
        (Tr::MicMuteToggle.get(Lang::En), |s| {
            s.hardware_deck.mic_muted
        }),
    ];
    for &(lbl, pred) in checks {
        harness
            .query_by_label(lbl)
            .ok_or_else(|| format!("Pro Overview control '{lbl}' missing"))?
            .click();
        harness.run_steps(2);
        let _ = wait_until(&engine, pred);
        harness.run_steps(2);
    }
    let snap = engine.snapshot();
    assert!(snap.settings.battery_led_indicator);
    assert!(snap.settings.battery_player_leds);
    assert!(snap.settings.hotkeys_enabled);
    assert!(snap.hardware_deck.system_master_muted);
    assert!(snap.hardware_deck.mic_muted);

    // Live hotkey status reader reflects dynamic changes
    assert!(
        harness
            .query_by_label_contains("Preset: OK · Pause: —")
            .is_some(),
        "Initial live hotkey status badge missing"
    );
    if let Ok(mut g) = hk_state.lock() {
        g.toggle_pause_registered = true;
    }
    harness.run_steps(2);
    assert!(
        harness
            .query_by_label_contains("Preset: OK · Pause: OK")
            .is_some(),
        "Updated live hotkey status badge missing"
    );

    // Apply Hotkeys button dispatches UpdateSettings cleanly
    harness
        .query_by_label(Tr::ApplyHotkeysBtn.get(Lang::En))
        .ok_or("Apply Hotkeys button missing")?
        .click();
    harness.run_steps(2);

    rt.stop();
    Ok(())
}

#[test]
fn wave3_audio_studio_channel_test_haptic_lpf_eq_presets_and_loopback_controls() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, app, _init_ctx) =
        make_app_with_hooks(&tmp, ConnectionMode::Usb, StudioPlatformHooks::default())?;
    let engine = rt.handle();

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 900.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Audio,
    );
    harness.run_steps(2);

    // Accessible refresh sessions button + Clear Denied PIDs + per_process_audio_follow
    assert!(
        harness
            .query_by_label(Tr::RefreshAudioSessionsHint.get(Lang::En))
            .is_some(),
        "Refresh button must expose AccessKit label"
    );
    harness
        .query_by_label(Tr::ClearDeniedAudioPidsBtn.get(Lang::En))
        .ok_or("Clear Denied PIDs button missing")?
        .click();
    harness
        .query_by_label(Tr::PerProcessAudioFollow.get(Lang::En))
        .ok_or("Auto-follow active game audio checkbox missing")?
        .click();
    harness.run_steps(2);
    let snap = wait_until(&engine, |s| !s.settings.per_process_audio_follow);
    assert!(!snap.settings.per_process_audio_follow);

    // Hardware Haptic LPF toggle
    harness
        .query_by_label(Tr::HapticLpfToggle.get(Lang::En))
        .ok_or("Hardware Haptic LPF checkbox missing")?
        .click();
    harness.run_steps(2);
    let snap = wait_until(&engine, |s| s.haptic_lpf);
    assert!(snap.haptic_lpf);

    // VCM 3-Band EQ Quick Preset + Reset 0 dB
    harness
        .query_by_label("Punchy FPS")
        .ok_or("Punchy FPS EQ preset missing")?
        .click();
    harness.run_steps(2);
    let snap = wait_until(&engine, |s| (s.settings.haptics.eq_punch_db - 5.5).abs() < 0.01);
    assert!((snap.settings.haptics.eq_punch_db - 5.5).abs() < 0.01);

    harness
        .query_by_label("Reset 0 dB")
        .ok_or("Reset 0 dB EQ button missing")?
        .click();
    harness.run_steps(2);
    let snap = wait_until(&engine, |s| s.settings.haptics.eq_punch_db.abs() < 0.01);
    assert!(snap.settings.haptics.eq_punch_db.abs() < 0.01);

    // LiveSinkMode selector buttons present
    for lbl in ["Auto", "USB 4-ch", "BT 0x32"] {
        assert!(
            harness.query_by_label(lbl).is_some(),
            "LiveSinkMode chip '{lbl}' missing"
        );
    }

    // Channel Test toolbar dispatches RunChannelTest & populates status
    harness
        .query_by_label("Haptic L")
        .ok_or("Haptic L channel test button missing")?
        .click();
    step_async(&mut harness, 10);
    let snap = wait_until(&engine, |s| s.last_channel_test_status.is_some());
    assert!(snap.last_channel_test_status.is_some());

    rt.stop();
    Ok(())
}

#[test]
fn wave3_trigger_lab_galloping_machine_and_all_four_deck_zones() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, app, _init_ctx) =
        make_app_with_hooks(&tmp, ConnectionMode::Usb, StudioPlatformHooks::default())?;
    let engine = rt.handle();

    let custom = ProfileConfig {
        id: "deck_zones_test".into(),
        name: "Deck Zones Test".into(),
        description: String::new(),
        left_trigger: ds5_core::TriggerConfig::default(),
        right_trigger: ds5_core::TriggerConfig::default(),
        lightbar_rgb: [0, 112, 243],
        player_leds: 4,
        mute_led: 0,
        preserve_audio_haptics: true,
        speaker_volume: None,
        headphone_volume: None,
        mic_volume: None,
        audio_control: None,
        audio_control2: None,
        led_brightness: None,
        motor_power_reduction: None,
        haptic_lpf: false,
        led_mode: None,
        deck_overrides: Some(DeckOverrides::default()),
        extra: Default::default(),
    };
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom),
        reply: Some(reply),
    })?;
    engine.request(|reply| EngineCommand::SelectProfile {
        profile_id: "deck_zones_test".into(),
        reply: Some(reply),
    })?;

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Triggers,
    );
    harness.run_steps(2);

    // Galloping exposes First Foot & Second Foot; Machine exposes Amp A
    harness
        .query_by_label("0x23 Gallop")
        .ok_or("0x23 Gallop missing")?
        .click();
    harness.run_steps(2);
    assert!(
        harness
            .query_all_by_label("First Foot (0..6)")
            .next()
            .is_some()
    );
    assert!(
        harness
            .query_all_by_label("Second Foot (1..7)")
            .next()
            .is_some()
    );

    harness
        .query_by_label("0x27 Machine")
        .ok_or("0x27 Machine missing")?
        .click();
    harness.run_steps(2);
    assert!(harness.query_all_by_label("Amp A (0..7)").next().is_some());

    // Bind Touchpad Left -> CycleTriggerPreset & verify saved in profile
    harness
        .query_by_label("Touchpad Left")
        .ok_or("Touchpad Left zone button missing")?
        .click();
    harness.run_steps(1);
    harness
        .query_by_label("Cycle Presets")
        .ok_or("Cycle Presets action button missing")?
        .click();
    harness.run_steps(1);
    harness
        .query_by_label("Bind Touchpad Left")
        .ok_or("Bind Touchpad Left button missing")?
        .click();
    step_async(&mut harness, 8);
    let snap_bound = wait_until(&engine, |s| {
        s.profiles
            .iter()
            .find(|p| p.id == "deck_zones_test")
            .and_then(|p| p.deck_overrides.as_ref())
            .is_some_and(|ov| {
                matches!(
                    ov.touchpad_left_zone,
                    DeckAction::CycleTriggerPreset { .. }
                )
            })
    });

    let prof = snap_bound
        .profiles
        .iter()
        .find(|p| p.id == "deck_zones_test")
        .cloned()
        .ok_or("deck_zones_test missing")?;
    let ov = prof.deck_overrides.ok_or("deck_overrides missing")?;
    let expected_presets: Vec<String> = vec![
        "default".into(),
        "fps_shooter".into(),
        "racing_sim".into(),
        "bow_adventure".into(),
    ];
    assert_eq!(
        ov.touchpad_left_zone,
        DeckAction::CycleTriggerPreset {
            presets: expected_presets.clone(),
        },
        "Touchpad Left should be bound to CycleTriggerPreset with real curated profile IDs"
    );
    let snap = engine.snapshot();
    for preset_id in &expected_presets {
        assert!(
            snap.profiles.iter().any(|p| p.id == *preset_id),
            "CycleTriggerPreset entry '{preset_id}' must match a real curated profile"
        );
    }

    rt.stop();
    Ok(())
}

#[test]
fn wave3_save_current_to_profile_and_bounded_json_backup_pickers() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let save_path = tmp.path().join("exported_backup.json");
    let save_path_cb = save_path.clone();
    let open_target: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::new(Mutex::new(None));
    let open_target_cb = Arc::clone(&open_target);

    let hooks = StudioPlatformHooks {
        json_save_picker: Some(Arc::new(move |_| Some(save_path_cb.clone()))),
        json_open_picker: Some(Arc::new(move || {
            open_target_cb.lock().ok().and_then(|g| g.clone())
        })),
        ..StudioPlatformHooks::default()
    };
    let (mut rt, app, _init_ctx) = make_app_with_hooks(&tmp, ConnectionMode::Usb, hooks)?;
    let engine = rt.handle();

    // Create and select a custom editable profile, apply a custom trigger effect & haptic_lpf
    let custom = ProfileConfig {
        id: "editable_save_test".into(),
        name: "Editable Save Test".into(),
        description: String::new(),
        left_trigger: ds5_core::TriggerConfig::default(),
        right_trigger: ds5_core::TriggerConfig::default(),
        lightbar_rgb: [0, 112, 243],
        player_leds: 4,
        mute_led: 0,
        preserve_audio_haptics: true,
        speaker_volume: None,
        headphone_volume: None,
        mic_volume: None,
        audio_control: None,
        audio_control2: None,
        led_brightness: None,
        motor_power_reduction: None,
        haptic_lpf: false,
        led_mode: None,
        deck_overrides: None,
        extra: Default::default(),
    };
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom),
        reply: Some(reply),
    })?;
    engine.request(|reply| EngineCommand::SelectProfile {
        profile_id: "editable_save_test".into(),
        reply: Some(reply),
    })?;
    let _ = engine.send(EngineCommand::SetHapticLpf(true));
    let _ = engine.send(EngineCommand::ApplyManualTrigger {
        side: ds5_protocol::triggers::TriggerSide::Right,
        effect: TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 6,
            strength: 7,
            ..TriggerEffect::off()
        },
        label: "manual_tweak".into(),
        ttl_s: None,
        reply: None,
    });
    wait_until(&engine, |s| {
        s.haptic_lpf && s.right_trigger.mode == TriggerMode::Weapon
    });

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::GamesProfiles,
    );
    harness.run_steps(2);

    // 1. Save Current to Profile
    harness
        .query_by_label(Tr::SaveCurrentToProfileBtn.get(Lang::En))
        .ok_or("Save Current to Profile button missing")?
        .click();
    step_async(&mut harness, 10);
    let updated = wait_until(&engine, |s| {
        s.profiles
            .iter()
            .any(|p| p.id == "editable_save_test" && p.haptic_lpf)
    });
    let saved_prof = updated
        .profiles
        .iter()
        .find(|p| p.id == "editable_save_test")
        .ok_or("editable_save_test missing after save")?;
    assert!(saved_prof.haptic_lpf);
    assert_eq!(saved_prof.right_trigger.mode, TriggerMode::Weapon);

    // 2. Native Save .json writes valid backup JSON to save_path
    harness
        .query_by_label(Tr::SaveBackupJsonBtn.get(Lang::En))
        .ok_or("Save .json button missing")?
        .click();
    step_async(&mut harness, 10);
    assert!(save_path.is_file(), "Save .json must write backup file");
    let raw = std::fs::read_to_string(&save_path)?;
    assert!(raw.contains("dualsense_bridge_config_backup"));

    // 3. Native Open .json rejects > 2 MiB file cleanly
    let huge_path = tmp.path().join("oversized.json");
    std::fs::write(&huge_path, vec![b' '; (2 * 1024 * 1024) + 64])?;
    if let Ok(mut g) = open_target.lock() {
        *g = Some(huge_path);
    }
    harness
        .query_by_label(Tr::OpenBackupJsonBtn.get(Lang::En))
        .ok_or("Open .json button missing")?
        .click();
    step_async(&mut harness, 10);
    assert!(
        harness
            .query_by_label_contains("exceeds 2 MiB safety limit")
            .is_some(),
        "Oversized backup JSON (> 2 MiB) must be rejected cleanly"
    );

    // 4. Native Open .json loads valid backup JSON and opens preview diff modal
    if let Ok(mut g) = open_target.lock() {
        *g = Some(save_path);
    }
    harness
        .query_by_label(Tr::OpenBackupJsonBtn.get(Lang::En))
        .ok_or("Open .json button missing on valid file")?
        .click();
    step_async(&mut harness, 10);
    assert!(
        harness
            .query_by_label(Tr::ConfirmOverwriteTitle.get(Lang::En))
            .is_some(),
        "Valid .json backup open must surface Confirm Overwrite diff modal"
    );

    rt.stop();
    Ok(())
}

#[test]
fn wave3_mod_hub_badges_bundle_preview_and_ru_en_parity() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, app, _init_ctx) =
        make_app_with_hooks(&tmp, ConnectionMode::Usb, StudioPlatformHooks::default())?;

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    harness.run_steps(2);

    // Story-only anti-cheat badge, Requires dependency badge, and detected game picker present
    assert!(
        harness
            .query_all_by_label(Tr::StoryOnlyBadge.get(Lang::En))
            .next()
            .is_some(),
        "STORY ONLY badge must render on story_only catalog mods"
    );
    assert!(
        harness
            .query_all_by_label_contains(Tr::RequiresDepsLabel.get(Lang::En))
            .next()
            .is_some(),
        "Requires dependency badge must render on mods with dependencies"
    );
    assert!(
        harness
            .query_by_label(Tr::DetectedGamePickerLabel.get(Lang::En))
            .is_some(),
        "Detected Game picker label must render in Mod Hub"
    );

    // Click Bundle Plan on first mod with dependencies -> previews ModInstallPlan steps
    harness
        .query_all_by_label_contains(Tr::PreviewBundleBtn.get(Lang::En))
        .next()
        .ok_or("Bundle Plan button missing")?
        .click();
    step_async(&mut harness, 10);
    assert!(
        harness
            .query_by_label(Tr::InstallWithDepsBtn.get(Lang::En))
            .is_some(),
        "Install with Dependencies button must render inside Bundle Plan panel"
    );

    // Verify RU parity on Services (no raw English RX/Rejected) & Health Lab (no raw Poll:/Max Jitter)
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::Dsx,
    );
    harness.run_steps(2);
    assert!(harness.query_by_label_contains("Принято:").is_some());
    assert!(harness.query_by_label_contains("Rejected:").is_none());

    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::DoctorHealth,
    );
    harness.run_steps(2);
    assert!(harness.query_by_label_contains("Макс. джиттер:").is_some());
    assert!(harness.query_by_label_contains("Max Jitter:").is_none());

    // Verify all new Tr keys have zero Cyrillic in EN
    for &key in Tr::ALL {
        let en = key.get(Lang::En);
        assert!(
            !has_cyrillic(en),
            "Cyrillic leaked into EN key {key:?}: '{en}'"
        );
    }

    // Verify snapshot_ui_changed detects Wave 2 fields
    let base = (*rt.handle().snapshot()).clone();
    let mut changed = base.clone();
    changed.channel_test_busy = !base.channel_test_busy;
    assert!(snapshot_ui_changed(&base, &changed));

    let mut changed2 = base.clone();
    changed2.bt_disconnect_busy = !base.bt_disconnect_busy;
    assert!(snapshot_ui_changed(&base, &changed2));

    let mut changed3 = base.clone();
    changed3.battery_player_leds = !base.battery_player_leds;
    assert!(snapshot_ui_changed(&base, &changed3));

    let mut changed4 = base.clone();
    changed4.haptic_lpf = !base.haptic_lpf;
    assert!(snapshot_ui_changed(&base, &changed4));

    let mut changed5 = base.clone();
    changed5.mod_bundle_busy = !base.mod_bundle_busy;
    assert!(snapshot_ui_changed(&base, &changed5));

    // Also verify BoardRevisionInfo advisory gate helper expectations
    let mut bdm_no_adv = base.clone();
    bdm_no_adv.board_revision = Some(BoardRevisionInfo {
        bdm_revision: "BDM-030".into(),
        hw_rev_code: 0x05,
        is_edge: false,
        player_led_layout: PlayerLedLayout::Mirrored,
        supports_improved_rumble: true,
        firmware_advisory: None,
    });
    assert!(snapshot_ui_changed(&base, &bdm_no_adv));

    rt.stop();
    Ok(())
}

#[test]
fn wave3_write_bounded_backup_json_atomic_reserved_symlink_and_ru_limit() -> TestResult {
    use ds5_gui::human_error::write_bounded_backup_json;

    let tmp = tempfile::tempdir()?;
    let dest = tmp.path().join("backup.json");

    // 1. Atomic write to new file and atomic overwrite of existing file (no leftover sibling .tmp)
    let leaf1 = write_bounded_backup_json(&dest, "{\"version\":1}", Lang::En)
        .map_err(|e| format!("initial atomic write failed: {e}"))?;
    assert_eq!(leaf1, "backup.json");
    assert_eq!(std::fs::read_to_string(&dest)?, "{\"version\":1}");

    let leaf2 = write_bounded_backup_json(&dest, "{\"version\":2}", Lang::Ru)
        .map_err(|e| format!("overwrite atomic write failed: {e}"))?;
    assert_eq!(leaf2, "backup.json");
    assert_eq!(std::fs::read_to_string(&dest)?, "{\"version\":2}");

    let leftover_tmps: Vec<_> = std::fs::read_dir(tmp.path())?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic write must not leave sibling temp files behind: {leftover_tmps:?}"
    );

    // 2. Oversized > 2 MiB payload rejected with localized RU & EN messages
    let oversized = "x".repeat((2 * 1024 * 1024) + 1);
    let Err(err_en) = write_bounded_backup_json(&dest, &oversized, Lang::En) else {
        return Err("oversized EN backup must be rejected".into());
    };
    assert!(err_en.contains("2 MiB"), "unexpected EN limit error: {err_en}");
    let Err(err_ru) = write_bounded_backup_json(&dest, &oversized, Lang::Ru) else {
        return Err("oversized RU backup must be rejected".into());
    };
    assert!(
        has_cyrillic(&err_ru) && err_ru.contains("2 МБ"),
        "RU 2 MiB limit error must be localized in Russian: {err_ru}"
    );
    // Original file content preserved intact on rejected write
    assert_eq!(std::fs::read_to_string(&dest)?, "{\"version\":2}");

    // 3. Windows reserved device filenames refused
    for reserved in [
        tmp.path().join("CON"),
        tmp.path().join("CON.json"),
        tmp.path().join("NUL.json"),
        tmp.path().join("COM1.json"),
        tmp.path().join("LPT1.json"),
        tmp.path().join("aux.json"),
        tmp.path().join("CON").join("backup.json"),
    ] {
        assert!(
            write_bounded_backup_json(&reserved, "{}", Lang::En).is_err(),
            "reserved filename must be refused: {}",
            reserved.display()
        );
    }

    // 4. Existing directory refused
    assert!(write_bounded_backup_json(tmp.path(), "{}", Lang::En).is_err());

    // 5. Reparse point (NTFS directory junction) and dangling symlink refusal
    #[cfg(windows)]
    {
        let real_dir = tmp.path().join("real_target_dir");
        std::fs::create_dir_all(&real_dir)?;
        let junction_dir = tmp.path().join("junction_dir");
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .output()?;
        assert!(
            mk.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&mk.stderr)
        );
        let escaped = junction_dir.join("escaped.json");
        let res = write_bounded_backup_json(&escaped, "{\"escaped\":true}", Lang::En);
        let _ = std::fs::remove_dir(&junction_dir);
        assert!(
            res.is_err(),
            "write through NTFS junction reparse point must be refused"
        );
        assert!(
            !real_dir.join("escaped.json").exists(),
            "no file may be written into junction target"
        );

        let dangling_target = tmp.path().join("never_create_me.json");
        let dangling_link = tmp.path().join("dangling_backup.json");
        if std::os::windows::fs::symlink_file(&dangling_target, &dangling_link).is_ok() {
            let sym_res = write_bounded_backup_json(&dangling_link, "{\"pwn\":true}", Lang::En);
            let _ = std::fs::remove_file(&dangling_link);
            assert!(
                sym_res.is_err(),
                "write through dangling symlink must be refused"
            );
            assert!(
                !dangling_target.exists(),
                "dangling symlink target must never be created"
            );
        }
    }

    #[cfg(unix)]
    {
        let dangling_target = tmp.path().join("never_create_me.json");
        let dangling_link = tmp.path().join("dangling_backup.json");
        std::os::unix::fs::symlink(&dangling_target, &dangling_link)?;
        assert!(write_bounded_backup_json(&dangling_link, "{\"pwn\":true}", Lang::En).is_err());
        assert!(!dangling_target.exists());
    }

    Ok(())
}

#[test]
fn wave3_bt_disconnect_disabled_when_disconnected_and_bdm020_led_layout_labels() -> TestResult {
    let tmp = tempfile::tempdir()?;
    // 1. After Bluetooth disconnects (`snap.connected == false`, `bt_disconnect_busy == false`),
    //    Disconnect BT button must become disabled in Pro Overview (matching tray_power.rs).
    let mock_bt = Arc::new(MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac());
    let mut rt = EngineRuntime::start_with_bt_backend(
        mock_bt,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
        Arc::new(MockBtBackend),
    )?;
    let engine = rt.handle();
    let init_ctx = egui::Context::default();
    let app = StudioApp::new_with_hooks(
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
            http_fetcher: None,
            tray_close_to_background: false,
        },
        StudioPlatformHooks::default(),
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Overview,
    );
    harness.run_steps(2);

    assert!(engine.snapshot().connected);
    let disc_btn_connected = harness
        .query_by_label(Tr::DisconnectBtBtn.get(Lang::En))
        .ok_or("Disconnect BT button missing in Pro Overview")?;
    assert!(
        !disc_btn_connected.accesskit_node().is_disabled(),
        "Disconnect BT button should be enabled while connected over Bluetooth"
    );

    // Disconnect Bluetooth and wait for snap.connected == false && !snap.bt_disconnect_busy
    let _ = engine.send(EngineCommand::DisconnectBluetooth { reply: None });
    let snap_after = wait_until(&engine, |s| !s.connected && !s.bt_disconnect_busy);
    assert!(!snap_after.connected && !snap_after.bt_disconnect_busy);
    harness.run_steps(2);

    let disc_btn_disconnected = harness
        .query_by_label(Tr::DisconnectBtBtn.get(Lang::En))
        .ok_or("Disconnect BT button missing after disconnect")?;
    assert!(
        disc_btn_disconnected.accesskit_node().is_disabled(),
        "Disconnect BT button must be disabled when snap.connected == false"
    );

    // 2. Services/Guide view serial lookup labels match ds5-protocol::hardware::decode_board_revision:
    //    BDM-010 -> Standard (BDM-010 / Edge), BDM-020..060 -> Mirrored (BDM-020..060)
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::OverlayGuide,
    );
    harness.run_steps(2);

    {
        let ser_box = harness
            .query_by_label_contains("Board Revision")
            .ok_or("Serial lookup TextEdit missing")?;
        ser_box.scroll_to_me();
    }
    harness.run_steps(2);
    {
        let ser_box = harness
            .query_by_label_contains("Board Revision")
            .ok_or("Serial lookup TextEdit missing after scroll")?;
        ser_box.click();
        ser_box.type_text("F1323001A12345678");
    }
    harness.run_steps(2);
    assert!(
        harness
            .query_by_label_contains("BDM-010 · Player LEDs: Standard (BDM-010 / Edge)")
            .is_some(),
        "BDM-010 must report Standard (BDM-010 / Edge)"
    );

    // Switch to BDM-010 in RU -> Стандартный (BDM-010 / Edge)
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::OverlayGuide,
    );
    harness.run_steps(2);
    assert!(
        harness
            .query_by_label_contains("BDM-010 · Индикаторы LED: Стандартный (BDM-010 / Edge)")
            .is_some(),
        "BDM-010 RU label must report Стандартный (BDM-010 / Edge)"
    );

    // Now test BDM-020 (2nd char '2') in a fresh StudioApp -> Mirrored (BDM-020..060) in EN and RU
    let app_bdm20 = StudioApp::new_with_hooks(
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
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            http_fetcher: None,
            tray_close_to_background: false,
        },
        StudioPlatformHooks::default(),
    );
    let mut harness2 = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app_bdm20);
    let ctx2 = harness2.ctx.clone();
    harness2.state_mut().configure_view(
        &ctx2,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::OverlayGuide,
    );
    harness2.run_steps(2);
    {
        let ser_box = harness2
            .query_by_label_contains("Board Revision")
            .ok_or("Serial lookup TextEdit missing for BDM-020")?;
        ser_box.scroll_to_me();
    }
    harness2.run_steps(2);
    {
        let ser_box = harness2
            .query_by_label_contains("Board Revision")
            .ok_or("Serial lookup TextEdit missing for BDM-020 after scroll")?;
        ser_box.click();
        ser_box.type_text("F2323001A12345678");
    }
    harness2.run_steps(2);
    assert!(
        harness2
            .query_by_label_contains("BDM-020 · Player LEDs: Mirrored (BDM-020..060)")
            .is_some(),
        "BDM-020 EN label must report Mirrored (BDM-020..060)"
    );
    harness2.state_mut().configure_view(
        &ctx2,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::OverlayGuide,
    );
    harness2.run_steps(2);
    assert!(
        harness2
            .query_by_label_contains("BDM-020 · Индикаторы LED: Зеркальный (BDM-020..060)")
            .is_some(),
        "BDM-020 RU label must report Зеркальный (BDM-020..060)"
    );

    rt.stop();
    Ok(())
}
