use std::error::Error;

use ds5_core::arbiter::{CommandArbiter, PrioritySource, TRIGGER_GEAR_SAFE_THRESHOLD};
use ds5_core::automation::game_detector::{DetectedGame, PassthroughMode};
use ds5_core::automation::{
    PowerAction, PowerEvent, PowerGuardian, YieldPolicyController, YieldReason,
};
use ds5_core::coerce_mute_led;
use ds5_core::config::{
    AppSettings, BackupImportMode, ConfigBackup, DesktopPrefs, EasyModeState, EasyPresetId,
    check_json_depth_iterative,
};
use ds5_core::easy_preset::{
    EasyPresetController, PlaygroundSensation, evaluate_playground_safety, scale_trigger_effect,
};
use ds5_core::hardware_deck::{DeckOverrideEvaluator, DeckOverrideOutcome};
use ds5_core::health_bench::{HealthBench, HealthGrade};
use ds5_core::profiles::{DeckAction, DeckOverrides, ProfileConfig, ProfileStore, TriggerConfig};
use ds5_core::trigger_fx::{
    AudioTriggerConfig, AudioTriggerEngine, AudioTriggerTarget, ReactiveTriggerConfig,
    ReactiveTriggerEngine,
};
use ds5_protocol::constants::MuteLedMode;
use ds5_protocol::reports::{InputState, OutputCommand, TouchPoint};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, TriggerSide};
use ds5_transport::{ConnectionMode, JitterSnapshot};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn Error>>;

fn official_effect(strength: u8) -> TriggerEffect {
    TriggerEffect {
        mode: TriggerMode::Feedback,
        position: 2,
        strength: strength.clamp(1, 8),
        ..TriggerEffect::off()
    }
}

proptest! {
    #[test]
    fn arbiter_respects_six_level_precedence(
        def_s in 1u8..=8,
        game_s in 1u8..=8,
        a2t_s in 1u8..=8,
        telem_s in 1u8..=8,
        lab_s in 1u8..=8,
        mod_s in 1u8..=8,
    ) {
        let mut def_cmd = OutputCommand::new();
        def_cmd.right_trigger = Some(official_effect(def_s));
        let Ok(mut arb) = CommandArbiter::new(def_cmd, "default") else {
            prop_assert!(false, "arbiter init failed");
            unreachable!()
        };

        let layers = [
            (PrioritySource::GameProfile, game_s, "game"),
            (PrioritySource::AudioTrigger, a2t_s, "a2t"),
            (PrioritySource::Telemetry, telem_s, "telem"),
            (PrioritySource::ManualLab, lab_s, "lab"),
            (PrioritySource::ModUdp, mod_s, "mod"),
        ];

        for (src, s, lbl) in layers {
            let mut cmd = OutputCommand::new();
            cmd.right_trigger = Some(official_effect(s));
            prop_assert!(arb.set_layer(src, cmd, lbl, None, false, 10.0).is_ok());
            let resolved = arb.resolve(10.0);
            prop_assert_eq!(resolved.active_source, src);
            prop_assert_eq!(resolved.command.right_trigger.map(|t| t.strength), Some(s));
        }

        arb.clear_layer(PrioritySource::ModUdp);
        prop_assert_eq!(arb.resolve(10.0).active_source, PrioritySource::ManualLab);
        arb.clear_layer(PrioritySource::ManualLab);
        prop_assert_eq!(arb.resolve(10.0).active_source, PrioritySource::Telemetry);
        arb.clear_layer(PrioritySource::Telemetry);
        prop_assert_eq!(arb.resolve(10.0).active_source, PrioritySource::AudioTrigger);
    }

    #[test]
    fn gear_safe_gate_defers_r2_while_pulled_and_commits_on_release(
        r2_pulled in TRIGGER_GEAR_SAFE_THRESHOLD..=255u8,
        r2_released in 0u8..TRIGGER_GEAR_SAFE_THRESHOLD,
        next_strength in 1u8..=8u8,
    ) {
        let mut def = OutputCommand::new();
        def.right_trigger = Some(TriggerEffect::off());
        let Ok(mut arb) = CommandArbiter::new(def, "default") else {
            prop_assert!(false, "arbiter init failed");
            unreachable!()
        };

        let idle = InputState::default();
        let r0 = arb.resolve_gear_safe(1.0, &idle, true);
        prop_assert!(!r0.r2_deferred);
        prop_assert_eq!(r0.command.right_trigger, Some(TriggerEffect::off()));

        let mut next = OutputCommand::new();
        next.right_trigger = Some(official_effect(next_strength));
        prop_assert!(arb.set_layer(PrioritySource::ManualLab, next, "pull_test", None, false, 2.0).is_ok());

        let pulled = InputState { r2: r2_pulled, ..InputState::default() };
        let r1 = arb.resolve_gear_safe(2.0, &pulled, true);
        prop_assert!(r1.r2_deferred);
        prop_assert_eq!(r1.command.right_trigger, Some(TriggerEffect::off()));

        let released = InputState { r2: r2_released, ..InputState::default() };
        let r2 = arb.resolve_gear_safe(2.1, &released, true);
        prop_assert!(!r2.r2_deferred);
        prop_assert_eq!(r2.command.right_trigger.map(|t| t.strength), Some(next_strength));
    }

    #[test]
    fn easy_trigger_scaler_always_official_and_zero_disarms(pct in 0u8..=100) {
        let weapon = TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 5,
            strength: 7,
            ..TriggerEffect::off()
        };
        let Ok(scaled) = scale_trigger_effect(&weapon, pct) else {
            prop_assert!(false, "scale failed");
            unreachable!()
        };
        if pct == 0 {
            prop_assert_eq!(scaled.mode, TriggerMode::Off);
        } else {
            prop_assert_eq!(scaled.mode, TriggerMode::Weapon);
            prop_assert!((1..=8).contains(&scaled.strength));
        }
    }
}

#[test]
fn audio_trigger_and_easy_scaler_reject_unofficial_opcodes() -> TestResult {
    let mut arb = CommandArbiter::new(OutputCommand::new(), "default")?;
    let bow = TriggerEffect {
        mode: TriggerMode::Bow,
        position: 2,
        end_position: 6,
        strength: 5,
        snap_force: 4,
        ..TriggerEffect::off()
    };
    let mut cmd = OutputCommand::new();
    cmd.right_trigger = Some(bow.clone());
    cmd.allow_unofficial_triggers = true;
    assert!(
        arb.set_layer(
            PrioritySource::AudioTrigger,
            cmd,
            "a2t",
            Some(0.2),
            false,
            1.0
        )
        .is_err()
    );
    assert!(scale_trigger_effect(&bow, 80).is_err());

    let bad_a2t = AudioTriggerConfig {
        enabled: true,
        target: AudioTriggerTarget::L2,
        require_ads_l2: true,
        release_safe_gate: true,
        ..AudioTriggerConfig::default()
    };
    assert!(AudioTriggerEngine::new(bad_a2t).is_err());
    Ok(())
}

#[test]
fn profile_store_preserves_unknown_v083_fields_and_quarantines_corrupt_json() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let v083_json = r#"{
        "id": "custom_shooter",
        "name": "Custom Shooter",
        "description": "Migrated from v0.8.3",
        "left_trigger": {"mode": "feedback", "position": 2, "strength": 4},
        "right_trigger": {"mode": "weapon", "position": 2, "end_position": 5, "strength": 7},
        "lightbar_rgb": [255, 64, 32],
        "legacy_v083_tag": "keep_me"
    }"#;
    std::fs::write(tmp.path().join("custom_shooter.json"), v083_json)?;
    std::fs::write(tmp.path().join("broken.json"), "{ not valid json")?;

    let mut store = ProfileStore::open(tmp.path())?;
    assert_eq!(store.quarantined_files(), &["broken.json"]);
    assert!(tmp.path().join("broken.json.corrupt").is_file());

    let loaded = store.get("custom_shooter")?.clone();
    assert_eq!(
        loaded.extra.get("legacy_v083_tag").and_then(|v| v.as_str()),
        Some("keep_me")
    );

    store.save(loaded)?;
    let store2 = ProfileStore::open(tmp.path())?;
    let reloaded = store2.get("custom_shooter")?;
    assert_eq!(
        reloaded
            .extra
            .get("legacy_v083_tag")
            .and_then(|v| v.as_str()),
        Some("keep_me")
    );
    Ok(())
}

#[test]
fn yield_policy_health_circularity_passport_and_config_backup() -> TestResult {
    let mut yp = YieldPolicyController::new(true, false);
    let native_game = DetectedGame {
        id: "spiderman".into(),
        title: "Spider-Man".into(),
        exe_name: "Spider-Man.exe".into(),
        pid: 1234,
        is_foreground: true,
        profile_id: "default".into(),
        passthrough_mode: PassthroughMode::NativeUsbYield,
        native_dualsense_usb: true,
        native_dualsense_bt: false,
        telemetry_source: None,
    };
    let (st_usb, entered) = yp.evaluate(Some(&native_game), ConnectionMode::Usb);
    assert!(entered && st_usb.paused && st_usb.disarm_triggers && st_usb.pause_live_haptics);
    assert_eq!(st_usb.reason, YieldReason::NativeUsbGame);

    let (st_bt, _) = yp.evaluate(Some(&native_game), ConnectionMode::Bluetooth);
    assert!(!st_bt.paused);

    let mut bench = HealthBench::default();
    for deg in (0..360).step_by(5) {
        let rad = f64::from(deg).to_radians();
        let lx = (127.5 + rad.cos() * 127.5).round().clamp(0.0, 255.0) as u8;
        let ly = (127.5 + rad.sin() * 127.5).round().clamp(0.0, 255.0) as u8;
        let inp = InputState {
            lx,
            ly,
            rx: lx,
            ry: ly,
            ..InputState::default()
        };
        bench.record(&inp, f64::from(deg) * 0.001);
    }
    // MATH-011: 0 rest center samples must report InsufficientData until >= 30 rest samples exist.
    assert_eq!(bench.summary().overall_grade, HealthGrade::InsufficientData);
    for i in 0..35 {
        let rest_inp = InputState {
            lx: 128,
            ly: 128,
            rx: 128,
            ry: 128,
            ..InputState::default()
        };
        bench.record(&rest_inp, 0.500 + f64::from(i) * 0.004);
    }
    let summary = bench.summary();
    assert_eq!(summary.left_stick.sectors_hit, 36);
    assert!(summary.left_stick.avg_circularity_error_pct < 3.0);
    assert_eq!(summary.overall_grade, HealthGrade::Excellent);

    let passport = bench.build_passport_with_meta(
        ds5_core::PassportDeviceMeta {
            model: "DualSense C:\\Users\\Alice\\secret AA:BB:CC:DD:EE:FF",
            connection_mode: "usb",
            is_edge: true,
            is_ds5_dongle: true,
            firmware_version: Some("fw-1.2.3 192.168.1.55"),
            battery_percent: 88,
        },
        &JitterSnapshot::default(),
    );
    assert!(passport.is_edge && passport.is_ds5_dongle);
    let md = passport.to_scrubbed_markdown();
    assert!(!md.contains("Alice"));
    assert!(!md.contains("AA:BB:CC:DD:EE:FF"));
    assert!(!md.contains("192.168.1.55"));

    let mut bad_settings = AppSettings {
        overlay_port: 3240,
        ..AppSettings::default()
    };
    let bad_backup = ConfigBackup::new(
        bad_settings.clone(),
        EasyModeState::default(),
        vec![],
        vec![],
    );
    let bad_json = bad_backup.to_scrubbed_json()?;
    assert!(ConfigBackup::from_json_str(&bad_json).is_err());

    bad_settings.overlay_port = 8765;
    bad_settings.extra.insert(
        "user_note".into(),
        serde_json::Value::String("C:\\Users\\Bob\\secret.txt bob@example.com".into()),
    );
    let easy_with_desktop = EasyModeState {
        desktop_prefs: DesktopPrefs {
            ui_open_mode: "tray".into(),
            global_hotkeys_enabled: true,
            ..DesktopPrefs::default()
        },
        ..EasyModeState::default()
    };
    let ok_backup = ConfigBackup::new(bad_settings, easy_with_desktop, vec![], vec![]);
    let ok_json = ok_backup.to_scrubbed_json()?;
    assert!(!ok_json.contains("Bob"));
    assert!(!ok_json.contains("bob@example.com"));
    let parsed = ConfigBackup::from_json_str(&ok_json)?;
    assert_eq!(parsed.settings.overlay_port, 8765);
    assert_eq!(parsed.easy_mode.desktop_prefs.ui_open_mode, "tray");
    assert!(parsed.easy_mode.desktop_prefs.global_hotkeys_enabled);

    let diff = parsed.compute_diff(
        &AppSettings::default(),
        &EasyModeState::default(),
        &["old_custom".to_string()],
        BackupImportMode::Replace,
    );
    assert!(diff.has_overwrites);
    assert_eq!(diff.removed_profiles, vec!["old_custom".to_string()]);
    assert!(
        diff.changed_easy_sections
            .contains(&"desktop_prefs".to_string())
    );

    let mut easy = EasyPresetController::load_or_default(None);
    assert_eq!(easy.snapshot().preset, EasyPresetId::Auto);
    let _ = easy.cycle_preset()?;
    assert_eq!(easy.snapshot().preset, EasyPresetId::Fps);

    let prof = ProfileConfig {
        id: "t1".into(),
        name: "Test".into(),
        description: String::new(),
        left_trigger: TriggerConfig::default(),
        right_trigger: TriggerConfig::default(),
        lightbar_rgb: [1, 2, 3],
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
    assert!(prof.validate().is_ok());
    Ok(())
}

#[test]
fn review_regressions_spec_fixes_and_quick_wins() -> TestResult {
    // 1. Applying L2 then R2 in ManualLab preserves both sides.
    let mut arb = CommandArbiter::new(OutputCommand::new(), "default")?;
    let l2_eff = TriggerEffect {
        mode: TriggerMode::Feedback,
        position: 2,
        strength: 5,
        ..TriggerEffect::off()
    };
    let r2_eff = TriggerEffect {
        mode: TriggerMode::Weapon,
        position: 3,
        end_position: 6,
        strength: 7,
        ..TriggerEffect::off()
    };
    arb.set_manual_trigger_side(TriggerSide::Left, l2_eff.clone(), "curve", None, 1.0)?;
    arb.set_manual_trigger_side(TriggerSide::Right, r2_eff.clone(), "curve", None, 1.1)?;
    let res = arb.resolve(1.2);
    assert_eq!(res.command.left_trigger, Some(l2_eff));
    assert_eq!(res.command.right_trigger, Some(r2_eff));

    // 2. PowerGuardian does not overflow on u32::MAX, clamps negative monotonic deltas (CONCURRENCY-001).
    let mut pg = PowerGuardian::new(true, u32::MAX, 0, 10.0);
    assert_eq!(pg.evaluate(5.0), PowerAction::Normal);
    pg.on_power_event(PowerEvent::SessionLocked, 1.0);
    pg.on_power_event(PowerEvent::Suspending, 2.0);
    pg.on_power_event(PowerEvent::Resumed, 3.0);
    assert!(pg.is_paused_by_os());
    assert_eq!(pg.evaluate(4.0), PowerAction::SuspendedPause);
    pg.on_power_event(PowerEvent::SessionUnlocked, 5.0);
    assert!(!pg.is_paused_by_os());

    // 3. BUG-028: coerce_mute_led handles out-of-range integers safely.
    assert_eq!(coerce_mute_led(0), Some(MuteLedMode::Off));
    assert_eq!(coerce_mute_led(1), Some(MuteLedMode::On));
    assert_eq!(coerce_mute_led(2), Some(MuteLedMode::Pulse));
    assert_eq!(coerce_mute_led(99), None);
    assert_eq!(coerce_mute_led(-1), None);

    // 4. BUG-009 / BUG-027: tolerant AppSettings preserves future schema_version & unknown enum section.
    let future_json = r#"{
        "schema_version": 999,
        "overlay_port": 8765,
        "dsu_gyro_activation_gate": "future_neural_gate",
        "future_custom_block": {"k": 42}
    }"#;
    let parsed_future = AppSettings::parse_tolerant(future_json)?;
    assert_eq!(parsed_future.schema_version, 999);
    assert!(
        parsed_future
            .extra
            .contains_key("_future_dsu_gyro_activation_gate")
    );
    assert!(parsed_future.extra.contains_key("future_custom_block"));

    // 5. BUG-019: iterative JSON depth check rejects deeply nested objects cleanly without stack overflow.
    let mut deep = serde_json::json!(1);
    for _ in 0..32 {
        deep = serde_json::json!({ "nested": deep });
    }
    assert!(check_json_depth_iterative(&deep, 16).is_err());

    // 6. BUG-026: dsx_ttl_seconds rejects NaN/Inf/negative, accepts 0.0 and [0.001..=86400].
    let mut s_ttl = AppSettings {
        dsx_ttl_seconds: f64::NAN,
        ..AppSettings::default()
    };
    assert!(s_ttl.validate().is_err());
    s_ttl.dsx_ttl_seconds = 0.0;
    assert!(s_ttl.validate().is_ok());

    // 7. UX-004 / HW-001 / QW-UI-01: Feel Playground consistent L2/R2 deferral reporting.
    let l2_only = InputState {
        l2: 200,
        r2: 0,
        ..InputState::default()
    };
    let out =
        evaluate_playground_safety(PlaygroundSensation::InstantFeelTour, &l2_only, false, true);
    assert!(!out.applied);
    assert!(out.l2_deferred);
    assert!(!out.r2_deferred);
    assert_eq!(out.reason, "l2_deferred");

    // 8. HW-002: ReactiveTriggerEngine obeys BT min_bt_interval_s on deferred config sync.
    let mut reactive = ReactiveTriggerEngine::new(ReactiveTriggerConfig {
        enabled: true,
        ads_l2_threshold: 80,
        r2_ads_strength: 7,
        r2_hip_strength: 2,
        min_bt_interval_s: 0.060,
    });
    let ads_in = InputState {
        l2: 200,
        r2: 0,
        ..InputState::default()
    };
    let (cmd1, meta1) = reactive.evaluate_timed(&ads_in, ConnectionMode::Bluetooth, 1.000);
    assert!(cmd1.is_some() && !meta1.rate_limited);
    reactive.reconfigure(ReactiveTriggerConfig {
        enabled: false,
        min_bt_interval_s: 0.060,
        ..ReactiveTriggerConfig::default()
    });
    // Immediate BT sync within 20ms (< 60ms) MUST be rate-limited!
    let (cmd2, meta2) = reactive.evaluate_timed(&ads_in, ConnectionMode::Bluetooth, 1.020);
    assert!(cmd2.is_none() && meta2.rate_limited && meta2.pending_config_sync);
    // After 70ms (>= 60ms) it flushes cleanly.
    let (cmd3, meta3) = reactive.evaluate_timed(&ads_in, ConnectionMode::Bluetooth, 1.070);
    assert!(cmd3.is_some() && !meta3.rate_limited && !meta3.pending_config_sync);

    // 9. QW-FEAT-02: Edge paddle (0x40 LB / 0x80 RB) & touchpad trigger shift is release-gated and yield-suppressed.
    let ov = DeckOverrides {
        edge_left_paddle: DeckAction::TriggerShift {
            left_trigger: Some(official_effect(5)),
            right_trigger: Some(official_effect(6)),
            label: "edge_shift".into(),
        },
        touchpad_right_zone: DeckAction::CycleTriggerPreset {
            presets: vec!["fps".into(), "race".into()],
        },
        ..DeckOverrides::default()
    };
    assert!(ov.validate().is_ok());
    let mut eval = DeckOverrideEvaluator::default();
    let pulled_paddle = InputState {
        l2: 120,
        buttons_2: 0x40,
        ..InputState::default()
    };
    assert!(eval.step(Some(&ov), &pulled_paddle, false).is_none());
    // Release trigger & paddle, then press paddle cleanly -> applies shift.
    let _ = eval.step(Some(&ov), &InputState::default(), false);
    let clean_paddle = InputState {
        buttons_2: 0x40,
        ..InputState::default()
    };
    assert!(matches!(
        eval.step(Some(&ov), &clean_paddle, false),
        Some(DeckOverrideOutcome::ApplyTriggerShift { .. })
    ));
    // Touchpad right zone click cycles preset, suppressed during yield.
    let tp_right = InputState {
        buttons_2: 0x02,
        touch_0: TouchPoint {
            active: true,
            contact_id: 1,
            x: 1400,
            y: 500,
        },
        ..InputState::default()
    };
    assert!(eval.step(Some(&ov), &tp_right, true).is_none());

    // 10. Builtin ProfileStore contains all 12 built-ins.
    let mem = ProfileStore::in_memory_builtins();
    assert_eq!(mem.list().len(), 12);
    assert!(mem.get("cyberpunk_2077").is_ok());

    // 11. Exhaustive arbiter boundary & mutation-killing checks (as_str, merge_output_commands,
    // label 128/129, AudioTrigger unofficial block, restore_previous TTL chaining,
    // select_default_profile, clear_layer_if_label/prefix, force_commit_disarmed, L2 gear gate).
    assert_eq!(PrioritySource::Default.as_str(), "DEFAULT");
    assert_eq!(PrioritySource::GameProfile.as_str(), "GAME_PROFILE");
    assert_eq!(PrioritySource::AudioTrigger.as_str(), "AUDIO_TRIGGER");
    assert_eq!(PrioritySource::Telemetry.as_str(), "TELEMETRY");
    assert_eq!(PrioritySource::ManualLab.as_str(), "MANUAL_LAB");
    assert_eq!(PrioritySource::ModUdp.as_str(), "MOD_UDP");

    let base_rumble = OutputCommand {
        motor_left: 50,
        motor_right: 60,
        enable_rumble: true,
        ..OutputCommand::new()
    };
    let no_rumble = OutputCommand::new();
    let kept = ds5_core::arbiter::merge_output_commands(&base_rumble, &no_rumble);
    assert_eq!(
        (kept.motor_left, kept.motor_right, kept.enable_rumble),
        (50, 60, true)
    );
    let left_only = OutputCommand {
        motor_left: 1,
        motor_right: 0,
        enable_rumble: false,
        ..OutputCommand::new()
    };
    let m1 = ds5_core::arbiter::merge_output_commands(&base_rumble, &left_only);
    assert_eq!(
        (m1.motor_left, m1.motor_right, m1.enable_rumble),
        (1, 0, false)
    );
    let right_only = OutputCommand {
        motor_left: 0,
        motor_right: 1,
        enable_rumble: false,
        ..OutputCommand::new()
    };
    let m2 = ds5_core::arbiter::merge_output_commands(&base_rumble, &right_only);
    assert_eq!(
        (m2.motor_left, m2.motor_right, m2.enable_rumble),
        (0, 1, false)
    );
    let enable_only = OutputCommand {
        motor_left: 0,
        motor_right: 0,
        enable_rumble: true,
        ..OutputCommand::new()
    };
    let m3 = ds5_core::arbiter::merge_output_commands(&base_rumble, &enable_only);
    assert_eq!(
        (m3.motor_left, m3.motor_right, m3.enable_rumble),
        (0, 0, true)
    );

    let mut arb2 = CommandArbiter::new(OutputCommand::new(), "init")?;
    let label_128 = "a".repeat(128);
    let label_129 = "a".repeat(129);
    assert!(
        arb2.set_layer(
            PrioritySource::GameProfile,
            OutputCommand::new(),
            &label_128,
            None,
            false,
            1.0
        )
        .is_ok()
    );
    assert!(
        arb2.set_layer(
            PrioritySource::GameProfile,
            OutputCommand::new(),
            &label_129,
            None,
            false,
            1.0
        )
        .is_err()
    );
    assert!(
        arb2.set_layer(
            PrioritySource::GameProfile,
            OutputCommand::new(),
            "bad",
            Some(f64::NAN),
            false,
            1.0
        )
        .is_err()
    );
    assert!(
        arb2.set_layer(
            PrioritySource::GameProfile,
            OutputCommand::new(),
            "bad",
            Some(-0.1),
            false,
            1.0
        )
        .is_err()
    );
    assert!(
        arb2.set_layer(
            PrioritySource::GameProfile,
            OutputCommand::new(),
            "zero_ttl",
            Some(0.0),
            false,
            10.0
        )
        .is_ok()
    );
    // AudioTrigger MUST reject unofficial opcode even if allow_unofficial_triggers = true;
    // GameProfile WITH allow_unofficial_triggers = true MUST accept it.
    let unoff = TriggerEffect {
        mode: TriggerMode::Bow,
        position: 2,
        end_position: 5,
        strength: 4,
        ..TriggerEffect::off()
    };
    let unoff_cmd = OutputCommand {
        right_trigger: Some(unoff.clone()),
        allow_unofficial_triggers: true,
        ..OutputCommand::new()
    };
    assert!(
        arb2.set_layer(
            PrioritySource::AudioTrigger,
            unoff_cmd.clone(),
            "a2t",
            Some(0.2),
            false,
            10.0
        )
        .is_err()
    );
    assert!(
        arb2.set_layer(
            PrioritySource::GameProfile,
            unoff_cmd.clone(),
            "gp_unoff",
            None,
            false,
            10.0
        )
        .is_ok()
    );
    // set_manual_trigger_side with unofficial on Left OR Right sets allow_unofficial_triggers cleanly.
    arb2.set_manual_trigger_side(TriggerSide::Left, unoff.clone(), "u_l", None, 10.0)?;
    arb2.clear_layer(PrioritySource::ManualLab);
    arb2.set_manual_trigger_side(TriggerSide::Right, unoff, "u_r", None, 10.0)?;
    // select_default_profile updates Default and clears ManualLab.
    let mut def_cmd = OutputCommand::new();
    def_cmd.left_trigger = Some(official_effect(2));
    arb2.select_default_profile(def_cmd, "new_default")?;
    let r_def = arb2.resolve(10.0);
    assert_eq!(r_def.command.left_trigger, Some(official_effect(2)));
    assert!(!r_def.active_layers.contains(&PrioritySource::ManualLab));

    // clear_layer_if_label & clear_layer_if_prefix guards (Default must never clear; match/mismatch).
    assert!(!arb2.clear_layer_if_label(PrioritySource::Default, "new_default"));
    assert!(!arb2.clear_layer_if_prefix(PrioritySource::Default, "new_"));
    assert!(!arb2.clear_layer_if_label(PrioritySource::GameProfile, "wrong_label"));
    assert!(arb2.clear_layer_if_label(PrioritySource::GameProfile, "gp_unoff"));
    assert!(!arb2.clear_layer_if_prefix(PrioritySource::GameProfile, "gp_"));
    arb2.set_layer(
        PrioritySource::GameProfile,
        OutputCommand::new(),
        "game:cyber",
        None,
        false,
        10.0,
    )?;
    assert!(!arb2.clear_layer_if_prefix(PrioritySource::GameProfile, "chain:"));
    assert!(arb2.clear_layer_if_prefix(PrioritySource::GameProfile, "game:"));

    // restore_previous chaining, expiry boundary (now_s == expires_at), and stale saved slot eviction.
    let mut prev_cmd = OutputCommand::new();
    prev_cmd.right_trigger = Some(official_effect(3));
    arb2.set_layer(
        PrioritySource::Telemetry,
        prev_cmd,
        "prev_t",
        Some(5.0),
        false,
        100.0,
    )?;
    let mut over1 = OutputCommand::new();
    over1.right_trigger = Some(official_effect(7));
    arb2.set_layer(
        PrioritySource::Telemetry,
        over1,
        "over1",
        Some(1.0),
        true,
        101.0,
    )?;
    let mut over2 = OutputCommand::new();
    over2.right_trigger = Some(official_effect(8));
    // Second restore_previous while over1 is active must keep original `prev_t`, NOT replace with `over1`!
    arb2.set_layer(
        PrioritySource::Telemetry,
        over2,
        "over2",
        Some(1.0),
        true,
        101.5,
    )?;
    assert_eq!(arb2.resolve(102.0).label, "over2");
    // At 102.5 (exact expiry of over2 = 101.5 + 1.0), prev_t (expires 105.0 > 102.5) is restored!
    assert_eq!(arb2.resolve(102.5).label, "prev_t");
    // Now test restore_previous when saved slot is ALREADY expired at 106.0 (expires 105.0 <= 106.0)
    let mut over3 = OutputCommand::new();
    over3.right_trigger = Some(official_effect(6));
    arb2.set_layer(
        PrioritySource::Telemetry,
        prev_cmd_eff(4),
        "prev_exp",
        Some(1.0),
        false,
        200.0,
    )?;
    arb2.set_layer(
        PrioritySource::Telemetry,
        over3,
        "over3",
        Some(2.0),
        true,
        200.5,
    )?;
    // At 202.5 over3 expires AND prev_exp (expires 201.0) is ALSO expired -> must NOT restore!
    assert!(
        !arb2
            .resolve(202.5)
            .active_layers
            .contains(&PrioritySource::Telemetry)
    );

    // L2 gear-safe release gate + force_commit_disarmed (BUG-018)
    let mut arb_l2 = CommandArbiter::new(
        OutputCommand {
            left_trigger: Some(official_effect(5)),
            ..OutputCommand::new()
        },
        "l2_base",
    )?;
    let released = InputState::default();
    let pulled_l2 = InputState {
        l2: 16,
        ..InputState::default()
    };
    let g0 = arb_l2.resolve_gear_safe(1.0, &released, true);
    assert_eq!(g0.command.left_trigger, Some(official_effect(5)));
    assert!(!g0.l2_deferred);
    // Same trigger while L2 == 16 must NOT be deferred!
    let g_same = arb_l2.resolve_gear_safe(1.1, &pulled_l2, true);
    assert!(!g_same.l2_deferred);
    // Changing L2 trigger while L2 == 16 MUST defer and hold committed effect!
    arb_l2.set_layer(
        PrioritySource::ManualLab,
        OutputCommand {
            left_trigger: Some(official_effect(2)),
            ..OutputCommand::new()
        },
        "l2_change",
        None,
        false,
        1.2,
    )?;
    let g_def = arb_l2.resolve_gear_safe(1.2, &pulled_l2, true);
    assert!(g_def.l2_deferred);
    assert_eq!(g_def.command.left_trigger, Some(official_effect(5)));
    // force_commit_disarmed commits Off so releasing/holding never reverts to old resistance.
    arb_l2.force_commit_disarmed();
    let g_dis = arb_l2.resolve_gear_safe(1.3, &pulled_l2, true);
    assert!(g_dis.l2_deferred);
    assert_eq!(g_dis.command.left_trigger, Some(TriggerEffect::off()));
    Ok(())
}

fn prev_cmd_eff(strength: u8) -> OutputCommand {
    OutputCommand {
        right_trigger: Some(official_effect(strength)),
        ..OutputCommand::new()
    }
}
