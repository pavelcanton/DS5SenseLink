use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_core::automation::{MockProcessWindowProbe, PowerAction, PowerEvent};
use ds5_core::config::AppSettings;
use ds5_core::profiles::{DeckAction, DeckOverrides, ProfileConfig, ProfileStore, TriggerConfig};
use ds5_core::trigger_fx::{
    ReactiveTriggerConfig, ReactiveTriggerEngine, TriggerRecording,
};
use ds5_core::{
    BackupImportMode, EngineCommand, EngineConfig, EngineHandle, EngineRuntime, PrioritySource,
};
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_telemetry::{TelemetryFrame, TelemetrySource};
use ds5_transport::{ConnectionMode, HotplugEvent, MockTransport, SimulatedInputPatch};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn wait_for_snapshot(
    handle: &EngineHandle,
    pred: impl Fn(&ds5_core::EngineSnapshot) -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if pred(&handle.snapshot()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    pred(&handle.snapshot())
}

fn sample_profile(id: &str, name: &str) -> ProfileConfig {
    ProfileConfig {
        id: id.to_string(),
        name: name.to_string(),
        description: "TDD profile".to_string(),
        left_trigger: TriggerConfig::default(),
        right_trigger: TriggerConfig::default(),
        lightbar_rgb: [10, 20, 30],
        player_leds: 0x04,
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
    }
}

#[test]
fn bug_015_ntfs_case_insensitive_profile_id_collisions_rejected() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut store = ProfileStore::open(tmp.path())?;

    // Colliding with builtin "default" using different casing ("Default") must be rejected!
    let collide_builtin = sample_profile("Default", "Uppercase Builtin Collision");
    assert!(
        store.save(collide_builtin).is_err(),
        "BUG-015: saving 'Default' must be rejected because builtin 'default' already exists"
    );

    // Save "CustomA", then attempt to save "customa" -> must reject case-insensitive collision!
    let custom_upper = sample_profile("CustomA", "Original Upper");
    store.save(custom_upper)?;

    let custom_lower = sample_profile("customa", "Colliding Lower");
    assert!(
        store.save(custom_lower).is_err(),
        "BUG-015: saving 'customa' when 'CustomA' exists must be rejected instead of clobbering NTFS file and creating dual keys"
    );

    // Deleting "customa" (wrong case) must fail with ProfileNotFound without deleting CustomA.json!
    assert!(store.delete("customa").is_err());
    assert_eq!(store.get("CustomA")?.name, "Original Upper");
    assert!(tmp.path().join("CustomA.json").is_file());
    Ok(())
}

#[test]
fn bug_017_profile_integrity_whitespace_size_depth_deck_and_hardware_bounds() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut store = ProfileStore::open(tmp.path())?;

    // 1. Leading/trailing whitespace in profile.id must be rejected!
    let untrimmed = sample_profile("  ghost_id  ", "Ghost Profile");
    assert!(
        untrimmed.validate().is_err() && store.save(untrimmed).is_err(),
        "BUG-017: whitespace-padded profile.id must be rejected"
    );

    // 2. Oversized > 64 KiB profile must be rejected on save()!
    let mut huge = sample_profile("huge_prof", "Huge");
    huge.extra.insert(
        "blob".into(),
        serde_json::Value::String("x".repeat(70 * 1024)),
    );
    assert!(
        store.save(huge).is_err(),
        "BUG-017: >64 KiB profile JSON must be rejected before writing"
    );

    // 3. Depth > 16 in profile.extra must be rejected on save() and quarantined on load!
    let mut deep_val = serde_json::json!(1);
    for _ in 0..20 {
        deep_val = serde_json::json!({ "n": deep_val });
    }
    let mut deep_prof = sample_profile("deep_prof", "Deep");
    deep_prof.extra.insert("deep".into(), deep_val);
    let raw_deep = serde_json::to_string(&deep_prof)?;
    assert!(
        store.save(deep_prof).is_err(),
        "BUG-017: depth > 16 profile must be rejected on save"
    );
    fs::write(tmp.path().join("deep_prof.json"), &raw_deep)?;
    // Also write an oversized > 64 KiB corrupt file on disk -> must be quarantined (not skipped as Storage)!
    fs::write(tmp.path().join("oversized.json"), "a".repeat(70 * 1024))?;
    let reopened = ProfileStore::open(tmp.path())?;
    assert!(
        reopened.get("deep_prof").is_err(),
        "BUG-017: depth > 16 disk profile must not load"
    );
    assert!(
        reopened
            .quarantined_files()
            .iter()
            .any(|f| f == "oversized.json"),
        "BUG-017: oversized >64 KiB disk profile must be quarantined, got {:?}",
        reopened.quarantined_files()
    );

    // 4. BiDi override char in name or TriggerShift.label, empty CycleTriggerPreset, invalid led_mode,
    //    and unvalidated out-of-range hardware fields in to_output_command() must all be rejected!
    let mut bidi_prof = sample_profile("bidi_test", "Normal\u{202E}Spoof");
    assert!(
        bidi_prof.validate().is_err(),
        "BUG-017: BiDi override character in profile name must be rejected"
    );
    bidi_prof.name = "Clean Name".into();
    bidi_prof.led_mode = Some("invalid_disco_mode".into());
    assert!(
        bidi_prof.validate().is_err(),
        "BUG-017: invalid ProfileConfig.led_mode must be rejected"
    );
    bidi_prof.led_mode = Some("rainbow".into());
    bidi_prof.deck_overrides = Some(DeckOverrides {
        edge_left_paddle: DeckAction::CycleTriggerPreset { presets: vec![] },
        ..DeckOverrides::default()
    });
    assert!(
        bidi_prof.validate().is_err(),
        "BUG-017: empty CycleTriggerPreset.presets must be rejected"
    );

    let mut bad_hw = sample_profile("bad_hw", "Bad HW");
    bad_hw.mute_led = 99;
    assert!(
        bad_hw.to_output_command().is_err(),
        "BUG-017: to_output_command() must reject out-of-range mute_led instead of coercing to Off"
    );
    Ok(())
}

#[test]
fn hw_001_gear_safe_gate_enforced_across_yield_exit_idle_disarm_and_reconnect() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        Arc::clone(&transport) as _,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let handle = rt.handle();

    // Select fps_shooter (R2 = Weapon, L2 = Feedback) with triggers released -> commits Weapon on R2.
    handle.request(|reply| EngineCommand::SelectProfile {
        profile_id: "fps_shooter".into(),
        reply: Some(reply),
    })?;
    assert_eq!(handle.snapshot().right_trigger.mode, TriggerMode::Weapon);

    // Enter ManualPause yield -> disarms hardware to Off.
    handle.send(EngineCommand::SetManualPause { paused: true })?;
    assert!(wait_for_snapshot(&handle, |s| s.yield_state.paused));

    // User pulls and holds R2 = 200 (>= 16) WHILE paused, then exits ManualPause!
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            r2: Some(200),
            ..SimulatedInputPatch::default()
        },
    })?;
    std::thread::sleep(Duration::from_millis(25));
    handle.send(EngineCommand::SetManualPause { paused: false })?;
    assert!(wait_for_snapshot(&handle, |s| !s.yield_state.paused));

    // HW-001 CRITICAL: While R2 == 200 (>= 16), right_trigger MUST remain Off (r2_deferred = true)!
    let snap_held = handle.snapshot();
    assert!(
        snap_held.r2_deferred && snap_held.right_trigger.mode == TriggerMode::Off,
        "HW-001: exiting yield while R2=200 must defer Weapon and keep Off, got mode={:?} deferred={}",
        snap_held.right_trigger.mode,
        snap_held.r2_deferred
    );

    // Releasing R2 = 0 commits Weapon cleanly.
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            r2: Some(0),
            ..SimulatedInputPatch::default()
        },
    })?;
    assert!(wait_for_snapshot(&handle, |s| {
        !s.r2_deferred && s.right_trigger.mode == TriggerMode::Weapon
    }));

    // Same check across ReconnectHardware while R2 = 180 is held:
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            r2: Some(180),
            ..SimulatedInputPatch::default()
        },
    })?;
    assert!(wait_for_snapshot(&handle, |s| s.input.r2 == 180));
    handle.request(|reply| EngineCommand::ReconnectHardware {
        prefer_mock: true,
        wire_mode: ConnectionMode::Bluetooth,
        reply: Some(reply),
    })?;
    let snap_reconn = handle.snapshot();
    assert!(
        snap_reconn.r2_deferred && snap_reconn.right_trigger.mode == TriggerMode::Off,
        "HW-001: reconnect while R2=180 must defer Weapon until release, got mode={:?}",
        snap_reconn.right_trigger.mode
    );

    // Check PowerEvent::Suspended -> Resumed wakeup while R2 = 200 is pulled:
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            r2: Some(0),
            ..SimulatedInputPatch::default()
        },
    })?;
    assert!(wait_for_snapshot(&handle, |s| s.right_trigger.mode == TriggerMode::Weapon));
    handle.query(|reply| EngineCommand::NotifyPowerEvent {
        event: PowerEvent::Suspending,
        reply: Some(reply),
    })?;
    assert_eq!(handle.snapshot().power_action, PowerAction::SuspendedPause);
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            r2: Some(200),
            ..SimulatedInputPatch::default()
        },
    })?;
    std::thread::sleep(Duration::from_millis(25));
    handle.query(|reply| EngineCommand::NotifyPowerEvent {
        event: PowerEvent::Resumed,
        reply: Some(reply),
    })?;
    let snap_resumed = handle.snapshot();
    assert!(
        snap_resumed.r2_deferred && snap_resumed.right_trigger.mode == TriggerMode::Off,
        "HW-001: resuming from OS suspend while R2=200 must defer Weapon and keep Off"
    );

    rt.stop();
    Ok(())
}

#[test]
fn hw_002_reactive_trigger_steady_state_r2_gate_hysteresis_nan_and_disabled_noop() {
    // 1. new() must sanitize NaN/+Inf min_bt_interval_s and out-of-range strengths
    let mut engine = ReactiveTriggerEngine::new(ReactiveTriggerConfig {
        enabled: true,
        ads_l2_threshold: 96,
        r2_ads_strength: 99,
        r2_hip_strength: 99,
        min_bt_interval_s: f64::NAN,
    });
    assert_eq!(engine.config().r2_ads_strength, 8);
    assert_eq!(engine.config().r2_hip_strength, 8);
    assert!(engine.config().min_bt_interval_s.is_finite() && engine.config().min_bt_interval_s > 0.0);

    engine.reconfigure(ReactiveTriggerConfig {
        enabled: true,
        ads_l2_threshold: 96,
        r2_ads_strength: 7,
        r2_hip_strength: 3,
        min_bt_interval_s: 0.060,
    });

    // Aim L2 = 96 with R2 = 0 -> emits ADS strength 7
    let (c1, _) = engine.evaluate_timed(
        &InputState { l2: 96, r2: 0, ..InputState::default() },
        ConnectionMode::Bluetooth,
        1.000,
    );
    assert_eq!(c1.and_then(|c| c.right_trigger).map(|t| t.strength), Some(7));

    // 2. L2 hysteresis: dropping L2 from 96 -> 94 (1-2 LSB jitter) must keep ADS active!
    let _ = engine.evaluate_timed(
        &InputState { l2: 94, r2: 0, ..InputState::default() },
        ConnectionMode::Bluetooth,
        1.100,
    );
    assert!(
        engine.is_ads_active(),
        "HW-002: L2 hysteresis must prevent ADS drop on 96 -> 94 jitter"
    );

    // 3. Steady-state R2 gear-safety gate: release L2 = 0 while R2 = 200 (>= 16) is pulled!
    //    MUST NOT emit R2 strength 3 or update last_emit_ts while R2 >= 16!
    let (c_pulled, _) = engine.evaluate_timed(
        &InputState { l2: 0, r2: 200, ..InputState::default() },
        ConnectionMode::Bluetooth,
        1.200,
    );
    assert!(
        c_pulled.is_none(),
        "HW-002: steady-state ADS->hip transition while R2=200 must NOT emit R2 change"
    );

    // 4. NaN now_s must NOT poison last_emit_ts!
    let (c_nan, _) = engine.evaluate_timed(
        &InputState { l2: 0, r2: 0, ..InputState::default() },
        ConnectionMode::Bluetooth,
        f64::NAN,
    );
    assert!(c_nan.is_none());

    // Releasing R2 = 0 at valid t = 1.210 (>= 1.000 + 0.060 because 1.200 did NOT poison last_emit_ts!)
    // must now emit hip strength 3!
    let (c_rel, _) = engine.evaluate_timed(
        &InputState { l2: 0, r2: 0, ..InputState::default() },
        ConnectionMode::Bluetooth,
        1.210,
    );
    assert_eq!(
        c_rel.and_then(|c| c.right_trigger).map(|t| t.strength),
        Some(3),
        "HW-002: R2 release at t=1.210 must flush deferred hip strength 3 without BT lockout"
    );

    // 5. Disabled -> disabled reconfigure must NOT emit unsolicited Off!
    let mut disabled_eng = ReactiveTriggerEngine::new(ReactiveTriggerConfig {
        enabled: false,
        ..ReactiveTriggerConfig::default()
    });
    disabled_eng.reconfigure(ReactiveTriggerConfig {
        enabled: false,
        ..ReactiveTriggerConfig::default()
    });
    let (c_dis, _) = disabled_eng.evaluate_timed(&InputState::default(), ConnectionMode::Usb, 2.0);
    assert!(
        c_dis.is_none(),
        "HW-002: reconfigure(enabled=false) when already disabled must not emit unsolicited Off"
    );
}

#[test]
fn sec_013_corrupt_v1_mic_dsp_in_settings_rejected_and_quarantined() -> TestResult {
    let raw_v1_oom = r#"{
        "schema_version": 1,
        "mic_dsp": {
            "enabled": true,
            "sample_rate": 48000,
            "lookahead_ms": 999999.0
        }
    }"#;
    assert!(
        AppSettings::parse_tolerant(raw_v1_oom).is_err(),
        "SEC-013 / BUG-016: schema_version=1 with out-of-bounds mic_dsp.lookahead_ms must fail parse_tolerant instead of stripping mic_dsp"
    );

    let raw_v1_wrong_type = r#"{"schema_version": 1, "mic_dsp": "corrupt_string_type"}"#;
    assert!(
        AppSettings::parse_tolerant(raw_v1_wrong_type).is_err(),
        "SEC-013: schema_version=1 with corrupt mic_dsp section type must fail parse_tolerant"
    );

    // Verify EngineRuntime startup quarantines corrupt v1 settings.json on disk!
    let tmp = tempfile::tempdir()?;
    fs::write(tmp.path().join("settings.json"), raw_v1_oom)?;
    let tr = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        tr,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    rt.stop();
    assert!(
        !tmp.path().join("settings.json").exists(),
        "SEC-013: corrupt v1 settings.json must be quarantined away from settings.json on startup"
    );
    let has_corrupt_bak = fs::read_dir(tmp.path())?
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains("corrupt"));
    assert!(has_corrupt_bak, "SEC-013: quarantined settings.json.corrupt.* backup must exist");
    Ok(())
}

#[test]
fn concurrency_010_replay_nan_hazard_and_post_shutdown_fast_fail() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        transport,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
    )?;
    let handle = rt.handle();

    // StartReplay with NaN offset_s via JSON deserialization must be rejected (never spin replaying_active=true)!
    let nan_rec_json = r#"{"name":"bad","events":[{"offset_s":-5.0,"left_trigger":null,"right_trigger":null,"lightbar_rgb":null,"motor_left":0,"motor_right":0}]}"#;
    let bad_rec: TriggerRecording = serde_json::from_str(nan_rec_json)?;
    handle.send(EngineCommand::StartReplay {
        recording: Some(bad_rec),
    })?;
    handle.query(|reply| EngineCommand::NotifyPowerEvent {
        event: PowerEvent::SessionUnlocked,
        reply: Some(reply),
    })?;
    assert!(
        !handle.snapshot().replaying_active,
        "CONCURRENCY-010 / BUG-021: invalid TriggerRecording must not enter replaying_active"
    );

    let _ = HotplugEvent::HidRemoval;
    let _ = TelemetryFrame::inactive(TelemetrySource::Forza, "f");
    let _ = OutputCommand::new();
    let _ = PrioritySource::Telemetry;
    let _ = BackupImportMode::Merge;
    let _ = TriggerEffect::off();

    rt.stop();
    let t0 = Instant::now();
    let post_stop = handle.send(EngineCommand::ClearWiretap);
    assert!(
        post_stop.is_err() && t0.elapsed() < Duration::from_millis(30),
        "CONCURRENCY-010: EngineHandle::send after shutdown must fast-fail immediately"
    );
    Ok(())
}
