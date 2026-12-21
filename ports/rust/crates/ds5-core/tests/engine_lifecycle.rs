use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_audio::LiveSinkMode;
use ds5_core::automation::PowerEvent;
use ds5_core::{
    BackupImportMode, EasyModeState, EasyPresetId, EngineCommand, EngineConfig, EngineHandle,
    EngineRuntime, PlaygroundSensation, PrioritySource,
};
use ds5_protocol::recipes::{DecodedRecipe, encode_recipe};
use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, TriggerSide};
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Bounded polling helper to avoid fixed-duration sleep flakiness on Windows 15.6 ms timer ticks.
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

#[test]
fn engine_runtime_full_lifecycle_mock_end_to_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let cfg = EngineConfig {
        data_dir: Some(tmp.path().to_path_buf()),
        ..EngineConfig::default()
    };

    let mut rt = EngineRuntime::start(transport, cfg, None, None)?;
    let handle = rt.handle();

    let snap = handle.snapshot();
    assert!(snap.running);
    assert!(snap.connected);
    assert!(!snap.hid_open_blocked);
    assert!(!snap.overlay_running);
    assert!(snap.profile_ids.len() >= 10);

    // 1. Profile switch
    handle.request(|reply| EngineCommand::SelectProfile {
        profile_id: "racing_sim".into(),
        reply: Some(reply),
    })?;
    let snap = handle.snapshot();
    assert_eq!(snap.selected_profile_id, "racing_sim");

    // 2. Manual trigger apply (official Weapon opcode)
    let eff = TriggerEffect {
        mode: TriggerMode::Weapon,
        position: 2,
        end_position: 5,
        strength: 7,
        ..TriggerEffect::off()
    };
    handle.request(|reply| EngineCommand::ApplyManualTrigger {
        side: TriggerSide::Right,
        effect: eff.clone(),
        label: "test_weapon".into(),
        ttl_s: None,
        reply: Some(reply),
    })?;

    // 3. DSB2 recipe roundtrip apply
    let recipe = DecodedRecipe {
        name: "life_recipe".into(),
        left_trigger: eff.clone(),
        right_trigger: eff,
        lightbar_rgb: [10, 200, 120],
        ..DecodedRecipe::default()
    };
    let code = encode_recipe(&recipe)?;
    handle.request(|reply| EngineCommand::ApplyRecipeCode {
        code,
        reply: Some(reply),
    })?;

    // 4. Easy preset cycle + Playground Instant Feel Tour (QW-UI-01)
    let next_preset =
        handle.request(|reply| EngineCommand::CycleEasyPreset { reply: Some(reply) })?;
    assert_ne!(next_preset, EasyPresetId::Auto);
    let tour = handle.query(|reply| EngineCommand::TriggerPlayground {
        sensation: PlaygroundSensation::InstantFeelTour,
        reply: Some(reply),
    })?;
    assert!(tour.applied);

    // 5. Mock haptics lifecycle
    handle.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Mock,
        reply: Some(reply),
    })?;
    assert!(wait_for_snapshot(&handle, |s| s.haptics_status.running));
    handle.send(EngineCommand::StopHaptics)?;
    assert!(wait_for_snapshot(&handle, |s| !s.haptics_status.running));

    // 6. OS Power suspend / resume notifications (with deterministic ack barrier!)
    handle.query(|reply| EngineCommand::NotifyPowerEvent {
        event: PowerEvent::Suspending,
        reply: Some(reply),
    })?;
    assert_eq!(
        handle.snapshot().yield_state.reason,
        ds5_core::YieldReason::PowerSuspend
    );
    handle.query(|reply| EngineCommand::NotifyPowerEvent {
        event: PowerEvent::Resumed,
        reply: Some(reply),
    })?;
    assert!(!handle.snapshot().yield_state.paused);

    // 7. Zero-PII Config Backup Export + Preview Diff (QW-UI-04) + Re-import + Health Passport
    let backup_json = handle.request(|reply| EngineCommand::ExportConfigBackup { reply })?;
    let diff = handle.request(|reply| EngineCommand::PreviewConfigBackup {
        json: backup_json.clone(),
        mode: BackupImportMode::Merge,
        reply,
    })?;
    assert_eq!(diff.mode, BackupImportMode::Merge);
    handle.request(|reply| EngineCommand::ImportConfigBackup {
        json: backup_json,
        mode: BackupImportMode::Merge,
        reply,
    })?;
    let passport = handle.query(|reply| EngineCommand::ExportHealthPassport { reply })?;
    assert!(!passport.to_scrubbed_markdown().is_empty());

    // 8. Clean bounded shutdown
    rt.stop();
    assert!(!handle.snapshot().running);
    Ok(())
}

#[test]
fn panic_reset_yield_reconcile_cold_start_and_hid_open_blocked() -> TestResult {
    let tmp = tempfile::tempdir()?;
    // BUG-029: seed legacy root easy_prefs.json -> migrated automatically on startup.
    let legacy_easy = EasyModeState {
        preset: EasyPresetId::Fps,
        trigger_strength_pct: 90,
        haptics_strength_pct: 75,
        auto_adapt: true,
        ..EasyModeState::default()
    };
    std::fs::write(
        tmp.path().join("easy_prefs.json"),
        serde_json::to_string_pretty(&legacy_easy)?,
    )?;

    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb).with_hid_open_blocked(true));
    let cfg = EngineConfig {
        data_dir: Some(tmp.path().to_path_buf()),
        ..EngineConfig::default()
    };
    let mut rt = EngineRuntime::start(transport, cfg, None, None)?;
    let handle = rt.handle();

    // BUG-010 & BUG-017 & BUG-029: Easy FPS preset survived cold start immediately at t=0
    // & hid_open_blocked is propagated deterministically without sleep.
    let snap0 = handle.snapshot();
    assert!(snap0.hid_open_blocked);
    assert_eq!(snap0.easy_mode.preset, EasyPresetId::Fps);
    assert_eq!(snap0.active_label, "easy_fps");

    // BUG-018: Atomic Panic Reset clears sticky MOD_UDP, stops live haptics, and forces L2/R2=Off.
    handle.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Mock,
        reply: Some(reply),
    })?;
    let mut mod_cmd = OutputCommand::new();
    mod_cmd.right_trigger = Some(TriggerEffect {
        mode: TriggerMode::Weapon,
        position: 2,
        end_position: 5,
        strength: 8,
        ..TriggerEffect::off()
    });
    mod_cmd.motor_left = 180;
    mod_cmd.enable_rumble = true;
    handle.send(EngineCommand::ApplyManualCommand {
        source: PrioritySource::ModUdp,
        command: Box::new(mod_cmd),
        label: "sticky_mod".into(),
        ttl_s: None,
        restore_previous: false,
        reply: None,
    })?;
    assert!(wait_for_snapshot(&handle, |s| {
        s.active_source == PrioritySource::ModUdp
    }));

    handle.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    let snap_panic = handle.snapshot();
    assert!(!snap_panic.haptics_status.running);
    assert_eq!(snap_panic.right_trigger.mode, TriggerMode::Off);
    assert_eq!(snap_panic.motor_left, 0);
    assert_ne!(snap_panic.active_source, PrioritySource::ModUdp);

    // BUG-018 regression: panic reset MUST NOT expire after 500ms and auto-rearm triggers!
    std::thread::sleep(Duration::from_millis(650));
    let snap_after_ttl = handle.snapshot();
    assert_eq!(snap_after_ttl.left_trigger.mode, TriggerMode::Off);
    assert_eq!(snap_after_ttl.right_trigger.mode, TriggerMode::Off);

    // BUG-008 + CONCURRENCY-013: Easy preset change while yielding is deferred, and yield exit
    // emits HID AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS (0x08) before resuming Live Haptics!
    handle.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Mock,
        reply: Some(reply),
    })?;
    handle.send(EngineCommand::SetManualPause { paused: true })?;
    assert!(wait_for_snapshot(&handle, |s| s.yield_state.paused));
    let tx_while_paused = handle.snapshot().tx_count;
    handle.request(|reply| EngineCommand::SetEasyPreset {
        preset: EasyPresetId::Race,
        reply: Some(reply),
    })?;
    assert_eq!(handle.snapshot().tx_count, tx_while_paused);
    handle.send(EngineCommand::SetManualPause { paused: false })?;
    assert!(wait_for_snapshot(&handle, |s| !s.yield_state.paused));
    let snap_exit = handle.snapshot();
    assert!(snap_exit.tx_count > tx_while_paused);
    // USB 48B report byte[1] (valid_flag0) bit 3 (0x08 AUDIO_CONTROL) or audio control byte 0x08 asserted on yield exit.
    let hex_bytes: Vec<u8> = snap_exit
        .last_tx_hex
        .split_whitespace()
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .collect();
    assert!(
        hex_bytes.len() >= 10 && (hex_bytes[1] & 0x08) != 0 && hex_bytes[8] == 0x08,
        "CONCURRENCY-013: yield exit must assert HID AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS (0x08), got {:02X?}",
        &hex_bytes[..hex_bytes.len().min(12)]
    );

    // UX-004: Playground blocked when R2 is currently held down!
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            r2: Some(200),
            ..SimulatedInputPatch::default()
        },
    })?;
    assert!(wait_for_snapshot(&handle, |s| s.input.r2 >= 200));
    let pg = handle.query(|reply| EngineCommand::TriggerPlayground {
        sensation: PlaygroundSensation::Weapon,
        reply: Some(reply),
    })?;
    assert!(!pg.applied);
    assert!(pg.r2_deferred);

    // W4-v3 regression (BUG-006/BUG-010/QW-FEAT-01): ConfigBackup import with preset=Auto
    // preserves custom Pro Haptics & 3-band EQ instead of clobbering with Auto defaults!
    let mut custom_haptics = handle.snapshot().settings.haptics.clone();
    custom_haptics.crossover_hz = 240.0;
    custom_haptics.eq_sub_db = 4.5;
    custom_haptics.eq_punch_db = -2.5;
    custom_haptics.haptics_gain = 1.35;
    handle.request(|reply| EngineCommand::UpdateHapticsConfig {
        config: Box::new(custom_haptics.clone()),
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::SetEasyPreset {
        preset: EasyPresetId::Auto,
        reply: Some(reply),
    })?;
    let exported = handle.request(|reply| EngineCommand::ExportConfigBackup { reply })?;
    let mut parsed_bk: serde_json::Value = serde_json::from_str(&exported)?;
    parsed_bk["settings"]["haptics"]["crossover_hz"] = serde_json::json!(240.0);
    parsed_bk["settings"]["haptics"]["eq_sub_db"] = serde_json::json!(4.5);
    parsed_bk["settings"]["haptics"]["eq_punch_db"] = serde_json::json!(-2.5);
    parsed_bk["settings"]["haptics"]["haptics_gain"] = serde_json::json!(1.35);
    handle.request(|reply| EngineCommand::ImportConfigBackup {
        json: parsed_bk.to_string(),
        mode: ds5_core::BackupImportMode::Merge,
        reply,
    })?;
    let snap_bk = handle.snapshot();
    assert!((snap_bk.settings.haptics.crossover_hz - 240.0).abs() < 0.01);
    assert!((snap_bk.settings.haptics.eq_sub_db - 4.5).abs() < 0.01);
    assert!((snap_bk.settings.haptics.eq_punch_db - (-2.5)).abs() < 0.01);
    assert!((snap_bk.settings.haptics.haptics_gain - 1.35).abs() < 0.01);

    // W4-v3 regression (BUG-014/CONCURRENCY-015): set_preset / cycle_preset fail closed & roll back if easy_prefs.json is unwritable!
    let locked_dir = tmp.path().join("locked_easy_prefs");
    std::fs::create_dir_all(&locked_dir)?;
    let prefs_as_dir = locked_dir.join("easy_prefs.json");
    std::fs::create_dir_all(&prefs_as_dir)?;
    let mut ctrl = ds5_core::EasyPresetController::load_or_default(Some(prefs_as_dir));
    assert!(ctrl.set_preset(EasyPresetId::Race).is_err());
    assert_eq!(ctrl.snapshot().preset, EasyPresetId::Auto);
    assert!(ctrl.cycle_preset().is_err());
    assert_eq!(ctrl.snapshot().preset, EasyPresetId::Auto);

    rt.stop();
    Ok(())
}
