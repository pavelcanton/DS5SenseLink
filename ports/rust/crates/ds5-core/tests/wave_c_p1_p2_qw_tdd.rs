use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_audio::{LiveSinkMode, MicDspConfig};
use ds5_core::arbiter::{CommandArbiter, PrioritySource, merge_output_commands};
use ds5_core::automation::{
    AutoChainStore, DetectedGame, GameCatalogEntry, GameDetector, MockProcessWindowProbe,
    PassthroughMode, PowerAction, PowerGuardian, YieldPolicyController, YieldReason, YieldSignal,
};
use ds5_core::config::{AppSettings, AutoChainRule, BackupImportMode, ConfigBackup, EasyModeState};
use ds5_core::easy_preset::{
    EasyPresetController, PlaygroundSensation, evaluate_playground_safety, scale_trigger_effect,
};
use ds5_core::hardware_deck::DeckOverrideEvaluator;
use ds5_core::health_bench::{HealthBench, HealthGrade};
use ds5_core::profiles::{DeckAction, DeckOverrides, ProfileConfig, TriggerConfig};
use ds5_core::trigger_fx::{AudioTriggerConfig, AudioTriggerEngine};
use ds5_core::{
    DynamicLightbarMode, EasyPresetId, EngineCommand, EngineConfig, EngineHandle, EngineRuntime,
};
use ds5_protocol::constants::{LedBrightness, mute_control};
use ds5_protocol::recipes::{DecodedRecipe, encode_recipe};
use ds5_protocol::reports::{InputState, OutputCommand, TouchPoint};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, TriggerSide};
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn wait_for_snapshot(
    handle: &EngineHandle,
    pred: impl Fn(&ds5_core::EngineSnapshot) -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if pred(&handle.snapshot()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    pred(&handle.snapshot())
}

fn official_weapon(strength: u8) -> TriggerEffect {
    TriggerEffect {
        mode: TriggerMode::Weapon,
        position: 2,
        end_position: 5,
        strength: strength.clamp(1, 8),
        ..TriggerEffect::off()
    }
}

#[test]
fn bug_016_backup_large_profiles_no_truncation_merge_chains_and_settings_validation() -> TestResult
{
    // 1. Tightened AppSettings::validate checks
    assert!(
        AppSettings {
            overlay_port: 0,
            ..AppSettings::default()
        }
        .validate()
        .is_err(),
        "BUG-016: overlay_port=0 must be rejected"
    );
    assert!(
        AppSettings {
            schema_version: 0,
            ..AppSettings::default()
        }
        .validate()
        .is_err(),
        "BUG-016: schema_version=0 must be rejected"
    );
    assert!(
        AppSettings {
            eco_battery_threshold_pct: 120,
            ..AppSettings::default()
        }
        .validate()
        .is_err(),
        "BUG-016: eco_battery_threshold_pct > 100 must be rejected"
    );
    assert!(
        AppSettings {
            ui_theme: "neon_pink".into(),
            ..AppSettings::default()
        }
        .validate()
        .is_err(),
        "BUG-016: invalid ui_theme must be rejected"
    );
    assert!(
        AppSettings {
            custom_scan_dirs: vec![r"\\evil-smb\share\games".into()],
            ..AppSettings::default()
        }
        .validate()
        .is_err(),
        "BUG-016: UNC SMB path in custom_scan_dirs must be rejected"
    );

    // 2. 160 profiles (> 4096 JSON nodes) must NOT produce '<truncated>' on export/re-import!
    let mut profiles_json = Vec::with_capacity(160);
    for i in 0..160 {
        let p = ProfileConfig {
            id: format!("bulk_prof_{i:04}"),
            name: format!("Bulk Profile {i}"),
            description: "Multi-node test profile".into(),
            left_trigger: TriggerConfig::from_effect(&TriggerEffect {
                mode: TriggerMode::Feedback,
                zones: Some([1, 2, 3, 4, 5, 6, 7, 8, 8, 8]),
                ..TriggerEffect::off()
            }),
            right_trigger: TriggerConfig::from_effect(&official_weapon(6)),
            lightbar_rgb: [10, 100, 200],
            player_leds: 0x04,
            mute_led: 0,
            preserve_audio_haptics: true,
            speaker_volume: Some(80),
            headphone_volume: Some(70),
            mic_volume: Some(40),
            audio_control: None,
            audio_control2: None,
            led_brightness: Some(1),
            motor_power_reduction: None,
            haptic_lpf: false,
            led_mode: Some("static".into()),
            deck_overrides: None,
            extra: Default::default(),
        };
        profiles_json.push(serde_json::to_value(p)?);
    }

    let settings = AppSettings {
        custom_scan_dirs: vec![r"D:\SteamLibrary\steamapps\common".into()],
        ..AppSettings::default()
    };
    let backup = ConfigBackup::new(settings, EasyModeState::default(), vec![], profiles_json);
    let scrubbed = backup.to_scrubbed_json()?;
    assert!(
        !scrubbed.contains("<truncated>"),
        "BUG-016: 160-profile ConfigBackup must never emit '<truncated>'"
    );
    let reparsed = ConfigBackup::from_json_str(&scrubbed)?;
    assert_eq!(reparsed.profiles.len(), 160);
    assert_eq!(
        reparsed.settings.custom_scan_dirs,
        vec![r"D:\SteamLibrary\steamapps\common".to_string()],
        "BUG-016: validated non-PII custom_scan_dirs must survive backup export/import"
    );

    // 3. compute_diff must detect all 36 AppSettings fields (e.g. ui_theme) and EasyModeState::auto_adapt
    let mod_settings = AppSettings {
        ui_theme: "light".into(),
        ..AppSettings::default()
    };
    let mod_easy = EasyModeState {
        auto_adapt: false,
        ..EasyModeState::default()
    };
    let diff_bak = ConfigBackup::new(mod_settings, mod_easy, vec![], vec![]);
    let diff = diff_bak.compute_diff(
        &AppSettings::default(),
        &EasyModeState::default(),
        &[],
        BackupImportMode::Merge,
    );
    assert!(
        !diff.changed_settings_sections.is_empty() && !diff.changed_easy_sections.is_empty(),
        "BUG-016: compute_diff must detect ui_theme and EasyModeState::auto_adapt changes, got {diff:?}"
    );
    Ok(())
}

#[test]
fn bug_018_proto_018_019_020_math_018_arbiter_invariants() -> TestResult {
    let mut arb = CommandArbiter::new(OutputCommand::new(), "default")?;

    // PROTO-018: out-of-range player_leds (> 0x1F) must be rejected at set_layer time!
    let mut bad_leds = OutputCommand::new();
    bad_leds.player_leds = Some(0x3F);
    assert!(
        arb.set_layer(
            PrioritySource::ManualLab,
            bad_leds,
            "bad_leds",
            None,
            false,
            1.0
        )
        .is_err(),
        "PROTO-018: set_layer must invoke OutputCommand::validate()"
    );

    // PROTO-019: deferring away from committed unofficial Bow trigger while R2 >= 16 must keep allow_unofficial_triggers = true!
    let bow = TriggerEffect {
        mode: TriggerMode::Bow,
        position: 2,
        end_position: 7,
        strength: 6,
        snap_force: 6,
        ..TriggerEffect::off()
    };
    let mut bow_cmd = OutputCommand::new();
    bow_cmd.right_trigger = Some(bow);
    bow_cmd.allow_unofficial_triggers = true;
    arb.set_layer(
        PrioritySource::GameProfile,
        bow_cmd,
        "bow_gp",
        None,
        false,
        1.0,
    )?;
    let _ = arb.resolve_gear_safe(1.0, &InputState::default(), true);
    arb.clear_layer(PrioritySource::GameProfile);
    let deferred = arb.resolve_gear_safe(
        1.1,
        &InputState {
            r2: 180,
            ..InputState::default()
        },
        true,
    );
    assert!(deferred.r2_deferred);
    assert!(
        deferred.command.validate().is_ok(),
        "PROTO-019: deferred unofficial Bow trigger must preserve allow_unofficial_triggers=true so validate() passes"
    );

    // PROTO-020: merge_output_commands preserves mute_control, haptic_lpf, lightbar_fade_out, player_leds_instant, non-High led_brightness
    let mut base = OutputCommand::new();
    base.allow_unofficial_triggers = true;
    let mut over = OutputCommand::new();
    over.mute_control = Some(mute_control::MIC_MUTE);
    over.haptic_lpf = Some(true);
    over.lightbar_fade_out = true;
    over.player_leds = Some(0x04);
    over.player_leds_instant = false;
    over.led_brightness = LedBrightness::Low;
    over.allow_unofficial_triggers = false;
    let merged = merge_output_commands(&base, &over);
    assert_eq!(merged.mute_control, Some(mute_control::MIC_MUTE));
    assert_eq!(merged.haptic_lpf, Some(true));
    assert!(merged.lightbar_fade_out);
    assert!(!merged.player_leds_instant);
    assert_eq!(merged.led_brightness, LedBrightness::Low);

    // BUG-018: 72-char Cyrillic label (> 128 UTF-8 bytes) must be accepted!
    let cyr_72 = "КириллическийРецептДляПроверкаЛимитаСимволовВместоБайтовЮникодаНаРусском";
    assert!(cyr_72.chars().count() <= 128 && cyr_72.len() > 128);
    arb.set_layer(
        PrioritySource::ManualLab,
        OutputCommand::new(),
        cyr_72,
        None,
        false,
        2.0,
    )?;

    // MATH-018: now_s + ttl overflow to +Inf must be rejected, and resolve(+Inf) must not purge valid TTL slots!
    assert!(
        arb.set_layer(
            PrioritySource::Telemetry,
            OutputCommand::new(),
            "overflow",
            Some(1e308),
            false,
            1e308
        )
        .is_err(),
        "MATH-018: now_s + ttl overflowing to +Inf must be rejected"
    );
    let mut pulse = OutputCommand::new();
    pulse.right_trigger = Some(official_weapon(5));
    arb.set_layer(
        PrioritySource::AudioTrigger,
        pulse,
        "a2t_pulse",
        Some(5.0),
        false,
        10.0,
    )?;
    let _ = arb.resolve(f64::INFINITY);
    let after_inf = arb.resolve(11.0);
    assert!(
        after_inf
            .active_layers
            .contains(&PrioritySource::AudioTrigger),
        "MATH-018: resolve(+Inf) must not purge valid non-expired AudioTrigger TTL slot"
    );
    Ok(())
}

#[test]
fn bug_019_020_021_automation_playground_proto_023_035_math_011_012() -> TestResult {
    // 1. BUG-019: AutoChainStore::replace_all must not corrupt in-memory rules on failed disk write
    let tmp = tempfile::tempdir()?;
    let locked_chains_path = tmp.path().join("chains_as_dir");
    fs::create_dir_all(&locked_chains_path)?;
    let mut chain_store = AutoChainStore::load_or_empty(Some(locked_chains_path));
    assert!(
        chain_store
            .replace_all(vec![AutoChainRule {
                id: "r1".into(),
                enabled: true,
                match_exe: "game.exe".into(),
                profile_id: "default".into(),
                start_haptics: None,
                start_dsu: None,
                start_dsx: None,
                extra: Default::default(),
            }])
            .is_err()
    );
    assert!(
        chain_store.export_rules().is_empty(),
        "BUG-019: failed disk write in AutoChainStore::replace_all must not mutate in-memory rules"
    );

    // 2. BUG-019: PowerGuardian must detect D-Pad & Touchpad and ignore 127<->128 stick jitter
    let mut pg = PowerGuardian::new(true, 10, 20, 0.0);
    for i in 1..=15 {
        let jitter_lx = if i % 2 == 0 { 127 } else { 128 };
        pg.observe_input(
            &InputState {
                lx: jitter_lx,
                ..InputState::default()
            },
            f64::from(i),
        );
    }
    assert_eq!(
        pg.evaluate(15.0),
        PowerAction::DimLeds,
        "BUG-019: 127<->128 stick center jitter must not prevent PowerGuardian DimLeds"
    );
    // Pressing D-Pad Up (dpad = 0) MUST register activity and wake from DimLeds!
    pg.observe_input(
        &InputState {
            dpad: 0,
            ..InputState::default()
        },
        16.0,
    );
    assert_eq!(
        pg.evaluate(16.5),
        PowerAction::Normal,
        "BUG-019: D-Pad input must wake PowerGuardian"
    );
    // Touchpad touch MUST also register activity!
    let _ = pg.evaluate(30.0);
    pg.observe_input(
        &InputState {
            touch_0: TouchPoint {
                active: true,
                contact_id: 1,
                x: 500,
                y: 400,
            },
            ..InputState::default()
        },
        30.0,
    );
    assert_eq!(pg.evaluate(30.5), PowerAction::Normal);

    // 3. BUG-019: YieldPolicyController false signal clearing, PowerSuspend precedence, and native_dualsense_usb across modes
    let mut yp = YieldPolicyController::new(true, false);
    yp.apply_signal(YieldSignal::PowerSuspended(true));
    yp.apply_signal(YieldSignal::ManualPause(true));
    assert_eq!(
        yp.snapshot().reason,
        YieldReason::PowerSuspend,
        "BUG-019: PowerSuspend must retain precedence over ManualPause"
    );
    yp.apply_signal(YieldSignal::PowerSuspended(false));
    assert_eq!(yp.snapshot().reason, YieldReason::ManualPause);
    yp.apply_signal(YieldSignal::ManualPause(false));
    assert!(
        !yp.snapshot().paused,
        "BUG-019: ManualPause(false) must clear cached paused state immediately"
    );
    let profile_mode_native_usb = DetectedGame {
        id: "native_prof".into(),
        title: "Native".into(),
        exe_name: "native.exe".into(),
        pid: 42,
        is_foreground: true,
        profile_id: "default".into(),
        passthrough_mode: PassthroughMode::Profile,
        native_dualsense_usb: true,
        native_dualsense_bt: false,
        telemetry_source: None,
    };
    let (ys, _) = yp.evaluate(Some(&profile_mode_native_usb), ConnectionMode::Usb);
    assert!(
        ys.paused && ys.reason == YieldReason::NativeUsbGame,
        "BUG-019: native_dualsense_usb=true must yield on USB even when passthrough_mode=Profile"
    );

    // 4. BUG-019: GameDetector skips pid == 0 and blank exe_names
    let probe = MockProcessWindowProbe::default();
    probe.set_state(vec![(0, "game.exe".into(), true)], Some(0));
    let mut det = GameDetector::new(
        vec![GameCatalogEntry {
            id: "g".into(),
            title: "G".into(),
            exe_names: vec!["".into(), "game.exe".into()],
            profile_id: "default".into(),
            category: "Action".into(),
            native_dualsense_usb: false,
            native_dualsense_bt: false,
            passthrough_mode: PassthroughMode::Profile,
            telemetry_source: None,
            recommended_mods: vec![],
            steam_app_id: None,
            notes: String::new(),
        }],
        Box::new(probe),
    );
    assert!(
        det.poll().is_none(),
        "BUG-019: GameDetector must ignore pid == 0"
    );

    // 5. BUG-020 & PROTO-035: Playground Stop allowed while yielding/disconnected; zero-force Bow rejected!
    assert!(
        evaluate_playground_safety(
            PlaygroundSensation::Stop,
            &InputState::default(),
            true,
            false
        )
        .applied,
        "BUG-020: PlaygroundSensation::Stop must succeed during yield and disconnect"
    );
    let zero_bow = TriggerEffect {
        mode: TriggerMode::Bow,
        strength: 0,
        snap_force: 0,
        ..TriggerEffect::off()
    };
    assert!(
        scale_trigger_effect(&zero_bow, 80).is_err(),
        "PROTO-035: zero-force unofficial Bow must be rejected by scale_trigger_effect"
    );
    let _ = EasyPresetController::load_or_default(None);

    // 6. PROTO-023: AudioTriggerEngine inter-pulse spacing blocks 20 Hz bursts when bt_max_hz=10.0 & cooldown_ms=50
    let mut a2t = AudioTriggerEngine::new(AudioTriggerConfig {
        enabled: true,
        threshold: 0.2,
        transient_delta: 0.0,
        cooldown_ms: 50,
        bt_max_hz: 10.0,
        ..AudioTriggerConfig::default()
    })?;
    assert!(
        a2t.evaluate(0.9, &InputState::default(), ConnectionMode::Bluetooth, 1.000)
            .is_some()
    );
    assert!(
        a2t.evaluate(0.9, &InputState::default(), ConnectionMode::Bluetooth, 1.060)
            .is_none(),
        "PROTO-023: BT pulse at +60ms (< 100ms = 1/10Hz) must be blocked to prevent 20Hz burst"
    );

    // 7. BUG-021: Held Edge paddle across DeckOverrideEvaluator::reset must NOT synthesize rising edge 4ms later
    let ov = DeckOverrides {
        edge_left_paddle: DeckAction::TriggerShift {
            left_trigger: Some(official_weapon(5)),
            right_trigger: None,
            label: "shift".into(),
        },
        ..DeckOverrides::default()
    };
    let mut deck_eval = DeckOverrideEvaluator::default();
    let held_lb = InputState {
        buttons_2: 0x40,
        ..InputState::default()
    };
    assert!(deck_eval.step(Some(&ov), &held_lb, false).is_some());
    deck_eval.reset(); // Panic Reset while user still holds LB!
    assert!(
        deck_eval.step(Some(&ov), &held_lb, false).is_none(),
        "BUG-021: held paddle across reset() must not synthesize rising edge 4ms later"
    );

    // 8. MATH-011 & MATH-012: HealthBench 0-sector idle stick must be InsufficientData (not Excellent!),
    //    and severe opposite-rim snapback (r >= 0.85) must be counted!
    let mut bench = HealthBench::default();
    for i in 0..40 {
        bench.record(&InputState::default(), f64::from(i) * 0.008);
    }
    assert_eq!(
        bench.summary().left_stick.grade,
        HealthGrade::InsufficientData,
        "MATH-011: 0-sector idle stick must be InsufficientData, not Excellent"
    );
    // Arm right rim (lx=255, ly=128) then snap to opposite left rim (lx=5, ly=128, r=0.96 >= 0.85) within 20ms
    bench.record(
        &InputState {
            lx: 255,
            ly: 128,
            ..InputState::default()
        },
        1.000,
    );
    bench.record(
        &InputState {
            lx: 5,
            ly: 128,
            ..InputState::default()
        },
        1.020,
    );
    assert_eq!(
        bench.summary().left_stick.snapback_events,
        1,
        "MATH-012: severe opposite-rim snapback with r >= 0.85 must be detected"
    );
    Ok(())
}

#[test]
fn bug_022_proto_005_010_014_math_021_and_qw_feat_01_arbitrary_exe_auto_chains() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let probe = Arc::new(MockProcessWindowProbe::default());

    struct SharedProbe(Arc<MockProcessWindowProbe>);
    impl ds5_core::ProcessWindowProbe for SharedProbe {
        fn list_running_exes(&self) -> Vec<(u32, String)> {
            self.0.list_running_exes()
        }
        fn foreground_pid(&self) -> Option<u32> {
            self.0.foreground_pid()
        }
        fn has_visible_window(&self, pid: u32) -> bool {
            self.0.has_visible_window(pid)
        }
    }

    let transport = Arc::new(MockTransport::new(ConnectionMode::Bluetooth));
    let mut rt = EngineRuntime::start(
        Arc::clone(&transport) as _,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(SharedProbe(Arc::clone(&probe)))),
        None,
    )?;
    let handle = rt.handle();

    // 1. PROTO-005 & BUG-022: StartHaptics(Auto) on MockTransport(Bluetooth) must prime BT 0x32
    //    AND use MockCaptureSource (never real WASAPI)!
    handle.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Auto,
        reply: Some(reply),
    })?;
    assert!(
        transport.bt_prime_count() >= 1,
        "PROTO-005: StartHaptics on Bluetooth transport must call prime_bt_audio()"
    );
    handle.send(EngineCommand::StopHaptics)?;

    // 2. MATH-021: 192 kHz MicDspConfig must produce non-zero telemetry output!
    let hi_sr = MicDspConfig {
        sample_rate: 192_000,
        lookahead_ms: 30.0,
        ..MicDspConfig::default()
    };
    let telem = handle.request(|reply| EngineCommand::UpdateMicDspConfig {
        config: hi_sr,
        reply: Some(reply),
    })?;
    assert!(
        telem.peak_level > 0.01,
        "MATH-021: 192 kHz MicDspConfig with 30 ms lookahead must produce non-zero probe peak, got {telem:?}"
    );

    // 3. PROTO-010: ApplyRecipeCode maps audio_control, audio_control2, motor_power_reduction, and v2 lm
    let mut rec = DecodedRecipe {
        name: "FullExtras".into(),
        left_trigger: official_weapon(4),
        right_trigger: official_weapon(6),
        ..DecodedRecipe::default()
    };
    rec.extras.insert("audio_control".into(), 0x28);
    rec.extras.insert("audio_control2".into(), 0x01);
    rec.extras.insert("motor_power_reduction".into(), 0x22);
    rec.v2_overrides
        .insert("lm".into(), serde_json::Value::String("rainbow".into()));
    let code = encode_recipe(&rec)?;
    handle.request(|reply| EngineCommand::ApplyRecipeCode {
        code,
        reply: Some(reply),
    })?;
    assert_eq!(
        handle.snapshot().led_mode,
        DynamicLightbarMode::Rainbow,
        "PROTO-010: DSB2 v2_overrides 'lm'='rainbow' must update led_mode"
    );
    handle.send(EngineCommand::SetLedMode {
        mode: DynamicLightbarMode::Static,
        rgb: Some([0, 112, 243]),
    })?;
    handle.send(EngineCommand::ClearLayer {
        source: PrioritySource::ManualLab,
    })?;

    // 4. PROTO-014: Incremental DSX packets must merge L2 + R2 without wiping L2!
    let pkt_l2 = r#"{"instructions":[{"type":1,"parameters":[0,1,2,5]}]}"#;
    let pkt_r2 = r#"{"instructions":[{"type":1,"parameters":[0,2,2,7]}]}"#;
    handle.request(|reply| EngineCommand::SendDsxTestPacket {
        packet_json: pkt_l2.into(),
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::SendDsxTestPacket {
        packet_json: pkt_r2.into(),
        reply: Some(reply),
    })?;
    let snap_dsx = handle.snapshot();
    assert_ne!(
        snap_dsx.left_trigger.mode,
        TriggerMode::Off,
        "PROTO-014: R2-only incremental DSX packet must not wipe active L2 trigger on MOD_UDP"
    );
    handle.send(EngineCommand::ClearLayer {
        source: PrioritySource::ModUdp,
    })?;

    // 5. BUG-022: DeleteProfile when currently selected must fall back selected_profile_id to "default"!
    let mut custom = handle
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("missing default")?;
    custom.id = "temp_selected".into();
    custom.name = "Temp Selected".into();
    handle.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom),
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::SelectProfile {
        profile_id: "temp_selected".into(),
        reply: Some(reply),
    })?;
    assert_eq!(handle.snapshot().selected_profile_id, "temp_selected");
    handle.request(|reply| EngineCommand::DeleteProfile {
        profile_id: "temp_selected".into(),
        reply: Some(reply),
    })?;
    assert_eq!(
        handle.snapshot().selected_profile_id,
        "default",
        "BUG-022: deleting the currently selected profile must fall back selected_profile_id to 'default'"
    );

    // 6. QW-FEAT-01 & BUG-022: Arbitrary non-catalog .exe triggers AutoChainRule and cleans up on exit!
    handle.request(|reply| EngineCommand::SetEasyPreset {
        preset: EasyPresetId::Auto,
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::SaveAutoChains {
        rules: vec![AutoChainRule {
            id: "indie_chain".into(),
            enabled: true,
            match_exe: "MyArbitraryIndieGame.exe".into(),
            profile_id: "racing_sim".into(),
            start_haptics: Some(false),
            start_dsu: Some(false),
            start_dsx: Some(false),
            extra: Default::default(),
        }],
        reply: Some(reply),
    })?;
    probe.set_state(
        vec![(7777, "MyArbitraryIndieGame.exe".into(), true)],
        Some(7777),
    );
    // Trigger immediate game re-poll via ReloadGameCatalog
    handle.send(EngineCommand::ReloadGameCatalog { entries: vec![] })?;
    assert!(
        wait_for_snapshot(&handle, |s| s.active_label == "chain:indie_chain"),
        "QW-FEAT-01: non-catalog arbitrary .exe must trigger Auto-Chain 'chain:indie_chain', got '{}'",
        handle.snapshot().active_label
    );

    // When the arbitrary .exe exits, 'chain:indie_chain' must clear back to 'default'!
    probe.set_state(vec![], None);
    handle.send(EngineCommand::ReloadGameCatalog { entries: vec![] })?;
    assert!(
        wait_for_snapshot(&handle, |s| !s.active_label.starts_with("chain:")),
        "QW-FEAT-01: exiting arbitrary .exe must clear 'chain:' layer cleanly"
    );

    let _ = TriggerSide::Left;
    let _ = SimulatedInputPatch::default();
    rt.stop();
    Ok(())
}
