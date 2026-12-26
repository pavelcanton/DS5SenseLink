use std::collections::BTreeMap;
use std::error::Error;
use std::io::Write;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crc32fast::Hasher;
use ds5_protocol::ProtocolError;
use ds5_protocol::calibration::{
    CalibratedImuSample, CalibrationBuildParams, GyroTareOffset, apply_gyro_tare,
    build_feature_calibration_report, calibrate_input_state, compute_desk_stillness_tare,
    parse_feature_calibration,
};
use ds5_protocol::constants::{
    BT_CRC_SEED_FEATURE_GET, BT_CRC_SEED_INPUT, BT_CRC_SEED_OUTPUT, BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE, BT_INPUT_SUBTYPE_MIC, BtTlvTag, DUALSENSE_EDGE_PID, DUALSENSE_PID,
    FEATURE_REPORT_CALIBRATION_SIZE, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE, FEATURE_REPORT_PAIRING_ID,
    FEATURE_REPORT_PAIRING_SIZE, LedBrightness, MuteLedMode, USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE, bt_output_report_size, mute_control, valid_flag0, valid_flag1,
    valid_flag2,
};
use ds5_protocol::crc32::{
    compute_bt_crc32, compute_bt_feature_get_crc32, compute_bt_input_crc32,
    compute_bt_output_crc32, extract_bt_feature_report, verify_bt_crc32, verify_bt_frame_crc32,
    write_bt_crc32_into,
};
use ds5_protocol::hardware::{
    PlayerLedLayout, TriggerStopLevel, compute_ds5_dongle_warnings, decode_board_revision,
    decode_edge_telemetry, is_dualsense_edge_pid, is_mute_button_pressed, parse_ds5_dongle_config,
    parse_ds5_dongle_telemetry, parse_ds5_dongle_version,
};
use ds5_protocol::recipes::{
    DecodedRecipe, MAX_DECOMPRESSED_BYTES, MAX_RECIPE_CHARS, decode_recipe, encode_recipe,
};
use ds5_protocol::reports::{
    BatteryStatus, BtInputPacket, BtOutputOptions, HidRumbleArbiter, InputState, OutputCommand,
    build_bt_audio_sync, build_bt_haptics_report, build_bt_output_report,
    build_common_output_payload, build_usb_output_report, parse_bt_compat_input_report,
    parse_bt_input_report, parse_feature_firmware_info, parse_feature_pairing_info,
    parse_usb_input_report,
};
use ds5_protocol::triggers::{
    TriggerEffect, TriggerMode, TriggerSide, decode_trigger_feedback, trigger_preset,
    trigger_preset_names, validate_raw_trigger_block, validate_trigger_opcode,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use proptest::prelude::*;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn frame_raw_recipe(prefix: &str, raw_json: &[u8], extra_zlib_tail: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut hasher = Hasher::new();
    hasher.update(raw_json);
    let crc = hasher.finalize();

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw_json)?;
    let mut compressed = enc.finish()?;
    compressed.extend_from_slice(extra_zlib_tail);

    let mut framed = Vec::with_capacity(4 + compressed.len());
    framed.extend_from_slice(&crc.to_be_bytes());
    framed.extend_from_slice(&compressed);
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&framed)))
}

#[test]
fn constants_and_crc32_full_branch_coverage() -> TestResult {
    assert_eq!(bt_output_report_size(0x31), Some(78));
    assert_eq!(bt_output_report_size(0x32), Some(142));
    assert_eq!(bt_output_report_size(0x36), Some(398));
    assert_eq!(bt_output_report_size(0x39), Some(547));
    assert_eq!(bt_output_report_size(0x00), None);
    assert_eq!(bt_output_report_size(0x35), None);

    assert_eq!(MuteLedMode::default(), MuteLedMode::Off);
    assert_eq!(MuteLedMode::from_u8(0), Some(MuteLedMode::Off));
    assert_eq!(MuteLedMode::from_u8(1), Some(MuteLedMode::On));
    assert_eq!(MuteLedMode::from_u8(2), Some(MuteLedMode::Pulse));
    assert_eq!(MuteLedMode::from_u8(3), None);

    assert_eq!(LedBrightness::default(), LedBrightness::High);
    assert_eq!(LedBrightness::from_u8(0), Some(LedBrightness::High));
    assert_eq!(LedBrightness::from_u8(1), Some(LedBrightness::Medium));
    assert_eq!(LedBrightness::from_u8(2), Some(LedBrightness::Low));
    assert_eq!(LedBrightness::from_u8(9), None);

    let sample = b"dualsense_bt_frame";
    assert_eq!(
        compute_bt_output_crc32(sample),
        compute_bt_crc32(sample, BT_CRC_SEED_OUTPUT)
    );
    assert_eq!(
        compute_bt_input_crc32(sample),
        compute_bt_crc32(sample, BT_CRC_SEED_INPUT)
    );
    assert_eq!(
        compute_bt_feature_get_crc32(sample),
        compute_bt_crc32(sample, BT_CRC_SEED_FEATURE_GET)
    );

    let mut short_buf = [0u8; 4];
    assert!(write_bt_crc32_into(&mut short_buf, BT_CRC_SEED_OUTPUT).is_err());
    assert!(!verify_bt_crc32(&short_buf, BT_CRC_SEED_OUTPUT));
    assert!(!verify_bt_frame_crc32(&[0u8; 10], 4, BT_CRC_SEED_OUTPUT));
    assert!(!verify_bt_frame_crc32(&[0u8; 6], 10, BT_CRC_SEED_OUTPUT));
    assert!(extract_bt_feature_report(&[0u8; 10], 4, BT_CRC_SEED_FEATURE_GET).is_none());
    assert!(extract_bt_feature_report(&[0u8; 6], 10, BT_CRC_SEED_FEATURE_GET).is_none());

    let mut exact = [0x05, 1, 2, 3, 4, 0, 0, 0, 0];
    write_bt_crc32_into(&mut exact, BT_CRC_SEED_FEATURE_GET)?;
    assert!(verify_bt_crc32(&exact, BT_CRC_SEED_FEATURE_GET));
    assert!(verify_bt_frame_crc32(&exact, exact.len(), BT_CRC_SEED_FEATURE_GET));
    assert_eq!(
        extract_bt_feature_report(&exact, exact.len(), BT_CRC_SEED_FEATURE_GET),
        Some(exact.as_slice())
    );

    // Padded buffer where CRC sits at the end of full slice (`data.len() > min_len`)
    let mut padded = [0u8; 16];
    padded[0] = 0x05;
    padded[1] = 0x42;
    write_bt_crc32_into(&mut padded, BT_CRC_SEED_FEATURE_GET)?;
    assert_eq!(
        extract_bt_feature_report(&padded, 9, BT_CRC_SEED_FEATURE_GET),
        Some(padded.as_slice())
    );
    padded[15] ^= 0xFF;
    assert!(extract_bt_feature_report(&padded, 9, BT_CRC_SEED_FEATURE_GET).is_none());
    Ok(())
}

#[test]
fn hardware_board_revisions_edge_and_dongle_full_coverage() -> TestResult {
    let edge = decode_board_revision(0x0003_0000, DUALSENSE_EDGE_PID, 0x0100);
    assert!(edge.is_edge);
    assert_eq!(edge.bdm_revision, "DualSense Edge");
    assert_eq!(edge.player_led_layout, PlayerLedLayout::Full);
    assert!(edge.supports_improved_rumble);
    assert!(edge.firmware_advisory.is_none());

    let bdm10 = decode_board_revision(0x03 << 8, DUALSENSE_PID, 0x0200);
    assert_eq!(bdm10.bdm_revision, "BDM-010");
    assert_eq!(bdm10.player_led_layout, PlayerLedLayout::Full);
    assert!(!bdm10.supports_improved_rumble);
    assert!(bdm10.firmware_advisory.is_some());

    for (code, expected) in [
        (0x04u32, "BDM-020"),
        (0x05, "BDM-030"),
        (0x06, "BDM-040"),
        (0x07, "BDM-050"),
        (0x08, "BDM-050"),
        (0x09, "BDM-060R"),
        (0x11, "BDM-060M"),
        (0x13, "BDM-060X"),
        (0x7F, "Unknown (0x7F)"),
    ] {
        let info = decode_board_revision(code << 8, DUALSENSE_PID, 0x0224);
        assert_eq!(info.bdm_revision, expected);
        let expected_layout = if code == 0x7F {
            PlayerLedLayout::Full
        } else {
            PlayerLedLayout::Mirrored
        };
        assert_eq!(info.player_led_layout, expected_layout);
        assert!(info.supports_improved_rumble);
        assert!(info.firmware_advisory.is_none());
    }

    let all_warns = compute_ds5_dongle_warnings(
        "v0.8.0-rc1+meta1",
        Some(-85),
        Some(1),
        Some(2),
        Some(1),
        Some(1),
    );
    assert_eq!(all_warns.len(), 6);

    // Exercise semver edge branches (valid current, invalid build/pre/parts/digits/whitespace)
    for ver in [
        "V0.8.0+20261226",
        "0.9.1",
        "",
        "v",
        "0.8.0+",
        "0.8.0+a+b",
        "0.8.0-",
        "1.2.3.4",
        "1..2",
        "1.2.abc",
        "1.2.1234567890",
        "0.7.0 beta",
    ] {
        let w = compute_ds5_dongle_warnings(ver, Some(-60), Some(0), Some(0), Some(0), Some(0));
        assert!(w.is_empty(), "unexpected warning for '{ver}': {w:?}");
    }

    assert!(parse_ds5_dongle_version(&[0xF8]).is_err());
    assert!(parse_ds5_dongle_version(&[0x00, b'1']).is_err());
    let mut ver_raw = vec![FEATURE_REPORT_DS5_DONGLE_VERSION_ID];
    ver_raw.extend_from_slice(b"v0.8.2-clean\0ignored");
    assert_eq!(parse_ds5_dongle_version(&ver_raw)?, "v0.8.2-clean");

    assert!(parse_ds5_dongle_config(&[0xF7]).is_err());
    assert!(parse_ds5_dongle_config(&[0x01, 5]).is_err());
    let old_cfg = parse_ds5_dongle_config(&[FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, 4, 0, 0])?;
    assert_eq!(old_cfg.config_version, 4);
    assert!(old_cfg.lock_volume.is_none());
    let short_v5 = parse_ds5_dongle_config(&[FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, 5, 0, 0])?;
    assert!(short_v5.mic_select.is_none());
    let mut full_cfg = [0u8; 26];
    full_cfg[0] = FEATURE_REPORT_DS5_DONGLE_CONFIG_ID;
    full_cfg[1] = 5;
    full_cfg[16] = 1;
    full_cfg[17] = 2;
    full_cfg[19] = 3;
    full_cfg[20] = 4;
    let parsed_cfg = parse_ds5_dongle_config(&full_cfg)?;
    assert_eq!(parsed_cfg.mic_select, Some(1));
    assert_eq!(parsed_cfg.speaker_select, Some(2));
    assert_eq!(parsed_cfg.trigger_reduce, Some(3));
    assert_eq!(parsed_cfg.lock_volume, Some(4));

    assert!(parse_ds5_dongle_telemetry(&[0xF9]).is_err());
    assert!(parse_ds5_dongle_telemetry(&[0x00, 0]).is_err());
    assert_eq!(
        parse_ds5_dongle_telemetry(&[FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, (-62i8) as u8])?,
        (-62, false, false)
    );
    assert_eq!(
        parse_ds5_dongle_telemetry(&[
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            (-70i8) as u8,
            0x83
        ])?,
        (-70, true, true)
    );

    assert!(is_dualsense_edge_pid(DUALSENSE_EDGE_PID));
    assert!(!is_dualsense_edge_pid(DUALSENSE_PID));
    let mut st = InputState::default();
    assert!(!is_mute_button_pressed(&st));
    st.buttons_2 = 0xF4;
    assert!(is_mute_button_pressed(&st));
    assert!(!decode_edge_telemetry(&st, DUALSENSE_PID).is_edge);
    let edge_t = decode_edge_telemetry(&st, DUALSENSE_EDGE_PID);
    assert!(edge_t.is_edge && edge_t.fn_left && edge_t.fn_right && edge_t.paddle_left && edge_t.paddle_right);
    assert_eq!(edge_t.left_trigger_stop, TriggerStopLevel::Unsupported);
    Ok(())
}

#[test]
fn calibration_and_tare_full_branch_coverage() -> TestResult {
    let short_samples = vec![[0.1, 0.2, 0.3]; 4];
    assert!(compute_desk_stillness_tare(&short_samples, 8, 1.0).is_err());
    let ok_samples = vec![[0.0, -0.0, 1.0]; 12];
    assert!(compute_desk_stillness_tare(&ok_samples, 8, 0.0).is_err());
    assert!(compute_desk_stillness_tare(&ok_samples, 8, f64::NAN).is_err());
    let nan_samples = vec![[f64::NAN, 0.0, 0.0]; 12];
    assert!(compute_desk_stillness_tare(&nan_samples, 8, 1.0).is_err());
    let noisy: Vec<[f64; 3]> = (0..12)
        .map(|i| [if i % 2 == 0 { 5.0 } else { -5.0 }, 0.0, 0.0])
        .collect();
    assert!(compute_desk_stillness_tare(&noisy, 8, 1.0).is_err());

    let bad_accel = CalibratedImuSample {
        gyro_dps: [-0.0, 1.0, 2.0],
        accel_g: [f64::NAN, 0.0, 1.0],
        sensor_timestamp_us: 9,
        calibrated: true,
    };
    let res_bad_acc = apply_gyro_tare(bad_accel, None);
    assert!(!res_bad_acc.calibrated);
    assert_eq!(res_bad_acc.gyro_dps[0].to_bits(), 0.0_f64.to_bits());

    let valid_tare = GyroTareOffset {
        bias_dps: [1.0, 2.0, 3.0],
        sample_count: 16,
        max_stddev_dps: 0.05,
    };
    let good_sample = CalibratedImuSample {
        gyro_dps: [1.0, 5.0, 3.0],
        accel_g: [-0.0, 0.0, 1.0],
        sensor_timestamp_us: 300,
        calibrated: true,
    };
    let tared = apply_gyro_tare(good_sample, Some(valid_tare));
    assert!(tared.calibrated);
    assert_eq!(tared.gyro_dps, [0.0, 3.0, 0.0]);

    assert!(
        build_feature_calibration_report(CalibrationBuildParams {
            total_size: 20,
            ..CalibrationBuildParams::default()
        })
        .is_err()
    );
    let bt_cal_raw = build_feature_calibration_report(CalibrationBuildParams {
        total_size: FEATURE_REPORT_CALIBRATION_SIZE + 4,
        sign_bt_crc: true,
        ..CalibrationBuildParams::default()
    })?;
    let parsed_cal = parse_feature_calibration(&bt_cal_raw, true)?;
    assert!(parsed_cal.is_valid);

    let mut bad_crc = bt_cal_raw.clone();
    bad_crc[44] ^= 0x55;
    assert!(matches!(
        parse_feature_calibration(&bad_crc, true),
        Err(ProtocolError::CrcMismatch(_))
    ));
    assert!(parse_feature_calibration(&[0x05; 10], false).is_err());
    assert!(parse_feature_calibration(&[0x99; FEATURE_REPORT_CALIBRATION_SIZE], false).is_err());

    let invalid_cal_raw = build_feature_calibration_report(CalibrationBuildParams {
        gyro_speed_pm: [0, 0],
        gyro_pitch_pm: [100, 100],
        accel_x_pm: [-100, 100],
        ..CalibrationBuildParams::default()
    })?;
    let fallback_cal = parse_feature_calibration(&invalid_cal_raw, false)?;
    assert!(!fallback_cal.is_valid);

    let mut st = InputState {
        gyro: [160, -160, 0],
        accel: [0, 0, 8192],
        sensor_timestamp: 3000,
        ..InputState::default()
    };
    let uncal = calibrate_input_state(&st, None);
    assert!(!uncal.calibrated && uncal.sensor_timestamp_us == 1000);
    let cal_ok = calibrate_input_state(&st, Some(&parsed_cal));
    assert!(cal_ok.calibrated);

    let mut broken_cal = parsed_cal;
    broken_cal.gyro_scale[0] = f64::NAN;
    broken_cal.accel_bias[1] = f64::INFINITY;
    broken_cal.gyro_scale[2] = f64::MAX;
    st.gyro[2] = 1000;
    let cal_broken = calibrate_input_state(&st, Some(&broken_cal));
    assert!(!cal_broken.calibrated);
    Ok(())
}

#[test]
fn triggers_opcodes_presets_curves_and_feedback_full_coverage() -> TestResult {
    for (mode, expected_s, unoff) in [
        (TriggerMode::Off, "off", false),
        (TriggerMode::Feedback, "feedback", false),
        (TriggerMode::Weapon, "weapon", false),
        (TriggerMode::Vibration, "vibration", false),
        (TriggerMode::Bow, "bow", true),
        (TriggerMode::Galloping, "galloping", true),
        (TriggerMode::Machine, "machine", true),
    ] {
        assert_eq!(mode.as_str(), expected_s);
        assert_eq!(mode.is_unofficial(), unoff);
        assert_eq!(TriggerMode::parse(expected_s)?, mode);
    }
    assert!(TriggerMode::parse("laser_beam").is_err());
    assert_ne!(TriggerSide::Left, TriggerSide::Right);

    for bad_op in [0xFC, 0xFD, 0xFE, 0x01, 0x02, 0x06, 0x11, 0x12, 0x77] {
        assert!(validate_trigger_opcode(bad_op, true).is_err());
    }
    assert!(validate_trigger_opcode(0x22, false).is_err());
    assert!(validate_trigger_opcode(0x22, true).is_ok());
    assert!(validate_raw_trigger_block(&[0x05; 4], true).is_err());

    for &name in trigger_preset_names() {
        let eff = trigger_preset(name).ok_or("missing preset")?;
        let blk = eff.encode(true)?;
        assert_eq!(blk.len(), 11);
        let curve = eff.sample_force_curve();
        assert!(curve.iter().all(|v| (0.0..=1.0).contains(v)));
    }
    assert!(trigger_preset("nonexistent").is_none());

    // Zero/dormant branches for every mode
    for dormant in [
        TriggerEffect::off(),
        TriggerEffect {
            mode: TriggerMode::Feedback,
            strength: 0,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Weapon,
            strength: 0,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Vibration,
            frequency: 0,
            strength: 5,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Bow,
            strength: 0,
            snap_force: 4,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Galloping,
            frequency: 0,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Machine,
            frequency: 0,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Machine,
            frequency: 10,
            amplitude_a: 0,
            amplitude_b: 0,
            ..Default::default()
        },
    ] {
        assert_eq!(dormant.encode(true)?[0], 0x05);
        assert_eq!(dormant.sample_force_curve(), [0.0; 10]);
    }

    // Out-of-range validation branches
    for invalid in [
        TriggerEffect {
            zones: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
            ..Default::default()
        },
        TriggerEffect {
            position: 10,
            ..Default::default()
        },
        TriggerEffect {
            end_position: 10,
            ..Default::default()
        },
        TriggerEffect {
            snap_force: 9,
            ..Default::default()
        },
        TriggerEffect {
            first_foot: 8,
            ..Default::default()
        },
        TriggerEffect {
            second_foot: 8,
            ..Default::default()
        },
        TriggerEffect {
            amplitude_a: 8,
            ..Default::default()
        },
        TriggerEffect {
            amplitude_b: 8,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Weapon,
            strength: 5,
            position: 1,
            end_position: 5,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Weapon,
            strength: 5,
            position: 5,
            end_position: 4,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Bow,
            strength: 5,
            snap_force: 4,
            position: 5,
            end_position: 5,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Galloping,
            frequency: 10,
            position: 6,
            end_position: 4,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Galloping,
            frequency: 10,
            position: 1,
            end_position: 7,
            first_foot: 5,
            second_foot: 4,
            ..Default::default()
        },
        TriggerEffect {
            mode: TriggerMode::Machine,
            frequency: 10,
            amplitude_a: 3,
            position: 7,
            end_position: 5,
            ..Default::default()
        },
    ] {
        assert!(invalid.validate().is_err());
    }

    // All decode_trigger_feedback arms
    for mode in [
        TriggerMode::Off,
        TriggerMode::Feedback,
        TriggerMode::Weapon,
        TriggerMode::Vibration,
        TriggerMode::Bow,
        TriggerMode::Galloping,
        TriggerMode::Machine,
    ] {
        for raw in [0x00u8, 0x04, 0x13, 0x25, 0x3F] {
            let fb = decode_trigger_feedback(raw, mode);
            assert!(fb.stop_location <= 9);
            assert!(!fb.motor_status.is_empty());
        }
    }
    Ok(())
}

#[test]
fn recipes_dsb1_dsb2_and_negative_guards_full_coverage() -> TestResult {
    let mut extras = BTreeMap::new();
    extras.insert("speaker_volume".into(), 200);
    extras.insert("headphone_volume".into(), 100);
    extras.insert("mic_volume".into(), 32);
    extras.insert("audio_control".into(), 40);
    extras.insert("audio_control2".into(), 0);
    extras.insert("led_brightness".into(), 1);
    extras.insert("motor_power_reduction".into(), 2);

    let mut v2_overrides = BTreeMap::new();
    v2_overrides.insert(
        "hd".into(),
        json!({
            "crossover_hz": 140.0,
            "haptics_gain": 1.5,
            "speaker_passthrough_gain": 1.0,
            "rumble_vcm_gain": 2.0,
            "audio_to_haptics_enabled": true,
            "rumble_to_vcm_enabled": false,
            "haptics_mode": "transient_center_duck",
            "center_duck_strength": 0.5,
            "transient_boost": 1.1
        }),
    );
    v2_overrides.insert(
        "rt".into(),
        json!({
            "enabled": true,
            "ads_l2_threshold": 120,
            "ads_l2_release_threshold": 80,
            "r2_release_gate": 16,
            "armed_r2_preset": "fps_hair_trigger",
            "disarmed_r2_mode": "inherit",
            "min_bt_interval_s": 0.25
        }),
    );
    v2_overrides.insert(
        "td".into(),
        json!({
            "enabled": true,
            "detent_positions": [32, 96, 180],
            "hysteresis": 8,
            "strength": 0.75,
            "pulse_ms": 12.0,
            "pulse_hz": 180.0,
            "fire_on_release": true,
            "cooldown_ms": 40.0
        }),
    );
    v2_overrides.insert("lm".into(), json!("trigger_heat"));

    let full_rec = DecodedRecipe {
        name: "Full Coverage V2".into(),
        description: "All fields active".into(),
        left_trigger: TriggerEffect {
            mode: TriggerMode::Galloping,
            position: 1,
            end_position: 8,
            strength: 5,
            snap_force: 3,
            frequency: 15,
            first_foot: 1,
            second_foot: 6,
            amplitude_a: 2,
            amplitude_b: 5,
            period: 9,
            zones: Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 4]),
        },
        right_trigger: trigger_preset("heavy_rifle").ok_or("missing heavy_rifle")?,
        lightbar_rgb: [250, 120, 10],
        player_leds: 0x15,
        mute_led: 2,
        preserve_audio_haptics: false,
        extras,
        v2_overrides,
        schema_version: 2,
    };
    let encoded = encode_recipe(&full_rec)?;
    let roundtripped = decode_recipe(&encoded)?;
    assert_eq!(roundtripped, full_rec);

    // Null v2_overrides values are allowed
    let mut null_v2 = DecodedRecipe::default();
    null_v2.v2_overrides.insert("hd".into(), Value::Null);
    null_v2.v2_overrides.insert("rt".into(), Value::Null);
    null_v2.v2_overrides.insert("td".into(), Value::Null);
    null_v2.v2_overrides.insert("lm".into(), Value::Null);
    assert!(decode_recipe(&encode_recipe(&null_v2)?).is_ok());

    // Negative encode_recipe checks
    assert!(
        encode_recipe(&DecodedRecipe {
            name: "   ".into(),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        encode_recipe(&DecodedRecipe {
            name: "Bad\x07Name".into(),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        encode_recipe(&DecodedRecipe {
            player_leds: 0x20,
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        encode_recipe(&DecodedRecipe {
            mute_led: 3,
            ..Default::default()
        })
        .is_err()
    );
    let mut bad_extra = DecodedRecipe::default();
    bad_extra.extras.insert("unknown_vol".into(), 1);
    assert!(encode_recipe(&bad_extra).is_err());
    let mut oob_extra = DecodedRecipe::default();
    oob_extra.extras.insert("mic_volume".into(), 99);
    assert!(encode_recipe(&oob_extra).is_err());
    let mut unknown_v2 = DecodedRecipe::default();
    unknown_v2.v2_overrides.insert("zz".into(), json!(1));
    assert!(encode_recipe(&unknown_v2).is_err());

    // Canonical duplicate alias rejection in hd/rt/td
    for (k, dup_alias_val) in [
        ("hd", json!({"ch": 120.0, "crossover_hz": 120.0})),
        ("hd", json!({"hm": "bad_mode"})),
        ("rt", json!({"en": true, "enabled": true})),
        ("rt", json!({"dm": "bad_mode"})),
        ("rt", json!({"rg": 99})),
        ("td", json!({"hy": 6, "hysteresis": 6})),
        ("td", json!({"dp": []})),
        ("td", json!({"dp": [null]})),
        ("td", json!({"dp": "not_arr"})),
    ] {
        let mut r = DecodedRecipe::default();
        r.v2_overrides.insert(k.into(), dup_alias_val);
        assert!(encode_recipe(&r).is_err());
    }

    // Negative decode_recipe checks
    assert!(decode_recipe(&"A".repeat(MAX_RECIPE_CHARS * 2 + 5)).is_err());
    assert!(decode_recipe("BAD:abc").is_err());
    assert!(decode_recipe("DSB1:").is_err());
    assert!(decode_recipe("DSB1:%%%not_b64%%%").is_err());
    assert!(decode_recipe(&format!("DSB1:{}", URL_SAFE_NO_PAD.encode([1, 2, 3]))).is_err());
    assert!(
        decode_recipe(&format!(
            "DSB1:{}",
            URL_SAFE_NO_PAD.encode([0, 0, 0, 0, 0xFF, 0xFF, 0xFF])
        ))
        .is_err()
    );
    let oversized_json = format!(
        "{{\"v\":1,\"n\":\"Big\",\"l\":{{}},\"r\":{{}},\"d\":\"{}\"}}",
        "x".repeat(MAX_DECOMPRESSED_BYTES + 32)
    );
    assert!(decode_recipe(&frame_raw_recipe("DSB1:", oversized_json.as_bytes(), b"")?).is_err());
    assert!(
        decode_recipe(&frame_raw_recipe(
            "DSB1:",
            br#"{"v":1,"n":"Trail","l":{},"r":{}}"#,
            b"extra"
        )?)
        .is_err()
    );
    let valid_dsb1 = encode_recipe(&DecodedRecipe::default())?;
    let mut bad_crc_bytes = URL_SAFE_NO_PAD.decode(&valid_dsb1[5..])?;
    bad_crc_bytes[0] ^= 0xFF;
    assert!(decode_recipe(&format!("DSB1:{}", URL_SAFE_NO_PAD.encode(&bad_crc_bytes))).is_err());
    assert!(decode_recipe(&frame_raw_recipe("DSB1:", &[0xFF, 0xFE, 0xFD], b"")?).is_err());
    assert!(decode_recipe(&frame_raw_recipe("DSB1:", b"[1,2,3]", b"")?).is_err());

    for bad_json in [
        br#"{"v":1,"n":"A","l":"bad","r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{"mode":1},"r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{"zones":[1,2]},"r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{"zones":"bad_zones"},"r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{"evil":1},"r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"rgb":[1,2]}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"rgb":"not_arr"}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"pl":"not_int"}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"pl":99}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"ah":"no"}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"mic_volume":1.5}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"mic_volume":"bad"}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"mic_volume":999}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"mic_volume":-5}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"mic_volume":18446744073709551615}"#.as_slice(),
        br#"{"n":"A","l":{},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{}}"#.as_slice(),
        br#"{"v":1,"l":{},"r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","d":123,"l":{},"r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","r":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{}}"#.as_slice(),
        br#"{"v":1,"n":"A","l":{},"r":{},"unknown_top":1}"#.as_slice(),
        br#"{"v":1,"n":"A","n":"Dup","l":{},"r":{}}"#.as_slice(),
        "\u{feff}\u{feff}{\"v\":1,\"n\":\"A\",\"l\":{},\"r\":{}}".as_bytes(),
    ] {
        assert!(decode_recipe(&frame_raw_recipe("DSB1:", bad_json, b"")?).is_err());
    }

    // Valid escaped string + zones:null + single BOM in DSB1 JSON
    let ok_esc_json = "\u{feff}{\"v\":1,\"n\":\"A\\\"B\",\"l\":{\"zones\":null},\"r\":{}}";
    let dec_esc = decode_recipe(&format!(
        "\u{feff}{}",
        frame_raw_recipe("DSB1:", ok_esc_json.as_bytes(), b"")?
    ))?;
    assert_eq!(dec_esc.name, "A\"B");
    assert!(decode_recipe(&format!("\u{feff}\u{feff}{valid_dsb1}")).is_err());

    // DSB2 additional override error & null-field branches
    let ok_v2_nulls = br#"{"v":2,"n":"V2Nulls","l":{},"r":{},"hd":{"ch":null,"ae":null},"td":{"dp":null}}"#;
    assert!(decode_recipe(&frame_raw_recipe("DSB2:", ok_v2_nulls, b"")?).is_ok());
    for bad_v2 in [
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":123}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"ae":123}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"ch":"fast"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"ch":9999.0}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"bad_hd":1}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":123}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"rg":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"rg":18446744073709551615}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"pr":123}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"pr":"no_such_preset"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"lt":80,"lr":90}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"bad_rt":1}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":123}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"dp":[30,35]}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"bad_td":1}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"lm":"bad_led_mode"}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"dp":[[[[[[[[1]]]]]]]]}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"sp":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"rv":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"re":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"hm":123}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"cd":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"hd":{"tb":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"en":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"lt":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"lr":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"dm":123}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rt":{"iv":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"en":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"st":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"pm":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"hz":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"fr":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"td":{"cm":"x"}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"mode":"bogus"},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"position":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"end_position":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"strength":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"snap_force":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"frequency":999},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"first_foot":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"second_foot":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"amplitude_a":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"amplitude_b":99},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"period":999},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"zones":[0,0,0,0,0,0,0,0,0,99]},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{"mode":"weapon","strength":5,"position":1,"end_position":5},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{"position":99}}"#.as_slice(),
        br#"{"v":2,"n":"   ","l":{},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","d":"\u0007","l":{},"r":{}}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rgb":[999,0,0]}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rgb":[0,999,0]}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"rgb":[0,0,999]}"#.as_slice(),
        br#"{"v":2,"n":"A","l":{},"r":{},"ml":9}"#.as_slice(),
    ] {
        assert!(decode_recipe(&frame_raw_recipe("DSB2:", bad_v2, b"")?).is_err());
    }

    // encode_recipe trigger/description/depth/size error branches
    assert!(
        encode_recipe(&DecodedRecipe {
            left_trigger: TriggerEffect {
                position: 99,
                ..Default::default()
            },
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        encode_recipe(&DecodedRecipe {
            right_trigger: TriggerEffect {
                position: 99,
                ..Default::default()
            },
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        encode_recipe(&DecodedRecipe {
            description: "bad\x07desc".into(),
            ..Default::default()
        })
        .is_err()
    );
    let mut deep_v2 = DecodedRecipe::default();
    deep_v2
        .v2_overrides
        .insert("td".into(), json!({"dp": [[[[[[[[1]]]]]]]]}));
    assert!(encode_recipe(&deep_v2).is_err());
    Ok(())
}

#[test]
fn reports_usb_bt_input_output_and_arbiter_full_coverage() -> TestResult {
    // USB input report & battery/touch states
    assert!(parse_usb_input_report(&[0x01; 10]).is_err());
    assert!(parse_usb_input_report(&[0x99; USB_INPUT_REPORT_SIZE]).is_err());
    for (bat_byte, expected_status) in [
        (0x05u8, BatteryStatus::Discharging),
        (0x18, BatteryStatus::Charging),
        (0x2A, BatteryStatus::Full),
        (0xA0, BatteryStatus::Error),
        (0x70, BatteryStatus::Unknown),
    ] {
        let mut usb = [0u8; USB_INPUT_REPORT_SIZE];
        usb[0] = USB_INPUT_REPORT_ID;
        usb[33] = 0x01; // active touch_0
        usb[34] = 0x34;
        usb[35] = 0x12;
        usb[36] = 0x56;
        usb[37] = 0x80; // idle touch_1
        usb[53] = bat_byte;
        usb[54] = 0x7F;
        usb[55] = 0x03;
        let st = parse_usb_input_report(&usb)?;
        assert_eq!(st.battery_status, expected_status);
        assert!(st.touch_0.active && !st.touch_1.active);
        assert!(st.headphones_connected && st.dock_detected && st.haptic_lpf_active);
    }

    // BT compat 10-byte 0x01 report
    assert!(parse_bt_compat_input_report(&[0x01; 5]).is_err());
    assert!(parse_bt_compat_input_report(&[0x31; 10]).is_err());
    let mut compat = [0u8; 10];
    compat[0] = USB_INPUT_REPORT_ID;
    compat[5] = 0x52;
    compat[7] = (7 << 2) | 0x02;
    compat[8] = 100;
    compat[9] = 200;
    let cst = parse_bt_compat_input_report(&compat)?;
    assert_eq!((cst.l2, cst.r2, cst.seq, cst.dpad), (100, 200, 7, 2));

    // BT 0x31 gameplay & mic input reports
    assert!(parse_bt_input_report(&[0x31; 20], false).is_err());
    assert!(parse_bt_input_report(&[0x01; BT_INPUT_REPORT_SIZE], false).is_err());
    let mut bt_in = [0u8; BT_INPUT_REPORT_SIZE];
    bt_in[0] = BT_INPUT_REPORT_ID;
    bt_in[1] = 0x01;
    assert!(parse_bt_input_report(&bt_in, true).is_err());
    write_bt_crc32_into(&mut bt_in, BT_CRC_SEED_INPUT)?;
    assert!(matches!(
        parse_bt_input_report(&bt_in, true)?,
        BtInputPacket::Gameplay(_)
    ));

    let mut bt_mic = [0u8; BT_INPUT_REPORT_SIZE];
    bt_mic[0] = BT_INPUT_REPORT_ID;
    bt_mic[1] = (0x0A << 4) | BT_INPUT_SUBTYPE_MIC;
    bt_mic[2] = 0x03;
    bt_mic[3] = 0xAA;
    write_bt_crc32_into(&mut bt_mic, BT_CRC_SEED_INPUT)?;
    if let BtInputPacket::Mic(m) = parse_bt_input_report(&bt_mic, true)? {
        assert!(m.crc_valid && m.opus_frame.len() == 71 && m.opus_frame[0] == 0xAA);
    } else {
        return Err("expected BtInputPacket::Mic".into());
    }

    // Feature 0x20 firmware & escape stripping branches + Feature 0x09 pairing
    assert!(parse_feature_firmware_info(&[0x20; 10], false).is_err());
    assert!(parse_feature_firmware_info(&[0x00; FEATURE_REPORT_FIRMWARE_SIZE], false).is_err());
    let mut fw = [0u8; FEATURE_REPORT_FIRMWARE_SIZE];
    fw[0] = FEATURE_REPORT_FIRMWARE_ID;
    fw[1..12].copy_from_slice(b"\x9b31mA\x1b(BB\x1bc");
    fw[12..20].copy_from_slice(b"\x9d0;t\x9c12\x1b");
    fw[24..28].copy_from_slice(&0x0000_0411u32.to_le_bytes());
    fw[28..32].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    fw[44..46].copy_from_slice(&0x0224u16.to_le_bytes());
    assert!(parse_feature_firmware_info(&fw, true).is_err());
    let mut fw_bt = fw.to_vec();
    fw_bt.extend_from_slice(&[0u8; 4]);
    write_bt_crc32_into(&mut fw_bt, BT_CRC_SEED_FEATURE_GET)?;
    let fw_info = parse_feature_firmware_info(&fw_bt, true)?;
    assert_eq!(fw_info.build_date, "AB");
    assert_eq!(fw_info.build_time, "12");
    assert_eq!(fw_info.hardware_info_hex(), "0x00000411");
    assert_eq!(fw_info.firmware_version_hex(), "0x01020304");
    assert_eq!(fw_info.update_version_str(), "0x0224");

    assert!(parse_feature_pairing_info(&[0x09; 5], false).is_err());
    assert!(parse_feature_pairing_info(&[0x00; FEATURE_REPORT_PAIRING_SIZE], false).is_err());
    let mut pair_bt = vec![0u8; FEATURE_REPORT_PAIRING_SIZE + 4];
    pair_bt[0] = FEATURE_REPORT_PAIRING_ID;
    assert!(parse_feature_pairing_info(&pair_bt, true).is_err());
    write_bt_crc32_into(&mut pair_bt, BT_CRC_SEED_FEATURE_GET)?;
    assert!(parse_feature_pairing_info(&pair_bt, true).is_ok());

    // HidRumbleArbiter full transitions
    let mut arb = HidRumbleArbiter::default();
    assert!(!arb.is_active());
    assert!(arb.take_pre_vcm_stop_command().is_none());
    let mut c = OutputCommand::new();
    c.motor_left = 80;
    assert!(!arb.arbitrate(&mut c, false, false));
    assert!(arb.is_active() && c.enable_rumble);
    let pre_vcm = arb.take_pre_vcm_stop_command().ok_or("expected pre-vcm stop")?;
    assert!(pre_vcm.enable_rumble && pre_vcm.motor_left == 0 && !arb.is_active());
    c.motor_right = 50;
    let _ = arb.arbitrate(&mut c, false, false);
    assert!(arb.is_active());
    arb.reset();
    assert!(!arb.is_active());
    assert!(arb.arbitrate(&mut c, false, true));
    assert!(!arb.arbitrate(&mut c, true, false) && !c.enable_rumble);

    // OutputCommand validate + USB / BT output encoders
    for bad_cmd in [
        OutputCommand {
            player_leds: Some(0x20),
            ..OutputCommand::new()
        },
        OutputCommand {
            headphone_volume: Some(128),
            ..OutputCommand::new()
        },
        OutputCommand {
            mic_volume: Some(65),
            ..OutputCommand::new()
        },
    ] {
        assert!(bad_cmd.validate().is_err());
    }

    let mut full_cmd = OutputCommand::new();
    full_cmd.left_trigger = trigger_preset("racing_brake");
    full_cmd.right_trigger = trigger_preset("heavy_rifle");
    full_cmd.motor_left = 100;
    full_cmd.motor_right = 50;
    full_cmd.enable_rumble = true;
    full_cmd.preserve_audio_haptics = Some(false);
    full_cmd.headphone_volume = Some(90);
    full_cmd.speaker_volume = Some(150);
    full_cmd.mic_volume = Some(30);
    full_cmd.audio_control = Some(0x28);
    full_cmd.audio_control2 = Some(0x01);
    full_cmd.mute_led = Some(MuteLedMode::Pulse);
    full_cmd.mute_control = Some(mute_control::MIC_MUTE);
    full_cmd.haptic_lpf = Some(true);
    full_cmd.motor_power_reduction = Some(0x02);
    full_cmd.player_leds = Some(0x04);
    full_cmd.player_leds_instant = false;
    full_cmd.led_brightness = LedBrightness::Low;
    full_cmd.lightbar_fade_out = true;
    full_cmd.lightbar_rgb = Some([12, 34, 56]);

    let common = build_common_output_payload(&full_cmd)?;
    assert_ne!(common[0] & valid_flag0::COMPATIBLE_VIBRATION, 0);
    assert_ne!(common[1] & valid_flag1::LIGHTBAR, 0);
    assert_ne!(common[38] & valid_flag2::LIGHTBAR_SETUP_CONTROL, 0);
    let usb_out = build_usb_output_report(&full_cmd)?;
    assert_eq!(usb_out[0], 0x02);

    let sync = build_bt_audio_sync(7);
    assert_eq!(sync[0], 0xFE);
    assert_eq!(sync[6], 7);
    let hap64 = [0x11u8; 64];
    let hap_rep = build_bt_haptics_report(3, 9, &hap64)?;
    assert_eq!(hap_rep[0], 0x32);
    assert_eq!(hap_rep[2], (BtTlvTag::AudioSync as u8) | 0x80);
    assert!(verify_bt_crc32(&hap_rep, BT_CRC_SEED_OUTPUT));

    assert!(
        build_bt_output_report(
            &full_cmd,
            BtOutputOptions {
                report_id: 0x30,
                ..Default::default()
            }
        )
        .is_err()
    );
    assert!(
        build_bt_output_report(
            &full_cmd,
            BtOutputOptions {
                report_id: 0x31,
                audio_sync: Some(&sync),
                ..Default::default()
            }
        )
        .is_err()
    );
    let bt31 = build_bt_output_report(&full_cmd, BtOutputOptions::default())?;
    assert_eq!(bt31.len(), 78);
    assert!(verify_bt_crc32(&bt31, BT_CRC_SEED_OUTPUT));

    let opus200 = [0x55u8; 200];
    assert!(
        build_bt_output_report(
            &full_cmd,
            BtOutputOptions {
                report_id: 0x32,
                speaker_opus_200b: Some(&opus200),
                ..Default::default()
            }
        )
        .is_err()
    );
    let bt36 = build_bt_output_report(
        &full_cmd,
        BtOutputOptions {
            seq: 4,
            report_id: 0x36,
            include_state: true,
            audio_sync: Some(&sync),
            haptics_tlv_64b: Some(&hap64),
            speaker_opus_200b: Some(&opus200),
            headset_opus_200b: None,
        },
    )?;
    assert_eq!(bt36.len(), 398);
    assert!(verify_bt_crc32(&bt36, BT_CRC_SEED_OUTPUT));

    let bt39 = build_bt_output_report(
        &full_cmd,
        BtOutputOptions {
            seq: 5,
            report_id: 0x39,
            include_state: true,
            audio_sync: Some(&sync),
            haptics_tlv_64b: None,
            speaker_opus_200b: Some(&opus200),
            headset_opus_200b: Some(&opus200),
        },
    )?;
    assert_eq!(bt39.len(), 547);
    assert!(verify_bt_crc32(&bt39, BT_CRC_SEED_OUTPUT));

    // Additional reports.rs branches: idle HidRumbleArbiter, ESC \ ST terminators,
    // explicit_led_brightness without player_leds, BT 0x31/0x32 include_state=false, and 0x39 overflow
    let mut idle_arb = HidRumbleArbiter::default();
    let mut zero_cmd = OutputCommand::new();
    assert!(!idle_arb.arbitrate(&mut zero_cmd, false, false));
    assert!(!zero_cmd.enable_rumble);

    let mut fw2 = [0u8; FEATURE_REPORT_FIRMWARE_SIZE];
    fw2[0] = FEATURE_REPORT_FIRMWARE_ID;
    fw2[1..12].copy_from_slice(b"\x1b[0 mX\x1b]a\x1b\\");
    fw2[12..20].copy_from_slice(b"\x9b0 m\x1b\x01Y ");
    let fw2_info = parse_feature_firmware_info(&fw2, false)?;
    assert_eq!(fw2_info.build_date, "X");
    assert_eq!(fw2_info.build_time, "Y");

    let mut fw3 = [0u8; FEATURE_REPORT_FIRMWARE_SIZE];
    fw3[0] = FEATURE_REPORT_FIRMWARE_ID;
    fw3[1..12].copy_from_slice(b"\x9d0;t\x1b\\Z    ");
    assert_eq!(parse_feature_firmware_info(&fw3, false)?.build_date, "Z");

    let mut bright_only = OutputCommand::new();
    bright_only.explicit_led_brightness = true;
    bright_only.led_brightness = LedBrightness::Medium;
    let bright_payload = build_common_output_payload(&bright_only)?;
    assert_ne!(bright_payload[38] & valid_flag2::LED_BRIGHTNESS_CONTROL, 0);
    assert_eq!(bright_payload[42], LedBrightness::Medium as u8);

    let bt31_nostate = build_bt_output_report(
        &bright_only,
        BtOutputOptions {
            report_id: 0x31,
            include_state: false,
            ..Default::default()
        },
    )?;
    assert_eq!(bt31_nostate[2], 0);
    assert!(verify_bt_crc32(&bt31_nostate, BT_CRC_SEED_OUTPUT));

    let bt32_nostate = build_bt_output_report(
        &bright_only,
        BtOutputOptions {
            report_id: 0x32,
            include_state: false,
            audio_sync: Some(&sync),
            haptics_tlv_64b: Some(&hap64),
            ..Default::default()
        },
    )?;
    assert_eq!(bt32_nostate.len(), 142);
    assert!(verify_bt_crc32(&bt32_nostate, BT_CRC_SEED_OUTPUT));

    assert!(
        build_bt_output_report(
            &full_cmd,
            BtOutputOptions {
                report_id: 0x39,
                include_state: true,
                audio_sync: Some(&sync),
                haptics_tlv_64b: Some(&hap64),
                speaker_opus_200b: Some(&opus200),
                headset_opus_200b: Some(&opus200),
                seq: 1,
            }
        )
        .is_err()
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 200,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_recipe_roundtrip_and_force_curve_unit_bounds(
        pos in 0u8..=7u8,
        span in 1u8..=2u8,
        strength in 0u8..=8u8,
        snap in 1u8..=8u8,
        freq in 0u8..=120u8,
        r in 0u8..=255u8,
        g in 0u8..=255u8,
        b in 0u8..=255u8,
        pl in 0u8..=0x1Fu8,
        ml in 0u8..=2u8,
    ) {
        let end_pos = (pos + span).min(8);
        let bow = TriggerEffect {
            mode: TriggerMode::Bow,
            position: pos,
            end_position: end_pos,
            strength,
            snap_force: snap,
            frequency: freq,
            ..TriggerEffect::default()
        };
        let curve = bow.sample_force_curve();
        for pt in curve {
            prop_assert!((0.0..=1.0).contains(&pt));
        }

        let rec = DecodedRecipe {
            name: "PropRecipe".into(),
            description: "Deterministic proptest".into(),
            left_trigger: bow,
            right_trigger: TriggerEffect::off(),
            lightbar_rgb: [r, g, b],
            player_leds: pl,
            mute_led: ml,
            preserve_audio_haptics: true,
            extras: BTreeMap::new(),
            v2_overrides: BTreeMap::new(),
            schema_version: 1,
        };
        let code = encode_recipe(&rec).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let dec = decode_recipe(&code).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(dec, rec);
    }
}
