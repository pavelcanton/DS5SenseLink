use std::error::Error;

use ds5_protocol::calibration::{
    CalibrationBuildParams, apply_gyro_tare, build_feature_calibration_report,
    calibrate_input_state, compute_desk_stillness_tare, parse_feature_calibration,
};
use ds5_protocol::constants::{
    BT_CRC_SEED_FEATURE_GET, BT_CRC_SEED_OUTPUT, DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES, DUALSENSE_EDGE_PID, DUALSENSE_PID, LedBrightness, MuteLedMode,
};
use ds5_protocol::crc32::{
    compute_bt_crc32, compute_bt_feature_get_crc32, compute_bt_input_crc32,
    compute_bt_output_crc32, extract_bt_feature_report, verify_bt_crc32, verify_bt_frame_crc32,
    write_bt_crc32_into,
};
use ds5_protocol::hardware::{
    PlayerLedLayout, TriggerStopLevel, compute_ds5_dongle_warnings, decode_board_revision,
    decode_edge_telemetry, parse_ds5_dongle_config, parse_ds5_dongle_telemetry,
    parse_ds5_dongle_version,
};
use ds5_protocol::recipes::{DecodedRecipe, decode_recipe, encode_recipe};
use ds5_protocol::reports::{
    BatteryStatus, BtInputPacket, BtOutputOptions, OutputCommand, build_bt_haptics_report,
    build_bt_output_report, build_usb_output_report, parse_bt_input_report,
    parse_feature_firmware_info, parse_feature_pairing_info, parse_usb_input_report,
};
use ds5_protocol::triggers::{
    TriggerEffect, TriggerMode, decode_trigger_feedback, trigger_preset,
    validate_raw_trigger_block, validate_trigger_opcode,
};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn trigger_opcode_firewall_blocks_dangerous_and_deprecated() {
    for op in DANGEROUS_TRIGGER_OPCODES {
        assert!(
            validate_trigger_opcode(op, true).is_err(),
            "0x{op:02X} must be blocked"
        );
        assert!(
            validate_trigger_opcode(op, false).is_err(),
            "0x{op:02X} must be blocked"
        );
        let mut raw = [0u8; 11];
        raw[0] = op;
        assert!(validate_raw_trigger_block(&raw, true).is_err());
    }
    for op in DEPRECATED_TRIGGER_OPCODES {
        assert!(
            validate_trigger_opcode(op, true).is_err(),
            "legacy 0x{op:02X} must be blocked"
        );
    }
    assert!(validate_trigger_opcode(0x05, false).is_ok());
    assert!(validate_trigger_opcode(0x21, false).is_ok());
    assert!(validate_trigger_opcode(0x25, false).is_ok());
    assert!(validate_trigger_opcode(0x26, false).is_ok());
    assert!(validate_trigger_opcode(0x22, false).is_err());
    assert!(validate_trigger_opcode(0x22, true).is_ok());
}

#[test]
fn crc32_roundtrip_and_tamper_detection() -> TestResult {
    let mut frame = [0u8; 78];
    frame[0] = 0x31;
    frame[1] = 0x10;
    frame[2] = 0x10;
    write_bt_crc32_into(&mut frame, BT_CRC_SEED_OUTPUT)?;
    assert!(verify_bt_crc32(&frame, BT_CRC_SEED_OUTPUT));
    let crc = compute_bt_output_crc32(&frame[..74]);
    assert_eq!(&frame[74..78], &crc.to_le_bytes());

    frame[10] ^= 0x01;
    assert!(!verify_bt_crc32(&frame, BT_CRC_SEED_OUTPUT));

    // Boundary checks killing all crc32.rs mutants (len 4 vs 5, feature-get seed, frame extraction).
    let fget = compute_bt_feature_get_crc32(&[0x05, 0x11, 0x22, 0x33]);
    assert_eq!(
        fget,
        compute_bt_crc32(&[0x05, 0x11, 0x22, 0x33], BT_CRC_SEED_FEATURE_GET)
    );
    assert_ne!(fget, 0);
    assert_ne!(fget, 1);

    let mut short4 = [0u8; 4];
    assert!(write_bt_crc32_into(&mut short4, BT_CRC_SEED_OUTPUT).is_err());
    assert!(!verify_bt_crc32(&short4, BT_CRC_SEED_OUTPUT));
    let mut exact5 = [0x05u8, 0, 0, 0, 0];
    write_bt_crc32_into(&mut exact5, BT_CRC_SEED_FEATURE_GET)?;
    assert!(verify_bt_crc32(&exact5, BT_CRC_SEED_FEATURE_GET));
    assert!(!verify_bt_frame_crc32(&exact5, 4, BT_CRC_SEED_FEATURE_GET));
    assert!(!verify_bt_frame_crc32(&exact5, 6, BT_CRC_SEED_FEATURE_GET));
    assert!(verify_bt_frame_crc32(&exact5, 5, BT_CRC_SEED_FEATURE_GET));
    let mut padded = [0u8; 9];
    padded[..5].copy_from_slice(&exact5);
    assert!(verify_bt_frame_crc32(&padded, 5, BT_CRC_SEED_FEATURE_GET));
    padded[0] ^= 0xFF;
    assert!(!verify_bt_frame_crc32(&padded, 5, BT_CRC_SEED_FEATURE_GET));

    assert_eq!(
        extract_bt_feature_report(&exact5, 4, BT_CRC_SEED_FEATURE_GET),
        None
    );
    assert_eq!(
        extract_bt_feature_report(&exact5, 6, BT_CRC_SEED_FEATURE_GET),
        None
    );
    assert_eq!(
        extract_bt_feature_report(&exact5, 5, BT_CRC_SEED_FEATURE_GET),
        Some(exact5.as_slice())
    );
    let mut bad5 = exact5;
    bad5[4] ^= 0x01;
    assert_eq!(
        extract_bt_feature_report(&bad5, 5, BT_CRC_SEED_FEATURE_GET),
        None
    );
    let mut prefix_valid = [0x05u8, 0xAA, 0, 0, 0, 0, 0x77, 0x88];
    write_bt_crc32_into(&mut prefix_valid[..6], BT_CRC_SEED_FEATURE_GET)?;
    assert_eq!(
        extract_bt_feature_report(&prefix_valid, 6, BT_CRC_SEED_FEATURE_GET),
        Some(&prefix_valid[..6])
    );
    let mut full_valid = [0x05u8, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0];
    write_bt_crc32_into(&mut full_valid, BT_CRC_SEED_FEATURE_GET)?;
    assert_eq!(
        extract_bt_feature_report(&full_valid, 5, BT_CRC_SEED_FEATURE_GET),
        Some(full_valid.as_slice())
    );
    let mut both_bad = full_valid;
    both_bad[7] ^= 0x55;
    assert_eq!(
        extract_bt_feature_report(&both_bad, 5, BT_CRC_SEED_FEATURE_GET),
        None
    );
    Ok(())
}

#[test]
fn usb_and_bt_output_reports_preserve_audio_haptics() -> TestResult {
    let mut cmd = OutputCommand::new();
    cmd.right_trigger = trigger_preset("heavy_rifle");
    cmd.left_trigger = trigger_preset("racing_brake");
    cmd.lightbar_rgb = Some([0, 112, 243]);
    cmd.player_leds = Some(0x04);
    cmd.mute_led = Some(MuteLedMode::On);
    cmd.led_brightness = LedBrightness::Medium;

    let usb = build_usb_output_report(&cmd)?;
    assert_eq!(usb[0], 0x02);
    assert_eq!(usb[1] & 0x03, 0x00);
    assert_eq!(usb[1] & 0x0C, 0x0C);
    assert_eq!(usb[45], 0);
    assert_eq!(usb[46], 112);
    assert_eq!(usb[47], 243);

    cmd.motor_left = 120;
    let usb_rumble = build_usb_output_report(&cmd)?;
    assert_eq!(usb_rumble[1] & 0x03, 0x02);
    assert_eq!(usb_rumble[39] & 0x04, 0x04);

    let bt = build_bt_output_report(
        &cmd,
        BtOutputOptions {
            seq: 3,
            ..Default::default()
        },
    )?;
    assert_eq!(bt.len(), 78);
    assert_eq!(bt[0], 0x31);
    assert_eq!(bt[1], 0x30);
    assert_eq!(bt[2], 0x10);
    assert!(verify_bt_crc32(&bt, BT_CRC_SEED_OUTPUT));

    let haptics = [42u8; 64];
    let bt32 = build_bt_haptics_report(5, 9, &haptics)?;
    assert_eq!(bt32.len(), 142);
    assert_eq!(bt32[0], 0x32);
    assert_eq!(bt32[1], 0x50);
    assert_eq!(bt32[10], 9);
    assert_eq!(&bt32[13..77], &haptics);
    assert!(verify_bt_crc32(&bt32, BT_CRC_SEED_OUTPUT));
    Ok(())
}

#[test]
fn usb_and_bt_input_parsing_and_calibration() -> TestResult {
    let mut usb = [0u8; 64];
    usb[0] = 0x01;
    usb[1] = 100;
    usb[2] = 150;
    usb[5] = 200;
    usb[6] = 255;
    usb[8] = 0x24;
    usb[10] = 0x54;
    usb[42] = 0x15;
    usb[53] = 0x18;
    usb[54] = 0x19;
    let st = parse_usb_input_report(&usb)?;
    assert_eq!(st.lx, 100);
    assert_eq!(st.r2, 255);
    assert_eq!(st.dpad, 4);
    assert_eq!(st.buttons_0, 0x20);
    assert_eq!(st.battery_status, BatteryStatus::Charging);
    assert_eq!(st.battery_percent, 85);
    assert!(st.headphones_connected);
    assert!(st.usb_data);

    let fb = decode_trigger_feedback(0x15, TriggerMode::Weapon);
    assert_eq!(fb.stop_location, 5);
    assert!(fb.motor_active);
    assert_eq!(fb.motor_status, "weapon_wall");

    let edge = decode_edge_telemetry(&st, DUALSENSE_EDGE_PID);
    assert!(edge.is_edge);
    assert!(edge.fn_left);
    assert!(edge.paddle_left);
    assert_eq!(edge.left_trigger_stop, TriggerStopLevel::Unsupported);

    let mut bt = [0u8; 78];
    bt[0] = 0x31;
    bt[1] = 0x01;
    bt[2..65].copy_from_slice(&usb[1..64]);
    let crc = compute_bt_input_crc32(&bt[..74]);
    bt[74..78].copy_from_slice(&crc.to_le_bytes());
    let parsed = parse_bt_input_report(&bt, true)?;
    assert_eq!(parsed, BtInputPacket::Gameplay(st.clone()));

    // PROTO-004: bit-1 flag test detects BT 0x31 mic packets with extra low-nibble bits (0x02, 0x03, 0x06, 0xA3).
    for hdr_byte in [0x02u8, 0x03, 0x06, 0xA3] {
        let mut mic_bt = [0u8; 78];
        mic_bt[0] = 0x31;
        mic_bt[1] = hdr_byte;
        let mcrc = compute_bt_input_crc32(&mic_bt[..74]);
        mic_bt[74..78].copy_from_slice(&mcrc.to_le_bytes());
        assert!(
            matches!(parse_bt_input_report(&mic_bt, true)?, BtInputPacket::Mic(_)),
            "BT 0x31 hdr 0x{hdr_byte:02X} must decode as BtInputPacket::Mic (PROTO-004)"
        );
    }

    let cal_bytes = build_feature_calibration_report(CalibrationBuildParams {
        sign_bt_crc: true,
        ..Default::default()
    })?;
    let cal = parse_feature_calibration(&cal_bytes, true)?;
    assert!(cal.is_valid);
    let sample = calibrate_input_state(&st, Some(&cal));
    assert!(sample.calibrated);
    Ok(())
}

#[test]
fn board_revision_proto_003_and_dongle_parsing() -> TestResult {
    // PROTO-003: BDM-010 (0x03) = Full; BDM-020 (0x04) & BDM-030 (0x05) .. BDM-060 (0x13) = Mirrored.
    let bdm10 = decode_board_revision(0x0000_0300, DUALSENSE_PID, 0x0300);
    assert_eq!(bdm10.bdm_revision, "BDM-010");
    assert_eq!(bdm10.player_led_layout, PlayerLedLayout::Full);

    for (code, expected_name) in [
        (0x04u32, "BDM-020"),
        (0x05, "BDM-030"),
        (0x06, "BDM-040"),
        (0x07, "BDM-050"),
        (0x09, "BDM-060R"),
        (0x11, "BDM-060M"),
        (0x13, "BDM-060X"),
    ] {
        let rev = decode_board_revision(code << 8, DUALSENSE_PID, 0x0300);
        assert_eq!(rev.bdm_revision, expected_name);
        assert_eq!(
            rev.player_led_layout,
            PlayerLedLayout::Mirrored,
            "{expected_name} must use Mirrored player LED layout (PROTO-003)"
        );
    }

    let mut fw = [0u8; 64];
    fw[0] = 0x20;
    fw[1..12].copy_from_slice(b"Oct  1 2024");
    fw[12..20].copy_from_slice(b"12:34:56");
    fw[24..28].copy_from_slice(&0x0000_1100u32.to_le_bytes());
    fw[44..46].copy_from_slice(&0x0220u16.to_le_bytes());
    let info = parse_feature_firmware_info(&fw, false)?;
    assert_eq!(info.build_date, "Oct  1 2024");
    assert_eq!(info.update_version, 0x0220);

    let rev = decode_board_revision(info.hardware_info, DUALSENSE_PID, info.update_version);
    assert_eq!(rev.bdm_revision, "BDM-060M");
    assert_eq!(rev.player_led_layout, PlayerLedLayout::Mirrored);
    assert!(!rev.supports_improved_rumble);
    assert!(rev.firmware_advisory.is_some());

    let mut pair = [0u8; 20];
    pair[0] = 0x09;
    pair[1..7].copy_from_slice(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    pair[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let pinfo = parse_feature_pairing_info(&pair, false)?;
    assert_eq!(pinfo.mac_address, "11:22:33:44:55:66");
    assert_eq!(pinfo.host_mac_address, "FF:EE:DD:CC:BB:AA");

    assert_eq!(parse_ds5_dongle_version(b"\xF80.8.0\x00")?, "0.8.0");
    let mut cfg = [0u8; 26];
    cfg[0] = 0xF7;
    cfg[1] = 5;
    cfg[1 + 15] = 1;
    cfg[1 + 16] = 2;
    cfg[1 + 18] = 3;
    cfg[1 + 19] = 1;
    let dcfg = parse_ds5_dongle_config(&cfg)?;
    assert_eq!(dcfg.config_version, 5);
    assert_eq!(dcfg.lock_volume, Some(1));
    assert_eq!(dcfg.trigger_reduce, Some(3));
    let (rssi, mic, spk) = parse_ds5_dongle_telemetry(&[0xF9, (-82i8) as u8, 0x83])?;
    assert_eq!((rssi, mic, spk), (-82, true, true));
    let warns = compute_ds5_dongle_warnings("0.7.9", Some(-82), Some(1), Some(3), Some(1), Some(2));
    assert_eq!(warns.len(), 6);
    Ok(())
}

#[test]
fn software_desk_stillness_gyro_tare_zero_nvs_qw_feat_03() -> TestResult {
    // Still controller with steady +1.25 / -0.50 / +0.25 deg/s drift -> accepted
    let still: Vec<[f64; 3]> = (0..64)
        .map(|i| {
            let jitter = if i % 2 == 0 { 0.02 } else { -0.02 };
            [1.25 + jitter, -0.50 - jitter, 0.25 + jitter]
        })
        .collect();
    let tare = compute_desk_stillness_tare(&still, 32, 0.5)?;
    assert!((tare.bias_dps[0] - 1.25).abs() < 0.01);
    assert!((tare.bias_dps[1] + 0.50).abs() < 0.01);
    assert!((tare.bias_dps[2] - 0.25).abs() < 0.01);

    let sample = ds5_protocol::calibration::CalibratedImuSample {
        gyro_dps: [1.25, -0.50, 0.25],
        accel_g: [0.0, 1.0, 0.0],
        sensor_timestamp_us: 1000,
        calibrated: true,
    };
    let zeroed = apply_gyro_tare(sample, Some(tare));
    assert!(zeroed.gyro_dps[0].abs() < 0.01);
    assert!(zeroed.gyro_dps[1].abs() < 0.01);
    assert!(zeroed.gyro_dps[2].abs() < 0.01);

    // Moving controller above stillness threshold -> rejected!
    let moving: Vec<[f64; 3]> = (0..64).map(|i| [(i as f64) * 2.0, 0.0, 0.0]).collect();
    assert!(compute_desk_stillness_tare(&moving, 32, 0.5).is_err());

    // Insufficient samples or NaN -> rejected!
    assert!(compute_desk_stillness_tare(&still[..4], 32, 0.5).is_err());
    let mut nan_samples = still.clone();
    nan_samples[0][1] = f64::NAN;
    assert!(compute_desk_stillness_tare(&nan_samples, 32, 0.5).is_err());
    Ok(())
}

#[test]
fn recipe_dsb1_roundtrip_and_strict_validation() -> TestResult {
    let recipe = DecodedRecipe {
        name: "Heavy Rifle".into(),
        description: "Test preset".into(),
        left_trigger: trigger_preset("racing_brake").ok_or("missing racing_brake")?,
        right_trigger: trigger_preset("heavy_rifle").ok_or("missing heavy_rifle")?,
        ..Default::default()
    };
    let code = encode_recipe(&recipe)?;
    assert!(code.starts_with("DSB1:"));
    let decoded = decode_recipe(&code)?;
    assert_eq!(decoded.name, "Heavy Rifle");
    assert_eq!(decoded.right_trigger, recipe.right_trigger);
    assert_eq!(decoded.left_trigger, recipe.left_trigger);
    assert!(decode_recipe("DSB1:!!!invalid!!!").is_err());
    Ok(())
}

#[test]
fn golden_v083_byte_parity_vectors() -> TestResult {
    const GOLDEN: &str = include_str!("golden/protocol_v083_vectors.json");
    let val: serde_json::Value = serde_json::from_str(GOLDEN)?;

    let presets = val["presets"].as_object().ok_or("missing presets map")?;
    for (name, hex_val) in presets {
        let eff = trigger_preset(name).ok_or_else(|| format!("missing preset {name}"))?;
        let bytes = eff.encode(true)?;
        let got_hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let expected_hex = hex_val.as_str().ok_or("hex not string")?;
        assert_eq!(got_hex, expected_hex, "preset {name} mismatch");
    }

    let mut cmd = OutputCommand::new();
    cmd.left_trigger = trigger_preset("racing_brake");
    cmd.right_trigger = trigger_preset("heavy_rifle");
    cmd.motor_left = 90;
    cmd.motor_right = 45;
    cmd.enable_rumble = true;
    cmd.lightbar_rgb = Some([12, 34, 56]);
    cmd.player_leds = Some(0x0A);
    cmd.led_brightness = LedBrightness::Low;
    cmd.mute_led = Some(MuteLedMode::Pulse);
    cmd.speaker_volume = Some(100);
    cmd.headphone_volume = Some(80);
    cmd.mic_volume = Some(32);
    cmd.audio_control = Some(0x28);

    let usb_hex: String = build_usb_output_report(&cmd)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(usb_hex, val["usb"].as_str().ok_or("missing usb")?);

    let bt31_hex: String = build_bt_output_report(
        &cmd,
        BtOutputOptions {
            seq: 7,
            ..Default::default()
        },
    )?
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
    assert_eq!(bt31_hex, val["bt31"].as_str().ok_or("missing bt31")?);

    let tlv: [u8; 64] = std::array::from_fn(|i| i as u8);
    let bt32_hex: String = build_bt_haptics_report(4, 19, &tlv)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(bt32_hex, val["bt32"].as_str().ok_or("missing bt32")?);

    let py_recipe = val["recipe"].as_str().ok_or("missing recipe")?;
    let decoded = decode_recipe(py_recipe)?;
    assert_eq!(decoded.name, "Oracle");
    assert_eq!(
        decoded.right_trigger,
        TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 3,
            end_position: 6,
            strength: 8,
            ..Default::default()
        }
    );
    assert_eq!(
        decoded.left_trigger,
        TriggerEffect {
            mode: TriggerMode::Feedback,
            zones: Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 8]),
            ..Default::default()
        }
    );
    let rust_recipe = encode_recipe(&decoded)?;
    assert_eq!(decode_recipe(&rust_recipe)?, decoded);
    Ok(())
}

proptest::proptest! {
    #[test]
    fn fuzz_raw_trigger_firewall_never_allows_forbidden_opcodes(
        opcode in 0u8..=255u8,
        rest in proptest::collection::vec(0u8..=255u8, 10..=10),
        allow_unofficial in proptest::bool::ANY,
    ) {
        let mut block = [0u8; 11];
        block[0] = opcode;
        block[1..11].copy_from_slice(&rest);
        let res = validate_raw_trigger_block(&block, allow_unofficial);
        let forbidden = DANGEROUS_TRIGGER_OPCODES.contains(&opcode)
            || DEPRECATED_TRIGGER_OPCODES.contains(&opcode);
        if forbidden {
            proptest::prop_assert!(res.is_err());
        }
        if let Ok(validated) = res {
            proptest::prop_assert!(!DANGEROUS_TRIGGER_OPCODES.contains(&validated[0]));
            proptest::prop_assert!(!DEPRECATED_TRIGGER_OPCODES.contains(&validated[0]));
            if !allow_unofficial {
                proptest::prop_assert!(matches!(validated[0], 0x05 | 0x21 | 0x25 | 0x26));
            }
        }
    }
}
