use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crc32fast::Hasher;
use ds5_protocol::calibration::{
    CalibratedImuSample, GyroTareOffset, apply_gyro_tare, compute_desk_stillness_tare,
};
use ds5_protocol::recipes::{DecodedRecipe, decode_recipe, encode_recipe};
use ds5_protocol::reports::{
    OutputCommand, parse_feature_firmware_info, parse_feature_pairing_info,
};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use serde_json::json;

type TestResult = Result<(), Box<dyn Error>>;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cand = manifest_dir.join("../..");
    cand.canonicalize().unwrap_or(cand)
}

fn frame_raw_recipe_bytes(prefix: &str, raw_json: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut hasher = Hasher::new();
    hasher.update(raw_json);
    let crc = hasher.finalize();

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(raw_json)?;
    let compressed = enc.finish()?;

    let mut framed = Vec::with_capacity(4 + compressed.len());
    framed.extend_from_slice(&crc.to_be_bytes());
    framed.extend_from_slice(&compressed);
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&framed)))
}

#[test]
fn tdd_bug_011_desk_tare_50dps_cap_timeout_and_measured_ahrs_dt() -> TestResult {
    // 1. Stationary samples with |bias_dps| > 50 deg/s MUST be rejected so settings.json is never poisoned!
    let steady_55: Vec<[f64; 3]> = vec![[55.0, 0.0, 0.0]; 32];
    assert!(
        compute_desk_stillness_tare(&steady_55, 16, 2.0).is_err(),
        "BUG-011: compute_desk_stillness_tare must reject |bias_dps| > 50 deg/s"
    );
    let steady_neg_60: Vec<[f64; 3]> = vec![[0.0, -60.0, 0.0]; 32];
    assert!(
        compute_desk_stillness_tare(&steady_neg_60, 16, 2.0).is_err(),
        "BUG-011: compute_desk_stillness_tare must reject negative |bias_dps| > 50 deg/s"
    );

    // 2. GyroTareCollector must expose time-only poll_timeout(now_s) wired in EngineActor::tick,
    //    and MahonyAhrs::update must use measured elapsed dt instead of hardcoded TICK_INTERVAL.
    let root = workspace_root();
    let tare_rs = fs::read_to_string(root.join("crates/ds5-core/src/engine/gyro_tare.rs"))?;
    let actor_rs = fs::read_to_string(root.join("crates/ds5-core/src/engine/actor.rs"))?;
    let device_link_rs =
        fs::read_to_string(root.join("crates/ds5-core/src/engine/device_link.rs"))?;
    let engine_loop_rs = format!("{actor_rs}\n{device_link_rs}");
    assert!(
        tare_rs.contains("fn poll_timeout("),
        "BUG-011: GyroTareCollector must define time-only poll_timeout(now_s)"
    );
    assert!(
        engine_loop_rs.contains("gyro_tare.poll_timeout("),
        "BUG-011: EngineActor/DeviceLink tick must poll gyro_tare.poll_timeout(now) even when HID input stops"
    );
    assert!(
        !engine_loop_rs.contains(".update(cal.accel_g, tared_gyro, TICK_INTERVAL.as_secs_f64())"),
        "BUG-011: EngineActor/DeviceLink must pass measured elapsed dt (not hardcoded TICK_INTERVAL) to MahonyAhrs::update"
    );
    Ok(())
}

#[test]
fn tdd_math_002_desk_tare_welford_overflow_and_15dps_physical_cap() -> TestResult {
    // 1. Constant 20 deg/s, 100 deg/s, saturated i16::MAX (~2048 deg/s), and 2^500 deg/s MUST all be rejected!
    let big_2_500 = 2.0_f64.powi(500);
    for bad_val in [20.0, -20.0, 100.0, f64::from(i16::MAX) / 16.0, big_2_500] {
        let samples: Vec<[f64; 3]> = vec![[bad_val, 0.0, 0.0]; 32];
        assert!(
            compute_desk_stillness_tare(&samples, 16, 2.0).is_err(),
            "MATH-002: constant {bad_val:e} deg/s must not be accepted as stationary desk tare"
        );
    }

    // 2. Alternating huge finite values `[1e200, -1e200]` whose `(s - mean)^2` overflows `f64::MAX` MUST be rejected!
    let overflow_var: Vec<[f64; 3]> = (0..32)
        .map(|i| {
            let v = if i % 2 == 0 { 1.0e200 } else { -1.0e200 };
            [v, 0.0, 0.0]
        })
        .collect();
    assert!(
        compute_desk_stillness_tare(&overflow_var, 16, 2.0).is_err(),
        "MATH-002: overflowing variance samples must be rejected"
    );

    // 3. Valid stationary drift <= 15 deg/s succeeds accurately via Welford online mean/variance.
    let valid: Vec<[f64; 3]> = (0..32)
        .map(|i| {
            let d = if i % 2 == 0 { 0.1 } else { -0.1 };
            [2.5 + d, -1.25 - d, 0.75 + d]
        })
        .collect();
    let res = compute_desk_stillness_tare(&valid, 16, 0.5)?;
    assert!((res.bias_dps[0] - 2.5).abs() < 1e-9);
    assert!((res.bias_dps[1] + 1.25).abs() < 1e-9);
    assert!((res.bias_dps[2] - 0.75).abs() < 1e-9);
    assert!((res.max_stddev_dps - 0.1).abs() < 1e-9);
    Ok(())
}

#[test]
fn tdd_proto_009_dsb2_v2_overrides_strict_schema_bounds_and_firewall() -> TestResult {
    let bad_cases = [
        ("lm_int", "lm", json!(12345)),
        ("lm_unknown", "lm", json!("disco_ strobe")),
        ("lm_bidi", "lm", json!("static\u{202E}")),
        ("hd_neg_ch", "hd", json!({"ch": -5.0})),
        ("hd_oob_hg", "hd", json!({"hg": 99.0})),
        ("hd_unknown_key", "hd", json!({"evil_key": 1})),
        ("hd_wrong_type", "hd", json!("not_an_object")),
        ("rt_unsafe_preset", "rt", json!({"pr": "bow_draw"})),
        ("rt_unknown_preset", "rt", json!({"pr": "opcode_0xfc"})),
        ("rt_bad_hyst", "rt", json!({"lt": 80, "lr": 100})),
        ("td_bad_positions", "td", json!({"dp": [5, 10]})),
        ("td_oob_hyst", "td", json!({"hy": 99})),
    ];

    for (label, key, bad_val) in bad_cases {
        // Must fail on encode_recipe:
        let mut rec = DecodedRecipe::default();
        rec.v2_overrides.insert(key.to_string(), bad_val.clone());
        assert!(
            encode_recipe(&rec).is_err(),
            "PROTO-009: encode_recipe must reject malformed DSB2 {label} ({key}={bad_val})"
        );

        // Must ALSO fail on decode_recipe when framed directly as DSB2:
        let raw_payload = json!({
            "v": 2,
            "n": "TestV2",
            "l": {},
            "r": {},
            key: bad_val,
        });
        let framed = frame_raw_recipe_bytes("DSB2:", &serde_json::to_vec(&raw_payload)?)?;
        assert!(
            decode_recipe(&framed).is_err(),
            "PROTO-009: decode_recipe must reject malformed DSB2 {label}"
        );
    }

    // Valid DSB2 recipe roundtrips cleanly!
    let mut valid_v2 = DecodedRecipe {
        name: "Pro V2".into(),
        schema_version: 2,
        ..DecodedRecipe::default()
    };
    valid_v2
        .v2_overrides
        .insert("hd".into(), json!({"ch": 120.0, "hg": 1.25, "ae": true}));
    valid_v2.v2_overrides.insert(
        "rt".into(),
        json!({"en": true, "lt": 96, "lr": 64, "pr": "heavy_rifle", "dm": "off", "iv": 0.15}),
    );
    valid_v2
        .v2_overrides
        .insert("td".into(), json!({"en": true, "dp": [40, 120, 200], "hy": 6, "st": 0.5}));
    valid_v2.v2_overrides.insert("lm".into(), json!("battery"));
    let code = encode_recipe(&valid_v2)?;
    assert!(code.starts_with("DSB2:"));
    let decoded = decode_recipe(&code)?;
    assert_eq!(decoded.schema_version, 2);
    assert_eq!(decoded.v2_overrides.get("lm"), Some(&json!("battery")));
    Ok(())
}

#[test]
fn tdd_sec_016_recipe_duplicate_json_keys_and_trigger_effect_serde_bounds() -> TestResult {
    // 1. Duplicate JSON keys at root, trigger object, and nested v2_overrides object MUST be rejected!
    for (prefix, dup_json) in [
        (
            "DSB1:",
            br#"{"v":1,"v":1,"n":"DupRoot","l":{},"r":{}}"#.as_slice(),
        ),
        (
            "DSB1:",
            br#"{"v":1,"n":"DupTrig","l":{},"r":{"mode":"bow","mode":"off"}}"#.as_slice(),
        ),
        (
            "DSB2:",
            br#"{"v":2,"n":"DupHd","l":{},"r":{},"hd":{"hg":1.0,"hg":2.0}}"#.as_slice(),
        ),
    ] {
        let code = frame_raw_recipe_bytes(prefix, dup_json)?;
        assert!(
            decode_recipe(&code).is_err(),
            "SEC-016: decode_recipe must reject duplicate JSON keys in {}",
            String::from_utf8_lossy(dup_json)
        );
    }

    // 2. TriggerEffect serde deserialization must reject unknown fields and out-of-range values!
    assert!(
        serde_json::from_str::<TriggerEffect>(r#"{"mode":"feedback","unknown_evil":1}"#).is_err(),
        "SEC-016: TriggerEffect Deserialize must deny unknown fields"
    );
    assert!(
        serde_json::from_str::<TriggerEffect>(r#"{"mode":"feedback","strength":99}"#).is_err(),
        "SEC-016: TriggerEffect Deserialize must reject out-of-range strength=99"
    );

    // 3. sample_force_curve must clamp all points to 0.0..=1.0 even on unvalidated struct literals!
    let oob_fb = TriggerEffect {
        mode: TriggerMode::Feedback,
        strength: 99,
        ..TriggerEffect::default()
    };
    for pt in oob_fb.sample_force_curve() {
        assert!(
            (0.0..=1.0).contains(&pt),
            "SEC-016: sample_force_curve returned out-of-unit value {pt}"
        );
    }
    Ok(())
}

#[test]
fn tdd_sec_017_pairing_debug_redacts_mac_output_cmd_default_and_validate() -> TestResult {
    // 1. PairingInfo Debug formatting MUST mask controller and host Bluetooth MAC addresses.
    let mut raw_pair = [0u8; 20];
    raw_pair[0] = 0x09;
    raw_pair[1..7].copy_from_slice(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    raw_pair[10..16].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    let pairing = parse_feature_pairing_info(&raw_pair, false)?;
    assert_eq!(pairing.mac_address, "11:22:33:44:55:66");
    let dbg_str = format!("{pairing:?}");
    assert!(
        !dbg_str.contains("11:22:33") && !dbg_str.contains("FF:EE:DD"),
        "SEC-017: PairingInfo Debug leaked plaintext Bluetooth MACs: {dbg_str}"
    );

    // 2. OutputCommand::default() MUST equal OutputCommand::new().
    assert_eq!(
        OutputCommand::default(),
        OutputCommand::new(),
        "SEC-017: OutputCommand::default() diverged from OutputCommand::new()"
    );

    // 3. OutputCommand::validate() MUST enforce trigger bounds AND allow_unofficial_triggers firewall!
    let mut bad_bounds_cmd = OutputCommand::new();
    bad_bounds_cmd.left_trigger = Some(TriggerEffect {
        mode: TriggerMode::Feedback,
        strength: 42,
        ..TriggerEffect::off()
    });
    assert!(
        bad_bounds_cmd.validate().is_err(),
        "SEC-017: OutputCommand::validate() must reject out-of-range left_trigger"
    );

    let mut unofficial_blocked_cmd = OutputCommand::new();
    unofficial_blocked_cmd.allow_unofficial_triggers = false;
    unofficial_blocked_cmd.right_trigger = Some(TriggerEffect {
        mode: TriggerMode::Bow,
        position: 1,
        end_position: 6,
        strength: 5,
        snap_force: 4,
        ..TriggerEffect::off()
    });
    assert!(
        unofficial_blocked_cmd.validate().is_err(),
        "SEC-017: OutputCommand::validate() must enforce allow_unofficial_triggers=false firewall"
    );
    Ok(())
}

#[test]
fn tdd_test_003_protocol_no_dead_tlv_branches_and_coverage_suite() -> TestResult {
    let root = workspace_root();
    let reports_src = fs::read_to_string(root.join("crates/ds5-protocol/src/reports.rs"))?;
    assert!(
        !reports_src.contains("payload exceeds 255 bytes"),
        "TEST-003: statically unreachable >255B TLV branch must be removed from reports.rs"
    );
    let cov_suite = root.join("crates/ds5-protocol/tests/cc7_l1_protocol_coverage.rs");
    assert!(
        cov_suite.is_file(),
        "TEST-003: dedicated >=95% coverage suite crates/ds5-protocol/tests/cc7_l1_protocol_coverage.rs must exist"
    );
    Ok(())
}

#[test]
fn tdd_math_014_apply_gyro_tare_atomic_non_finite_overflow_and_neg_zero() -> TestResult {
    let base_sample = CalibratedImuSample {
        gyro_dps: [10.0, 20.0, -0.0],
        accel_g: [0.0, 0.0, 1.0],
        sensor_timestamp_us: 500,
        calibrated: true,
    };

    // 1. Non-finite tare bias axis MUST fail atomically (calibrated=false, zero partial subtraction!).
    let nan_tare = GyroTareOffset {
        bias_dps: [f64::NAN, 5.0, 5.0],
        sample_count: 32,
        max_stddev_dps: 0.1,
    };
    let out_nan_bias = apply_gyro_tare(base_sample, Some(nan_tare));
    assert!(
        !out_nan_bias.calibrated,
        "MATH-014: non-finite tare bias must mark sample.calibrated = false"
    );
    assert_eq!(
        out_nan_bias.gyro_dps[1], 20.0,
        "MATH-014: non-finite tare bias must fail atomically without partially subtracting axis 1"
    );

    // 2. Non-finite input gyro_dps MUST mark calibrated=false even when tare is None.
    let inf_sample = CalibratedImuSample {
        gyro_dps: [f64::INFINITY, 1.0, 2.0],
        ..base_sample
    };
    let out_inf_in = apply_gyro_tare(inf_sample, None);
    assert!(
        !out_inf_in.calibrated,
        "MATH-014: non-finite input gyro_dps must mark sample.calibrated = false"
    );

    // 3. Finite subtraction overflowing to +Inf MUST mark calibrated=false.
    let max_sample = CalibratedImuSample {
        gyro_dps: [f64::MAX, 1.0, 2.0],
        ..base_sample
    };
    let neg_max_tare = GyroTareOffset {
        bias_dps: [-f64::MAX, 0.0, 0.0],
        sample_count: 32,
        max_stddev_dps: 0.1,
    };
    let out_ovf = apply_gyro_tare(max_sample, Some(neg_max_tare));
    assert!(
        !out_ovf.calibrated,
        "MATH-014: subtraction overflow to +Inf must mark sample.calibrated = false"
    );

    // 4. Canonicalize -0.0 to +0.0 (exact IEEE 754 positive sign bit).
    let out_zero = apply_gyro_tare(base_sample, None);
    assert_eq!(
        out_zero.gyro_dps[2].to_bits(),
        0.0_f64.to_bits(),
        "MATH-014: -0.0 must be canonicalized to +0.0"
    );
    Ok(())
}

#[test]
fn tdd_math_015_sample_force_curve_ties_even_rounding_and_unit_clamp() -> TestResult {
    // Exact binary half-thousandth Bow midpoints:
    // position=0, end_position=5 -> steps = 6; strength = 3 -> 3/8 = 0.375.
    // idx=0: 0.375 * (1/6) = 1/16 = 0.0625 -> 62.5 ties-to-even -> 0.062 (half-away gave 0.063!)
    // idx=2: 0.375 * (3/6) = 3/16 = 0.1875 -> 187.5 ties-to-even -> 0.188
    // idx=4: 0.375 * (5/6) = 5/16 = 0.3125 -> 312.5 ties-to-even -> 0.312 (half-away gave 0.313!)
    let bow = TriggerEffect {
        mode: TriggerMode::Bow,
        position: 0,
        end_position: 5,
        strength: 3,
        snap_force: 4,
        ..TriggerEffect::off()
    };
    let curve = bow.sample_force_curve();
    assert_eq!(
        curve[0], 0.062_f32,
        "MATH-015: 0.0625 must round ties-to-even to 0.062 (v0.8.3 parity), got {}",
        curve[0]
    );
    assert_eq!(curve[2], 0.188_f32);
    assert_eq!(
        curve[4], 0.312_f32,
        "MATH-015: 0.3125 must round ties-to-even to 0.312 (v0.8.3 parity), got {}",
        curve[4]
    );

    // Non-Bow modes must also clamp cleanly to [0.0, 1.0].
    let oob_machine = TriggerEffect {
        mode: TriggerMode::Machine,
        position: 1,
        end_position: 6,
        amplitude_a: 50,
        amplitude_b: 80,
        frequency: 25,
        ..TriggerEffect::off()
    };
    for v in oob_machine.sample_force_curve() {
        assert!(
            (0.0..=1.0).contains(&v),
            "MATH-015: Machine force curve exceeded [0.0, 1.0]: {v}"
        );
    }
    Ok(())
}

#[test]
fn tdd_proto_029_decode_recipe_single_bom_and_container_only_json_depth() -> TestResult {
    // 1. Single UTF-8 BOM in decompressed JSON is accepted; double UTF-8 BOM MUST be rejected!
    let single_bom =
        frame_raw_recipe_bytes("DSB1:", "\u{feff}{\"v\":1,\"n\":\"Bom1\",\"l\":{},\"r\":{}}".as_bytes())?;
    assert!(
        decode_recipe(&single_bom).is_ok(),
        "PROTO-029: single leading UTF-8 BOM must be accepted"
    );

    let double_bom = frame_raw_recipe_bytes(
        "DSB1:",
        "\u{feff}\u{feff}{\"v\":1,\"n\":\"Bom2\",\"l\":{},\"r\":{}}".as_bytes(),
    )?;
    assert!(
        decode_recipe(&double_bom).is_err(),
        "PROTO-029: double leading UTF-8 BOM in decompressed JSON must be rejected"
    );

    let double_outer_bom = format!("\u{feff}\u{feff}{single_bom}");
    assert!(
        decode_recipe(&double_outer_bom).is_err(),
        "PROTO-029: double leading UTF-8 BOM on outer recipe string must be rejected"
    );

    // 2. Container-only depth counting: 6 nested containers with scalar leaf `1` must NOT fail max-depth check
    //    (it reaches key validation "unknown top-level key: extra"), whereas 7 nested containers MUST fail max-depth!
    let depth6_scalar_leaf = frame_raw_recipe_bytes(
        "DSB1:",
        br#"{"v":1,"n":"D6","l":{},"r":{},"extra":{"a":{"b":{"c":{"d":{"e":1}}}}}}"#,
    )?;
    let err6 = decode_recipe(&depth6_scalar_leaf)
        .err()
        .ok_or("expected unknown key error")?
        .to_string();
    assert!(
        !err6.contains("max depth"),
        "PROTO-029: 6 nested containers + scalar leaf falsely tripped max depth: {err6}"
    );

    let depth7_containers = frame_raw_recipe_bytes(
        "DSB1:",
        br#"{"v":1,"n":"D7","l":{},"r":{},"extra":{"a":{"b":{"c":{"d":{"e":{"f":1}}}}}}}"#,
    )?;
    let err7 = decode_recipe(&depth7_containers)
        .err()
        .ok_or("expected max depth error")?
        .to_string();
    assert!(
        err7.contains("max depth"),
        "PROTO-029: 7 nested containers must fail max depth, got: {err7}"
    );
    Ok(())
}

#[test]
fn tdd_proto_030_decode_clean_ascii_field_strips_csi_and_osc_sequences() -> TestResult {
    let mut fw = [0u8; 64];
    fw[0] = 0x20;
    // 11-byte build_date slot with ANSI CSI sequence `\x1b[31mOct 26`
    fw[1..12].copy_from_slice(b"\x1b[31mOct 26");
    // 8-byte build_time slot with ANSI OSC sequence `\x1b]0;a\x0712`
    fw[12..20].copy_from_slice(b"\x1b]0;a\x0712");

    let info = parse_feature_firmware_info(&fw, false)?;
    assert_eq!(
        info.build_date, "Oct 26",
        "PROTO-030: CSI escape sequence left parameter residue in build_date: '{}'",
        info.build_date
    );
    assert_eq!(
        info.build_time, "12",
        "PROTO-030: OSC escape sequence left residue in build_time: '{}'",
        info.build_time
    );
    Ok(())
}
