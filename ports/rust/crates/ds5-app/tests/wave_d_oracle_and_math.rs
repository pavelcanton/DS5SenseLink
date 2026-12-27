//! Comprehensive Oracle, Math, Protocol, and Security (`MATH-008`, `MATH-013`, `PROTO-027`,
//! `PROTO-028`, `SEC-026`, `TEST-012`) test suite covering all 26 `DS5SenseLink oracle` ops.

use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ds5_app::oracle::{
    MAX_ORACLE_INPUT_BYTES, eval_oracle_item, evaluate_oracle_json_batch, hex_decode,
    parse_trigger_effect, read_bounded_safe_input, run_oracle,
};
use ds5_protocol::calibration::{CalibrationBuildParams, build_feature_calibration_report};
use serde_json::{Value, json};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn math_008_oracle_dsp_resample_flushes_exact_fractional_tail() {
    // 100 frames @ 8 kHz -> 48 kHz (6x exact ratio) MUST produce exact 600 frames via `flush_into()`.
    let l: Vec<f64> = (0..100).map(|i| (f64::from(i) * 0.1).sin() * 0.5).collect();
    let r: Vec<f64> = (0..100).map(|i| (f64::from(i) * 0.1).cos() * 0.5).collect();
    let res = eval_oracle_item(&json!({
        "op": "dsp_resample",
        "args": {
            "left": l,
            "right": r,
            "src_rate": 8_000,
            "dst_rate": 48_000
        }
    }));
    assert_eq!(res["ok"], true, "dsp_resample failed: {res}");
    assert_eq!(res["len"], 600, "MATH-008: expected exact 600 resampled frames, got {res}");
    assert_eq!(res["head8"].as_array().map(Vec::len), Some(8));

    // SEC-026: 1024x output cap guard rejects excessive output amplification
    let huge = vec![0.1f64; 2_000];
    let capped = eval_oracle_item(&json!({
        "op": "dsp_resample",
        "args": {
            "left": huge,
            "right": huge,
            "src_rate": 1_000,
            "dst_rate": 768_000
        }
    }));
    assert_eq!(capped["ok"], false, "excessive resample amplification must fail closed");
}

#[test]
fn math_013_dsp_haptics_vcm_mismatched_lengths_and_strict_f32_validation() {
    let l = vec![0.8f64; 64];
    let mut l_longer = l.clone();
    l_longer.extend(std::iter::repeat_n(0.9, 64));
    let r = vec![0.4f64; 64];

    let matched = eval_oracle_item(&json!({
        "op": "dsp_haptics_vcm",
        "args": { "left": l, "right": r, "crossover_hz": 160.0, "gain": 1.5, "hpf_subsonic_enabled": true }
    }));
    let mismatched = eval_oracle_item(&json!({
        "op": "dsp_haptics_vcm",
        "args": { "left": l_longer, "right": r, "crossover_hz": 160.0, "gain": 1.5, "hpf_subsonic_enabled": true }
    }));
    assert_eq!(matched["ok"], true);
    assert_eq!(mismatched["ok"], true);
    assert_eq!(mismatched["len"], 64, "MATH-013: len must equal min(l.len(), r.len())");
    assert_eq!(
        matched["rms_l"], mismatched["rms_l"],
        "MATH-013: mismatched tail must not dilute rms_l"
    );
    assert_eq!(
        matched["last4_l"], mismatched["last4_l"],
        "MATH-013: mismatched tail must not pad zeros into last4_l"
    );

    // Reject non-numeric elements (`null` / string) instead of `filter_map` silent drop!
    let bad_null = eval_oracle_item(&json!({
        "op": "dsp_haptics_vcm",
        "args": { "left": [0.2, null, 0.3], "right": [0.2, 0.2, 0.2] }
    }));
    assert_eq!(bad_null["ok"], false, "null array element must be rejected: {bad_null}");

    // Reject finite f64 values outside f32 range (`1e300`) instead of coercing to Inf -> 0.0!
    let bad_ovf = eval_oracle_item(&json!({
        "op": "dsp_pcm4",
        "args": {
            "audio_l": [1.0e300],
            "audio_r": [0.1],
            "haptics_l": [0.1],
            "haptics_r": [0.1],
            "audio_passthrough_gain": 1.0
        }
    }));
    assert_eq!(bad_ovf["ok"], false, "1e300 f32 overflow must be rejected: {bad_ovf}");

    let bad_gain = eval_oracle_item(&json!({
        "op": "dsp_pcm4",
        "args": {
            "audio_l": [0.1],
            "audio_r": [0.1],
            "haptics_l": [0.1],
            "haptics_r": [0.1],
            "audio_passthrough_gain": 99.0
        }
    }));
    assert_eq!(bad_gain["ok"], false);
}

#[test]
fn proto_027_parse_trigger_effect_preserves_v083_defaults_and_rejects_oob() {
    // Omitted end_position/snap_force/frequency/feet/amplitudes must inherit TriggerEffect::default()
    let bow = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "bow", "position": 1, "strength": 6 }
    }));
    assert_eq!(bow["ok"], true, "partial bow should use default end_position=6, snap_force=4: {bow}");
    assert_ne!(
        bow["bytes_hex"], "0500000000000000000000",
        "PROTO-027: partial bow must NOT encode as OFF!"
    );

    let weapon = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "weapon", "position": 2, "strength": 6 }
    }));
    assert_eq!(weapon["ok"], true);
    assert!(weapon["bytes_hex"].as_str().unwrap_or("").starts_with("25"));

    let vib = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "vibration", "position": 2, "strength": 5 }
    }));
    assert_eq!(vib["ok"], true, "vibration must inherit default frequency=20: {vib}");
    assert!(vib["bytes_hex"].as_str().unwrap_or("").starts_with("26"));

    let gallop = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "galloping", "position": 1 }
    }));
    assert_eq!(gallop["ok"], true, "galloping must inherit default end_pos/feet/freq: {gallop}");
    assert!(gallop["bytes_hex"].as_str().unwrap_or("").starts_with("23"));

    let machine = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "machine", "position": 1 }
    }));
    assert_eq!(machine["ok"], true, "machine must inherit default amplitudes/freq/period: {machine}");
    assert!(machine["bytes_hex"].as_str().unwrap_or("").starts_with("27"));

    // OOB position=300 and wrong-length zones MUST return ok=false
    let oob_pos = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "feedback", "position": 300, "strength": 4 }
    }));
    assert_eq!(oob_pos["ok"], false, "PROTO-027: position=300 must be rejected");

    let short_zones = eval_oracle_item(&json!({
        "op": "trigger_encode",
        "args": { "mode": "feedback", "zones": [1, 2, 3] }
    }));
    assert_eq!(short_zones["ok"], false, "PROTO-027: 3-element zones must be rejected");

    let oob_zone_elem = parse_trigger_effect(&json!({
        "mode": "feedback",
        "zones": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    }));
    assert!(oob_zone_elem.is_err(), "zone value 9 > 8 must fail");
}

#[test]
fn proto_028_and_sec_026_strict_integer_bounds_hex_and_config_validation() {
    // Port wraparound checks: 74301 (wraps to 8765 on `as u16`), 65536, -3240, and 3240
    for bad_port in [json!(74_301), json!(65_536), json!(-3240), json!(3240)] {
        let ov = eval_oracle_item(&json!({
            "op": "overlay_url",
            "args": { "port": bad_port }
        }));
        assert_eq!(ov["ok"], false, "PROTO-028: port {bad_port} must fail closed: {ov}");
    }

    // player_leds=64 (`& 0x3F` used to mask to 0!) and player_leds=32 (> 0x1F) must fail
    for bad_leds in [32, 64, 256] {
        let usb = eval_oracle_item(&json!({
            "op": "usb_output",
            "args": { "player_leds": bad_leds }
        }));
        assert_eq!(usb["ok"], false, "PROTO-028: player_leds={bad_leds} must fail: {usb}");
    }

    // mute_led=3, headphone_volume=128, mic_volume=65, speaker_volume=300, bt31 seq=16
    assert_eq!(
        eval_oracle_item(&json!({"op": "usb_output", "args": {"mute_led": 3}}))["ok"],
        false
    );
    assert_eq!(
        eval_oracle_item(&json!({"op": "usb_output", "args": {"headphone_volume": 128}}))["ok"],
        false
    );
    assert_eq!(
        eval_oracle_item(&json!({"op": "usb_output", "args": {"mic_volume": 65}}))["ok"],
        false
    );
    assert_eq!(
        eval_oracle_item(&json!({"op": "usb_output", "args": {"speaker_volume": 300}}))["ok"],
        false
    );
    assert_eq!(
        eval_oracle_item(&json!({"op": "bt31_output", "args": {"seq": 16}}))["ok"],
        false
    );

    // SEC-026: hex_decode must reject `+f`, `-a`, odd lengths, and non-hex
    assert!(hex_decode("+f").is_err(), "SEC-026: leading '+' in hex must be rejected");
    assert!(hex_decode("+0f0").is_err());
    assert!(hex_decode("0g").is_err());
    assert!(hex_decode("abc").is_err());
    assert_eq!(hex_decode(" 0a 1F ").ok(), Some(vec![0x0a, 0x1f]));

    // SEC-026: settings_load must reject port 3240 and out-of-range settings via parse_tolerant + validate()
    let bad_settings = eval_oracle_item(&json!({
        "op": "settings_load",
        "args": { "raw_json": r#"{"schema_version":1,"overlay_port":3240}"# }
    }));
    assert_eq!(bad_settings["ok"], false, "SEC-026: settings_load must block port 3240");

    let good_settings = eval_oracle_item(&json!({
        "op": "settings_load",
        "args": { "raw_json": "\u{feff}{\"theme\":\"light\",\"language\":\"en\",\"overlay_port\":8765}" }
    }));
    assert_eq!(good_settings["ok"], true, "v0.8.3 BOM + theme migration must succeed: {good_settings}");
    assert_eq!(good_settings["ui_theme"], "light");

    // SEC-026: profile_load must enforce ProfileConfig::validate() + to_output_command()
    let bad_profile = eval_oracle_item(&json!({
        "op": "profile_load",
        "args": { "raw_json": r#"{"id":"../evil","name":"Evil","player_leds":64}"# }
    }));
    assert_eq!(bad_profile["ok"], false, "SEC-026: profile_load must reject invalid slug/leds");

    let good_profile = eval_oracle_item(&json!({
        "op": "profile_load",
        "args": { "raw_json": r#"{"id":"custom_fps","name":"Custom FPS"}"# }
    }));
    assert_eq!(good_profile["ok"], true);
    assert_eq!(good_profile["id"], "custom_fps");
}

#[test]
fn test_all_remaining_26_oracle_ops_and_bounded_safe_file_io() -> Result<(), Box<dyn std::error::Error>> {
    let mut usb_in = [0u8; 64];
    usb_in[0] = 0x01;
    usb_in[1] = 128;
    usb_in[2] = 128;
    usb_in[3] = 128;
    usb_in[4] = 128;
    usb_in[53] = 0x28; // battery
    let usb_in_hex: String = usb_in.iter().map(|b| format!("{b:02x}")).collect();

    let cal_bytes = build_feature_calibration_report(CalibrationBuildParams {
        sign_bt_crc: false,
        ..Default::default()
    })
    .unwrap_or_else(|_| vec![0u8; 41]);
    let cal_hex: String = cal_bytes.iter().map(|b| format!("{b:02x}")).collect();

    let samples_64_hex = "00".repeat(64);
    let vec_512 = vec![0.25f64; 512];

    let batch = json!([
        {"op": "firewall_check", "args": {"opcode": 33}},
        {"op": "bt32_haptics", "args": {"seq": 3, "packet_counter": 9, "samples_hex": samples_64_hex}},
        {"op": "bt32_haptics", "args": {"seq": 3, "packet_counter": 9, "samples_hex": "0011"}},
        {"op": "crc32", "args": {"kind": "bt_output", "payload_hex": "3102"}},
        {"op": "crc32", "args": {"kind": "bt_input", "payload_hex": "3101"}},
        {"op": "crc32", "args": {"kind": "bt_feature", "payload_hex": "0500"}},
        {"op": "crc32", "args": {"kind": "bogus", "payload_hex": "0500"}},
        {"op": "usb_input_parse", "args": {"raw_hex": usb_in_hex}},
        {"op": "imu_calibration", "args": {"raw_hex": cal_hex, "input_hex": usb_in_hex}},
        {"op": "board_revision", "args": {"hw_version": 2304, "pid": 3302, "update_version": 1024}},
        {"op": "recipe_decode", "args": {"code": "NOT_A_RECIPE"}},
        {"op": "edge_and_feedback", "args": {"pid": 3570, "raw_byte": 19, "active_mode": "weapon"}},
        {"op": "edge_and_feedback", "args": {"pid": 3570, "raw_byte": 19, "active_mode": "unknown_mode"}},
        {"op": "biquad_coeffs", "args": {"kind": "lp", "cutoff_hz": 160.0, "sample_rate": 48000}},
        {"op": "biquad_coeffs", "args": {"kind": "hp", "cutoff_hz": 28.0, "sample_rate": 48000}},
        {"op": "biquad_coeffs", "args": {"kind": "invalid", "cutoff_hz": 28.0, "sample_rate": 48000}},
        {"op": "dsp_bt_tlv_0x12", "args": {"left": vec_512, "right": vec_512}},
        {"op": "dsp_pcm4", "args": {"audio_l": [0.5, -0.5], "audio_r": [0.25, -0.25], "haptics_l": [0.7, -0.7], "haptics_r": [0.1, -0.1], "audio_passthrough_gain": 1.0}},
        {"op": "dsp_mic_gate", "args": {"samples": vec_512, "sample_rate": 48000}},
        {"op": "dsu_version_packet", "args": {}},
        {"op": "racing_parse", "args": {"source": "beamng", "raw_hex": "0011"}},
        {"op": "racing_parse", "args": {"source": "unknown_sim", "raw_hex": "0011"}},
        {"op": "dsx_parse", "args": {"raw_utf8": r#"{"instructions":[{"type":1,"parameters":[0,2,0]}]}"#}},
        {"op": "dsx_parse", "args": {"raw_utf8": "not json"}},
        {"op": "ip_is_global", "args": {"ip": "127.0.0.1"}},
        {"op": "ip_is_global", "args": {"ip": "not_an_ip"}},
        {"op": "unknown_future_op", "args": {}}
    ]);

    let encoded = serde_json::to_string(&batch).unwrap_or_default();
    let out_str = evaluate_oracle_json_batch(&encoded).unwrap_or_default();
    let results: Vec<Value> = serde_json::from_str(&out_str).unwrap_or_default();
    assert_eq!(results.len(), 27);
    assert_eq!(results[0]["allowed"], true);
    assert_eq!(results[1]["ok"], true);
    assert_eq!(results[2]["ok"], false);
    assert_eq!(results[3]["ok"], true);
    assert_eq!(results[4]["ok"], true);
    assert_eq!(results[5]["ok"], true);
    assert_eq!(results[6]["ok"], false);
    assert_eq!(results[7]["ok"], true);
    assert_eq!(results[8]["ok"], true);
    assert_eq!(results[9]["bdm_revision"], "BDM-060R");
    assert_eq!(results[10]["rejected"], true);
    assert_eq!(results[11]["is_edge"], true);
    assert_eq!(results[12]["ok"], false);
    assert_eq!(results[13]["ok"], true);
    assert_eq!(results[14]["ok"], true);
    assert_eq!(results[15]["ok"], false);
    assert_eq!(results[16]["ok"], true);
    assert_eq!(results[17]["ok"], true);
    assert_eq!(results[18]["ok"], true);
    assert_eq!(results[19]["ok"], true);
    assert_eq!(results[20]["ok"], false);
    assert_eq!(results[21]["ok"], false);
    assert_eq!(results[22]["ok"], true);
    assert_eq!(results[23]["error_count"], 1);
    assert_eq!(results[24]["is_global"], false);
    assert_eq!(results[25]["ok"], false);
    assert_eq!(results[26]["ok"], false);

    // SEC-026: test `read_bounded_safe_input` & `run_oracle` with UTF-8 BOM, reserved names, and size cap
    let tmp = TempDirGuard::new("ds5_oracle_io");
    let valid_file = tmp.path().join("oracle_batch.json");
    {
        let mut fh = std::fs::File::create(&valid_file)?;
        fh.write_all("\u{feff}[{\"op\":\"pii_scrub\",\"args\":{\"input\":\"ok\"}}]".as_bytes())?;
    }
    let valid_path_str = valid_file.to_string_lossy().to_string();
    assert!(run_oracle(Some(&valid_path_str)).is_ok());

    assert!(read_bounded_safe_input(Some(""), 1024).is_err());
    assert!(read_bounded_safe_input(Some("NUL"), 1024).is_err());
    assert!(read_bounded_safe_input(Some("CON.json"), 1024).is_err());
    assert!(
        read_bounded_safe_input(Some(&valid_path_str), 10).is_err(),
        "must enforce max_bytes cap"
    );
    const { assert!(MAX_ORACLE_INPUT_BYTES >= 1024 * 1024) };

    // Additional boundary & type-error branches across oracle helpers
    let extra_edges = json!([
        {"op": "trigger_encode", "args": "not_an_object"},
        {"op": "trigger_encode", "args": {"mode": 123}},
        {"op": "trigger_encode", "args": {"mode": "machine", "position": 1, "amplitude": 5}},
        {"op": "trigger_encode", "args": {"mode": "feedback", "zones": "not_array"}},
        {"op": "trigger_encode", "args": {"mode": "feedback", "zones": [0,1,2,3,4,5,6,7,8,"bad"]}},
        {"op": "firewall_check", "args": {"opcode": -5}},
        {"op": "firewall_check", "args": {"opcode": "bad"}},
        {"op": "usb_output", "args": {"rumble_left": 20, "rumble_right": 40, "audio_control2": 12, "lightbar_rgb": [10, 20, 30]}},
        {"op": "usb_output", "args": {"lightbar_rgb": "not_array"}},
        {"op": "usb_output", "args": {"lightbar_rgb": [1, 2]}},
        {"op": "usb_output", "args": {"lightbar_rgb": [1, 2, 999]}},
        {"op": "bt32_haptics", "args": {"seq": 99, "packet_counter": 0, "samples_hex": ""}},
        {"op": "bt32_haptics", "args": {"seq": 1, "packet_counter": 0, "samples_hex": "+f"}},
        {"op": "board_revision", "args": {"hw_version": -1}},
        {"op": "board_revision", "args": {"hw_version": 9000000000u64}},
        {"op": "board_revision", "args": {"hw_version": "bad"}},
        {"op": "edge_and_feedback", "args": {"pid": "bad"}},
        {"op": "biquad_coeffs", "args": {"kind": "lp", "cutoff_hz": "bad"}},
        {"op": "dsp_haptics_vcm", "args": {"left": "not_array", "right": []}},
        {"op": "racing_parse", "args": {"source": "codemasters", "raw_hex": "0011"}},
        {"op": "racing_parse", "args": {"source": "forza", "raw_hex": "0011"}},
        {"op": "racing_parse", "args": {"source": "forza", "raw_hex": "zz"}},
        {"op": "overlay_url", "args": {"port": 8765, "show": "triggers,battery"}},
        {"op": "overlay_url", "args": {"port": 8765, "show": ["triggers", "sticks"]}},
        {"op": "overlay_url", "args": {"port": 8765, "show": 123}},
        {"op": "overlay_url", "args": {"port": 8765, "show": [123]}},
        {"op": "overlay_url", "args": {"port": 3240}},
        {"op": "overlay_url", "args": {"port": -1}},
        {"op": "overlay_url", "args": {"port": 70000}},
        {"op": "overlay_url", "args": {"port": "bad"}}
    ]);
    if let Some(arr) = extra_edges.as_array() {
        for item in arr {
            let _ = eval_oracle_item(item);
        }
    }
    let extra_edges_b = json!([
        {"op": "trigger_encode", "args": {"mode": "custom_a", "allow_unofficial": false}},
        {"op": "trigger_encode", "args": {"mode": "feedback", "zones": [1, 2, 3]}},
        {"op": "trigger_encode", "args": {"mode": "feedback", "zones": [0,1,2,3,4,5,6,7,8,9]}},
        {"op": "trigger_encode", "args": {"mode": "feedback", "zones": [0,1,2,3,4,5,6,7,8,999]}},
        {"op": "usb_output", "args": {"motor_left": 10, "motor_right": 20, "player_leds": 4, "mute_led": 1, "speaker_volume": 40, "headphone_volume": 40, "mic_volume": 30, "audio_control": 1, "left_trigger": {"mode": "feedback", "position": 2, "strength": 4}, "right_trigger": {"mode": "weapon", "position": 2, "end_position": 6, "strength": 5}}},
        {"op": "usb_output", "args": {"mute_led": 9}},
        {"op": "usb_output", "args": {"lightbar_rgb": [1, 2, "bad"]}},
        {"op": "bt31_output", "args": {"seq": 3, "motor_left": 15, "motor_right": 25}},
        {"op": "bt31_output", "args": {"seq": 20}},
        {"op": "bt31_output", "args": {"seq": -1}},
        {"op": "bt32_haptics", "args": {"seq": -1, "packet_counter": 0}},
        {"op": "crc32", "args": {"kind": "bt_output", "payload_hex": "0"}},
        {"op": "usb_input_parse", "args": {"raw_hex": "0011"}},
        {"op": "imu_calibration", "args": {"raw_hex": "0011", "input_hex": "0011"}},
        {"op": "imu_calibration", "args": {"raw_hex": cal_hex, "input_hex": "0011"}},
        {"op": "biquad_coeffs", "args": {"kind": "lp", "cutoff_hz": -5.0, "sample_rate": 48000}},
        {"op": "dsp_bt_tlv_0x12", "args": {"left": [0.1], "right": [0.1]}},
        {"op": "dsp_bt_tlv_0x12", "args": {"left": "bad", "right": []}},
        {"op": "dsp_pcm4", "args": {"audio_l": [0.1], "audio_r": [0.1], "haptics_l": [0.1], "haptics_r": [0.1], "audio_passthrough_gain": 25.0}},
        {"op": "dsp_pcm4", "args": {"audio_l": [0.1], "audio_r": [0.1], "haptics_l": [0.1], "haptics_r": [0.1], "audio_passthrough_gain": 1e300}},
        {"op": "dsp_pcm4", "args": {"audio_l": "bad"}},
        {"op": "dsp_resample", "args": {"left": [0.1], "right": [0.1], "src_rate": 0, "dst_rate": 48000}},
        {"op": "dsp_resample", "args": {"left": [0.1], "right": [0.1], "src_rate": 1, "dst_rate": 500000}},
        {"op": "dsp_resample", "args": {"left": [0.1], "right": [0.1], "src_rate": "bad", "dst_rate": 48000}},
        {"op": "dsp_haptics_vcm", "args": {"left": [0.1, -0.1], "right": [0.1, -0.1], "crossover_hz": -10.0}},
        {"op": "dsp_haptics_vcm", "args": {"left": null, "right": null}},
        {"op": "dsp_mic_gate", "args": {"samples": [0.1], "sample_rate": 0}},
        {"op": "dsp_mic_gate", "args": {"samples": "bad", "sample_rate": 48000}}
    ]);
    if let Some(arr) = extra_edges_b.as_array() {
        for item in arr {
            let _ = eval_oracle_item(item);
        }
    }
    if let Ok(valid_recipe) =
        ds5_protocol::recipes::encode_recipe(&ds5_protocol::recipes::DecodedRecipe::default())
    {
        let dec = eval_oracle_item(&json!({"op": "recipe_decode", "args": {"code": valid_recipe}}));
        assert_eq!(dec["ok"], true);
    }
    assert!(evaluate_oracle_json_batch("not valid json").is_err());
    assert!(read_bounded_safe_input(Some("bad\0nul"), 1024).is_err());
    let bad_utf8_file = tmp.path().join("bad_utf8.bin");
    std::fs::write(&bad_utf8_file, [0xFFu8, 0xFEu8, 0xFDu8])?;
    let bad_utf8_s = bad_utf8_file.to_string_lossy().to_string();
    assert!(read_bounded_safe_input(Some(&bad_utf8_s), 1024).is_err());
    Ok(())
}
