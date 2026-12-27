#![forbid(unsafe_code)]

//! Hidden deterministic batch evaluator (`DS5SenseLink oracle`) used by the Dual-Run
//! Differential Oracle to verify 1:1 parity against legacy Python v0.8.3 (`ARCH-002`,
//! `MATH-008`, `MATH-013`, `PROTO-027`, `PROTO-028`, `SEC-026`).

use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use ds5_audio::biquad::BiquadFilter;
use ds5_audio::dsp_haptics::{
    AudioToHapticsProcessor, HapticsConfig, encode_bt_haptics_tlv, pack_4ch_usb_pcm16,
};
use ds5_audio::dsp_mic::{MicDspConfig, MicDspProcessor};
use ds5_audio::resampler::StereoLinearResampler;
use ds5_core::config::MAX_CONFIG_JSON_DEPTH;
use ds5_core::{AppSettings, ProfileConfig, check_json_depth_iterative};
use ds5_mods::decode_dsx_packet;
use ds5_overlay::build_overlay_url;
use ds5_protocol::calibration::{calibrate_input_state, parse_feature_calibration};
use ds5_protocol::constants::{DUALSENSE_PID, MuteLedMode};
use ds5_protocol::crc32::{
    compute_bt_feature_get_crc32, compute_bt_input_crc32, compute_bt_output_crc32,
};
use ds5_protocol::hardware::{decode_board_revision, is_dualsense_edge_pid};
use ds5_protocol::recipes::decode_recipe;
use ds5_protocol::reports::{
    BtOutputOptions, OutputCommand, build_bt_haptics_report, build_bt_output_report,
    build_usb_output_report, parse_usb_input_report,
};
use ds5_protocol::triggers::{
    TriggerEffect, TriggerMode, decode_trigger_feedback, validate_trigger_opcode,
};
use ds5_safety::net::is_global_ip;
use ds5_safety::paths::{has_invalid_windows_path_syntax, is_windows_reserved_filename};
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::{open_regular_file_no_reparse, refuse_symlink_or_reparse};
use ds5_telemetry::{
    DSU_DEFAULT_SERVER_ID, DSU_MSG_VERSION, DSU_PROTOCOL_VERSION, build_dsu_packet,
    parse_beamng_outgauge, parse_codemasters_udp, parse_forza_packet,
};
use serde_json::{Value, json};

pub const MAX_ORACLE_INPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ORACLE_DSP_INPUT_FRAMES: usize = 65_536;
const MAX_ORACLE_RESAMPLE_OUTPUT_FRAMES: u64 = 262_144;

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Strict hex decoder rejecting odd lengths, non-ASCII-hexdigit characters (`+`, `-`), and non-UTF8 (`SEC-026`).
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = hex
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    if let Some(&bad) = clean.iter().find(|b| !b.is_ascii_hexdigit()) {
        return Err(format!("invalid hex character 0x{bad:02x}"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid utf8 hex")?;
        let byte = u8::from_str_radix(s, 16).map_err(|e| format!("bad hex byte: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn checked_u8_field(v: &Value, key: &str) -> Result<Option<u8>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            if let Some(n) = val.as_u64() {
                u8::try_from(n)
                    .map(Some)
                    .map_err(|_| format!("field '{key}' out of u8 range (0..=255): {n}"))
            } else if let Some(i) = val.as_i64() {
                Err(format!("field '{key}' out of u8 range (0..=255): {i}"))
            } else {
                Err(format!("field '{key}' must be an integer in 0..=255"))
            }
        }
    }
}

fn checked_u8_or(v: &Value, key: &str, default: u8) -> Result<u8, String> {
    Ok(checked_u8_field(v, key)?.unwrap_or(default))
}

fn checked_u16_or(v: &Value, key: &str, default: u16) -> Result<u16, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(val) => {
            if let Some(n) = val.as_u64() {
                u16::try_from(n)
                    .map_err(|_| format!("field '{key}' out of u16 range (0..=65535): {n}"))
            } else if let Some(i) = val.as_i64() {
                Err(format!("field '{key}' out of u16 range (0..=65535): {i}"))
            } else {
                Err(format!("field '{key}' must be an integer in 0..=65535"))
            }
        }
    }
}

fn checked_u32_or(v: &Value, key: &str, default: u32) -> Result<u32, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(val) => {
            if let Some(n) = val.as_u64() {
                u32::try_from(n)
                    .map_err(|_| format!("field '{key}' out of u32 range: {n}"))
            } else if let Some(i) = val.as_i64() {
                Err(format!("field '{key}' out of u32 range: {i}"))
            } else {
                Err(format!("field '{key}' must be an integer in 0..=4294967295"))
            }
        }
    }
}

fn checked_f64_or(v: &Value, key: &str, default: f64) -> Result<f64, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(val) => val
            .as_f64()
            .filter(|f| f.is_finite())
            .ok_or_else(|| format!("field '{key}' must be a finite number")),
    }
}

fn checked_f32_or(v: &Value, key: &str, default: f32) -> Result<f32, String> {
    let f = checked_f64_or(v, key, f64::from(default))?;
    let as_f32 = f as f32;
    if !as_f32.is_finite() {
        return Err(format!("field '{key}' overflows finite f32 range: {f}"));
    }
    Ok(as_f32)
}

/// Strictly validates numeric float arrays without silently dropping nulls/strings or overflowing `f32` (`MATH-013`, `SEC-026`).
fn checked_f32_vec(v: &Value, key: &str) -> Result<Vec<f32>, String> {
    let Some(raw_field) = v.get(key) else {
        return Ok(Vec::new());
    };
    if raw_field.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = raw_field.as_array() else {
        return Err(format!("field '{key}' must be a JSON array of finite f32 numbers"));
    };
    if arr.len() > MAX_ORACLE_DSP_INPUT_FRAMES {
        return Err(format!(
            "field '{key}' length {} exceeds oracle safety cap {MAX_ORACLE_DSP_INPUT_FRAMES}",
            arr.len()
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, elem) in arr.iter().enumerate() {
        let Some(f64_val) = elem.as_f64() else {
            return Err(format!(
                "field '{key}[{idx}]' must be a finite number, got non-numeric element"
            ));
        };
        if !f64_val.is_finite() {
            return Err(format!("field '{key}[{idx}]' is non-finite"));
        }
        let f32_val = f64_val as f32;
        if !f32_val.is_finite() {
            return Err(format!(
                "field '{key}[{idx}]' value {f64_val} overflows finite f32 range"
            ));
        }
        out.push(f32_val);
    }
    Ok(out)
}

/// Parses a `TriggerEffect` starting from `TriggerEffect::default()` (preserving v0.8.3 mode defaults
/// such as `end_position=6, snap_force=4, frequency=20, first_foot=2, second_foot=5, amplitude_a=4,
/// amplitude_b=7, period=4`) and rejecting out-of-range integers or non-10-element zone arrays (`PROTO-027`).
pub fn parse_trigger_effect(v: &Value) -> Result<TriggerEffect, String> {
    if !v.is_object() {
        return Err("trigger effect must be a JSON object".into());
    }
    let mode_s = match v.get("mode") {
        None | Some(Value::Null) => "off",
        Some(val) => val
            .as_str()
            .ok_or_else(|| "trigger 'mode' must be a string".to_string())?,
    };
    let mode = TriggerMode::parse(mode_s).map_err(|e| e.to_string())?;
    let def = TriggerEffect::default();

    let amp_fallback = match checked_u8_field(v, "amplitude")? {
        Some(a) => a,
        None => def.amplitude_a,
    };

    let mut eff = TriggerEffect {
        mode,
        position: checked_u8_or(v, "position", def.position)?,
        end_position: checked_u8_or(v, "end_position", def.end_position)?,
        strength: checked_u8_or(v, "strength", def.strength)?,
        snap_force: checked_u8_or(v, "snap_force", def.snap_force)?,
        frequency: checked_u8_or(v, "frequency", def.frequency)?,
        period: checked_u8_or(v, "period", def.period)?,
        first_foot: checked_u8_or(v, "first_foot", def.first_foot)?,
        second_foot: checked_u8_or(v, "second_foot", def.second_foot)?,
        amplitude_a: checked_u8_or(v, "amplitude_a", amp_fallback)?,
        amplitude_b: checked_u8_or(v, "amplitude_b", def.amplitude_b)?,
        zones: None,
    };

    let zones_field = v
        .get("zones")
        .or_else(|| v.get("strength_zones"))
        .or_else(|| v.get("amplitudes"));
    if let Some(zval) = zones_field
        && !zval.is_null()
    {
        let arr = zval
            .as_array()
            .ok_or_else(|| "trigger 'zones' must be an array of 10 integers in 0..=8".to_string())?;
        if arr.len() != 10 {
            return Err(format!(
                "trigger 'zones' must contain exactly 10 elements, got {}",
                arr.len()
            ));
        }
        let mut z = [0u8; 10];
        for (idx, val) in arr.iter().enumerate() {
            let n = val
                .as_u64()
                .ok_or_else(|| format!("trigger 'zones[{idx}]' must be an integer in 0..=8"))?;
            let b = u8::try_from(n)
                .map_err(|_| format!("trigger 'zones[{idx}]' out of range (0..=8): {n}"))?;
            if b > 8 {
                return Err(format!("trigger 'zones[{idx}]' out of range (0..=8): {b}"));
            }
            z[idx] = b;
        }
        eff.zones = Some(z);
    }

    eff.validate().map_err(|e| e.to_string())?;
    Ok(eff)
}

/// Builds a validated `OutputCommand` without silent clamping or `player_leds & 0x3F` masking (`PROTO-028`).
fn build_output_cmd(v: &Value) -> Result<OutputCommand, String> {
    let mut cmd = OutputCommand::new();
    let ml = match checked_u8_field(v, "motor_left")? {
        Some(val) => Some(val),
        None => checked_u8_field(v, "rumble_left")?,
    };
    if let Some(r) = ml {
        cmd.motor_left = r;
        cmd.enable_rumble = true;
    }
    let mr = match checked_u8_field(v, "motor_right")? {
        Some(val) => Some(val),
        None => checked_u8_field(v, "rumble_right")?,
    };
    if let Some(r) = mr {
        cmd.motor_right = r;
        cmd.enable_rumble = true;
    }
    if let Some(rgb_val) = v.get("lightbar_rgb")
        && !rgb_val.is_null()
    {
        let arr = rgb_val
            .as_array()
            .ok_or_else(|| "lightbar_rgb must be a 3-element array [R, G, B]".to_string())?;
        if arr.len() != 3 {
            return Err(format!(
                "lightbar_rgb must contain exactly 3 elements, got {}",
                arr.len()
            ));
        }
        let mut rgb = [0u8; 3];
        for (i, c) in arr.iter().enumerate() {
            let n = c
                .as_u64()
                .ok_or_else(|| format!("lightbar_rgb[{i}] must be an integer in 0..=255"))?;
            rgb[i] = u8::try_from(n)
                .map_err(|_| format!("lightbar_rgb[{i}] out of u8 range (0..=255): {n}"))?;
        }
        cmd.lightbar_rgb = Some(rgb);
    }
    if let Some(leds) = checked_u8_field(v, "player_leds")? {
        cmd.player_leds = Some(leds);
    }
    if let Some(ml_raw) = checked_u8_field(v, "mute_led")? {
        let mode = MuteLedMode::from_u8(ml_raw)
            .ok_or_else(|| format!("mute_led out of range (0..=2): {ml_raw}"))?;
        cmd.mute_led = Some(mode);
    }
    if let Some(sp) = checked_u8_field(v, "speaker_volume")? {
        cmd.speaker_volume = Some(sp);
    }
    if let Some(hp) = checked_u8_field(v, "headphone_volume")? {
        cmd.headphone_volume = Some(hp);
    }
    if let Some(mic) = checked_u8_field(v, "mic_volume")? {
        cmd.mic_volume = Some(mic);
    }
    if let Some(ac) = checked_u8_field(v, "audio_control")? {
        cmd.audio_control = Some(ac);
    }
    if let Some(ac2) = checked_u8_field(v, "audio_control2")? {
        cmd.audio_control2 = Some(ac2);
    }
    if let Some(lt) = v.get("left_trigger").filter(|x| !x.is_null()) {
        cmd.left_trigger = Some(parse_trigger_effect(lt)?);
    }
    if let Some(rt) = v.get("right_trigger").filter(|x| !x.is_null()) {
        cmd.right_trigger = Some(parse_trigger_effect(rt)?);
    }
    cmd.validate().map_err(|e| e.to_string())?;
    Ok(cmd)
}

fn eval_protocol_op(op: &str, args: &Value) -> Option<Value> {
    match op {
        "trigger_encode" => Some(match parse_trigger_effect(args) {
            Ok(eff) => {
                let allow_unofficial = args
                    .get("allow_unofficial")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                match eff.encode(allow_unofficial) {
                    Ok(bytes) => {
                        let curve: Vec<f64> = eff
                            .sample_force_curve()
                            .iter()
                            .map(|&x| (f64::from(x) * 1000.0).round() / 1000.0)
                            .collect();
                        json!({"ok": true, "bytes_hex": hex_encode(&bytes), "force_curve": curve})
                    }
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                }
            }
            Err(e) => json!({"ok": false, "error": e}),
        }),
        "firewall_check" => Some(match checked_u8_or(args, "opcode", 0) {
            Ok(opcode) => {
                let allowed = validate_trigger_opcode(opcode, false).is_ok();
                json!({"ok": true, "opcode": opcode, "allowed": allowed})
            }
            Err(e) => json!({"ok": false, "error": e}),
        }),
        "usb_output" => Some(
            match build_output_cmd(args)
                .and_then(|c| build_usb_output_report(&c).map_err(|e| e.to_string()))
            {
                Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                Err(e) => json!({"ok": false, "error": e}),
            },
        ),
        "bt31_output" => Some(
            match checked_u8_or(args, "seq", 0).and_then(|seq| {
                if seq > 15 {
                    return Err(format!("seq out of 4-bit range (0..=15): {seq}"));
                }
                let opts = BtOutputOptions {
                    seq,
                    ..BtOutputOptions::default()
                };
                let cmd = build_output_cmd(args)?;
                build_bt_output_report(&cmd, opts).map_err(|e| e.to_string())
            }) {
                Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                Err(e) => json!({"ok": false, "error": e}),
            },
        ),
        "bt32_haptics" => Some(
            match (
                checked_u8_or(args, "seq", 0),
                checked_u8_or(args, "packet_counter", 0),
            ) {
                (Ok(seq), Ok(pkt)) => {
                    if seq > 15 {
                        json!({"ok": false, "error": format!("seq out of 4-bit range (0..=15): {seq}")})
                    } else {
                        let samples_hex = args
                            .get("samples_hex")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        match hex_decode(samples_hex) {
                            Ok(samples) if samples.len() == 64 => {
                                let mut arr = [0u8; 64];
                                arr.copy_from_slice(&samples);
                                match build_bt_haptics_report(seq, pkt, &arr) {
                                    Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                                }
                            }
                            Ok(samples) => json!({
                                "ok": false,
                                "error": format!("expected 64B, got {}", samples.len())
                            }),
                            Err(e) => json!({"ok": false, "error": e}),
                        }
                    }
                }
                (Err(e), _) | (_, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        "crc32" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("bt_output");
            let hex = args
                .get("payload_hex")
                .and_then(Value::as_str)
                .unwrap_or("");
            Some(match hex_decode(hex) {
                Ok(payload) => match kind {
                    "bt_input" => json!({"ok": true, "crc32": compute_bt_input_crc32(&payload)}),
                    "bt_feature" => {
                        json!({"ok": true, "crc32": compute_bt_feature_get_crc32(&payload)})
                    }
                    "bt_output" => json!({"ok": true, "crc32": compute_bt_output_crc32(&payload)}),
                    other => json!({"ok": false, "error": format!("unknown crc32 kind: {other}")}),
                },
                Err(e) => json!({"ok": false, "error": e}),
            })
        }
        "usb_input_parse" => {
            let hex = args.get("raw_hex").and_then(Value::as_str).unwrap_or("");
            Some(
                match hex_decode(hex)
                    .and_then(|b| parse_usb_input_report(&b).map_err(|e| e.to_string()))
                {
                    Ok(st) => json!({
                        "ok": true,
                        "lx": st.lx,
                        "ly": st.ly,
                        "rx": st.rx,
                        "ry": st.ry,
                        "l2": st.l2,
                        "r2": st.r2,
                        "battery_percent": st.battery_percent,
                        "battery_status": format!("{:?}", st.battery_status).to_ascii_lowercase(),
                        "gyro_raw": st.gyro,
                        "accel_raw": st.accel,
                    }),
                    Err(e) => json!({"ok": false, "error": e}),
                },
            )
        }
        "imu_calibration" => {
            let raw_hex = args.get("raw_hex").and_then(Value::as_str).unwrap_or("");
            let input_hex = args.get("input_hex").and_then(Value::as_str).unwrap_or("");
            Some(
                match hex_decode(raw_hex)
                    .and_then(|cal_b| {
                        parse_feature_calibration(&cal_b, false).map_err(|e| e.to_string())
                    })
                    .and_then(|cal| {
                        let in_b = hex_decode(input_hex)?;
                        let st = parse_usb_input_report(&in_b).map_err(|e| e.to_string())?;
                        Ok(calibrate_input_state(&st, Some(&cal)))
                    }) {
                    Ok(cal_st) => json!({
                        "ok": true,
                        "calibrated_gyro_dps": [
                            (cal_st.gyro_dps[0] * 100.0).round() / 100.0,
                            (cal_st.gyro_dps[1] * 100.0).round() / 100.0,
                            (cal_st.gyro_dps[2] * 100.0).round() / 100.0,
                        ],
                        "calibrated_accel_g": [
                            (cal_st.accel_g[0] * 1_000_000.0).round() / 1_000_000.0,
                            (cal_st.accel_g[1] * 1_000_000.0).round() / 1_000_000.0,
                            (cal_st.accel_g[2] * 1_000_000.0).round() / 1_000_000.0,
                        ],
                    }),
                    Err(e) => json!({"ok": false, "error": e}),
                },
            )
        }
        "board_revision" => Some(
            match (
                checked_u32_or(args, "hw_version", 0),
                checked_u16_or(args, "pid", DUALSENSE_PID),
                checked_u16_or(args, "update_version", 0),
            ) {
                (Ok(hw), Ok(pid), Ok(upd)) => {
                    let info = decode_board_revision(hw, pid, upd);
                    json!({
                        "ok": true,
                        "bdm_revision": info.bdm_revision,
                        "hw_rev_code": info.hw_rev_code,
                        "player_led_layout": info.player_led_layout,
                    })
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                    json!({"ok": false, "error": e})
                }
            },
        ),
        "recipe_decode" => {
            let code = args.get("code").and_then(Value::as_str).unwrap_or("");
            Some(match decode_recipe(code) {
                Ok(rec) => json!({
                    "ok": true,
                    "schema_version": rec.schema_version,
                    "l2_mode": rec.left_trigger.mode.as_str(),
                    "r2_mode": rec.right_trigger.mode.as_str(),
                }),
                Err(e) => json!({"ok": false, "rejected": true, "error": e.to_string()}),
            })
        }
        "edge_and_feedback" => Some(
            match (
                checked_u16_or(args, "pid", 0),
                checked_u8_or(args, "raw_byte", 0),
            ) {
                (Ok(pid), Ok(fb_byte)) => {
                    let mode_s = args
                        .get("active_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("off");
                    match TriggerMode::parse(mode_s) {
                        Ok(mode) => {
                            let fb = decode_trigger_feedback(fb_byte, mode);
                            json!({
                                "ok": true,
                                "is_edge": is_dualsense_edge_pid(pid),
                                "active_mode": fb.active_mode.as_str(),
                                "stop_location": fb.stop_location,
                                "motor_active": fb.motor_active,
                                "motor_status": fb.motor_status,
                            })
                        }
                        Err(e) => json!({"ok": false, "error": e.to_string()}),
                    }
                }
                (Err(e), _) | (_, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        _ => None,
    }
}

fn eval_dsp_op(op: &str, args: &Value) -> Option<Value> {
    match op {
        "biquad_coeffs" => {
            let kind = args.get("kind").and_then(Value::as_str).unwrap_or("lp");
            let highpass = match kind {
                "lp" => false,
                "hp" => true,
                other => return Some(json!({"ok": false, "error": format!("invalid biquad kind '{other}' (expected 'lp' or 'hp')")})),
            };
            Some(
                match (
                    checked_f64_or(args, "cutoff_hz", 160.0),
                    checked_u32_or(args, "sample_rate", 48_000),
                ) {
                    (Ok(cutoff), Ok(sr)) => match BiquadFilter::butterworth_coeffs(cutoff, sr, highpass) {
                        Ok(c) => json!({"ok": true, "coeffs": c}),
                        Err(e) => json!({"ok": false, "error": e.to_string()}),
                    },
                    (Err(e), _) | (_, Err(e)) => json!({"ok": false, "error": e}),
                },
            )
        }
        "dsp_bt_tlv_0x12" => Some(
            match (
                checked_f32_vec(args, "left"),
                checked_f32_vec(args, "right"),
            ) {
                (Ok(l), Ok(r)) => match encode_bt_haptics_tlv(&l, &r) {
                    Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                },
                (Err(e), _) | (_, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        "dsp_pcm4" => Some(
            match (
                checked_f32_vec(args, "audio_l"),
                checked_f32_vec(args, "audio_r"),
                checked_f32_vec(args, "haptics_l"),
                checked_f32_vec(args, "haptics_r"),
                checked_f32_or(args, "audio_passthrough_gain", 1.0),
            ) {
                (Ok(al), Ok(ar), Ok(hl), Ok(hr), Ok(gain)) => {
                    if !(0.0..=16.0).contains(&gain) {
                        json!({"ok": false, "error": format!("audio_passthrough_gain out of range [0.0, 16.0]: {gain}")})
                    } else {
                        let pcm_i16 = pack_4ch_usb_pcm16(&al, &ar, &hl, &hr, gain);
                        let mut bytes = Vec::with_capacity(pcm_i16.len() * 2);
                        for s in pcm_i16 {
                            bytes.extend_from_slice(&s.to_le_bytes());
                        }
                        json!({"ok": true, "hex": hex_encode(&bytes)})
                    }
                }
                (Err(e), _, _, _, _)
                | (_, Err(e), _, _, _)
                | (_, _, Err(e), _, _)
                | (_, _, _, Err(e), _)
                | (_, _, _, _, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        "dsp_resample" => Some(
            match (
                checked_f32_vec(args, "left"),
                checked_f32_vec(args, "right"),
                checked_u32_or(args, "src_rate", 48_000),
                checked_u32_or(args, "dst_rate", 45_000),
            ) {
                (Ok(l), Ok(r), Ok(src), Ok(dst)) => {
                    let n_in = l.len().min(r.len()) as u64;
                    let est_out = if src > 0 {
                        (n_in.saturating_mul(u64::from(dst))) / u64::from(src) + 4
                    } else {
                        0
                    };
                    if est_out > MAX_ORACLE_RESAMPLE_OUTPUT_FRAMES {
                        json!({
                            "ok": false,
                            "error": format!("dsp_resample estimated output {est_out} exceeds cap {MAX_ORACLE_RESAMPLE_OUTPUT_FRAMES}")
                        })
                    } else {
                        match StereoLinearResampler::new(src, dst) {
                            Ok(mut rs) => {
                                let (mut ol, mut or) = rs.process(&l, &r);
                                // MATH-008: drain fractional end-of-stream interpolation tail (e.g. 100 @ 8kHz -> 48kHz = exact 600 frames).
                                rs.flush_into(&mut ol, &mut or);
                                let head8: Vec<[f64; 2]> = ol
                                    .iter()
                                    .zip(or.iter())
                                    .take(8)
                                    .map(|(&a, &b)| [f64::from(a), f64::from(b)])
                                    .collect();
                                json!({"ok": true, "len": ol.len(), "head8": head8})
                            }
                            Err(e) => json!({"ok": false, "error": e.to_string()}),
                        }
                    }
                }
                (Err(e), _, _, _)
                | (_, Err(e), _, _)
                | (_, _, Err(e), _)
                | (_, _, _, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        "dsp_haptics_vcm" => Some(
            match (
                checked_f32_vec(args, "left"),
                checked_f32_vec(args, "right"),
                checked_f64_or(args, "crossover_hz", 160.0),
                checked_f64_or(args, "gain", 1.5),
            ) {
                (Ok(l), Ok(r), Ok(crossover_hz), Ok(haptics_gain)) => {
                    // MATH-013: size output buffers strictly to `n = l.len().min(r.len())` so mismatched
                    // stereo lengths never pad trailing zeros into `last4_*` or halve `rms_*`.
                    let n = l.len().min(r.len());
                    let cfg = HapticsConfig {
                        crossover_hz,
                        haptics_gain,
                        hpf_subsonic_enabled: args
                            .get("hpf_subsonic_enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        ..HapticsConfig::default()
                    };
                    match AudioToHapticsProcessor::new(cfg) {
                        Ok(mut proc) => {
                            let mut out_l = vec![0.0f32; n];
                            let mut out_r = vec![0.0f32; n];
                            proc.process_block(&l[..n], &r[..n], &mut out_l, &mut out_r);
                            let rms_l = (out_l
                                .iter()
                                .map(|&x| f64::from(x) * f64::from(x))
                                .sum::<f64>()
                                / (n.max(1) as f64))
                                .sqrt();
                            let rms_r = (out_r
                                .iter()
                                .map(|&x| f64::from(x) * f64::from(x))
                                .sum::<f64>()
                                / (n.max(1) as f64))
                                .sqrt();
                            let last4_l: Vec<f64> = out_l
                                .iter()
                                .rev()
                                .take(4)
                                .rev()
                                .map(|&x| f64::from(x))
                                .collect();
                            let last4_r: Vec<f64> = out_r
                                .iter()
                                .rev()
                                .take(4)
                                .rev()
                                .map(|&x| f64::from(x))
                                .collect();
                            json!({
                                "ok": true,
                                "len": n,
                                "rms_l": rms_l,
                                "rms_r": rms_r,
                                "last4_l": last4_l,
                                "last4_r": last4_r,
                            })
                        }
                        Err(e) => json!({"ok": false, "error": e.to_string()}),
                    }
                }
                (Err(e), _, _, _)
                | (_, Err(e), _, _)
                | (_, _, Err(e), _)
                | (_, _, _, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        "dsp_mic_gate" => Some(
            match (
                checked_f32_vec(args, "samples"),
                checked_u32_or(args, "sample_rate", 48_000),
            ) {
                (Ok(mut samples), Ok(sample_rate)) => {
                    let cfg = MicDspConfig {
                        sample_rate,
                        ..MicDspConfig::default()
                    };
                    match MicDspProcessor::new(cfg) {
                        Ok(mut mic) => {
                            let tel = mic.process_in_place(&mut samples);
                            json!({
                                "ok": true,
                                "in_rms_db": (tel.input_rms_db * 100.0).round() / 100.0,
                                "out_rms_db": (tel.output_rms_db * 100.0).round() / 100.0,
                                "gate_open": tel.gate_open,
                            })
                        }
                        Err(e) => json!({"ok": false, "error": e.to_string()}),
                    }
                }
                (Err(e), _) | (_, Err(e)) => json!({"ok": false, "error": e}),
            },
        ),
        _ => None,
    }
}

fn eval_telemetry_and_safety_op(op: &str, args: &Value) -> Option<Value> {
    match op {
        "dsu_version_packet" => {
            let mut payload = [0u8; 4];
            payload[0..2].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
            Some(
                match build_dsu_packet(DSU_MSG_VERSION, &payload, DSU_DEFAULT_SERVER_ID) {
                    Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                },
            )
        }
        "racing_parse" => {
            let source = args
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("forza");
            let hex = args.get("raw_hex").and_then(Value::as_str).unwrap_or("");
            Some(match hex_decode(hex) {
                Ok(raw) => {
                    let parsed = match source {
                        "beamng" => Ok(parse_beamng_outgauge(&raw)),
                        "codemasters" => Ok(parse_codemasters_udp(&raw)),
                        "forza" => Ok(parse_forza_packet(&raw)),
                        other => Err(format!("unknown racing telemetry source: {other}")),
                    };
                    match parsed {
                        Ok(Some(f)) => json!({
                            "ok": true,
                            "speed_kmh": (f.speed_kmh * 10.0).round() / 10.0,
                            "rpm": f.rpm.round(),
                            "brake": (f.brake * 10000.0).round() / 10000.0,
                            "gear": f.gear,
                        }),
                        Ok(None) => json!({"ok": false, "error": "packet rejected"}),
                        Err(e) => json!({"ok": false, "error": e}),
                    }
                }
                Err(e) => json!({"ok": false, "error": e}),
            })
        }
        "dsx_parse" => {
            let raw = args.get("raw_utf8").and_then(Value::as_str).unwrap_or("");
            Some(match decode_dsx_packet(raw.as_bytes()) {
                Ok(pkt) => json!({
                    "ok": true,
                    "applied_count": pkt.applied_count,
                    "blocked_opcodes": pkt.blocked_opcodes,
                    "error_count": pkt.errors.len(),
                    "instruction_count": pkt.instruction_count,
                }),
                Err(e) => json!({
                    "ok": true,
                    "applied_count": 0,
                    "blocked_opcodes": 0,
                    "error_count": 1,
                    "instruction_count": Value::Null,
                    "error": e.to_string(),
                }),
            })
        }
        "pii_scrub" => {
            let text = args.get("input").and_then(Value::as_str).unwrap_or("");
            Some(json!({"ok": true, "scrubbed": scrub_pii(text)}))
        }
        "ip_is_global" => {
            let ip_s = args.get("ip").and_then(Value::as_str).unwrap_or("");
            Some(match ip_s.parse::<IpAddr>() {
                Ok(ip) => json!({"ok": true, "is_global": is_global_ip(ip)}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            })
        }
        // SEC-026: enforce AppSettings::parse_tolerant + validate() (blocks port 3240, NaN MicDsp, bad paths).
        "settings_load" => {
            let raw = args.get("raw_json").and_then(Value::as_str).unwrap_or("{}");
            Some(
                match AppSettings::parse_tolerant(raw).and_then(|s| {
                    s.validate()?;
                    Ok(s)
                }) {
                    Ok(s) => json!({
                        "ok": true,
                        "ui_theme": s.ui_theme,
                        "language": s.language,
                        "overlay_port": s.overlay_port,
                        "overlay_enabled": s.overlay_enabled,
                    }),
                    Err(e) => json!({"ok": false, "error": scrub_pii(&e.to_string())}),
                },
            )
        }
        // SEC-026: enforce ProfileConfig::validate() + to_output_command() (Trigger Firewall, bounds, IDs).
        "profile_load" => {
            let raw = args.get("raw_json").and_then(Value::as_str).unwrap_or("{}");
            let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
            Some(
                match serde_json::from_str::<Value>(trimmed)
                    .map_err(|e| e.to_string())
                    .and_then(|val| {
                        check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)
                            .map_err(|e| e.to_string())?;
                        let p: ProfileConfig =
                            serde_json::from_value(val).map_err(|e| e.to_string())?;
                        p.validate().map_err(|e| e.to_string())?;
                        p.to_output_command().map_err(|e| e.to_string())?;
                        Ok(p)
                    }) {
                    Ok(p) => json!({"ok": true, "id": p.id, "name": p.name}),
                    Err(e) => json!({"ok": false, "error": scrub_pii(&e)}),
                },
            )
        }
        // PROTO-028: checked u16 port extraction + strict show array validation.
        "overlay_url" => Some(match checked_u16_or(args, "port", 8765) {
            Ok(port) => {
                let theme = args.get("theme").and_then(Value::as_str).unwrap_or("dark");
                let layout = args.get("layout").and_then(Value::as_str).unwrap_or("full");
                let lang = args.get("lang").and_then(Value::as_str).unwrap_or("ru");
                let show_res: Result<Option<Vec<String>>, String> = match args.get("show") {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::Array(arr)) => (|| -> Result<Option<Vec<String>>, String> {
                        let mut v = Vec::with_capacity(arr.len());
                        for (idx, item) in arr.iter().enumerate() {
                            let s = item.as_str().ok_or_else(|| {
                                format!("overlay_url 'show[{idx}]' must be a string")
                            })?;
                            v.push(s.to_string());
                        }
                        Ok(Some(v))
                    })(),
                    Some(Value::String(s)) => Ok(Some(
                        s.split(',')
                            .map(|p| p.trim().to_string())
                            .filter(|p| !p.is_empty())
                            .collect(),
                    )),
                    Some(_) => Err("overlay_url 'show' must be an array of strings".into()),
                };
                match show_res {
                    Ok(show_vec) => {
                        let show_refs: Option<Vec<&str>> = show_vec
                            .as_ref()
                            .map(|v| v.iter().map(String::as_str).collect());
                        let show_exe = args
                            .get("show_exe")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        match build_overlay_url(
                            port,
                            theme,
                            layout,
                            lang,
                            show_refs.as_deref(),
                            show_exe,
                        ) {
                            Ok(url) => json!({"ok": true, "url": url}),
                            Err(e) => json!({"ok": false, "error": e.to_string()}),
                        }
                    }
                    Err(e) => json!({"ok": false, "error": e}),
                }
            }
            Err(e) => json!({"ok": false, "error": e}),
        }),
        _ => None,
    }
}

/// Evaluate a single oracle request object deterministically (`ARCH-002`: decomposed into 3 domain evaluators).
pub fn eval_oracle_item(item: &Value) -> Value {
    let op = item.get("op").and_then(Value::as_str).unwrap_or("");
    let args = item.get("args").unwrap_or(&Value::Null);

    if let Some(res) = eval_protocol_op(op, args) {
        return res;
    }
    if let Some(res) = eval_dsp_op(op, args) {
        return res;
    }
    if let Some(res) = eval_telemetry_and_safety_op(op, args) {
        return res;
    }
    json!({"ok": false, "error": format!("unknown oracle op: {}", scrub_pii(op))})
}

/// Validates and reads bounded UTF-8 text (stripping BOM) from a non-reparse regular file or stdin (`SEC-026`).
pub fn read_bounded_safe_input(
    input_path: Option<&str>,
    max_bytes: usize,
) -> Result<String, String> {
    let bytes = match input_path.map(str::trim) {
        None | Some("-") => {
            let mut buf = Vec::new();
            std::io::stdin()
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| scrub_pii(&format!("read stdin failed: {e}")))?;
            if buf.len() > max_bytes {
                return Err(format!("stdin payload exceeds {max_bytes}-byte safety cap"));
            }
            buf
        }
        Some("") => return Err("input file path must not be empty".into()),
        Some(raw_path) => {
            if raw_path.contains('\0') || has_invalid_windows_path_syntax(raw_path) {
                return Err("refused unsafe or reserved Windows input path".into());
            }
            let p = Path::new(raw_path);
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && is_windows_reserved_filename(name)
            {
                return Err("refused Windows reserved device filename".into());
            }
            refuse_symlink_or_reparse(p).map_err(|e| scrub_pii(&e.to_string()))?;
            let fh = open_regular_file_no_reparse(p, 4).map_err(|e| scrub_pii(&e.to_string()))?;
            let mut buf = Vec::new();
            fh.take((max_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| scrub_pii(&format!("read input file failed: {e}")))?;
            if buf.len() > max_bytes {
                return Err(format!(
                    "input file exceeds {max_bytes}-byte safety cap"
                ));
            }
            buf
        }
    };

    let decoded = String::from_utf8(bytes).map_err(|_| "input is not valid UTF-8".to_string())?;
    Ok(decoded
        .strip_prefix('\u{feff}')
        .unwrap_or(&decoded)
        .to_string())
}

pub fn evaluate_oracle_json_batch(raw_json: &str) -> Result<String, String> {
    let trimmed = raw_json.strip_prefix('\u{feff}').unwrap_or(raw_json);
    let reqs: Vec<Value> = serde_json::from_str(trimmed)
        .map_err(|e| scrub_pii(&format!("parse oracle JSON array: {e}")))?;
    let results: Vec<Value> = reqs.iter().map(eval_oracle_item).collect();
    serde_json::to_string(&results).map_err(|e| scrub_pii(&format!("encode oracle JSON: {e}")))
}

pub fn run_oracle(input_path: Option<&str>) -> Result<(), String> {
    let raw = read_bounded_safe_input(input_path, MAX_ORACLE_INPUT_BYTES)?;
    let out = evaluate_oracle_json_batch(&raw)?;
    println!("{out}");
    Ok(())
}
