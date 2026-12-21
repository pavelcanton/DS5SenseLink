//! Hidden deterministic batch evaluator (`DS5SenseLink oracle`) used by the Step 4 Dual-Run
//! Differential Oracle to verify 1:1 parity against legacy Python v0.8.3 across all golden
//! contract vectors and >=500 seeded fuzz inputs.

use std::io::Read;
use std::net::IpAddr;

use ds5_audio::biquad::BiquadFilter;
use ds5_audio::dsp_haptics::{
    AudioToHapticsProcessor, HapticsConfig, encode_bt_haptics_tlv, pack_4ch_usb_pcm16,
};
use ds5_audio::dsp_mic::{MicDspConfig, MicDspProcessor};
use ds5_audio::resampler::StereoLinearResampler;
use ds5_core::{AppSettings, ProfileConfig};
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
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{
    DSU_DEFAULT_SERVER_ID, DSU_MSG_VERSION, DSU_PROTOCOL_VERSION, build_dsu_packet,
    parse_beamng_outgauge, parse_codemasters_udp, parse_forza_packet,
};
use serde_json::{Value, json};

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid utf8 hex")?;
        let byte = u8::from_str_radix(s, 16).map_err(|e| format!("bad hex byte: {e}"))?;
        out.push(byte);
    }
    Ok(out)
}

fn as_u8(v: &Value, key: &str, default: u8) -> u8 {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
        .unwrap_or(default)
}

fn as_f32_vec(v: &Value, key: &str) -> Vec<f32> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_f64)
                .map(|x| x as f32)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_trigger_effect(v: &Value) -> Result<TriggerEffect, String> {
    let mode_s = v.get("mode").and_then(Value::as_str).unwrap_or("off");
    let mode = TriggerMode::parse(mode_s).map_err(|e| e.to_string())?;
    let mut eff = TriggerEffect {
        mode,
        position: as_u8(v, "position", 0),
        end_position: as_u8(v, "end_position", 0),
        strength: as_u8(v, "strength", 0),
        snap_force: as_u8(v, "snap_force", 0),
        frequency: as_u8(v, "frequency", 0),
        period: as_u8(v, "period", 0),
        first_foot: as_u8(v, "first_foot", 0),
        second_foot: as_u8(v, "second_foot", 0),
        amplitude_a: as_u8(v, "amplitude_a", as_u8(v, "amplitude", 0)),
        amplitude_b: as_u8(v, "amplitude_b", 0),
        zones: None,
    };
    let zones_val = v
        .get("zones")
        .or_else(|| v.get("strength_zones"))
        .or_else(|| v.get("amplitudes"))
        .and_then(Value::as_array);
    if let Some(arr) = zones_val {
        let mut z = [0u8; 10];
        for (dst, val) in z.iter_mut().zip(arr.iter()) {
            *dst = val.as_u64().and_then(|n| u8::try_from(n).ok()).unwrap_or(0);
        }
        eff.zones = Some(z);
    }
    Ok(eff)
}

fn build_output_cmd(v: &Value) -> Result<OutputCommand, String> {
    let mut cmd = OutputCommand::new();
    if let Some(r) = v
        .get("motor_left")
        .or_else(|| v.get("rumble_left"))
        .and_then(Value::as_u64)
    {
        cmd.motor_left = r.min(255) as u8;
        cmd.enable_rumble = true;
    }
    if let Some(r) = v
        .get("motor_right")
        .or_else(|| v.get("rumble_right"))
        .and_then(Value::as_u64)
    {
        cmd.motor_right = r.min(255) as u8;
        cmd.enable_rumble = true;
    }
    if let Some(rgb) = v.get("lightbar_rgb").and_then(Value::as_array)
        && rgb.len() == 3
    {
        cmd.lightbar_rgb = Some([
            rgb[0].as_u64().unwrap_or(0).min(255) as u8,
            rgb[1].as_u64().unwrap_or(0).min(255) as u8,
            rgb[2].as_u64().unwrap_or(0).min(255) as u8,
        ]);
    }
    if let Some(leds) = v.get("player_leds").and_then(Value::as_u64) {
        cmd.player_leds = Some((leds & 0x3F) as u8);
    }
    if let Some(ml) = v.get("mute_led").and_then(Value::as_u64) {
        cmd.mute_led = MuteLedMode::from_u8(ml.min(2) as u8);
    }
    if let Some(sp) = v.get("speaker_volume").and_then(Value::as_u64) {
        cmd.speaker_volume = Some(sp.min(255) as u8);
    }
    if let Some(hp) = v.get("headphone_volume").and_then(Value::as_u64) {
        cmd.headphone_volume = Some(hp.min(127) as u8);
    }
    if let Some(mic) = v.get("mic_volume").and_then(Value::as_u64) {
        cmd.mic_volume = Some(mic.min(64) as u8);
    }
    if let Some(ac) = v.get("audio_control").and_then(Value::as_u64) {
        cmd.audio_control = Some(ac.min(255) as u8);
    }
    if let Some(ac2) = v.get("audio_control2").and_then(Value::as_u64) {
        cmd.audio_control2 = Some(ac2.min(255) as u8);
    }
    if let Some(lt) = v.get("left_trigger").filter(|x| !x.is_null()) {
        cmd.left_trigger = Some(parse_trigger_effect(lt)?);
    }
    if let Some(rt) = v.get("right_trigger").filter(|x| !x.is_null()) {
        cmd.right_trigger = Some(parse_trigger_effect(rt)?);
    }
    Ok(cmd)
}

fn eval_one(item: &Value) -> Value {
    let op = item.get("op").and_then(Value::as_str).unwrap_or("");
    let args = item.get("args").unwrap_or(&Value::Null);

    match op {
        "trigger_encode" => match parse_trigger_effect(args) {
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
        },
        "firewall_check" => {
            let opcode = as_u8(args, "opcode", 0);
            let allowed = validate_trigger_opcode(opcode, false).is_ok();
            json!({"ok": true, "opcode": opcode, "allowed": allowed})
        }
        "usb_output" => match build_output_cmd(args)
            .and_then(|c| build_usb_output_report(&c).map_err(|e| e.to_string()))
        {
            Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
            Err(e) => json!({"ok": false, "error": e}),
        },
        "bt31_output" => {
            let seq = as_u8(args, "seq", 0);
            let opts = BtOutputOptions {
                seq,
                ..BtOutputOptions::default()
            };
            match build_output_cmd(args)
                .and_then(|c| build_bt_output_report(&c, opts).map_err(|e| e.to_string()))
            {
                Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "bt32_haptics" => {
            let seq = as_u8(args, "seq", 0);
            let pkt = as_u8(args, "packet_counter", 0);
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
                Ok(samples) => {
                    json!({"ok": false, "error": format!("expected 64B, got {}", samples.len())})
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "crc32" => {
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("bt_output");
            let hex = args
                .get("payload_hex")
                .and_then(Value::as_str)
                .unwrap_or("");
            match hex_decode(hex) {
                Ok(payload) => {
                    let crc = match kind {
                        "bt_input" => compute_bt_input_crc32(&payload),
                        "bt_feature" => compute_bt_feature_get_crc32(&payload),
                        _ => compute_bt_output_crc32(&payload),
                    };
                    json!({"ok": true, "crc32": crc})
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "usb_input_parse" => {
            let hex = args.get("raw_hex").and_then(Value::as_str).unwrap_or("");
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
            }
        }
        "imu_calibration" => {
            let raw_hex = args.get("raw_hex").and_then(Value::as_str).unwrap_or("");
            let input_hex = args.get("input_hex").and_then(Value::as_str).unwrap_or("");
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
            }
        }
        "board_revision" => {
            let hw = args.get("hw_version").and_then(Value::as_u64).unwrap_or(0) as u32;
            let pid = args
                .get("pid")
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(DUALSENSE_PID)) as u16;
            let info = decode_board_revision(hw, pid, 0);
            json!({
                "ok": true,
                "bdm_revision": info.bdm_revision,
                "hw_rev_code": info.hw_rev_code,
                "player_led_layout": info.player_led_layout,
            })
        }
        "recipe_decode" => {
            let code = args.get("code").and_then(Value::as_str).unwrap_or("");
            match decode_recipe(code) {
                Ok(rec) => json!({
                    "ok": true,
                    "schema_version": rec.schema_version,
                    "l2_mode": rec.left_trigger.mode.as_str(),
                    "r2_mode": rec.right_trigger.mode.as_str(),
                }),
                Err(e) => json!({"ok": false, "rejected": true, "error": e.to_string()}),
            }
        }
        "edge_and_feedback" => {
            let pid = args.get("pid").and_then(Value::as_u64).unwrap_or(0) as u16;
            let fb_byte = as_u8(args, "raw_byte", 0);
            let mode_s = args
                .get("active_mode")
                .and_then(Value::as_str)
                .unwrap_or("off");
            let mode = TriggerMode::parse(mode_s).unwrap_or(TriggerMode::Off);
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
        "biquad_coeffs" => {
            let highpass = args.get("kind").and_then(Value::as_str).unwrap_or("lp") == "hp";
            let cutoff = args
                .get("cutoff_hz")
                .and_then(Value::as_f64)
                .unwrap_or(160.0);
            let sr = args
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(48_000) as u32;
            match BiquadFilter::butterworth_coeffs(cutoff, sr, highpass) {
                Ok(c) => json!({"ok": true, "coeffs": c}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "dsp_bt_tlv_0x12" => {
            let l = as_f32_vec(args, "left");
            let r = as_f32_vec(args, "right");
            match encode_bt_haptics_tlv(&l, &r) {
                Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "dsp_pcm4" => {
            let al = as_f32_vec(args, "audio_l");
            let ar = as_f32_vec(args, "audio_r");
            let hl = as_f32_vec(args, "haptics_l");
            let hr = as_f32_vec(args, "haptics_r");
            let gain = args
                .get("audio_passthrough_gain")
                .and_then(Value::as_f64)
                .unwrap_or(1.0) as f32;
            let pcm_i16 = pack_4ch_usb_pcm16(&al, &ar, &hl, &hr, gain);
            let mut bytes = Vec::with_capacity(pcm_i16.len() * 2);
            for s in pcm_i16 {
                bytes.extend_from_slice(&s.to_le_bytes());
            }
            json!({"ok": true, "hex": hex_encode(&bytes)})
        }
        "dsp_resample" => {
            let l = as_f32_vec(args, "left");
            let r = as_f32_vec(args, "right");
            let src = args
                .get("src_rate")
                .and_then(Value::as_u64)
                .unwrap_or(48_000) as u32;
            let dst = args
                .get("dst_rate")
                .and_then(Value::as_u64)
                .unwrap_or(45_000) as u32;
            match StereoLinearResampler::new(src, dst) {
                Ok(mut rs) => {
                    let (ol, or) = rs.process(&l, &r);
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
        "dsp_haptics_vcm" => {
            let l = as_f32_vec(args, "left");
            let r = as_f32_vec(args, "right");
            let cfg = HapticsConfig {
                crossover_hz: args
                    .get("crossover_hz")
                    .and_then(Value::as_f64)
                    .unwrap_or(160.0),
                haptics_gain: args.get("gain").and_then(Value::as_f64).unwrap_or(1.5),
                hpf_subsonic_enabled: args
                    .get("hpf_subsonic_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ..HapticsConfig::default()
            };
            match AudioToHapticsProcessor::new(cfg) {
                Ok(mut proc) => {
                    let mut out_l = vec![0.0f32; l.len()];
                    let mut out_r = vec![0.0f32; r.len()];
                    proc.process_block(&l, &r, &mut out_l, &mut out_r);
                    let rms_l = (out_l
                        .iter()
                        .map(|&x| f64::from(x) * f64::from(x))
                        .sum::<f64>()
                        / (out_l.len().max(1) as f64))
                        .sqrt();
                    let rms_r = (out_r
                        .iter()
                        .map(|&x| f64::from(x) * f64::from(x))
                        .sum::<f64>()
                        / (out_r.len().max(1) as f64))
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
                        "len": out_l.len(),
                        "rms_l": rms_l,
                        "rms_r": rms_r,
                        "last4_l": last4_l,
                        "last4_r": last4_r,
                    })
                }
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "dsp_mic_gate" => {
            let mut samples = as_f32_vec(args, "samples");
            let cfg = MicDspConfig {
                sample_rate: args
                    .get("sample_rate")
                    .and_then(Value::as_u64)
                    .unwrap_or(48_000) as u32,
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
        "dsu_version_packet" => {
            let mut payload = [0u8; 4];
            payload[0..2].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
            match build_dsu_packet(DSU_MSG_VERSION, &payload, DSU_DEFAULT_SERVER_ID) {
                Ok(raw) => json!({"ok": true, "hex": hex_encode(&raw)}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "racing_parse" => {
            let source = args
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("forza");
            let hex = args.get("raw_hex").and_then(Value::as_str).unwrap_or("");
            match hex_decode(hex) {
                Ok(raw) => {
                    let parsed = match source {
                        "beamng" => parse_beamng_outgauge(&raw),
                        "codemasters" => parse_codemasters_udp(&raw),
                        _ => parse_forza_packet(&raw),
                    };
                    match parsed {
                        Some(f) => json!({
                            "ok": true,
                            "speed_kmh": (f.speed_kmh * 10.0).round() / 10.0,
                            "rpm": f.rpm.round(),
                            "brake": (f.brake * 10000.0).round() / 10000.0,
                            "gear": f.gear,
                        }),
                        None => json!({"ok": false, "error": "packet rejected"}),
                    }
                }
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "dsx_parse" => {
            let raw = args.get("raw_utf8").and_then(Value::as_str).unwrap_or("");
            match decode_dsx_packet(raw.as_bytes()) {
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
            }
        }
        "pii_scrub" => {
            let text = args.get("input").and_then(Value::as_str).unwrap_or("");
            json!({"ok": true, "scrubbed": scrub_pii(text)})
        }
        "ip_is_global" => {
            let ip_s = args.get("ip").and_then(Value::as_str).unwrap_or("");
            match ip_s.parse::<IpAddr>() {
                Ok(ip) => json!({"ok": true, "is_global": is_global_ip(ip)}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "settings_load" => {
            let raw = args.get("raw_json").and_then(Value::as_str).unwrap_or("{}");
            match serde_json::from_str::<AppSettings>(raw) {
                Ok(s) => json!({
                    "ok": true,
                    "ui_theme": s.ui_theme,
                    "language": s.language,
                    "overlay_port": s.overlay_port,
                    "overlay_enabled": s.overlay_enabled,
                }),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "profile_load" => {
            let raw = args.get("raw_json").and_then(Value::as_str).unwrap_or("{}");
            match serde_json::from_str::<ProfileConfig>(raw) {
                Ok(p) => json!({"ok": true, "id": p.id, "name": p.name}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "overlay_url" => {
            let port = args.get("port").and_then(Value::as_u64).unwrap_or(8765) as u16;
            let theme = args.get("theme").and_then(Value::as_str).unwrap_or("dark");
            let layout = args.get("layout").and_then(Value::as_str).unwrap_or("full");
            let lang = args.get("lang").and_then(Value::as_str).unwrap_or("ru");
            let show_vec: Option<Vec<String>> =
                args.get("show").and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                });
            let show_refs: Option<Vec<&str>> = show_vec
                .as_ref()
                .map(|v| v.iter().map(String::as_str).collect());
            let show_exe = args
                .get("show_exe")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match build_overlay_url(port, theme, layout, lang, show_refs.as_deref(), show_exe) {
                Ok(url) => json!({"ok": true, "url": url}),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        other => json!({"ok": false, "error": format!("unknown oracle op: {other}")}),
    }
}

pub fn run_oracle(input_path: Option<&str>) -> Result<(), String> {
    let raw = if let Some(p) = input_path {
        std::fs::read_to_string(p).map_err(|e| format!("read oracle input: {e}"))?
    } else {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("read oracle stdin: {e}"))?;
        buf
    };
    let reqs: Vec<Value> =
        serde_json::from_str(&raw).map_err(|e| format!("parse oracle JSON array: {e}"))?;
    let results: Vec<Value> = reqs.iter().map(eval_one).collect();
    let out = serde_json::to_string(&results).map_err(|e| format!("encode oracle JSON: {e}"))?;
    println!("{out}");
    Ok(())
}
