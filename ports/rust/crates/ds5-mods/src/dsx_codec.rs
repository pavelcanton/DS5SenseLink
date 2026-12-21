//! DSX v2 + v3.1+ Legacy UDP wire schema (Types 0..=11), trigger translation, WAV header
//! prevalidation, and strict Trigger Opcode Firewall enforcement.

use base64::Engine as _;
use base64::alphabet::STANDARD as STANDARD_ALPHABET;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use ds5_protocol::constants::MuteLedMode;
use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, TriggerSide, validate_trigger_opcode};
use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ModsError;

pub const MAX_UDP_PACKET_BYTES: usize = 65_535;
pub const MAX_DSX_INSTRUCTIONS: usize = 64;
pub const MAX_DSX_PARAMS: usize = 32;
pub const MAX_BASE64_AUDIO_CHARS: usize = 65_536;

const WAV_FMT_PCM: u16 = 0x0001;
const WAV_FMT_IEEE_FLOAT: u16 = 0x0003;
const WAV_FMT_EXTENSIBLE: u16 = 0xFFFE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DsxInstructionType {
    Invalid = 0,
    TriggerUpdate = 1,
    RgbUpdate = 2,
    PlayerLed = 3,
    TriggerThreshold = 4,
    MicLed = 5,
    PlayerLedNewRevision = 6,
    ResetToUserSettings = 7,
    RumbleUpdate = 8,
    HapticFeedback = 9,
    AudioPlayBase64 = 10,
    GetControllerStatus = 11,
}

impl DsxInstructionType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Invalid),
            1 => Some(Self::TriggerUpdate),
            2 => Some(Self::RgbUpdate),
            3 => Some(Self::PlayerLed),
            4 => Some(Self::TriggerThreshold),
            5 => Some(Self::MicLed),
            6 => Some(Self::PlayerLedNewRevision),
            7 => Some(Self::ResetToUserSettings),
            8 => Some(Self::RumbleUpdate),
            9 => Some(Self::HapticFeedback),
            10 => Some(Self::AudioPlayBase64),
            11 => Some(Self::GetControllerStatus),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DsxDecodedPacket {
    pub command: Option<OutputCommand>,
    pub reset_to_user: bool,
    pub status_requested: bool,
    pub wav_audio: Option<Vec<u8>>,
    pub trigger_threshold_left: Option<u8>,
    pub trigger_threshold_right: Option<u8>,
    pub applied_count: usize,
    pub instruction_count: usize,
    pub blocked_opcodes: usize,
    pub errors: Vec<String>,
}

fn param_i64(params: &[Value], idx: usize, default: i64) -> Result<i64, ModsError> {
    let Some(v) = params.get(idx) else {
        return Ok(default);
    };
    if let Some(i) = v.as_i64() {
        return Ok(i);
    }
    Err(ModsError::InvalidDsxPacket(format!(
        "parameter[{idx}] must be integer"
    )))
}

fn param_bool(params: &[Value], idx: usize, default: bool) -> Result<bool, ModsError> {
    let Some(v) = params.get(idx) else {
        return Ok(default);
    };
    if let Some(b) = v.as_bool() {
        return Ok(b);
    }
    if let Some(i) = v.as_i64() {
        return Ok(i != 0);
    }
    Err(ModsError::InvalidDsxPacket(format!(
        "parameter[{idx}] must be bool or int"
    )))
}

fn param_machine_period(params: &[Value], idx: usize, default: u8) -> Result<u8, ModsError> {
    let Some(v) = params.get(idx) else {
        return Ok(default);
    };
    if let Some(i) = v.as_i64() {
        return Ok(i.clamp(0, 255) as u8);
    }
    if let Some(f) = v.as_f64() {
        if !f.is_finite() || f < 0.0 {
            return Err(ModsError::InvalidDsxPacket(
                "machine period must be finite >= 0".into(),
            ));
        }
        return Ok(if f >= 25.5 {
            255
        } else {
            (f * 10.0).round().clamp(0.0, 255.0) as u8
        });
    }
    Err(ModsError::InvalidDsxPacket(
        "machine period must be numeric".into(),
    ))
}

fn clamp_u8(v: i64, lo: u8, hi: u8) -> u8 {
    v.clamp(i64::from(lo), i64::from(hi)) as u8
}

/// Translate DSX TriggerMode (`0..=18`) + extra params into a validated `TriggerEffect`.
pub fn translate_dsx_trigger(mode_id: i64, extra: &[Value]) -> Result<TriggerEffect, ModsError> {
    let eff = match mode_id {
        0 => TriggerEffect::off(),
        1 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 4,
            end_position: 6,
            strength: 5,
            ..TriggerEffect::off()
        },
        2 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 3,
            strength: 1,
            ..TriggerEffect::off()
        },
        3 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 4,
            strength: 2,
            ..TriggerEffect::off()
        },
        4 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 6,
            strength: 6,
            ..TriggerEffect::off()
        },
        5 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 7,
            strength: 7,
            ..TriggerEffect::off()
        },
        6 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 8,
            strength: 8,
            ..TriggerEffect::off()
        },
        7 => TriggerEffect {
            mode: TriggerMode::Feedback,
            position: 0,
            strength: 8,
            ..TriggerEffect::off()
        },
        8 => {
            if extra.len() == 1 {
                TriggerEffect {
                    mode: TriggerMode::Vibration,
                    position: 0,
                    strength: 6,
                    frequency: clamp_u8(param_i64(extra, 0, 25)?, 0, 255),
                    ..TriggerEffect::off()
                }
            } else {
                TriggerEffect {
                    mode: TriggerMode::Vibration,
                    position: clamp_u8(param_i64(extra, 0, 2)?, 0, 9),
                    strength: clamp_u8(param_i64(extra, 1, 6)?, 0, 8),
                    frequency: clamp_u8(param_i64(extra, 2, 25)?, 0, 255),
                    ..TriggerEffect::off()
                }
            }
        }
        9 => TriggerEffect {
            mode: TriggerMode::Vibration,
            position: 1,
            strength: 5,
            frequency: 12,
            ..TriggerEffect::off()
        },
        10 => TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 5,
            strength: 4,
            ..TriggerEffect::off()
        },
        11 => TriggerEffect {
            mode: TriggerMode::Vibration,
            position: 2,
            strength: 7,
            frequency: 35,
            ..TriggerEffect::off()
        },
        12 => translate_custom_trigger(extra)?,
        13 => TriggerEffect {
            mode: TriggerMode::Feedback,
            position: clamp_u8(param_i64(extra, 0, 1)?, 0, 9),
            strength: clamp_u8(param_i64(extra, 1, 5)?, 0, 8),
            ..TriggerEffect::off()
        },
        14 => {
            let s = clamp_u8(param_i64(extra, 0, 1)?, 0, 7);
            let e = clamp_u8(param_i64(extra, 1, i64::from(s) + 2)?, s + 1, 8);
            TriggerEffect {
                mode: TriggerMode::Bow,
                position: s,
                end_position: e,
                strength: clamp_u8(param_i64(extra, 2, 5)?, 0, 8),
                snap_force: clamp_u8(param_i64(extra, 3, 6)?, 0, 8),
                ..TriggerEffect::off()
            }
        }
        15 => {
            let s = clamp_u8(param_i64(extra, 0, 1)?, 0, 8);
            let e = clamp_u8(param_i64(extra, 1, i64::from(s) + 2)?, s + 1, 9);
            let f1 = clamp_u8(param_i64(extra, 2, 2)?, 0, 6);
            TriggerEffect {
                mode: TriggerMode::Galloping,
                position: s,
                end_position: e,
                first_foot: f1,
                second_foot: clamp_u8(param_i64(extra, 3, i64::from(f1) + 1)?, f1 + 1, 7),
                frequency: clamp_u8(param_i64(extra, 4, 8)?, 0, 255),
                ..TriggerEffect::off()
            }
        }
        16 => {
            let s = clamp_u8(param_i64(extra, 0, 2)?, 2, 7);
            let e = clamp_u8(param_i64(extra, 1, i64::from(s) + 1)?, s + 1, 8);
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: s,
                end_position: e,
                strength: clamp_u8(param_i64(extra, 2, 6)?, 0, 8),
                ..TriggerEffect::off()
            }
        }
        17 => TriggerEffect {
            mode: TriggerMode::Vibration,
            position: clamp_u8(param_i64(extra, 0, 2)?, 0, 9),
            strength: clamp_u8(param_i64(extra, 1, 6)?, 0, 8),
            frequency: clamp_u8(param_i64(extra, 2, 25)?, 0, 255),
            ..TriggerEffect::off()
        },
        18 => {
            let s = clamp_u8(param_i64(extra, 0, 1)?, 0, 8);
            let e = clamp_u8(param_i64(extra, 1, i64::from(s) + 2)?, s + 1, 9);
            TriggerEffect {
                mode: TriggerMode::Machine,
                position: s,
                end_position: e,
                amplitude_a: clamp_u8(param_i64(extra, 2, 3)?, 0, 7),
                amplitude_b: clamp_u8(param_i64(extra, 3, 7)?, 0, 7),
                frequency: clamp_u8(param_i64(extra, 4, 24)?, 0, 255),
                period: param_machine_period(extra, 5, 3)?,
                ..TriggerEffect::off()
            }
        }
        other => {
            return Err(ModsError::InvalidDsxPacket(format!(
                "unsupported DSX trigger mode: {other}"
            )));
        }
    };
    eff.encode(true)?;
    Ok(eff)
}

fn translate_paliverse_custom_mode(
    custom_mode: u8,
    args: &[Value],
) -> Result<TriggerEffect, ModsError> {
    if custom_mode == 0 {
        return Ok(TriggerEffect::off());
    }
    if (1..=4).contains(&custom_mode) {
        return Ok(TriggerEffect {
            mode: TriggerMode::Feedback,
            position: clamp_u8(param_i64(args, 0, 0)?, 0, 9),
            strength: clamp_u8(param_i64(args, 1, 6)?, 1, 8),
            ..TriggerEffect::off()
        });
    }
    if (5..=8).contains(&custom_mode) {
        let start = clamp_u8(param_i64(args, 0, 2)?, 2, 7);
        let end = clamp_u8(param_i64(args, 1, i64::from(start) + 2)?, start + 1, 8);
        return Ok(TriggerEffect {
            mode: TriggerMode::Weapon,
            position: start,
            end_position: end,
            strength: clamp_u8(param_i64(args, 2, 6)?, 1, 8),
            ..TriggerEffect::off()
        });
    }
    let default_freq = if custom_mode <= 12 { 25 } else { 35 };
    Ok(TriggerEffect {
        mode: TriggerMode::Vibration,
        position: clamp_u8(param_i64(args, 0, 1)?, 0, 9),
        strength: clamp_u8(param_i64(args, 1, 6)?, 1, 8),
        frequency: clamp_u8(param_i64(args, 2, default_freq)?, 1, 255),
        ..TriggerEffect::off()
    })
}

fn translate_custom_trigger(extra: &[Value]) -> Result<TriggerEffect, ModsError> {
    if extra.is_empty() {
        return Ok(TriggerEffect::off());
    }
    let Some(raw_op) = extra[0].as_i64() else {
        return Err(ModsError::Protocol(
            ds5_protocol::ProtocolError::UnsafeTriggerOpcode {
                opcode: 0xFF,
                reason: "custom trigger opcode must be an integer",
            },
        ));
    };
    if !(0..=255).contains(&raw_op) {
        return Err(ModsError::Protocol(
            ds5_protocol::ProtocolError::UnsafeTriggerOpcode {
                opcode: 0xFF,
                reason: "custom trigger opcode out of byte range",
            },
        ));
    }
    let op = raw_op as u8;
    let args = &extra[1..];
    if op <= 16 {
        return translate_paliverse_custom_mode(op, args);
    }
    // CRITICAL: Enforce Trigger Opcode Firewall (blocks 0xFC..=0xFE and deprecated legacy opcodes).
    validate_trigger_opcode(op, true)?;
    match op {
        0x05 => Ok(TriggerEffect::off()),
        0x21 => Ok(TriggerEffect {
            mode: TriggerMode::Feedback,
            position: clamp_u8(param_i64(args, 0, 1)?, 0, 9),
            strength: clamp_u8(param_i64(args, 1, 5)?, 0, 8),
            ..TriggerEffect::off()
        }),
        0x25 => translate_dsx_trigger(16, args),
        0x26 => Ok(TriggerEffect {
            mode: TriggerMode::Vibration,
            position: clamp_u8(param_i64(args, 0, 2)?, 0, 9),
            strength: clamp_u8(param_i64(args, 1, 6)?, 0, 8),
            frequency: clamp_u8(param_i64(args, 2, 25)?, 0, 255),
            ..TriggerEffect::off()
        }),
        0x22 => translate_dsx_trigger(14, args),
        0x23 => translate_dsx_trigger(15, args),
        0x27 => translate_dsx_trigger(18, args),
        _ => Err(ModsError::Protocol(
            ds5_protocol::ProtocolError::UnsafeTriggerOpcode {
                opcode: op,
                reason: "unhandled custom trigger opcode",
            },
        )),
    }
}

const MAX_DSX_WAV_RESAMPLED_FRAMES: u128 = 48_000;
const SUBFORMAT_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
const SUBFORMAT_IEEE_FLOAT: [u8; 16] = [
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

pub fn prevalidate_base64_wav(b64: &str) -> Result<Vec<u8>, ModsError> {
    if b64.is_empty() || b64.len() > MAX_BASE64_AUDIO_CHARS {
        return Err(ModsError::InvalidDsxPacket(
            "base64 WAV payload empty or exceeds cap".into(),
        ));
    }
    if b64
        .bytes()
        .any(|b| matches!(b, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F))
    {
        return Err(ModsError::InvalidDsxPacket(
            "invalid control byte in base64 WAV data".into(),
        ));
    }
    let compact: String = b64
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    if compact.is_empty() {
        return Err(ModsError::InvalidDsxPacket(
            "base64 WAV payload empty after stripping whitespace".into(),
        ));
    }
    // Match Python base64.b64decode(..., validate=True): standard alphabet with non-canonical trailing bits tolerated.
    const PY_COMPAT_B64: GeneralPurpose = GeneralPurpose::new(
        &STANDARD_ALPHABET,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let raw = PY_COMPAT_B64
        .decode(&compact)
        .map_err(|_| ModsError::InvalidDsxPacket("invalid base64 WAV data".into()))?;
    // Match legacy Python `_dsx_wav.py`: non-RIFF payloads are raw PCM buffers (pass through).
    if !raw.starts_with(b"RIFF") {
        return Ok(raw);
    }
    if raw.len() < 12 || &raw[8..12] != b"WAVE" {
        return Err(ModsError::InvalidDsxPacket(
            "Invalid WAV audio payload: malformed RIFF/WAVE header".into(),
        ));
    }
    let mut off = 12usize;
    let mut fmt_chunk: Option<&[u8]> = None;
    let mut data_len: Option<usize> = None;
    while off + 8 <= raw.len() {
        let id = &raw[off..off + 4];
        let size =
            u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]) as usize;
        let body_start = off + 8;
        let body_end = body_start.saturating_add(size);
        if id == b"data" {
            data_len = Some(raw.len().min(body_end).saturating_sub(body_start));
        } else if body_end > raw.len() {
            break;
        } else if id == b"fmt " {
            fmt_chunk = Some(&raw[body_start..body_end]);
        }
        if fmt_chunk.is_some() && data_len.is_some() {
            break;
        }
        off = body_end.saturating_add(size & 1);
    }
    let (Some(fmt), Some(dlen)) = (fmt_chunk, data_len) else {
        return Err(ModsError::InvalidDsxPacket(
            "Invalid WAV audio payload: missing fmt or data chunk".into(),
        ));
    };
    if fmt.len() < 16 {
        return Err(ModsError::InvalidDsxPacket(
            "Invalid WAV audio payload: truncated fmt chunk".into(),
        ));
    }
    let fmt_tag = u16::from_le_bytes([fmt[0], fmt[1]]);
    let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
    let sr = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
    let block_align = u16::from_le_bytes([fmt[12], fmt[13]]);
    let bits = u16::from_le_bytes([fmt[14], fmt[15]]);

    let (eff_tag, valid_bits) = if fmt_tag == WAV_FMT_EXTENSIBLE {
        if fmt.len() < 40 {
            return Err(ModsError::InvalidDsxPacket(
                "Invalid WAV audio payload: truncated WAVEFORMATEXTENSIBLE fmt chunk".into(),
            ));
        }
        let cb_size = u16::from_le_bytes([fmt[16], fmt[17]]) as usize;
        let vbits = u16::from_le_bytes([fmt[18], fmt[19]]);
        if cb_size < 22 || 18 + cb_size > fmt.len() {
            return Err(ModsError::InvalidDsxPacket(format!(
                "Invalid WAV audio payload: bad WAVEFORMATEXTENSIBLE cbSize {cb_size}"
            )));
        }
        let sub = &fmt[24..40];
        let mapped = if sub == SUBFORMAT_PCM {
            WAV_FMT_PCM
        } else if sub == SUBFORMAT_IEEE_FLOAT {
            WAV_FMT_IEEE_FLOAT
        } else {
            0
        };
        (mapped, vbits)
    } else {
        (fmt_tag, bits)
    };

    if !matches!(eff_tag, WAV_FMT_PCM | WAV_FMT_IEEE_FLOAT) {
        return Err(ModsError::InvalidDsxPacket(format!(
            "Invalid WAV audio payload: unsupported format tag 0x{fmt_tag:04X}"
        )));
    }
    if !(1..=32).contains(&channels) {
        return Err(ModsError::InvalidDsxPacket(format!(
            "Invalid WAV channel count: {channels}"
        )));
    }
    if !(8000..=192_000).contains(&sr) {
        return Err(ModsError::InvalidDsxPacket(format!(
            "Invalid WAV sample rate: {sr}"
        )));
    }
    let is_float = eff_tag == WAV_FMT_IEEE_FLOAT;
    let valid_depth = if is_float {
        bits == 32
    } else {
        matches!(bits, 8 | 16 | 24 | 32)
    };
    if !valid_depth {
        return Err(ModsError::InvalidDsxPacket(format!(
            "Unsupported WAV bit depth: {bits}-bit"
        )));
    }
    if fmt_tag == WAV_FMT_EXTENSIBLE {
        if is_float && valid_bits != bits {
            return Err(ModsError::InvalidDsxPacket(
                "Invalid WAV audio payload: float wValidBitsPerSample mismatch".into(),
            ));
        }
        if valid_bits < 1 || valid_bits > bits {
            return Err(ModsError::InvalidDsxPacket(
                "Invalid WAV audio payload: wValidBitsPerSample out of range".into(),
            ));
        }
    }
    let expected_align = channels.saturating_mul(bits / 8);
    if block_align != expected_align || block_align == 0 {
        return Err(ModsError::InvalidDsxPacket(format!(
            "Invalid WAV audio payload: nBlockAlign {block_align} != {expected_align}"
        )));
    }
    let num_frames = (dlen / usize::from(block_align)) as u128;
    // SEC-007: strict 1:1 parity with Python `MAX_DSX_WAV_RESAMPLED_FRAMES = 48_000` (1 s @ 48 kHz).
    if num_frames.saturating_mul(48_000)
        > MAX_DSX_WAV_RESAMPLED_FRAMES.saturating_mul(u128::from(sr))
    {
        return Err(ModsError::InvalidDsxPacket(
            "WAV audio payload exceeds 48000 resampled 48kHz frame cap".into(),
        ));
    }
    Ok(raw)
}

/// Iterative JSON depth validator starting at root depth 1 (BUG-019: matches Python `_prevalidate_dsx_json_text`).
fn check_json_depth(root: &Value, max_depth: usize) -> Result<(), ModsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(ModsError::InvalidDsxPacket(
                "JSON nesting exceeds depth 16".into(),
            ));
        }
        match node {
            Value::Array(arr) => {
                for item in arr {
                    if matches!(item, Value::Array(_) | Value::Object(_)) {
                        stack.push((item, depth + 1));
                    }
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    if matches!(item, Value::Array(_) | Value::Object(_)) {
                        stack.push((item, depth + 1));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse and translate a raw DSX Legacy UDP JSON datagram into a validated `DsxDecodedPacket`.
pub fn decode_dsx_packet(raw: &[u8]) -> Result<DsxDecodedPacket, ModsError> {
    if raw.is_empty() || raw.len() > MAX_UDP_PACKET_BYTES {
        return Err(ModsError::InvalidDsxPacket(
            "DSX datagram empty or exceeds 65535 bytes".into(),
        ));
    }
    let val: Value = serde_json::from_slice(raw)
        .map_err(|e| ModsError::InvalidDsxPacket(format!("invalid DSX JSON: {e}")))?;
    check_json_depth(&val, 16)?;

    let obj = val
        .as_object()
        .ok_or_else(|| ModsError::InvalidDsxPacket("DSX root must be JSON object".into()))?;
    // Match Pydantic DsxPacketModel: missing or null `instructions` defaults to empty list; non-array fails.
    let instrs: &[Value] = match obj
        .get("instructions")
        .filter(|v| !v.is_null())
        .or_else(|| obj.get("Instructions"))
    {
        None | Some(Value::Null) => &[],
        Some(v) => v
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| ModsError::InvalidDsxPacket("instructions must be an array".into()))?,
    };

    if instrs.len() > MAX_DSX_INSTRUCTIONS {
        return Err(ModsError::InvalidDsxPacket(
            "instructions count exceeds 64".into(),
        ));
    }

    // Whole-packet schema validation matching Pydantic DsxPacketModel / DsxInstructionModel:
    // if ANY instruction has non-object shape, missing/invalid/out-of-range type (not strict int 0..=11),
    // non-array/non-null parameters, parameters.len() > 32, or non-scalar nested objects/arrays inside parameters,
    // reject the entire packet cleanly (`instruction_count: None, error_count: 1`).
    let mut validated: Vec<(DsxInstructionType, &[Value])> = Vec::with_capacity(instrs.len());
    for entry in instrs {
        let map = entry
            .as_object()
            .ok_or_else(|| ModsError::InvalidDsxPacket("instruction must be object".into()))?;
        let ty_val = map.get("type").or_else(|| map.get("Type")).ok_or_else(|| {
            ModsError::InvalidDsxPacket("instruction missing integer type".into())
        })?;
        let ty_i64 = ty_val.as_i64().ok_or_else(|| {
            ModsError::InvalidDsxPacket("instruction type must be integer".into())
        })?;
        let ty = u8::try_from(ty_i64)
            .ok()
            .and_then(DsxInstructionType::from_u8)
            .ok_or_else(|| {
                ModsError::InvalidDsxPacket(format!("unsupported instruction type {ty_i64}"))
            })?;
        let params: &[Value] = match map.get("parameters").or_else(|| map.get("Parameters")) {
            None | Some(Value::Null) => &[],
            Some(v) => v
                .as_array()
                .map(Vec::as_slice)
                .ok_or_else(|| ModsError::InvalidDsxPacket("parameters must be array".into()))?,
        };
        if params.len() > MAX_DSX_PARAMS {
            return Err(ModsError::InvalidDsxPacket(
                "parameters count exceeds 32".into(),
            ));
        }
        for (pidx, pval) in params.iter().enumerate() {
            match pval {
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
                Value::String(s) => {
                    let cap = if matches!(ty, DsxInstructionType::AudioPlayBase64) && pidx == 1 {
                        MAX_BASE64_AUDIO_CHARS
                    } else {
                        256
                    };
                    if s.chars().count() > cap || s.contains('\0') {
                        return Err(ModsError::InvalidDsxPacket(
                            "DSX string parameter exceeds cap or contains NUL".into(),
                        ));
                    }
                }
                Value::Array(_) | Value::Object(_) => {
                    return Err(ModsError::InvalidDsxPacket(format!(
                        "DSX parameter[{pidx}] must be scalar (nested arrays/objects forbidden)"
                    )));
                }
            }
        }
        validated.push((ty, params));
    }

    let mut cmd = OutputCommand::new();
    cmd.preserve_audio_haptics = Some(true);
    let mut has_cmd = false;
    let mut reset_to_user = false;
    let mut status_requested = false;
    let mut wav_audio = None;
    let mut trigger_threshold_left = None;
    let mut trigger_threshold_right = None;
    let mut applied_count = 0usize;
    let mut blocked_opcodes = 0usize;
    let mut errors = Vec::new();

    for (ty, params) in validated {
        if !matches!(ty, DsxInstructionType::Invalid) {
            // Only GetControllerStatus (type 11) allows missing controllerIndex; ResetToUserSettings (type 7) requires 0.
            let allow_missing = matches!(ty, DsxInstructionType::GetControllerStatus);
            if params.is_empty() {
                if !allow_missing {
                    errors.push("missing DSX controllerIndex at parameters[0]".into());
                    continue;
                }
            } else {
                match params[0].as_i64() {
                    Some(0) => {}
                    _ => {
                        errors.push("unsupported DSX controllerIndex: only 0 is supported".into());
                        continue;
                    }
                }
            }
        }

        match ty {
            DsxInstructionType::Invalid => {}
            DsxInstructionType::TriggerUpdate => {
                let side_id = match param_i64(params, 1, 2) {
                    Ok(v) if v == 1 || v == 2 => v,
                    Ok(v) => {
                        errors.push(format!(
                            "Invalid DSX trigger id {v}: expected 1 (Left) or 2 (Right)"
                        ));
                        continue;
                    }
                    Err(e) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let mode_id = match param_i64(params, 2, 0) {
                    Ok(v) => v,
                    Err(e) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let extra = if params.len() > 3 { &params[3..] } else { &[] };
                match translate_dsx_trigger(mode_id, extra) {
                    Ok(eff) => {
                        if eff.mode.is_unofficial() {
                            cmd.allow_unofficial_triggers = true;
                        }
                        if side_id == 1 {
                            cmd.left_trigger = Some(eff);
                        } else {
                            cmd.right_trigger = Some(eff);
                        }
                        has_cmd = true;
                        applied_count += 1;
                    }
                    Err(ModsError::Protocol(
                        ds5_protocol::ProtocolError::UnsafeTriggerOpcode { opcode, .. },
                    )) => {
                        blocked_opcodes += 1;
                        errors.push(format!("blocked unsafe trigger opcode 0x{opcode:02X}"));
                    }
                    Err(e) => errors.push(scrub_pii(&e.to_string())),
                }
            }
            DsxInstructionType::RgbUpdate => {
                // PROTO-006: support optional 5th brightness parameter p[4] (0..=255, default 255).
                if let (Ok(r), Ok(g), Ok(b), Ok(brightness)) = (
                    param_i64(params, 1, 0),
                    param_i64(params, 2, 0),
                    param_i64(params, 3, 0),
                    param_i64(params, 4, 255),
                ) {
                    let br = u16::from(clamp_u8(brightness, 0, 255));
                    let scale = |ch: i64| -> u8 {
                        let c = u16::from(clamp_u8(ch, 0, 255));
                        ((c * br + 127) / 255) as u8
                    };
                    cmd.lightbar_rgb = Some([scale(r), scale(g), scale(b)]);
                    has_cmd = true;
                    applied_count += 1;
                } else {
                    errors.push("invalid RGB_UPDATE parameters".into());
                }
            }
            DsxInstructionType::PlayerLed => {
                let mut mask = 0u8;
                let mut parse_err: Option<String> = None;
                for bit in 0..5 {
                    match param_bool(params, 1 + bit, false) {
                        Ok(true) => mask |= 1u8 << bit,
                        Ok(false) => {}
                        Err(e) => {
                            parse_err = Some(scrub_pii(&e.to_string()));
                            break;
                        }
                    }
                }
                if let Some(err) = parse_err {
                    errors.push(err);
                    continue;
                }
                cmd.player_leds = Some(mask);
                has_cmd = true;
                applied_count += 1;
            }
            DsxInstructionType::TriggerThreshold => {
                // PROTO-002: validate and translate TriggerThreshold to real trigger effect + threshold state.
                let side = match param_i64(params, 1, 2) {
                    Ok(1) => TriggerSide::Left,
                    Ok(2) => TriggerSide::Right,
                    Ok(v) => {
                        errors.push(format!(
                            "Invalid DSX trigger id {v}: expected 1 (Left) or 2 (Right)"
                        ));
                        continue;
                    }
                    Err(e) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let thresh = match param_i64(params, 2, 0) {
                    Ok(v) => clamp_u8(v, 0, 255),
                    Err(e) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let eff = if thresh == 0 {
                    TriggerEffect::off()
                } else {
                    let pos = ((u16::from(thresh) * 9) / 255) as u8;
                    TriggerEffect {
                        mode: TriggerMode::Feedback,
                        position: pos,
                        strength: 4,
                        ..TriggerEffect::off()
                    }
                };
                match side {
                    TriggerSide::Left => {
                        trigger_threshold_left = Some(thresh);
                        cmd.left_trigger = Some(eff);
                    }
                    TriggerSide::Right => {
                        trigger_threshold_right = Some(thresh);
                        cmd.right_trigger = Some(eff);
                    }
                }
                has_cmd = true;
                applied_count += 1;
            }
            DsxInstructionType::MicLed => {
                let m = match param_i64(params, 1, 2) {
                    Ok(v) => v,
                    Err(e) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                cmd.mute_led = Some(match m {
                    0 => MuteLedMode::On,
                    1 => MuteLedMode::Pulse,
                    _ => MuteLedMode::Off,
                });
                has_cmd = true;
                applied_count += 1;
            }
            DsxInstructionType::PlayerLedNewRevision => {
                let rev = match param_i64(params, 1, 0) {
                    Ok(v) => v,
                    Err(e) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let mask = match rev {
                    0 => 0x04,
                    1 => 0x0A,
                    2 => 0x15,
                    3 => 0x1B,
                    4 => 0x1F,
                    5 => 0x00,
                    _ => 0x04,
                };
                cmd.player_leds = Some(mask);
                has_cmd = true;
                applied_count += 1;
            }
            DsxInstructionType::ResetToUserSettings => {
                // Supersede prior staged hardware commands so ResetToUserSettings never re-applies stale controls!
                cmd = OutputCommand::new();
                cmd.preserve_audio_haptics = Some(true);
                has_cmd = false;
                wav_audio = None;
                trigger_threshold_left = None;
                trigger_threshold_right = None;
                reset_to_user = true;
                applied_count += 1;
            }
            DsxInstructionType::RumbleUpdate => {
                let (left_i, right_i) = match (param_i64(params, 1, 0), param_i64(params, 2, 0)) {
                    (Ok(l), Ok(r)) => (l, r),
                    (Err(e), _) | (_, Err(e)) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let left = clamp_u8(left_i, 0, 255);
                let right = clamp_u8(right_i, 0, 255);
                cmd.motor_left = left;
                cmd.motor_right = right;
                cmd.enable_rumble = true;
                has_cmd = true;
                applied_count += 1;
            }
            DsxInstructionType::HapticFeedback => {
                let (left_i, right_i) = match (param_i64(params, 1, 128), param_i64(params, 2, 128))
                {
                    (Ok(l), Ok(r)) => (l, r),
                    (Err(e), _) | (_, Err(e)) => {
                        errors.push(scrub_pii(&e.to_string()));
                        continue;
                    }
                };
                let left = clamp_u8(left_i, 0, 255);
                let right = clamp_u8(right_i, 0, 255);
                cmd.motor_left = left;
                cmd.motor_right = right;
                cmd.enable_rumble = true;
                has_cmd = true;
                applied_count += 1;
            }
            DsxInstructionType::AudioPlayBase64 => {
                if let Some(s) = params.get(1).and_then(Value::as_str) {
                    match prevalidate_base64_wav(s) {
                        Ok(bytes) => {
                            // Stage latest Type 10 WAV; count once after loop if not superseded by Type 7 (1:1 Python parity).
                            wav_audio = Some(bytes);
                        }
                        Err(e) => errors.push(scrub_pii(&e.to_string())),
                    }
                } else {
                    errors.push("AudioPlayBase64 missing string payload".into());
                }
            }
            DsxInstructionType::GetControllerStatus => {
                status_requested = true;
                applied_count += 1;
            }
        }
    }

    if wav_audio.is_some() {
        applied_count += 1;
    }

    Ok(DsxDecodedPacket {
        command: if has_cmd { Some(cmd) } else { None },
        reset_to_user,
        status_requested,
        wav_audio,
        trigger_threshold_left,
        trigger_threshold_right,
        applied_count,
        instruction_count: instrs.len(),
        blocked_opcodes,
        errors,
    })
}

/// Build the DSX Legacy UDP Type 11 controller status JSON response.
pub fn build_dsx_status_reply(connected: bool, battery_percent: u8, is_bt: bool) -> Vec<u8> {
    let payload = serde_json::json!({
        "Status": "DSX Received UDP Instructions",
        "Devices": [{
            "Index": 0,
            "IsConnected": connected,
            "BatteryLevel": battery_percent,
            "ConnectionType": if is_bt { "BLUETOOTH" } else { "USB" },
        }]
    });
    payload.to_string().into_bytes()
}
