//! Shareable compact deterministic DSB1: / DSB2: trigger & profile recipes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crc32fast::Hasher;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ProtocolError;
use crate::triggers::{TriggerEffect, TriggerMode};

pub const RECIPE_PREFIX: &str = "DSB1:";
pub const RECIPE_V2_PREFIX: &str = "DSB2:";
pub const MAX_RECIPE_CHARS: usize = 2048;
pub const MAX_DECOMPRESSED_BYTES: usize = 8192;
pub const MAX_JSON_DEPTH: usize = 6;

const DEFAULT_RGB: [u8; 3] = [0, 112, 243];
const DEFAULT_PLAYER_LEDS: u8 = 0x04;
const DEFAULT_MUTE_LED: u8 = 0;

const OPTIONAL_MIXER_BOUNDS: &[(&str, i64, i64)] = &[
    ("speaker_volume", 0, 255),
    ("headphone_volume", 0, 127),
    ("mic_volume", 0, 64),
    ("audio_control", 0, 255),
    ("audio_control2", 0, 255),
    ("led_brightness", 0, 2),
    ("motor_power_reduction", 0, 255),
];

const V2_OVERRIDE_KEYS: &[&str] = &["hd", "rt", "td", "lm"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedRecipe {
    pub name: String,
    pub description: String,
    pub left_trigger: TriggerEffect,
    pub right_trigger: TriggerEffect,
    pub lightbar_rgb: [u8; 3],
    pub player_leds: u8,
    pub mute_led: u8,
    pub preserve_audio_haptics: bool,
    pub extras: BTreeMap<String, i64>,
    pub v2_overrides: BTreeMap<String, Value>,
    pub schema_version: u8,
}

impl Default for DecodedRecipe {
    fn default() -> Self {
        Self {
            name: "Shared Recipe".to_string(),
            description: String::new(),
            left_trigger: TriggerEffect::default(),
            right_trigger: TriggerEffect::default(),
            lightbar_rgb: DEFAULT_RGB,
            player_leds: DEFAULT_PLAYER_LEDS,
            mute_led: DEFAULT_MUTE_LED,
            preserve_audio_haptics: true,
            extras: BTreeMap::new(),
            v2_overrides: BTreeMap::new(),
            schema_version: 1,
        }
    }
}

fn is_disallowed_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || (0x80..=0x9F).contains(&cp)
        || (0x2028..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
        || matches!(cp, 0x061C | 0x200B | 0x200E | 0x200F | 0xFEFF)
}

fn validate_text(
    label: &str,
    value: &str,
    min_stripped: usize,
    max_len: usize,
) -> Result<String, ProtocolError> {
    if value.chars().any(is_disallowed_char) {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} contains disallowed characters"
        )));
    }
    let char_len = value.chars().count();
    let stripped_len = value.trim().chars().count();
    if char_len > max_len || stripped_len < min_stripped {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} length must be in [{min_stripped}, {max_len}]"
        )));
    }
    Ok(value.to_string())
}

fn compact_trigger(eff: &TriggerEffect) -> Map<String, Value> {
    let def = TriggerEffect::default();
    let mut m = Map::new();
    if eff.mode != def.mode {
        m.insert("mode".into(), Value::String(eff.mode.as_str().into()));
    }
    if eff.position != def.position {
        m.insert("position".into(), Value::from(eff.position));
    }
    if eff.end_position != def.end_position {
        m.insert("end_position".into(), Value::from(eff.end_position));
    }
    if eff.strength != def.strength {
        m.insert("strength".into(), Value::from(eff.strength));
    }
    if eff.snap_force != def.snap_force {
        m.insert("snap_force".into(), Value::from(eff.snap_force));
    }
    if eff.frequency != def.frequency {
        m.insert("frequency".into(), Value::from(eff.frequency));
    }
    if eff.first_foot != def.first_foot {
        m.insert("first_foot".into(), Value::from(eff.first_foot));
    }
    if eff.second_foot != def.second_foot {
        m.insert("second_foot".into(), Value::from(eff.second_foot));
    }
    if eff.amplitude_a != def.amplitude_a {
        m.insert("amplitude_a".into(), Value::from(eff.amplitude_a));
    }
    if eff.amplitude_b != def.amplitude_b {
        m.insert("amplitude_b".into(), Value::from(eff.amplitude_b));
    }
    if eff.period != def.period {
        m.insert("period".into(), Value::from(eff.period));
    }
    if let Some(zones) = eff.zones {
        m.insert(
            "zones".into(),
            Value::Array(zones.into_iter().map(Value::from).collect()),
        );
    }
    m
}

pub fn encode_recipe(recipe: &DecodedRecipe) -> Result<String, ProtocolError> {
    recipe.left_trigger.encode(true)?;
    recipe.right_trigger.encode(true)?;
    let name = validate_text("name", &recipe.name, 1, 80)?;
    let desc = validate_text("description", &recipe.description, 0, 240)?;
    if recipe.player_leds > 0x1F {
        return Err(ProtocolError::InvalidRecipe(
            "player_leds out of range".into(),
        ));
    }
    if recipe.mute_led > 2 {
        return Err(ProtocolError::InvalidRecipe("mute_led out of range".into()));
    }

    let is_v2 = !recipe.v2_overrides.is_empty();
    let mut payload = Map::new();
    payload.insert("v".into(), Value::from(if is_v2 { 2u8 } else { 1u8 }));
    payload.insert("n".into(), Value::String(name));
    payload.insert(
        "l".into(),
        Value::Object(compact_trigger(&recipe.left_trigger)),
    );
    payload.insert(
        "r".into(),
        Value::Object(compact_trigger(&recipe.right_trigger)),
    );
    if !desc.is_empty() {
        payload.insert("d".into(), Value::String(desc));
    }
    if recipe.lightbar_rgb != DEFAULT_RGB {
        payload.insert(
            "rgb".into(),
            Value::Array(recipe.lightbar_rgb.into_iter().map(Value::from).collect()),
        );
    }
    if recipe.player_leds != DEFAULT_PLAYER_LEDS {
        payload.insert("pl".into(), Value::from(recipe.player_leds));
    }
    if recipe.mute_led != DEFAULT_MUTE_LED {
        payload.insert("ml".into(), Value::from(recipe.mute_led));
    }
    if !recipe.preserve_audio_haptics {
        payload.insert("ah".into(), Value::Bool(false));
    }
    for (k, &v) in &recipe.extras {
        let Some(&(_, lo, hi)) = OPTIONAL_MIXER_BOUNDS.iter().find(|&&(bk, _, _)| bk == k) else {
            return Err(ProtocolError::InvalidRecipe(format!(
                "unknown extra key: {k}"
            )));
        };
        if v < lo || v > hi {
            return Err(ProtocolError::InvalidRecipe(format!(
                "extra {k} out of range"
            )));
        }
        payload.insert(k.clone(), Value::from(v));
    }
    for (k, v) in &recipe.v2_overrides {
        if !V2_OVERRIDE_KEYS.contains(&k.as_str()) {
            return Err(ProtocolError::InvalidRecipe(format!("unknown v2 key: {k}")));
        }
        payload.insert(k.clone(), v.clone());
    }

    let raw_json = serde_json::to_vec(&Value::Object(payload))
        .map_err(|e| ProtocolError::InvalidRecipe(e.to_string()))?;
    if raw_json.len() > MAX_DECOMPRESSED_BYTES {
        return Err(ProtocolError::InvalidRecipe(
            "serialized recipe exceeds size cap".into(),
        ));
    }
    let mut hasher = Hasher::new();
    hasher.update(&raw_json);
    let crc = hasher.finalize();

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(&raw_json)
        .map_err(|e| ProtocolError::InvalidRecipe(e.to_string()))?;
    let compressed = encoder
        .finish()
        .map_err(|e| ProtocolError::InvalidRecipe(e.to_string()))?;

    let mut framed = Vec::with_capacity(4 + compressed.len());
    framed.extend_from_slice(&crc.to_be_bytes());
    framed.extend_from_slice(&compressed);

    let prefix = if is_v2 {
        RECIPE_V2_PREFIX
    } else {
        RECIPE_PREFIX
    };
    let encoded = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&framed));
    if encoded.len() > MAX_RECIPE_CHARS {
        return Err(ProtocolError::InvalidRecipe(
            "encoded recipe exceeds char limit".into(),
        ));
    }
    Ok(encoded)
}

fn check_json_depth(val: &Value, depth: usize) -> Result<(), ProtocolError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProtocolError::InvalidRecipe(
            "recipe JSON exceeds max depth".into(),
        ));
    }
    match val {
        Value::Array(items) => {
            for item in items {
                check_json_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                check_json_depth(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_u8_strict(label: &str, v: &Value, lo: u8, hi: u8) -> Result<u8, ProtocolError> {
    let n = v
        .as_u64()
        .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{label} must be an integer")))?;
    if n < u64::from(lo) || n > u64::from(hi) {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} out of range [{lo}, {hi}]"
        )));
    }
    Ok(n as u8)
}

fn parse_trigger_obj(side: &str, val: &Value) -> Result<TriggerEffect, ProtocolError> {
    let obj = val
        .as_object()
        .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{side} trigger must be an object")))?;
    let mut eff = TriggerEffect::default();
    for (k, v) in obj {
        match k.as_str() {
            "mode" => {
                let s = v.as_str().ok_or_else(|| {
                    ProtocolError::InvalidRecipe(format!("{side}.mode must be str"))
                })?;
                eff.mode = TriggerMode::parse(s)?;
            }
            "position" => eff.position = parse_u8_strict("position", v, 0, 9)?,
            "end_position" => eff.end_position = parse_u8_strict("end_position", v, 0, 9)?,
            "strength" => eff.strength = parse_u8_strict("strength", v, 0, 8)?,
            "snap_force" => eff.snap_force = parse_u8_strict("snap_force", v, 0, 8)?,
            "frequency" => eff.frequency = parse_u8_strict("frequency", v, 0, 255)?,
            "first_foot" => eff.first_foot = parse_u8_strict("first_foot", v, 0, 7)?,
            "second_foot" => eff.second_foot = parse_u8_strict("second_foot", v, 0, 7)?,
            "amplitude_a" => eff.amplitude_a = parse_u8_strict("amplitude_a", v, 0, 7)?,
            "amplitude_b" => eff.amplitude_b = parse_u8_strict("amplitude_b", v, 0, 7)?,
            "period" => eff.period = parse_u8_strict("period", v, 0, 255)?,
            "zones" => {
                if !v.is_null() {
                    let arr = v.as_array().ok_or_else(|| {
                        ProtocolError::InvalidRecipe(format!("{side}.zones must be an array"))
                    })?;
                    if arr.len() != 10 {
                        return Err(ProtocolError::InvalidRecipe(format!(
                            "{side}.zones must have 10 entries"
                        )));
                    }
                    let mut z = [0u8; 10];
                    for (i, item) in arr.iter().enumerate() {
                        z[i] = parse_u8_strict("zone", item, 0, 8)?;
                    }
                    eff.zones = Some(z);
                }
            }
            other => {
                return Err(ProtocolError::InvalidRecipe(format!(
                    "unknown key in {side} trigger: {other}"
                )));
            }
        }
    }
    eff.encode(true)?;
    Ok(eff)
}

pub fn decode_recipe(code: &str) -> Result<DecodedRecipe, ProtocolError> {
    if code.len() > MAX_RECIPE_CHARS * 2 {
        return Err(ProtocolError::InvalidRecipe(
            "recipe exceeds max input length".into(),
        ));
    }
    let stripped = code.trim_start_matches('\u{feff}').trim();
    let (expected_ver, body) = if let Some(b) = stripped.strip_prefix(RECIPE_PREFIX) {
        (1u8, b)
    } else if let Some(b) = stripped.strip_prefix(RECIPE_V2_PREFIX) {
        (2u8, b)
    } else {
        return Err(ProtocolError::InvalidRecipe(
            "recipe must start with DSB1: or DSB2:".into(),
        ));
    };
    if stripped.len() > MAX_RECIPE_CHARS || body.is_empty() || body.len() % 4 == 1 {
        return Err(ProtocolError::InvalidRecipe(
            "invalid recipe length/encoding".into(),
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| ProtocolError::InvalidRecipe("invalid base64url body".into()))?;
    if URL_SAFE_NO_PAD.encode(&raw) != body {
        return Err(ProtocolError::InvalidRecipe(
            "non-canonical base64url rejected".into(),
        ));
    }
    if raw.len() < 6 {
        return Err(ProtocolError::InvalidRecipe(
            "truncated recipe payload".into(),
        ));
    }
    let expected_crc = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let mut decoder = ZlibDecoder::new(&raw[4..]);
    let mut raw_json = Vec::new();
    let mut limited = (&mut decoder).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    limited
        .read_to_end(&mut raw_json)
        .map_err(|_| ProtocolError::InvalidRecipe("corrupt zlib payload".into()))?;
    if raw_json.len() > MAX_DECOMPRESSED_BYTES {
        return Err(ProtocolError::InvalidRecipe(
            "recipe exceeds decompressed cap".into(),
        ));
    }
    let mut trail = [0u8; 1];
    if decoder.read(&mut trail).unwrap_or(1) != 0 || decoder.total_in() as usize != raw.len() - 4 {
        return Err(ProtocolError::InvalidRecipe(
            "trailing garbage in zlib stream".into(),
        ));
    }
    let mut hasher = Hasher::new();
    hasher.update(&raw_json);
    if hasher.finalize() != expected_crc {
        return Err(ProtocolError::InvalidRecipe(
            "recipe CRC-32 mismatch".into(),
        ));
    }

    let text = std::str::from_utf8(&raw_json)
        .map_err(|_| ProtocolError::InvalidRecipe("recipe JSON must be UTF-8".into()))?
        .trim_start_matches('\u{feff}');
    let parsed: Value = serde_json::from_str(text)
        .map_err(|_| ProtocolError::InvalidRecipe("malformed recipe JSON".into()))?;
    check_json_depth(&parsed, 1)?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| ProtocolError::InvalidRecipe("recipe root must be an object".into()))?;

    let mut allowed: BTreeSet<&str> = ["v", "n", "d", "l", "r", "rgb", "pl", "ml", "ah"]
        .into_iter()
        .chain(OPTIONAL_MIXER_BOUNDS.iter().map(|&(k, _, _)| k))
        .collect();
    if expected_ver == 2 {
        allowed.extend(V2_OVERRIDE_KEYS.iter().copied());
    }
    for k in obj.keys() {
        if !allowed.contains(k.as_str()) {
            return Err(ProtocolError::InvalidRecipe(format!(
                "unknown top-level key: {k}"
            )));
        }
    }
    let ver = parse_u8_strict(
        "v",
        obj.get("v")
            .ok_or_else(|| ProtocolError::InvalidRecipe("missing v".into()))?,
        expected_ver,
        expected_ver,
    )?;
    let name_val = obj
        .get("n")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::InvalidRecipe("missing n".into()))?;
    let name = validate_text("n", name_val, 1, 80)?;
    let description = match obj.get("d") {
        Some(v) => validate_text(
            "d",
            v.as_str()
                .ok_or_else(|| ProtocolError::InvalidRecipe("d must be str".into()))?,
            0,
            240,
        )?,
        None => String::new(),
    };
    let left_trigger = parse_trigger_obj(
        "left",
        obj.get("l")
            .ok_or_else(|| ProtocolError::InvalidRecipe("missing l".into()))?,
    )?;
    let right_trigger = parse_trigger_obj(
        "right",
        obj.get("r")
            .ok_or_else(|| ProtocolError::InvalidRecipe("missing r".into()))?,
    )?;

    let lightbar_rgb = match obj.get("rgb") {
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| ProtocolError::InvalidRecipe("rgb must be array".into()))?;
            if arr.len() != 3 {
                return Err(ProtocolError::InvalidRecipe(
                    "rgb must have 3 elements".into(),
                ));
            }
            [
                parse_u8_strict("rgb[0]", &arr[0], 0, 255)?,
                parse_u8_strict("rgb[1]", &arr[1], 0, 255)?,
                parse_u8_strict("rgb[2]", &arr[2], 0, 255)?,
            ]
        }
        None => DEFAULT_RGB,
    };
    let player_leds = match obj.get("pl") {
        Some(v) => parse_u8_strict("pl", v, 0, 0x1F)?,
        None => DEFAULT_PLAYER_LEDS,
    };
    let mute_led = match obj.get("ml") {
        Some(v) => parse_u8_strict("ml", v, 0, 2)?,
        None => DEFAULT_MUTE_LED,
    };
    let preserve_audio_haptics = match obj.get("ah") {
        Some(v) => v
            .as_bool()
            .ok_or_else(|| ProtocolError::InvalidRecipe("ah must be bool".into()))?,
        None => true,
    };

    let mut extras = BTreeMap::new();
    for &(k, lo, hi) in OPTIONAL_MIXER_BOUNDS {
        if let Some(v) = obj.get(k) {
            let n = v
                .as_i64()
                .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{k} must be int")))?;
            if n < lo || n > hi {
                return Err(ProtocolError::InvalidRecipe(format!("{k} out of range")));
            }
            extras.insert(k.to_string(), n);
        }
    }

    let mut v2_overrides = BTreeMap::new();
    if expected_ver == 2 {
        for &k in V2_OVERRIDE_KEYS {
            if let Some(v) = obj.get(k) {
                v2_overrides.insert(k.to_string(), v.clone());
            }
        }
    }

    Ok(DecodedRecipe {
        name,
        description,
        left_trigger,
        right_trigger,
        lightbar_rgb,
        player_leds,
        mute_led,
        preserve_audio_haptics,
        extras,
        v2_overrides,
        schema_version: ver,
    })
}
