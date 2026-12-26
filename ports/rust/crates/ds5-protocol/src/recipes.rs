//! Shareable compact deterministic DSB1: / DSB2: trigger & profile recipes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crc32fast::Hasher;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::error::ProtocolError;
use crate::triggers::{TriggerEffect, TriggerMode, trigger_preset};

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

const VALID_LED_MODES: &[&str] = &[
    "static",
    "battery",
    "charging_pulse",
    "audio_reactive",
    "audio_pulse",
    "trigger_heat",
    "rainbow",
];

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

/// Duplicate-key-rejecting JSON Value deserializer (SEC-016: defeats JSON key smuggling at every depth).
struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                let n = Number::from_f64(v)
                    .ok_or_else(|| de::Error::custom("non-finite JSON float rejected"))?;
                Ok(StrictJsonValue(Value::Number(n)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v.to_string())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(StrictJsonValue(elem)) = seq.next_element()? {
                    out.push(elem);
                }
                Ok(StrictJsonValue(Value::Array(out)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some((k, StrictJsonValue(v))) = access.next_entry::<String, StrictJsonValue>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate JSON key rejected: {k}")));
                    }
                    out.insert(k, v);
                }
                Ok(StrictJsonValue(Value::Object(out)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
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

fn require_opt_bool(label: &str, v: &Value) -> Result<Option<bool>, ProtocolError> {
    if v.is_null() {
        return Ok(None);
    }
    v.as_bool()
        .map(Some)
        .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{label} must be bool or null")))
}

fn require_opt_int(
    label: &str,
    v: &Value,
    lo: i64,
    hi: i64,
) -> Result<Option<i64>, ProtocolError> {
    if v.is_null() {
        return Ok(None);
    }
    if !(v.is_i64() || v.is_u64()) {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} must be an integer"
        )));
    }
    let n = v
        .as_i64()
        .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{label} integer out of i64 range")))?;
    if n < lo || n > hi {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} out of range [{lo}, {hi}]"
        )));
    }
    Ok(Some(n))
}

fn require_opt_float(
    label: &str,
    v: &Value,
    lo: f64,
    hi: f64,
) -> Result<Option<f64>, ProtocolError> {
    if v.is_null() {
        return Ok(None);
    }
    let f = v
        .as_f64()
        .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{label} must be numeric")))?;
    if !f.is_finite() || f < lo || f > hi {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} out of range [{lo}, {hi}]"
        )));
    }
    Ok(Some(f))
}

fn require_opt_clean_str<'a>(
    label: &str,
    v: &'a Value,
    max_len: usize,
) -> Result<Option<&'a str>, ProtocolError> {
    if v.is_null() {
        return Ok(None);
    }
    let s = v
        .as_str()
        .ok_or_else(|| ProtocolError::InvalidRecipe(format!("{label} must be a string")))?;
    if s.chars().any(is_disallowed_char) || s.chars().count() > max_len {
        return Err(ProtocolError::InvalidRecipe(format!(
            "{label} contains disallowed characters or exceeds max length"
        )));
    }
    Ok(Some(s))
}

fn validate_hd_override(val: &Value) -> Result<(), ProtocolError> {
    if val.is_null() {
        return Ok(());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| ProtocolError::InvalidRecipe("hd override must be an object".into()))?;
    let mut seen_canon = BTreeSet::new();
    for (k, v) in obj {
        let canon = match k.as_str() {
            "ch" | "crossover_hz" => {
                let _ = require_opt_float("hd.crossover_hz", v, 40.0, 500.0)?;
                "crossover_hz"
            }
            "hg" | "haptics_gain" => {
                let _ = require_opt_float("hd.haptics_gain", v, 0.0, 4.0)?;
                "haptics_gain"
            }
            "sp" | "speaker_passthrough_gain" => {
                let _ = require_opt_float("hd.speaker_passthrough_gain", v, 0.0, 16.0)?;
                "speaker_passthrough_gain"
            }
            "rv" | "rumble_vcm_gain" => {
                let _ = require_opt_float("hd.rumble_vcm_gain", v, 0.0, 16.0)?;
                "rumble_vcm_gain"
            }
            "ae" | "audio_to_haptics_enabled" => {
                let _ = require_opt_bool("hd.audio_to_haptics_enabled", v)?;
                "audio_to_haptics_enabled"
            }
            "re" | "rumble_to_vcm_enabled" => {
                let _ = require_opt_bool("hd.rumble_to_vcm_enabled", v)?;
                "rumble_to_vcm_enabled"
            }
            "hm" | "haptics_mode" => {
                if let Some(s) = require_opt_clean_str("hd.haptics_mode", v, 48)?
                    && !matches!(s, "standard" | "transient_center_duck")
                {
                    return Err(ProtocolError::InvalidRecipe(format!(
                        "invalid hd.haptics_mode: {s}"
                    )));
                }
                "haptics_mode"
            }
            "cd" | "center_duck_strength" => {
                let _ = require_opt_float("hd.center_duck_strength", v, 0.0, 1.0)?;
                "center_duck_strength"
            }
            "tb" | "transient_boost" => {
                let _ = require_opt_float("hd.transient_boost", v, 0.0, 2.0)?;
                "transient_boost"
            }
            other => {
                return Err(ProtocolError::InvalidRecipe(format!(
                    "unknown key in hd override: {other}"
                )));
            }
        };
        if !seen_canon.insert(canon) {
            return Err(ProtocolError::InvalidRecipe(format!(
                "duplicate canonical key in hd override: {canon}"
            )));
        }
    }
    Ok(())
}

fn validate_rt_override(val: &Value) -> Result<(), ProtocolError> {
    if val.is_null() {
        return Ok(());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| ProtocolError::InvalidRecipe("rt override must be an object".into()))?;
    let mut seen_canon = BTreeSet::new();
    let mut ads_lt: Option<i64> = None;
    let mut ads_lr: Option<i64> = None;
    for (k, v) in obj {
        let canon = match k.as_str() {
            "en" | "enabled" => {
                let _ = require_opt_bool("rt.enabled", v)?;
                "enabled"
            }
            "lt" | "ads_l2_threshold" => {
                ads_lt = require_opt_int("rt.ads_l2_threshold", v, 20, 250)?;
                "ads_l2_threshold"
            }
            "lr" | "ads_l2_release_threshold" => {
                ads_lr = require_opt_int("rt.ads_l2_release_threshold", v, 0, 249)?;
                "ads_l2_release_threshold"
            }
            "rg" | "r2_release_gate" => {
                let _ = require_opt_int("rt.r2_release_gate", v, 1, 64)?;
                "r2_release_gate"
            }
            "pr" | "armed_r2_preset" => {
                if let Some(s) = require_opt_clean_str("rt.armed_r2_preset", v, 48)? {
                    let key = s.trim();
                    let eff = trigger_preset(key).ok_or_else(|| {
                        ProtocolError::InvalidRecipe(format!(
                            "unknown rt.armed_r2_preset: {s}"
                        ))
                    })?;
                    // Enforce strict official-only Trigger Opcode Firewall on reactive ADS presets.
                    eff.encode(false)?;
                }
                "armed_r2_preset"
            }
            "dm" | "disarmed_r2_mode" => {
                if let Some(s) = require_opt_clean_str("rt.disarmed_r2_mode", v, 24)?
                    && !matches!(s, "off" | "inherit")
                {
                    return Err(ProtocolError::InvalidRecipe(format!(
                        "invalid rt.disarmed_r2_mode: {s}"
                    )));
                }
                "disarmed_r2_mode"
            }
            "iv" | "min_bt_interval_s" => {
                let _ = require_opt_float("rt.min_bt_interval_s", v, 0.10, 2.0)?;
                "min_bt_interval_s"
            }
            other => {
                return Err(ProtocolError::InvalidRecipe(format!(
                    "unknown key in rt override: {other}"
                )));
            }
        };
        if !seen_canon.insert(canon) {
            return Err(ProtocolError::InvalidRecipe(format!(
                "duplicate canonical key in rt override: {canon}"
            )));
        }
    }
    if let (Some(lt), Some(lr)) = (ads_lt, ads_lr)
        && lr >= lt
    {
        return Err(ProtocolError::InvalidRecipe(
            "rt.ads_l2_release_threshold must be < rt.ads_l2_threshold".into(),
        ));
    }
    Ok(())
}

fn validate_td_override(val: &Value) -> Result<(), ProtocolError> {
    if val.is_null() {
        return Ok(());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| ProtocolError::InvalidRecipe("td override must be an object".into()))?;
    let mut seen_canon = BTreeSet::new();
    for (k, v) in obj {
        let canon = match k.as_str() {
            "en" | "enabled" => {
                let _ = require_opt_bool("td.enabled", v)?;
                "enabled"
            }
            "dp" | "detent_positions" => {
                if !v.is_null() {
                    let arr = v.as_array().ok_or_else(|| {
                        ProtocolError::InvalidRecipe("td.detent_positions must be an array".into())
                    })?;
                    if arr.is_empty() || arr.len() > 8 {
                        return Err(ProtocolError::InvalidRecipe(
                            "td.detent_positions must contain 1..=8 positions".into(),
                        ));
                    }
                    let mut prev_pos: Option<i64> = None;
                    for item in arr {
                        let pos = require_opt_int("td.detent_positions[]", item, 16, 245)?
                            .ok_or_else(|| {
                                ProtocolError::InvalidRecipe(
                                    "td.detent_positions item cannot be null".into(),
                                )
                            })?;
                        if let Some(prev) = prev_pos
                            && pos - prev < 12
                        {
                            return Err(ProtocolError::InvalidRecipe(
                                "td.detent_positions must ascend with spacing >= 12".into(),
                            ));
                        }
                        prev_pos = Some(pos);
                    }
                }
                "detent_positions"
            }
            "hy" | "hysteresis" => {
                let _ = require_opt_int("td.hysteresis", v, 2, 32)?;
                "hysteresis"
            }
            "st" | "strength" => {
                let _ = require_opt_float("td.strength", v, 0.05, 1.0)?;
                "strength"
            }
            "pm" | "pulse_ms" => {
                let _ = require_opt_float("td.pulse_ms", v, 4.0, 30.0)?;
                "pulse_ms"
            }
            "hz" | "pulse_hz" => {
                let _ = require_opt_float("td.pulse_hz", v, 60.0, 320.0)?;
                "pulse_hz"
            }
            "fr" | "fire_on_release" => {
                let _ = require_opt_bool("td.fire_on_release", v)?;
                "fire_on_release"
            }
            "cm" | "cooldown_ms" => {
                let _ = require_opt_float("td.cooldown_ms", v, 10.0, 250.0)?;
                "cooldown_ms"
            }
            other => {
                return Err(ProtocolError::InvalidRecipe(format!(
                    "unknown key in td override: {other}"
                )));
            }
        };
        if !seen_canon.insert(canon) {
            return Err(ProtocolError::InvalidRecipe(format!(
                "duplicate canonical key in td override: {canon}"
            )));
        }
    }
    Ok(())
}

fn validate_lm_override(val: &Value) -> Result<(), ProtocolError> {
    if let Some(s) = require_opt_clean_str("lm", val, 32)?
        && !VALID_LED_MODES.contains(&s)
    {
        return Err(ProtocolError::InvalidRecipe(format!(
            "invalid DSB2 led_mode (lm): {s}"
        )));
    }
    Ok(())
}

fn validate_v2_override_entry(key: &str, val: &Value) -> Result<(), ProtocolError> {
    // Root payload sits at container depth 1, so each top-level v2 override sits inside depth 1.
    check_json_depth(val, 1)?;
    match key {
        "hd" => validate_hd_override(val),
        "rt" => validate_rt_override(val),
        "td" => validate_td_override(val),
        "lm" => validate_lm_override(val),
        other => Err(ProtocolError::InvalidRecipe(format!(
            "unknown v2 key: {other}"
        ))),
    }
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
        validate_v2_override_entry(k, v)?;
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

/// Counts container (Array / Object) nesting depth only, matching v0.8.3 parity (PROTO-029).
fn check_json_depth(val: &Value, container_depth: usize) -> Result<(), ProtocolError> {
    match val {
        Value::Array(items) => {
            let next = container_depth + 1;
            if next > MAX_JSON_DEPTH {
                return Err(ProtocolError::InvalidRecipe(
                    "recipe JSON exceeds max depth".into(),
                ));
            }
            for item in items {
                check_json_depth(item, next)?;
            }
        }
        Value::Object(map) => {
            let next = container_depth + 1;
            if next > MAX_JSON_DEPTH {
                return Err(ProtocolError::InvalidRecipe(
                    "recipe JSON exceeds max depth".into(),
                ));
            }
            for item in map.values() {
                check_json_depth(item, next)?;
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
    let after_one_bom = code.strip_prefix('\u{feff}').unwrap_or(code);
    if after_one_bom.starts_with('\u{feff}') {
        return Err(ProtocolError::InvalidRecipe(
            "multiple leading UTF-8 BOMs rejected".into(),
        ));
    }
    let stripped = after_one_bom.trim();
    let (expected_ver, body) = if let Some(b) = stripped.strip_prefix(RECIPE_PREFIX) {
        (1u8, b)
    } else if let Some(b) = stripped.strip_prefix(RECIPE_V2_PREFIX) {
        (2u8, b)
    } else {
        return Err(ProtocolError::InvalidRecipe(
            "recipe must start with DSB1: or DSB2:".into(),
        ));
    };
    if stripped.len() > MAX_RECIPE_CHARS || body.is_empty() {
        return Err(ProtocolError::InvalidRecipe(
            "invalid recipe length/encoding".into(),
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| ProtocolError::InvalidRecipe("invalid base64url body".into()))?;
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

    let raw_text = std::str::from_utf8(&raw_json)
        .map_err(|_| ProtocolError::InvalidRecipe("recipe JSON must be UTF-8".into()))?;
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    if text.starts_with('\u{feff}') {
        return Err(ProtocolError::InvalidRecipe(
            "multiple UTF-8 BOMs in recipe JSON rejected".into(),
        ));
    }
    let StrictJsonValue(parsed) = serde_json::from_str::<StrictJsonValue>(text)
        .map_err(|e| ProtocolError::InvalidRecipe(format!("malformed recipe JSON: {e}")))?;
    check_json_depth(&parsed, 0)?;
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
            if !(v.is_i64() || v.is_u64()) {
                return Err(ProtocolError::InvalidRecipe(format!("{k} must be int")));
            }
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
                validate_v2_override_entry(k, v)?;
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
