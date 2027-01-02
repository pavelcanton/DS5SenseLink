//! Tolerant v0.8.3-compatible settings, Easy-mode preferences, Auto-Chains, Zero-PII Config Backup
//! and exhaustive 36-field dry-run diff (`BUG-016`), iterative JSON depth check, strict v1 validation
//! (`SEC-013`), and unique `create_new` + RAII atomic persistence (`CONCURRENCY-007`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ds5_audio::{HapticsConfig, MicDspConfig};
use ds5_safety::net::validate_port;
use ds5_safety::paths::{
    read_file_with_retry, remove_file_with_retry, rename_with_retry, validate_safe_game_dir,
    write_unique_corrupt_backup,
};
use ds5_safety::pii::{scrub_json_value, scrub_pii};
use ds5_safety::reparse::{ensure_safe_dir_all, probe_reparse_surrogate, refuse_symlink_or_reparse};
use ds5_telemetry::GyroActivationGate;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{CoreError, is_disallowed_text_char, sanitize_profile_id};

pub const CONFIG_BACKUP_KIND: &str = "dualsense_bridge_config_backup";
pub const MAX_CONFIG_BYTES: usize = 512 * 1024;
pub const MAX_LEGACY_SCAN_DIRS_BYTES: usize = 64 * 1024;
pub const MAX_CUSTOM_SCAN_DIRS: usize = 64;
pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BACKUP_JOURNAL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CONFIG_JSON_DEPTH: usize = 16;
pub const MAX_AUTO_CHAIN_RULES: usize = 256;

static ATOMIC_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EasyPresetId {
    #[default]
    Auto,
    Fps,
    Race,
    Story,
    Eco,
}

impl EasyPresetId {
    pub const ALL: [Self; 5] = [Self::Auto, Self::Fps, Self::Race, Self::Story, Self::Eco];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fps => "fps",
            Self::Race => "race",
            Self::Story => "story",
            Self::Eco => "eco",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CoreError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "fps" => Ok(Self::Fps),
            "race" => Ok(Self::Race),
            "story" => Ok(Self::Story),
            "eco" => Ok(Self::Eco),
            other => Err(CoreError::InvalidInput(format!(
                "unsupported easy preset: {other}"
            ))),
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Fps,
            Self::Fps => Self::Race,
            Self::Race => Self::Story,
            Self::Story => Self::Eco,
            Self::Eco => Self::Auto,
        }
    }
}

/// Validated Zero-PII desktop preferences preserved in Config Backup export/import (`BUG-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPrefs {
    #[serde(default = "default_ui_open_mode")]
    pub ui_open_mode: String,
    #[serde(default)]
    pub global_hotkeys_enabled: bool,
    #[serde(default = "default_hotkey_bindings")]
    pub global_hotkey_bindings: BTreeMap<String, String>,
}

fn default_ui_open_mode() -> String {
    "native".to_string()
}

fn default_hotkey_bindings() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("cycle_preset".to_string(), "Ctrl+Alt+F9".to_string());
    map.insert("toggle_pause".to_string(), "Ctrl+Alt+F10".to_string());
    map
}

impl Default for DesktopPrefs {
    fn default() -> Self {
        Self {
            ui_open_mode: default_ui_open_mode(),
            global_hotkeys_enabled: false,
            global_hotkey_bindings: default_hotkey_bindings(),
        }
    }
}

impl DesktopPrefs {
    pub fn validate(&self) -> Result<(), CoreError> {
        let mode = self.ui_open_mode.trim().to_ascii_lowercase();
        if !matches!(
            mode.as_str(),
            "native" | "window" | "app_window" | "browser" | "tray" | "minimized"
        ) {
            return Err(CoreError::InvalidInput(format!(
                "invalid ui_open_mode: '{}'",
                self.ui_open_mode
            )));
        }
        if self.global_hotkey_bindings.len() > 16 {
            return Err(CoreError::InvalidInput(
                "too many global_hotkey_bindings".into(),
            ));
        }
        for (k, v) in &self.global_hotkey_bindings {
            if k.is_empty()
                || k.len() > 48
                || v.len() > 48
                || k.chars().any(is_disallowed_text_char)
                || v.chars().any(is_disallowed_text_char)
                || v.contains('\\')
                || v.contains('/')
            {
                return Err(CoreError::InvalidInput(
                    "invalid hotkey binding string in desktop_prefs".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EasyModeState {
    #[serde(default)]
    pub preset: EasyPresetId,
    #[serde(default = "default_pct_80")]
    pub trigger_strength_pct: u8,
    #[serde(default = "default_pct_80")]
    pub haptics_strength_pct: u8,
    #[serde(default = "default_true")]
    pub auto_adapt: bool,
    #[serde(default = "default_true")]
    pub first_run_playground_open: bool,
    #[serde(default)]
    pub desktop_prefs: DesktopPrefs,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn default_pct_80() -> u8 {
    80
}
fn default_true() -> bool {
    true
}
fn default_schema_version() -> u32 {
    1
}
fn default_overlay_port() -> u16 {
    8765
}
fn default_dsx_ttl() -> f64 {
    5.0
}
fn default_theme() -> String {
    "dark".to_string()
}
fn default_lang() -> String {
    "ru".to_string()
}
fn default_ui_mode() -> String {
    "simple".to_string()
}
fn default_profile_id() -> String {
    "default".to_string()
}
fn default_idle_dim_s() -> u32 {
    180
}
fn default_idle_disarm_s() -> u32 {
    300
}
fn default_eco_threshold() -> u8 {
    20
}
fn default_hotkey_cycle() -> String {
    "Ctrl+Alt+F9".to_string()
}
fn default_hotkey_pause() -> String {
    "Ctrl+Alt+F10".to_string()
}
fn default_direct_hid_yield_games() -> Vec<String> {
    vec![
        "rdr2".to_string(),
        "control".to_string(),
        "dead_space".to_string(),
        "doom_2016".to_string(),
    ]
}

impl Default for EasyModeState {
    fn default() -> Self {
        Self {
            preset: EasyPresetId::Auto,
            trigger_strength_pct: 80,
            haptics_strength_pct: 80,
            auto_adapt: true,
            first_run_playground_open: true,
            desktop_prefs: DesktopPrefs::default(),
            extra: BTreeMap::new(),
        }
    }
}

impl EasyModeState {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.trigger_strength_pct > 100 || self.haptics_strength_pct > 100 {
            return Err(CoreError::InvalidInput(
                "easy mode strength percentages must be in 0..=100".into(),
            ));
        }
        self.desktop_prefs.validate()?;
        for v in self.extra.values() {
            check_json_depth_iterative(v, MAX_CONFIG_JSON_DEPTH.saturating_sub(1))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_theme")]
    pub ui_theme: String,
    #[serde(default = "default_lang")]
    pub language: String,
    #[serde(default = "default_ui_mode")]
    pub ui_mode: String,
    #[serde(default = "default_profile_id")]
    pub selected_profile_id: String,
    #[serde(default)]
    pub overlay_enabled: bool,
    #[serde(default = "default_overlay_port")]
    pub overlay_port: u16,
    #[serde(default)]
    pub haptics: HapticsConfig,
    #[serde(default)]
    pub mic_dsp: MicDspConfig,
    #[serde(default)]
    pub dsu_enabled: bool,
    #[serde(default)]
    pub dsu_drift_calibration: bool,
    #[serde(default)]
    pub dsu_one_euro_filter: bool,
    #[serde(default)]
    pub dsu_gyro_activation_gate: GyroActivationGate,
    #[serde(default)]
    pub dsu_gyro_deadzone_dps: f64,
    /// Software-only per-device residual gyro zero-bias tare in deg/s (Zero-NVS, QW-FEAT-03).
    #[serde(default)]
    pub gyro_tare_by_device: BTreeMap<String, [f64; 3]>,
    #[serde(default)]
    pub dsx_udp_enabled: bool,
    #[serde(default = "default_dsx_ttl")]
    pub dsx_ttl_seconds: f64,
    #[serde(default = "default_true")]
    pub power_guardian_enabled: bool,
    #[serde(default = "default_idle_dim_s")]
    pub power_idle_dim_s: u32,
    #[serde(default = "default_idle_disarm_s")]
    pub power_idle_disarm_s: u32,
    #[serde(default)]
    pub hotkeys_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_haptics_on_game: bool,
    #[serde(default = "default_true")]
    pub per_process_audio_follow: bool,
    #[serde(default = "default_true")]
    pub auto_dsu_emulators: bool,
    #[serde(default = "default_true")]
    pub auto_telemetry_games: bool,
    #[serde(default = "default_true")]
    pub auto_dsx_games: bool,
    #[serde(default)]
    pub couch_control_enabled: bool,
    #[serde(default)]
    pub eco_battery_enabled: bool,
    #[serde(default = "default_eco_threshold")]
    pub eco_battery_threshold_pct: u8,
    #[serde(default)]
    pub battery_led_indicator: bool,
    #[serde(default)]
    pub battery_player_leds: bool,
    #[serde(default)]
    pub haptic_lpf: bool,
    #[serde(default)]
    pub bt_auto_off_minutes: u16,
    #[serde(default = "default_hotkey_cycle")]
    pub hotkey_cycle_preset: String,
    #[serde(default = "default_hotkey_pause")]
    pub hotkey_toggle_pause: String,
    #[serde(default = "default_direct_hid_yield_games")]
    pub direct_hid_yield_games: Vec<String>,
    #[serde(default)]
    pub custom_scan_dirs: Vec<String>,
    /// Preserves unknown future-schema sections/fields intact across saves (`BUG-009`).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            ui_theme: default_theme(),
            language: default_lang(),
            ui_mode: default_ui_mode(),
            selected_profile_id: default_profile_id(),
            overlay_enabled: false,
            overlay_port: default_overlay_port(),
            haptics: HapticsConfig::default(),
            mic_dsp: MicDspConfig::default(),
            dsu_enabled: false,
            dsu_drift_calibration: false,
            dsu_one_euro_filter: false,
            dsu_gyro_activation_gate: GyroActivationGate::Always,
            dsu_gyro_deadzone_dps: 0.0,
            gyro_tare_by_device: BTreeMap::new(),
            dsx_udp_enabled: false,
            dsx_ttl_seconds: default_dsx_ttl(),
            power_guardian_enabled: true,
            power_idle_dim_s: default_idle_dim_s(),
            power_idle_disarm_s: default_idle_disarm_s(),
            hotkeys_enabled: false,
            auto_haptics_on_game: true,
            per_process_audio_follow: true,
            auto_dsu_emulators: true,
            auto_telemetry_games: true,
            auto_dsx_games: true,
            couch_control_enabled: false,
            eco_battery_enabled: false,
            eco_battery_threshold_pct: default_eco_threshold(),
            battery_led_indicator: false,
            battery_player_leds: false,
            haptic_lpf: false,
            bt_auto_off_minutes: 0,
            hotkey_cycle_preset: default_hotkey_cycle(),
            hotkey_toggle_pause: default_hotkey_pause(),
            direct_hid_yield_games: default_direct_hid_yield_games(),
            custom_scan_dirs: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl AppSettings {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version < 1 {
            return Err(CoreError::InvalidInput(
                "schema_version must be >= 1".into(),
            ));
        }
        // BUG-016: reject BOTH port 0 and forbidden USB/IP port 3240.
        validate_port(self.overlay_port, false)?;
        self.haptics.validate()?;
        // SEC-013: enforce finiteness & physical bounds on all 9 MicDspConfig float fields.
        self.mic_dsp.validate()?;

        if self.ui_theme != self.ui_theme.trim()
            || !matches!(
                self.ui_theme.to_ascii_lowercase().as_str(),
                "dark" | "light"
            )
        {
            return Err(CoreError::InvalidInput(format!(
                "invalid ui_theme '{}': expected 'dark' or 'light'",
                self.ui_theme
            )));
        }
        if self.language != self.language.trim()
            || !matches!(self.language.to_ascii_lowercase().as_str(), "ru" | "en")
        {
            return Err(CoreError::InvalidInput(format!(
                "invalid language '{}': expected 'ru' or 'en'",
                self.language
            )));
        }
        if self.ui_mode != self.ui_mode.trim()
            || !matches!(
                self.ui_mode.to_ascii_lowercase().as_str(),
                "simple" | "pro"
            )
        {
            return Err(CoreError::InvalidInput(format!(
                "invalid ui_mode '{}': expected 'simple' or 'pro'",
                self.ui_mode
            )));
        }
        let clean_prof = sanitize_profile_id(&self.selected_profile_id)?;
        if self.selected_profile_id != clean_prof {
            return Err(CoreError::InvalidInput(
                "selected_profile_id must not contain leading or trailing whitespace".into(),
            ));
        }
        if self.eco_battery_threshold_pct > 100 {
            return Err(CoreError::InvalidInput(
                "eco_battery_threshold_pct must be in 0..=100".into(),
            ));
        }
        for hk in [&self.hotkey_cycle_preset, &self.hotkey_toggle_pause] {
            if hk.len() > 48
                || hk.chars().any(is_disallowed_text_char)
                || hk.contains('\\')
                || hk.contains('/')
            {
                return Err(CoreError::InvalidInput(
                    "invalid hotkey binding in settings".into(),
                ));
            }
        }
        if self.direct_hid_yield_games.len() > 128 {
            return Err(CoreError::InvalidInput(
                "too many direct_hid_yield_games entries".into(),
            ));
        }
        for gid in &self.direct_hid_yield_games {
            if gid.trim().is_empty()
                || gid.len() > 64
                || gid.chars().any(is_disallowed_text_char)
            {
                return Err(CoreError::InvalidInput(
                    "invalid game id in direct_hid_yield_games".into(),
                ));
            }
        }
        if self.custom_scan_dirs.len() > MAX_CUSTOM_SCAN_DIRS {
            return Err(CoreError::InvalidInput(
                "custom_scan_dirs exceeds 64 directory limit".into(),
            ));
        }
        for dir in &self.custom_scan_dirs {
            if dir != dir.trim()
                || dir.starts_with(r"\\")
                || dir.starts_with("//")
                || dir.chars().any(is_disallowed_text_char)
            {
                return Err(CoreError::InvalidInput(
                    "custom_scan_dirs must contain trimmed local absolute paths without UNC prefixes".into(),
                ));
            }
            validate_safe_game_dir(Path::new(dir))?;
        }
        if !self.dsx_ttl_seconds.is_finite()
            || (self.dsx_ttl_seconds != 0.0 && !(0.001..=86_400.0).contains(&self.dsx_ttl_seconds))
        {
            return Err(CoreError::InvalidInput(
                "dsx_ttl_seconds must be 0.0 or in 0.001..=86400.0".into(),
            ));
        }
        if !self.dsu_gyro_deadzone_dps.is_finite()
            || !(0.0..=25.0).contains(&self.dsu_gyro_deadzone_dps)
        {
            return Err(CoreError::InvalidInput(
                "dsu_gyro_deadzone_dps must be in 0.0..=25.0".into(),
            ));
        }
        if self.gyro_tare_by_device.len() > 64 {
            return Err(CoreError::InvalidInput(
                "gyro_tare_by_device exceeds 64 device entries".into(),
            ));
        }
        for (key, bias) in &self.gyro_tare_by_device {
            if key.trim().is_empty()
                || key.len() > 128
                || key.chars().any(is_disallowed_text_char)
            {
                return Err(CoreError::InvalidInput(
                    "invalid device key in gyro_tare_by_device".into(),
                ));
            }
            if !bias.iter().all(|v| v.is_finite() && v.abs() <= 50.0) {
                return Err(CoreError::InvalidInput(
                    "gyro_tare_by_device bias must be finite within +/-50 deg/s".into(),
                ));
            }
        }
        for v in self.extra.values() {
            check_json_depth_iterative(v, MAX_CONFIG_JSON_DEPTH.saturating_sub(1))?;
        }
        Ok(())
    }

    /// Tolerant parser that strips UTF-8 BOM, migrates legacy Python v0.8.3 nested keys,
    /// quarantines corrupt v1 settings (`schema_version <= 1`, `BUG-016` / `SEC-013`), and
    /// preserves unrecognized future-schema sections strictly when `schema_version > 1`.
    pub fn parse_tolerant(raw_json: &str) -> Result<Self, CoreError> {
        let trimmed = raw_json.strip_prefix('\u{feff}').unwrap_or(raw_json);
        check_raw_json_depth(trimmed, MAX_CONFIG_JSON_DEPTH)?;
        let mut root: Value = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::InvalidInput(format!("invalid settings JSON: {e}")))?;
        check_json_depth_iterative(&root, MAX_CONFIG_JSON_DEPTH)?;

        let Some(obj) = root.as_object_mut() else {
            return Err(CoreError::InvalidInput(
                "settings root must be object".into(),
            ));
        };

        let raw_schema = match obj.get("schema_version") {
            None => 1u32,
            Some(v) => {
                let Some(n) = v.as_u64().and_then(|u| u32::try_from(u).ok()) else {
                    return Err(CoreError::InvalidInput(
                        "schema_version must be a positive u32 integer".into(),
                    ));
                };
                if n < 1 {
                    return Err(CoreError::InvalidInput(
                        "schema_version must be >= 1".into(),
                    ));
                }
                n
            }
        };

        // Migrate legacy Python v0.8.3 keys non-destructively when v1.0 flat keys are absent
        if !obj.contains_key("ui_theme")
            && let Some(t) = obj.get("theme").and_then(Value::as_str)
        {
            let mapped = match t.trim().to_ascii_lowercase().as_str() {
                "light" => "light",
                _ => "dark",
            };
            obj.insert("ui_theme".into(), Value::String(mapped.to_string()));
        }
        if let Some(um) = obj.get("ui_mode").and_then(Value::as_str) {
            let low = um.trim().to_ascii_lowercase();
            if low == "easy" {
                obj.insert("ui_mode".into(), Value::String("simple".into()));
            } else if low == "studio" {
                obj.insert("ui_mode".into(), Value::String("pro".into()));
            }
        }
        if !obj.contains_key("selected_profile_id")
            && let Some(p) = obj.get("default_profile_id").and_then(Value::as_str)
        {
            obj.insert("selected_profile_id".into(), Value::String(p.to_string()));
        }
        if let Some(dsx) = obj.get("dsx_udp").and_then(Value::as_object).cloned() {
            if !obj.contains_key("dsx_udp_enabled")
                && let Some(en) = dsx.get("enabled").and_then(Value::as_bool)
            {
                obj.insert("dsx_udp_enabled".into(), Value::Bool(en));
            }
            if !obj.contains_key("dsx_ttl_seconds")
                && let Some(ttl) = dsx.get("ttl_seconds").and_then(Value::as_f64)
            {
                obj.insert("dsx_ttl_seconds".into(), serde_json::json!(ttl));
            }
        }
        if let Some(dsu) = obj.get("dsu").and_then(Value::as_object).cloned()
            && !obj.contains_key("dsu_enabled")
            && let Some(en) = dsu.get("enabled").and_then(Value::as_bool)
        {
            obj.insert("dsu_enabled".into(), Value::Bool(en));
        }
        if let Some(pg) = obj
            .get("power_guardian")
            .and_then(Value::as_object)
            .cloned()
        {
            if !obj.contains_key("power_guardian_enabled")
                && let Some(en) = pg.get("enabled").and_then(Value::as_bool)
            {
                obj.insert("power_guardian_enabled".into(), Value::Bool(en));
            }
            if !obj.contains_key("power_idle_dim_s")
                && let Some(v) = pg.get("idle_dim_s").and_then(Value::as_u64)
            {
                obj.insert("power_idle_dim_s".into(), serde_json::json!(v));
            }
            if !obj.contains_key("power_idle_disarm_s")
                && let Some(v) = pg.get("idle_disarm_s").and_then(Value::as_u64)
            {
                obj.insert("power_idle_disarm_s".into(), serde_json::json!(v));
            }
            if !obj.contains_key("battery_player_leds")
                && let Some(en) = pg.get("battery_fuel_bar_enabled").and_then(Value::as_bool)
            {
                obj.insert("battery_player_leds".into(), Value::Bool(en));
            }
            if !obj.contains_key("bt_auto_off_minutes")
                && let Some(m) = pg.get("auto_bt_disconnect_minutes").and_then(Value::as_u64)
            {
                obj.insert("bt_auto_off_minutes".into(), serde_json::json!(m));
            }
        }
        if let Some(dp) = obj
            .get("desktop_prefs")
            .and_then(Value::as_object)
            .cloned()
            && !obj.contains_key("hotkeys_enabled")
            && let Some(en) = dp.get("global_hotkeys_enabled").and_then(Value::as_bool)
        {
            obj.insert("hotkeys_enabled".into(), Value::Bool(en));
        }
        if !obj.contains_key("haptics")
            && let Some(ah) = obj
                .get("audio_haptics")
                .and_then(Value::as_object)
                .cloned()
        {
            let mut h = HapticsConfig::default();
            if let Some(lp) = ah.get("lowpass_hz").and_then(Value::as_f64)
                && lp.is_finite()
            {
                h.crossover_hz = lp.clamp(40.0, 500.0);
            }
            if let Some(g) = ah.get("haptic_gain").and_then(Value::as_f64)
                && g.is_finite()
            {
                h.haptics_gain = g.clamp(0.0, 4.0);
            }
            if let Some(rv) = ah.get("rumble_to_vcm").and_then(Value::as_f64)
                && rv.is_finite()
            {
                h.rumble_vcm_gain = rv.clamp(0.0, 2.0);
            }
            if let Ok(hv) = serde_json::to_value(h) {
                obj.insert("haptics".into(), hv);
            }
        }

        let strict_res = serde_json::from_value::<Self>(Value::Object(obj.clone()))
            .map_err(|e| CoreError::InvalidInput(format!("settings schema error: {e}")))
            .and_then(|parsed| {
                parsed.validate()?;
                Ok(parsed)
            });

        if let Ok(parsed) = strict_res {
            return Ok(parsed);
        }

        // BUG-016 / SEC-013: strictly gate forward-compat unknown-enum stripping on schema_version > 1.
        // Corrupt or out-of-range v1 settings MUST fail closed so startup quarantines them.
        if raw_schema <= 1 {
            return strict_res;
        }

        let mut preserved_future_sections = BTreeMap::new();
        for future_key in ["dsu_gyro_activation_gate", "haptics", "mic_dsp", "led_effects"] {
            if let Some(val) = obj.get(future_key).cloned() {
                let mut probe = Map::new();
                probe.insert(future_key.to_string(), val.clone());
                let sub_ok = serde_json::from_value::<Self>(Value::Object(probe))
                    .is_ok_and(|p| p.validate().is_ok());
                if !sub_ok {
                    obj.remove(future_key);
                    preserved_future_sections.insert(format!("_future_{future_key}"), val);
                }
            }
        }
        let mut parsed: Self = serde_json::from_value(Value::Object(obj.clone()))
            .map_err(|e| CoreError::InvalidInput(format!("tolerant settings parse failed: {e}")))?;
        parsed.schema_version = raw_schema;
        for (k, v) in preserved_future_sections {
            parsed.extra.insert(k, v);
        }
        parsed.validate()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoChainRule {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    pub match_exe: String,
    #[serde(default = "default_profile_id")]
    pub profile_id: String,
    #[serde(default)]
    pub start_haptics: Option<bool>,
    #[serde(default)]
    pub start_dsu: Option<bool>,
    #[serde(default)]
    pub start_dsx: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl AutoChainRule {
    pub fn validate(&self) -> Result<(), CoreError> {
        let id_trimmed = self.id.trim();
        if id_trimmed.is_empty()
            || self.id != id_trimmed
            || self.id.len() > 64
            || self.id.chars().any(is_disallowed_text_char)
        {
            return Err(CoreError::InvalidInput(
                "auto_chain rule id must be trimmed, 1..=64 chars, without control/BiDi chars"
                    .into(),
            ));
        }
        let exe_trimmed = self.match_exe.trim();
        if exe_trimmed.is_empty()
            || exe_trimmed.len() > 128
            || self.match_exe.chars().any(is_disallowed_text_char)
            || exe_trimmed.contains("..")
            || exe_trimmed.contains('\\')
            || exe_trimmed.contains('/')
        {
            return Err(CoreError::InvalidInput(
                "auto_chain match_exe must be a non-empty executable filename (<= 128 chars)"
                    .into(),
            ));
        }
        let clean_prof = sanitize_profile_id(&self.profile_id)?;
        if self.profile_id != clean_prof {
            return Err(CoreError::InvalidInput(
                "auto_chain profile_id must be a trimmed valid profile slug".into(),
            ));
        }
        for v in self.extra.values() {
            check_json_depth_iterative(v, MAX_CONFIG_JSON_DEPTH.saturating_sub(2))?;
        }
        Ok(())
    }
}

/// Merge `incoming` Auto-Chain rules onto `existing` by rule `id` or case-insensitive `match_exe` (`BUG-016`).
pub fn merge_auto_chain_rules(
    existing: &[AutoChainRule],
    incoming: Vec<AutoChainRule>,
) -> Result<Vec<AutoChainRule>, CoreError> {
    let mut merged: Vec<AutoChainRule> = existing.to_vec();
    for rule in incoming {
        rule.validate()?;
        if let Some(slot) = merged.iter_mut().find(|r| {
            r.id.eq_ignore_ascii_case(&rule.id)
                || r.match_exe
                    .trim()
                    .eq_ignore_ascii_case(rule.match_exe.trim())
        }) {
            *slot = rule;
        } else {
            merged.push(rule);
        }
    }
    if merged.len() > MAX_AUTO_CHAIN_RULES {
        return Err(CoreError::InvalidInput(
            "merged auto_chains exceeds 256 rule limit".into(),
        ));
    }
    Ok(merged)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupImportMode {
    #[default]
    Merge,
    Replace,
}

/// Dry-run overwrite diff preview surfaced before destructive config import (`QW-UI-04`, `BUG-016`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackupImportDiff {
    pub mode: BackupImportMode,
    pub added_profiles: Vec<String>,
    pub updated_profiles: Vec<String>,
    pub removed_profiles: Vec<String>,
    pub changed_settings_sections: Vec<String>,
    pub changed_easy_sections: Vec<String>,
    pub has_overwrites: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigBackup {
    pub kind: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub easy_mode: EasyModeState,
    #[serde(default)]
    pub auto_chains: Vec<AutoChainRule>,
    #[serde(default)]
    pub profiles: Vec<Value>,
}

fn scrub_extra_map(extra: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (k, v) in extra {
        let clean_k = scrub_pii(k);
        let mut wrap = Map::new();
        wrap.insert(clean_k.clone(), v.clone());
        if let Value::Object(mut scrubbed_obj) = scrub_json_value(&Value::Object(wrap))
            && let Some(clean_v) = scrubbed_obj.remove(&clean_k)
        {
            out.insert(clean_k, clean_v);
        }
    }
    out
}

fn path_contains_env_identity(dir: &str) -> bool {
    for var in ["USERPROFILE", "HOME", "USERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let t = val.trim();
            if t.len() >= 3 {
                let norm_dir = dir.replace('/', "\\").to_ascii_lowercase();
                let norm_val = t.replace('/', "\\").to_ascii_lowercase();
                if norm_dir.contains(&norm_val) {
                    return true;
                }
            }
        }
    }
    false
}

fn scrub_profile_backup_value(raw: &Value) -> Value {
    let Some(obj) = raw.as_object() else {
        return scrub_json_value(raw);
    };
    const KNOWN_KEYS: &[&str] = &[
        "id",
        "name",
        "description",
        "left_trigger",
        "right_trigger",
        "lightbar_rgb",
        "led_rgb",
        "player_leds",
        "mute_led",
        "preserve_audio_haptics",
        "speaker_volume",
        "headphone_volume",
        "mic_volume",
        "audio_control",
        "audio_control2",
        "led_brightness",
        "motor_power_reduction",
        "haptic_lpf",
        "led_mode",
        "deck_overrides",
    ];
    let mut out = Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k == "name" {
            if let Some(s) = v.as_str() {
                let cleaned = scrub_pii(s);
                let safe_name = if cleaned.trim().is_empty() {
                    "Profile".to_string()
                } else {
                    cleaned
                };
                out.insert(k.clone(), Value::String(safe_name));
            } else {
                out.insert(k.clone(), v.clone());
            }
        } else if k == "description" {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), Value::String(scrub_pii(s)));
            } else {
                out.insert(k.clone(), v.clone());
            }
        } else if k == "deck_overrides" {
            let mut dv = v.clone();
            if let Some(dobj) = dv.as_object_mut() {
                for action_val in dobj.values_mut() {
                    if let Some(aobj) = action_val.as_object_mut()
                        && let Some(lbl) = aobj.get("label").and_then(Value::as_str)
                    {
                        aobj.insert("label".into(), Value::String(scrub_pii(lbl)));
                    }
                }
            }
            out.insert(k.clone(), dv);
        } else if KNOWN_KEYS.contains(&k.as_str()) {
            out.insert(k.clone(), v.clone());
        } else {
            let clean_k = scrub_pii(k);
            let mut wrap = Map::new();
            wrap.insert(clean_k.clone(), v.clone());
            if let Value::Object(mut scrubbed_obj) = scrub_json_value(&Value::Object(wrap))
                && let Some(clean_v) = scrubbed_obj.remove(&clean_k)
            {
                out.insert(clean_k, clean_v);
            }
        }
    }
    Value::Object(out)
}

impl ConfigBackup {
    pub fn new(
        settings: AppSettings,
        easy_mode: EasyModeState,
        auto_chains: Vec<AutoChainRule>,
        profiles: Vec<Value>,
    ) -> Self {
        let sv = settings.schema_version.max(1);
        Self {
            kind: CONFIG_BACKUP_KIND.to_string(),
            schema_version: sv,
            settings,
            easy_mode,
            auto_chains,
            profiles,
        }
    }

    /// Dedicated per-field Zero-PII serializer (`BUG-016`): preserves validated non-PII functional
    /// fields (`custom_scan_dirs`, `gyro_tare_by_device` keys, and up to 1,024 profiles without
    /// hitting `MAX_SCRUB_NODES = 4096` `<truncated>` corruption) while scrubbing all free-text
    /// and unknown `extra` fields.
    pub fn to_scrubbed_json(&self) -> Result<String, CoreError> {
        let mut clean = self.clone();
        clean.settings.custom_scan_dirs.retain(|d| {
            !path_contains_env_identity(d) && validate_safe_game_dir(Path::new(d)).is_ok()
        });

        let mut clean_tare = BTreeMap::new();
        for (k, bias) in &clean.settings.gyro_tare_by_device {
            let mut parts = k.splitn(3, ':');
            let rebuilt = match (parts.next(), parts.next(), parts.next()) {
                (Some(vid), Some(pid), Some(prod))
                    if vid.len() == 4
                        && pid.len() == 4
                        && vid.bytes().all(|b| b.is_ascii_hexdigit())
                        && pid.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    let sp = scrub_pii(prod);
                    format!("{vid}:{pid}:{}", if sp.trim().is_empty() { "dualsense" } else { sp.trim() })
                }
                _ => scrub_pii(k),
            };
            clean_tare.insert(rebuilt, *bias);
        }
        clean.settings.gyro_tare_by_device = clean_tare;
        clean.settings.extra = scrub_extra_map(&clean.settings.extra);
        clean.easy_mode.extra = scrub_extra_map(&clean.easy_mode.extra);

        for rule in &mut clean.auto_chains {
            let bare_exe = rule
                .match_exe
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&rule.match_exe)
                .trim()
                .to_string();
            rule.match_exe = scrub_pii(&bare_exe);
            rule.extra = scrub_extra_map(&rule.extra);
        }

        clean.profiles = clean
            .profiles
            .iter()
            .map(scrub_profile_backup_value)
            .collect();

        serde_json::to_string_pretty(&clean)
            .map_err(|e| CoreError::Storage(format!("backup format failed: {e}")))
    }

    /// Strict parser with UTF-8 BOM tolerance, schema_version ceiling check, and iterative JSON
    /// depth check BEFORE deserialization (`BUG-016`, `BUG-019`).
    pub fn from_json_str(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        if trimmed.len() > MAX_BACKUP_BYTES {
            return Err(CoreError::InvalidInput(
                "config backup exceeds maximum size".into(),
            ));
        }
        check_raw_json_depth(trimmed, MAX_CONFIG_JSON_DEPTH)?;
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::InvalidInput(format!("invalid config backup JSON: {e}")))?;
        check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)?;
        let parsed: Self = serde_json::from_value(val)
            .map_err(|e| CoreError::InvalidInput(format!("invalid config backup schema: {e}")))?;
        if parsed.kind != CONFIG_BACKUP_KIND {
            return Err(CoreError::InvalidInput(format!(
                "unexpected backup kind '{}', expected '{CONFIG_BACKUP_KIND}'",
                parsed.kind
            )));
        }
        if parsed.schema_version == 0 || parsed.schema_version > 1 {
            return Err(CoreError::InvalidInput(format!(
                "unsupported future config backup schema_version {} (supported: 1)",
                parsed.schema_version
            )));
        }
        if parsed.auto_chains.len() > MAX_AUTO_CHAIN_RULES {
            return Err(CoreError::InvalidInput(
                "config backup auto_chains exceeds 256 rule limit".into(),
            ));
        }
        if parsed.profiles.len() > 1024 {
            return Err(CoreError::InvalidInput(
                "config backup profiles exceeds 1024 profile limit".into(),
            ));
        }
        parsed.settings.validate()?;
        parsed.easy_mode.validate()?;
        for rule in &parsed.auto_chains {
            rule.validate()?;
        }
        Ok(parsed)
    }

    /// Compute dry-run diff preview against live state (`QW-UI-04`, `BUG-016`).
    pub fn compute_diff(
        &self,
        current_settings: &AppSettings,
        current_easy: &EasyModeState,
        current_disk_profile_ids: &[String],
        mode: BackupImportMode,
    ) -> BackupImportDiff {
        self.compute_diff_with_chains(
            current_settings,
            current_easy,
            &[],
            current_disk_profile_ids,
            mode,
        )
    }

    /// Full dry-run diff comparing ALL 36 `AppSettings` fields, all `EasyModeState` fields,
    /// `auto_chains` (with Merge vs Replace semantics), and NTFS case-insensitive profile collisions (`BUG-016`).
    pub fn compute_diff_with_chains(
        &self,
        current_settings: &AppSettings,
        current_easy: &EasyModeState,
        current_chains: &[AutoChainRule],
        current_disk_profile_ids: &[String],
        mode: BackupImportMode,
    ) -> BackupImportDiff {
        let mut incoming_ids: Vec<String> = Vec::with_capacity(self.profiles.len());
        let mut added = Vec::new();
        let mut updated = Vec::new();

        for p in &self.profiles {
            if let Some(id) = p.get("id").and_then(Value::as_str) {
                incoming_ids.push(id.to_string());
                if let Some(existing_match) = current_disk_profile_ids
                    .iter()
                    .find(|ex| ex.eq_ignore_ascii_case(id))
                {
                    if !updated
                        .iter()
                        .any(|u: &String| u.eq_ignore_ascii_case(existing_match))
                    {
                        updated.push(existing_match.clone());
                    }
                } else if !added.iter().any(|a: &String| a.eq_ignore_ascii_case(id)) {
                    added.push(id.to_string());
                }
            }
        }

        let removed: Vec<String> = if mode == BackupImportMode::Replace {
            current_disk_profile_ids
                .iter()
                .filter(|ex| !incoming_ids.iter().any(|inc| inc.eq_ignore_ascii_case(ex)))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let s = &self.settings;
        let c = current_settings;
        let mut changed_settings = Vec::new();
        if s.schema_version != c.schema_version {
            changed_settings.push("schema".to_string());
        }
        if s.ui_theme != c.ui_theme || s.language != c.language || s.ui_mode != c.ui_mode {
            changed_settings.push("ui".to_string());
        }
        if s.selected_profile_id != c.selected_profile_id {
            changed_settings.push("selected_profile".to_string());
        }
        if s.overlay_enabled != c.overlay_enabled || s.overlay_port != c.overlay_port {
            changed_settings.push("overlay".to_string());
        }
        if s.haptics != c.haptics || s.haptic_lpf != c.haptic_lpf {
            changed_settings.push("haptics".to_string());
        }
        if s.mic_dsp != c.mic_dsp {
            changed_settings.push("mic_dsp".to_string());
        }
        if s.dsu_enabled != c.dsu_enabled
            || s.dsu_drift_calibration != c.dsu_drift_calibration
            || s.dsu_one_euro_filter != c.dsu_one_euro_filter
            || s.dsu_gyro_activation_gate != c.dsu_gyro_activation_gate
            || (s.dsu_gyro_deadzone_dps - c.dsu_gyro_deadzone_dps).abs() > 1e-6
        {
            changed_settings.push("dsu".to_string());
        }
        if s.gyro_tare_by_device != c.gyro_tare_by_device {
            changed_settings.push("gyro_tare".to_string());
        }
        if s.dsx_udp_enabled != c.dsx_udp_enabled
            || (s.dsx_ttl_seconds - c.dsx_ttl_seconds).abs() > 1e-6
        {
            changed_settings.push("dsx".to_string());
        }
        if s.power_guardian_enabled != c.power_guardian_enabled
            || s.power_idle_dim_s != c.power_idle_dim_s
            || s.power_idle_disarm_s != c.power_idle_disarm_s
        {
            changed_settings.push("power_guardian".to_string());
        }
        if s.hotkeys_enabled != c.hotkeys_enabled
            || s.hotkey_cycle_preset != c.hotkey_cycle_preset
            || s.hotkey_toggle_pause != c.hotkey_toggle_pause
        {
            changed_settings.push("hotkeys".to_string());
        }
        if s.auto_haptics_on_game != c.auto_haptics_on_game
            || s.per_process_audio_follow != c.per_process_audio_follow
            || s.auto_dsu_emulators != c.auto_dsu_emulators
            || s.auto_telemetry_games != c.auto_telemetry_games
            || s.auto_dsx_games != c.auto_dsx_games
        {
            changed_settings.push("pnp_automation".to_string());
        }
        if s.couch_control_enabled != c.couch_control_enabled {
            changed_settings.push("couch_control".to_string());
        }
        if s.eco_battery_enabled != c.eco_battery_enabled
            || s.eco_battery_threshold_pct != c.eco_battery_threshold_pct
            || s.battery_led_indicator != c.battery_led_indicator
            || s.battery_player_leds != c.battery_player_leds
            || s.bt_auto_off_minutes != c.bt_auto_off_minutes
        {
            changed_settings.push("battery_power".to_string());
        }
        if s.direct_hid_yield_games != c.direct_hid_yield_games {
            changed_settings.push("direct_hid_yield_games".to_string());
        }
        if s.custom_scan_dirs != c.custom_scan_dirs {
            changed_settings.push("custom_scan_dirs".to_string());
        }
        if s.extra != c.extra {
            changed_settings.push("extra".to_string());
        }

        let chains_changed = match mode {
            BackupImportMode::Replace => self.auto_chains != current_chains,
            BackupImportMode::Merge => {
                !self.auto_chains.is_empty()
                    && merge_auto_chain_rules(current_chains, self.auto_chains.clone())
                        .map(|m| m.as_slice() != current_chains)
                        .unwrap_or(true)
            }
        };
        if chains_changed {
            changed_settings.push("auto_chains".to_string());
        }

        let mut changed_easy = Vec::new();
        if self.easy_mode.preset != current_easy.preset
            || self.easy_mode.trigger_strength_pct != current_easy.trigger_strength_pct
            || self.easy_mode.haptics_strength_pct != current_easy.haptics_strength_pct
        {
            changed_easy.push("easy_preset".to_string());
        }
        if self.easy_mode.auto_adapt != current_easy.auto_adapt {
            changed_easy.push("auto_adapt".to_string());
        }
        if self.easy_mode.first_run_playground_open != current_easy.first_run_playground_open {
            changed_easy.push("first_run_playground".to_string());
        }
        if self.easy_mode.desktop_prefs != current_easy.desktop_prefs {
            changed_easy.push("desktop_prefs".to_string());
        }
        if self.easy_mode.extra != current_easy.extra {
            changed_easy.push("extra".to_string());
        }

        let has_overwrites = !updated.is_empty()
            || !removed.is_empty()
            || !changed_settings.is_empty()
            || !changed_easy.is_empty();

        BackupImportDiff {
            mode,
            added_profiles: added,
            updated_profiles: updated,
            removed_profiles: removed,
            changed_settings_sections: changed_settings,
            changed_easy_sections: changed_easy,
            has_overwrites,
        }
    }
}

/// Fast single-pass string-aware JSON container nesting check (`{`/`[` vs `}`/`]`) that aborts
/// before `serde_json` allocates when nesting exceeds `max_depth` (`BUG-017` / `BUG-019`).
pub(crate) fn check_raw_json_depth(raw: &str, max_depth: usize) -> Result<(), CoreError> {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for &b in bytes {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(CoreError::InvalidInput(format!(
                        "JSON nesting exceeds depth {max_depth}"
                    )));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Iterative JSON nesting depth check (`BUG-019`: prevents stack overflow on deeply nested inputs).
pub fn check_json_depth_iterative(root: &Value, max_depth: usize) -> Result<(), CoreError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err(CoreError::InvalidInput(format!(
                "JSON nesting exceeds depth {max_depth}"
            )));
        }
        match node {
            Value::Array(arr) => {
                for item in arr {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for item in map.values() {
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum BoundedReadOutcome {
    Text(String),
    NotFound,
    LockedOrIo(String),
    RefusedSafety,
    Corrupt(String),
}

/// Distinguishes `NotFound`, transient `WinError 32` / I/O locks, refused symlinks/reparse points,
/// and oversized/non-UTF-8 corrupt payloads (`BUG-016`, `BUG-017`, `BUG-020`).
pub(crate) fn read_bounded_json_classified(path: &Path, max_bytes: usize) -> BoundedReadOutcome {
    if refuse_symlink_or_reparse(path).is_err() {
        return BoundedReadOutcome::RefusedSafety;
    }
    match probe_reparse_surrogate(path) {
        Ok(true) => return BoundedReadOutcome::RefusedSafety,
        Err(e) => return BoundedReadOutcome::LockedOrIo(e.to_string()),
        Ok(false) => {}
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return BoundedReadOutcome::NotFound;
        }
        Err(e) => return BoundedReadOutcome::LockedOrIo(e.to_string()),
    };
    if meta.file_type().is_symlink() {
        return BoundedReadOutcome::RefusedSafety;
    }
    if !meta.is_file() {
        return BoundedReadOutcome::LockedOrIo(format!("not a regular file: {}", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return BoundedReadOutcome::Corrupt(format!(
            "file exceeds {max_bytes} byte limit: {}",
            path.display()
        ));
    }
    let bytes = match read_file_with_retry(path, 8) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return BoundedReadOutcome::NotFound;
        }
        Err(e) => return BoundedReadOutcome::LockedOrIo(e.to_string()),
    };
    if bytes.len() > max_bytes {
        return BoundedReadOutcome::Corrupt(format!(
            "file exceeds {max_bytes} byte limit: {}",
            path.display()
        ));
    }
    match String::from_utf8(bytes) {
        Ok(text) => BoundedReadOutcome::Text(
            text.strip_prefix('\u{feff}')
                .unwrap_or(&text)
                .to_string(),
        ),
        Err(e) => BoundedReadOutcome::Corrupt(format!("invalid UTF-8: {e}")),
    }
}

/// Read a bounded regular UTF-8 JSON file with WinError 5/32 sharing-lock retry,
/// refusing symlinks/junctions and stripping an optional UTF-8 BOM.
pub fn read_bounded_json_file(path: &Path, max_bytes: usize) -> Result<String, CoreError> {
    match read_bounded_json_classified(path, max_bytes) {
        BoundedReadOutcome::Text(t) => Ok(t),
        BoundedReadOutcome::RefusedSafety => {
            refuse_symlink_or_reparse(path)?;
            Err(CoreError::Safety(ds5_safety::SafetyError::ReparsePointRefused(
                path.display().to_string(),
            )))
        }
        BoundedReadOutcome::Corrupt(msg) => Err(CoreError::InvalidInput(msg)),
        BoundedReadOutcome::NotFound => {
            Err(CoreError::Storage(format!("not found: {}", path.display())))
        }
        BoundedReadOutcome::LockedOrIo(msg) => Err(CoreError::Storage(msg)),
    }
}

struct TempFileDropGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileDropGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_file_with_retry(&self.path, 3);
        }
    }
}

/// Atomically write UTF-8 content bounded to `max_bytes` via a unique `PID + AtomicU64` `.ds5tmp`
/// sibling opened exclusively with `create_new(true)` + `sync_all()` + RAII cleanup guard +
/// `rename_with_retry` (`CONCURRENCY-007`).
pub fn atomic_write_json_file_bounded(
    path: &Path,
    content: &str,
    max_bytes: usize,
) -> Result<(), CoreError> {
    if content.len() > max_bytes {
        return Err(CoreError::InvalidInput(format!(
            "JSON payload ({} B) exceeds {max_bytes} B limit",
            content.len()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::Storage("missing parent directory".into()))?;
    ensure_safe_dir_all(parent)?;
    refuse_symlink_or_reparse(path)?;
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        return Err(CoreError::Storage(format!(
            "target path is a directory: {}",
            path.display()
        )));
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let pid = std::process::id();

    let (tmp_path, mut file) = {
        let mut opened = None;
        for _ in 0..32 {
            let seq = ATOMIC_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
            let cand = parent.join(format!(".{base_name}.{pid}.{seq}.ds5tmp"));
            refuse_symlink_or_reparse(&cand)?;
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cand)
            {
                Ok(fh) => {
                    opened = Some((cand, fh));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(CoreError::Storage(format!(
                        "create_new tmp {}: {e}",
                        cand.display()
                    )));
                }
            }
        }
        opened.ok_or_else(|| CoreError::Storage("failed allocating unique .ds5tmp file".into()))?
    };

    let mut drop_guard = TempFileDropGuard {
        path: tmp_path.clone(),
        armed: true,
    };

    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| CoreError::Storage(format!("write/fsync tmp: {e}")))?;
    drop(file);

    rename_with_retry(&tmp_path, path, 6)
        .map_err(|e| CoreError::Storage(format!("rename into {}: {e}", path.display())))?;
    drop_guard.armed = false;
    Ok(())
}

/// Atomically write UTF-8 content up to `MAX_CONFIG_BYTES` (512 KiB).
pub fn atomic_write_json_file(path: &Path, content: &str) -> Result<(), CoreError> {
    atomic_write_json_file_bounded(path, content, MAX_CONFIG_BYTES)
}

/// Sweep orphan `.ds5tmp` and legacy `.tmp.<pid>` files left behind in `dir` after a hard crash.
pub fn sweep_stale_tmp_files(dir: &Path) {
    if refuse_symlink_or_reparse(dir).is_err()
        || !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
    {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.starts_with('.')
            && (name.ends_with(".ds5tmp") || name.contains(".tmp."))
            && refuse_symlink_or_reparse(&p).is_ok()
            && fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
        {
            let _ = remove_file_with_retry(&p, 3);
        }
    }
}

/// Attempt to quarantine a corrupt JSON file atomically and remove the original file, returning
/// `true` ONLY when quarantine actually succeeded (`BUG-017`).
pub(crate) fn try_quarantine_corrupt_file(path: &Path) -> bool {
    if refuse_symlink_or_reparse(path).is_err()
        || probe_reparse_surrogate(path).unwrap_or(true)
    {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    if meta.len() <= 64 * 1024 * 1024 {
        if let Ok(bytes) = read_file_with_retry(path, 4)
            && write_unique_corrupt_backup(path, &bytes).is_ok()
        {
            return remove_file_with_retry(path, 6).is_ok()
                && !fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
        }
        false
    } else {
        let pid = std::process::id();
        let seq = ATOMIC_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let stem = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "corrupt".to_string());
        let cand = path.with_file_name(format!("{stem}.corrupt.{pid}.{seq}.bak"));
        refuse_symlink_or_reparse(&cand).is_ok() && rename_with_retry(path, &cand, 4).is_ok()
    }
}

/// Quarantine a corrupt JSON file atomically without clobbering prior backups (`CONCURRENCY-022`).
pub fn quarantine_corrupt_file(path: &Path) {
    let _ = try_quarantine_corrupt_file(path);
}

/// Auto-imports legacy Python v0.8.3 `<data_dir>/catalogs/user_scan_dirs.json` into
/// `settings.custom_scan_dirs` when `settings.custom_scan_dirs` is empty.
///
/// Refuses symlinks/reparse points and files exceeding `MAX_LEGACY_SCAN_DIRS_BYTES` (64 KiB),
/// strips whitespace, validates every entry via `validate_safe_game_dir` (rejecting UNC/device/
/// relative/control-char paths), deduplicates case-insensitively, and caps at `MAX_CUSTOM_SCAN_DIRS`.
/// Returns `true` if one or more legacy directories were imported.
pub fn import_legacy_user_scan_dirs(data_dir: &Path, settings: &mut AppSettings) -> bool {
    if !settings.custom_scan_dirs.is_empty() {
        return false;
    }
    let legacy_path = data_dir.join("catalogs").join("user_scan_dirs.json");
    let BoundedReadOutcome::Text(raw_json) =
        read_bounded_json_classified(&legacy_path, MAX_LEGACY_SCAN_DIRS_BYTES)
    else {
        return false;
    };
    if check_raw_json_depth(&raw_json, MAX_CONFIG_JSON_DEPTH).is_err() {
        return false;
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw_json) else {
        return false;
    };

    let mut imported: Vec<String> = Vec::new();
    let mut seen_norm: Vec<String> = Vec::new();
    for item in items {
        if imported.len() >= MAX_CUSTOM_SCAN_DIRS {
            break;
        }
        let Some(raw) = item.as_str() else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with(r"\\")
            || trimmed.starts_with("//")
            || trimmed.chars().any(is_disallowed_text_char)
        {
            continue;
        }
        if validate_safe_game_dir(Path::new(trimmed)).is_err() {
            continue;
        }
        let norm_key = trimmed
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if seen_norm.iter().any(|existing| existing == &norm_key) {
            continue;
        }
        seen_norm.push(norm_key);
        imported.push(trimmed.to_string());
    }

    if imported.is_empty() {
        return false;
    }
    settings.custom_scan_dirs = imported;
    true
}
