//! Tolerant v0.8.3-compatible settings, Easy-mode preferences (with DesktopPrefs BUG-006),
//! Auto-Chains, Zero-PII Config Backup + dry-run diff (QW-UI-04), iterative JSON depth check
//! (BUG-019), and forward-compat schema preservation (BUG-009/027).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ds5_audio::{HapticsConfig, MicDspConfig};
use ds5_safety::net::validate_port;
use ds5_safety::paths::{read_file_with_retry, rename_with_retry, write_unique_corrupt_backup};
use ds5_safety::pii::scrub_json_value;
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use ds5_telemetry::GyroActivationGate;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CoreError;

pub const CONFIG_BACKUP_KIND: &str = "dualsense_bridge_config_backup";
pub const MAX_CONFIG_BYTES: usize = 512 * 1024;
pub const MAX_CONFIG_JSON_DEPTH: usize = 16;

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

/// Validated Zero-PII desktop preferences preserved in Config Backup export/import (BUG-006).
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
                || k.chars().any(|c| c.is_control())
                || v.chars().any(|c| c.is_control())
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
    /// Auto-open Feel Playground drawer on first run until user dismisses or saves custom preset (QW-UI-01).
    #[serde(default = "default_true")]
    pub first_run_playground_open: bool,
    /// Portable Zero-PII desktop/hotkey preferences included in backup export/import (BUG-006).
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
    pub bt_auto_off_minutes: u16,
    #[serde(default = "default_hotkey_cycle")]
    pub hotkey_cycle_preset: String,
    #[serde(default = "default_hotkey_pause")]
    pub hotkey_toggle_pause: String,
    #[serde(default = "default_direct_hid_yield_games")]
    pub direct_hid_yield_games: Vec<String>,
    #[serde(default)]
    pub custom_scan_dirs: Vec<String>,
    /// Preserves unknown future-schema sections/fields intact across saves (BUG-009).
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
        validate_port(self.overlay_port, true)?;
        self.haptics.validate()?;
        self.mic_dsp.validate()?;
        // BUG-026: permit sticky 0.0 or finite [0.001, 86400.0]; reject NaN/Inf/negative.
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
        for bias in self.gyro_tare_by_device.values() {
            if !bias.iter().all(|v| v.is_finite() && v.abs() <= 50.0) {
                return Err(CoreError::InvalidInput(
                    "gyro_tare_by_device bias must be finite within +/-50 deg/s".into(),
                ));
            }
        }
        Ok(())
    }

    /// Tolerant parser that strips UTF-8 BOM, migrates legacy Python v0.8.3 nested keys
    /// (`theme`, `default_profile_id`, `dsx_udp`, `dsu`, `power_guardian`, `audio_haptics`,
    /// `desktop_prefs`), preserves future `schema_version` (BUG-027) and retains unknown
    /// future-schema subsystem sections in `extra` even when a nested enum is unrecognized (BUG-009).
    pub fn parse_tolerant(raw_json: &str) -> Result<Self, CoreError> {
        let trimmed = raw_json.strip_prefix('\u{feff}').unwrap_or(raw_json);
        let mut root: Value = serde_json::from_str(trimmed)
            .map_err(|e| CoreError::InvalidInput(format!("invalid settings JSON: {e}")))?;
        check_json_depth_iterative(&root, MAX_CONFIG_JSON_DEPTH)?;

        let Some(obj) = root.as_object_mut() else {
            return Err(CoreError::InvalidInput(
                "settings root must be object".into(),
            ));
        };

        // Migrate legacy Python v0.8.3 keys non-destructively when v1.0 flat keys are absent
        if !obj.contains_key("ui_theme")
            && let Some(t) = obj.get("theme").and_then(Value::as_str)
        {
            obj.insert("ui_theme".into(), Value::String(t.to_string()));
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
            if let Some(lp) = ah.get("lowpass_hz").and_then(Value::as_f64) {
                h.crossover_hz = lp.clamp(40.0, 500.0);
            }
            if let Some(g) = ah.get("haptic_gain").and_then(Value::as_f64) {
                h.haptics_gain = g.clamp(0.0, 4.0);
            }
            if let Some(rv) = ah.get("rumble_to_vcm").and_then(Value::as_f64) {
                h.rumble_vcm_gain = rv.clamp(0.0, 2.0);
            }
            if let Ok(hv) = serde_json::to_value(h) {
                obj.insert("haptics".into(), hv);
            }
        }

        if let Ok(parsed) = serde_json::from_value::<Self>(Value::Object(obj.clone()))
            && parsed.validate().is_ok()
        {
            return Ok(parsed);
        }

        // Forward-compat fallback (BUG-009): if a known enum field has an unrecognized future value
        // under `schema_version > 1`, preserve the raw section in `extra` while using safe runtime defaults.
        let preserved_schema = obj
            .get("schema_version")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1)
            .max(1);

        let mut preserved_future_sections = BTreeMap::new();
        for future_key in ["dsu_gyro_activation_gate", "haptics", "mic_dsp", "led_effects"] {
            if let Some(val) = obj.get(future_key).cloned() {
                let mut probe = serde_json::Map::new();
                probe.insert(future_key.to_string(), val.clone());
                if serde_json::from_value::<Self>(Value::Object(probe)).is_err() {
                    obj.remove(future_key);
                    preserved_future_sections.insert(format!("_future_{future_key}"), val);
                }
            }
        }
        let mut parsed: Self = serde_json::from_value(Value::Object(obj.clone()))
            .map_err(|e| CoreError::InvalidInput(format!("tolerant settings parse failed: {e}")))?;
        parsed.schema_version = preserved_schema;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupImportMode {
    #[default]
    Merge,
    Replace,
}

/// Dry-run overwrite diff preview surfaced before destructive config import (QW-UI-04, BUG-006/007).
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

    pub fn to_scrubbed_json(&self) -> Result<String, CoreError> {
        let val = serde_json::to_value(self)
            .map_err(|e| CoreError::Storage(format!("backup serialize failed: {e}")))?;
        let scrubbed = scrub_json_value(&val);
        serde_json::to_string_pretty(&scrubbed)
            .map_err(|e| CoreError::Storage(format!("backup format failed: {e}")))
    }

    /// Strict parser with UTF-8 BOM tolerance, schema_version ceiling check, and iterative JSON
    /// depth check (BUG-019) BEFORE deserialization.
    pub fn from_json_str(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        if trimmed.len() > MAX_CONFIG_BYTES {
            return Err(CoreError::InvalidInput(
                "config backup exceeds maximum size".into(),
            ));
        }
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
        parsed.settings.validate()?;
        parsed.easy_mode.validate()?;
        Ok(parsed)
    }

    /// Compute dry-run diff preview against live state before applying import (QW-UI-04).
    pub fn compute_diff(
        &self,
        current_settings: &AppSettings,
        current_easy: &EasyModeState,
        current_disk_profile_ids: &[String],
        mode: BackupImportMode,
    ) -> BackupImportDiff {
        let existing: BTreeSet<String> = current_disk_profile_ids.iter().cloned().collect();
        let mut incoming = BTreeSet::new();
        let mut added = Vec::new();
        let mut updated = Vec::new();
        for p in &self.profiles {
            if let Some(id) = p.get("id").and_then(Value::as_str) {
                incoming.insert(id.to_string());
                if existing.contains(id) {
                    updated.push(id.to_string());
                } else {
                    added.push(id.to_string());
                }
            }
        }
        let removed: Vec<String> = if mode == BackupImportMode::Replace {
            existing.difference(&incoming).cloned().collect()
        } else {
            Vec::new()
        };

        let mut changed_settings = Vec::new();
        if self.settings.haptics != current_settings.haptics {
            changed_settings.push("haptics".to_string());
        }
        if self.settings.mic_dsp != current_settings.mic_dsp {
            changed_settings.push("mic_dsp".to_string());
        }
        if self.settings.overlay_port != current_settings.overlay_port
            || self.settings.overlay_enabled != current_settings.overlay_enabled
        {
            changed_settings.push("overlay".to_string());
        }
        if self.settings.dsu_enabled != current_settings.dsu_enabled
            || self.settings.dsu_gyro_activation_gate != current_settings.dsu_gyro_activation_gate
            || (self.settings.dsu_gyro_deadzone_dps - current_settings.dsu_gyro_deadzone_dps).abs()
                > 1e-6
        {
            changed_settings.push("dsu".to_string());
        }
        if self.settings.dsx_udp_enabled != current_settings.dsx_udp_enabled
            || (self.settings.dsx_ttl_seconds - current_settings.dsx_ttl_seconds).abs() > 1e-6
        {
            changed_settings.push("dsx".to_string());
        }

        let mut changed_easy = Vec::new();
        if self.easy_mode.preset != current_easy.preset
            || self.easy_mode.trigger_strength_pct != current_easy.trigger_strength_pct
            || self.easy_mode.haptics_strength_pct != current_easy.haptics_strength_pct
        {
            changed_easy.push("easy_preset".to_string());
        }
        if self.easy_mode.desktop_prefs != current_easy.desktop_prefs {
            changed_easy.push("desktop_prefs".to_string());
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

/// Iterative JSON nesting depth check (BUG-019: prevents stack overflow on deeply nested inputs).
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

/// Read a bounded regular UTF-8 JSON file with WinError 5/32 sharing-lock retry,
/// refusing symlinks/junctions and stripping an optional UTF-8 BOM.
pub fn read_bounded_json_file(path: &Path, max_bytes: usize) -> Result<String, CoreError> {
    refuse_symlink_or_reparse(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CoreError::Storage(format!("stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(CoreError::Storage(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() as usize > max_bytes {
        return Err(CoreError::Storage(format!(
            "file exceeds {max_bytes} byte limit: {}",
            path.display()
        )));
    }
    let bytes = read_file_with_retry(path, 8)
        .map_err(|e| CoreError::Storage(format!("read {}: {e}", path.display())))?;
    let text = String::from_utf8(bytes)
        .map_err(|e| CoreError::InvalidInput(format!("utf8 {}: {e}", path.display())))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

/// Atomically write UTF-8 content via sibling `.tmp` + `sync_all` + jittered `rename_with_retry`,
/// cleaning up the `.tmp` file if `rename_with_retry` fails (W5-2-F03).
pub fn atomic_write_json_file(path: &Path, content: &str) -> Result<(), CoreError> {
    if content.len() > MAX_CONFIG_BYTES {
        return Err(CoreError::InvalidInput(
            "JSON payload exceeds max size".into(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::Storage("missing parent directory".into()))?;
    ensure_safe_dir_all(parent)?;
    refuse_symlink_or_reparse(path)?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config"),
        std::process::id()
    );
    let tmp_path: PathBuf = parent.join(tmp_name);
    refuse_symlink_or_reparse(&tmp_path)?;
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| CoreError::Storage(format!("create tmp {}: {e}", tmp_path.display())))?;
        if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Storage(format!("write/fsync tmp: {e}")));
        }
    }
    if let Err(e) = rename_with_retry(&tmp_path, path, 6) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Storage(format!(
            "rename into {}: {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Sweep orphan `.tmp.<pid>` files left behind in `dir` after a hard `TerminateProcess` crash.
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
            && name.contains(".tmp.")
            && refuse_symlink_or_reparse(&p).is_ok()
            && fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
        {
            let _ = fs::remove_file(&p);
        }
    }
}

/// Quarantine a corrupt JSON file atomically without clobbering prior backups (CONCURRENCY-022).
pub fn quarantine_corrupt_file(path: &Path) {
    if refuse_symlink_or_reparse(path).is_err()
        || !fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
    {
        return;
    }
    if let Ok(bytes) = fs::read(path)
        && write_unique_corrupt_backup(path, &bytes).is_ok()
    {
        let _ = fs::remove_file(path);
    }
}
