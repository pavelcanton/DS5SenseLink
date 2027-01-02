//! v0.8.3-compatible DualSense profile repository with Trigger Opcode Firewall,
//! NTFS case-insensitive uniqueness (`BUG-015`), 64 KiB / depth-16 / 1,024-profile caps &
//! `DeckOverrides`/BiDi/hardware validation (`BUG-017`), and O(1) `SharedList` caching (`PERF-003`).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ds5_protocol::constants::{LedBrightness, MuteLedMode};
use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_safety::SafetyError;
use ds5_safety::paths::{is_windows_reserved_filename, remove_file_with_retry};
use ds5_safety::reparse::refuse_symlink_or_reparse;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{
    BoundedReadOutcome, MAX_CONFIG_JSON_DEPTH, atomic_write_json_file_bounded,
    check_json_depth_iterative, check_raw_json_depth, read_bounded_json_classified,
    try_quarantine_corrupt_file,
};
pub use crate::error::sanitize_profile_id;
use crate::error::{CoreError, SharedList, is_disallowed_text_char};

pub const MAX_PROFILE_JSON_BYTES: usize = 64 * 1024;
pub const MAX_DISK_PROFILES: usize = 1024;

const VALID_PROFILE_LED_MODES: &[&str] = &[
    "static",
    "battery",
    "charging_pulse",
    "audio_reactive",
    "audio_pulse",
    "trigger_heat",
    "rainbow",
];

/// Release-gated trigger shift / preset cycle actions for Edge back paddles and touchpad zones
/// (`QW-FEAT-02`: strictly zero `SendInput`, zero keyboard hooks, zero virtual drivers).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeckAction {
    #[default]
    None,
    /// Temporarily shift L2/R2 trigger resistance when released (`l2 < 16 && r2 < 16`).
    TriggerShift {
        left_trigger: Option<TriggerEffect>,
        right_trigger: Option<TriggerEffect>,
        #[serde(default)]
        label: String,
    },
    /// Cycle through a list of official trigger presets on button/zone release edge.
    CycleTriggerPreset {
        #[serde(default)]
        presets: Vec<String>,
    },
}

/// Optional per-profile hardware deck overrides for DualSense Edge paddles & touchpad L/R zones (`QW-FEAT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeckOverrides {
    #[serde(default)]
    pub edge_left_paddle: DeckAction,
    #[serde(default)]
    pub edge_right_paddle: DeckAction,
    #[serde(default)]
    pub touchpad_left_zone: DeckAction,
    #[serde(default)]
    pub touchpad_right_zone: DeckAction,
}

impl DeckOverrides {
    pub fn validate(&self) -> Result<(), CoreError> {
        for action in [
            &self.edge_left_paddle,
            &self.edge_right_paddle,
            &self.touchpad_left_zone,
            &self.touchpad_right_zone,
        ] {
            match action {
                DeckAction::None => {}
                DeckAction::TriggerShift {
                    left_trigger,
                    right_trigger,
                    label,
                } => {
                    if label.chars().count() > 128 || label.chars().any(is_disallowed_text_char) {
                        return Err(CoreError::InvalidInput(
                            "DeckOverrides TriggerShift.label exceeds 128 chars or contains disallowed characters".into(),
                        ));
                    }
                    if let Some(lt) = left_trigger {
                        lt.encode(false)?;
                    }
                    if let Some(rt) = right_trigger {
                        rt.encode(false)?;
                    }
                }
                DeckAction::CycleTriggerPreset { presets } => {
                    if presets.is_empty() || presets.len() > 32 {
                        return Err(CoreError::InvalidInput(
                            "DeckOverrides CycleTriggerPreset.presets must contain 1..=32 preset IDs".into(),
                        ));
                    }
                    for preset in presets {
                        let clean = sanitize_profile_id(preset)?;
                        if preset != &clean {
                            return Err(CoreError::InvalidInput(
                                "DeckOverrides CycleTriggerPreset entry must not have leading/trailing whitespace".into(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileOrigin {
    Builtin,
    BuiltinOverride,
    Custom,
}

fn transliterate_cyrillic(ch: char) -> Option<&'static str> {
    match ch {
        'а' | 'А' => Some("a"),
        'б' | 'Б' => Some("b"),
        'в' | 'В' => Some("v"),
        'г' | 'Г' => Some("g"),
        'д' | 'Д' => Some("d"),
        'е' | 'Е' | 'ё' | 'Ё' => Some("e"),
        'ж' | 'Ж' => Some("zh"),
        'з' | 'З' => Some("z"),
        'и' | 'И' | 'й' | 'Й' => Some("i"),
        'к' | 'К' => Some("k"),
        'л' | 'Л' => Some("l"),
        'м' | 'М' => Some("m"),
        'н' | 'Н' => Some("n"),
        'о' | 'О' => Some("o"),
        'п' | 'П' => Some("p"),
        'р' | 'Р' => Some("r"),
        'с' | 'С' => Some("s"),
        'т' | 'Т' => Some("t"),
        'у' | 'У' => Some("u"),
        'ф' | 'Ф' => Some("f"),
        'х' | 'Х' => Some("kh"),
        'ц' | 'Ц' => Some("ts"),
        'ч' | 'Ч' => Some("ch"),
        'ш' | 'Ш' => Some("sh"),
        'щ' | 'Щ' => Some("shch"),
        'ъ' | 'Ъ' | 'ь' | 'Ь' => Some(""),
        'ы' | 'Ы' => Some("y"),
        'э' | 'Э' => Some("e"),
        'ю' | 'Ю' => Some("yu"),
        'я' | 'Я' => Some("ya"),
        _ => None,
    }
}

fn fnv1a_64_hex8(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in input.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", (hash ^ (hash >> 32)) as u32)
}

/// Derive a valid, NTFS-safe, collision-free ASCII `profile_id` (`<= 48` chars) from any
/// human profile display name (ASCII, Russian Cyrillic, or arbitrary Unicode) (`W5-3-F01`).
pub fn derive_unique_profile_slug(raw_name: &str, existing_ids: &[String]) -> String {
    let trimmed = raw_name.trim();
    let mut raw_slug = String::new();
    let mut last_sep = true;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            raw_slug.push(ch.to_ascii_lowercase());
            last_sep = false;
        } else if let Some(lat) = transliterate_cyrillic(ch) {
            if !lat.is_empty() {
                raw_slug.push_str(lat);
                last_sep = false;
            }
        } else if !last_sep {
            raw_slug.push('_');
            last_sep = true;
        }
    }
    let cleaned = raw_slug.trim_matches(['_', '-']);
    let hash8 = fnv1a_64_hex8(trimmed);
    let mut base = if cleaned.is_empty() || is_windows_reserved_filename(cleaned) {
        format!("profile_{hash8}")
    } else {
        cleaned.chars().take(38).collect::<String>()
    };
    while base.ends_with(['_', '-']) {
        base.pop();
    }
    if base.is_empty() || is_windows_reserved_filename(&base) {
        base = format!("profile_{hash8}");
    }

    let is_taken = |cand: &str| -> bool {
        existing_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(cand))
    };

    if !is_taken(&base) {
        return base;
    }
    let stem_short: String = base.chars().take(38).collect();
    let hashed = format!("{stem_short}_{hash8}");
    if !is_taken(&hashed) {
        return hashed;
    }
    for n in 2u32..=9999 {
        let suffix = format!("_{n}");
        let max_stem = 48usize.saturating_sub(suffix.len());
        let prefix: String = base.chars().take(max_stem).collect();
        let cand = format!("{prefix}{suffix}");
        if !is_taken(&cand) {
            return cand;
        }
    }
    format!("profile_{hash8}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerConfig {
    #[serde(default)]
    pub mode: TriggerMode,
    #[serde(default)]
    pub position: u8,
    #[serde(default = "default_end_pos")]
    pub end_position: u8,
    #[serde(default)]
    pub strength: u8,
    #[serde(default = "default_snap")]
    pub snap_force: u8,
    #[serde(default = "default_freq")]
    pub frequency: u8,
    #[serde(default = "default_first_foot")]
    pub first_foot: u8,
    #[serde(default = "default_second_foot")]
    pub second_foot: u8,
    #[serde(default = "default_amp_a")]
    pub amplitude_a: u8,
    #[serde(default = "default_amp_b")]
    pub amplitude_b: u8,
    #[serde(default = "default_period")]
    pub period: u8,
    #[serde(default)]
    pub zones: Option<[u8; 10]>,
}

fn default_end_pos() -> u8 {
    6
}
fn default_snap() -> u8 {
    4
}
fn default_freq() -> u8 {
    20
}
fn default_first_foot() -> u8 {
    2
}
fn default_second_foot() -> u8 {
    5
}
fn default_amp_a() -> u8 {
    4
}
fn default_amp_b() -> u8 {
    7
}
fn default_period() -> u8 {
    4
}

impl Default for TriggerConfig {
    fn default() -> Self {
        Self::from_effect(&TriggerEffect::off())
    }
}

impl TriggerConfig {
    pub fn from_effect(eff: &TriggerEffect) -> Self {
        Self {
            mode: eff.mode,
            position: eff.position,
            end_position: eff.end_position,
            strength: eff.strength,
            snap_force: eff.snap_force,
            frequency: eff.frequency,
            first_foot: eff.first_foot,
            second_foot: eff.second_foot,
            amplitude_a: eff.amplitude_a,
            amplitude_b: eff.amplitude_b,
            period: eff.period,
            zones: eff.zones,
        }
    }

    pub fn to_effect(&self) -> Result<TriggerEffect, CoreError> {
        let eff = TriggerEffect {
            mode: self.mode,
            position: self.position,
            end_position: self.end_position,
            strength: self.strength,
            snap_force: self.snap_force,
            frequency: self.frequency,
            first_foot: self.first_foot,
            second_foot: self.second_foot,
            amplitude_a: self.amplitude_a,
            amplitude_b: self.amplitude_b,
            period: self.period,
            zones: self.zones,
        };
        eff.encode(true)?;
        Ok(eff)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub left_trigger: TriggerConfig,
    #[serde(default)]
    pub right_trigger: TriggerConfig,
    #[serde(default = "default_rgb", alias = "led_rgb")]
    pub lightbar_rgb: [u8; 3],
    #[serde(default = "default_player_leds")]
    pub player_leds: u8,
    #[serde(default)]
    pub mute_led: u8,
    #[serde(default = "default_true")]
    pub preserve_audio_haptics: bool,
    #[serde(default)]
    pub speaker_volume: Option<u8>,
    #[serde(default)]
    pub headphone_volume: Option<u8>,
    #[serde(default)]
    pub mic_volume: Option<u8>,
    #[serde(default)]
    pub audio_control: Option<u8>,
    #[serde(default)]
    pub audio_control2: Option<u8>,
    #[serde(default)]
    pub led_brightness: Option<u8>,
    #[serde(default)]
    pub motor_power_reduction: Option<u8>,
    #[serde(default)]
    pub haptic_lpf: bool,
    #[serde(default)]
    pub led_mode: Option<String>,
    /// Optional per-profile Edge paddle & touchpad-zone trigger overrides (`QW-FEAT-02`, Zero-SendInput).
    #[serde(default)]
    pub deck_overrides: Option<DeckOverrides>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn default_rgb() -> [u8; 3] {
    [0, 112, 243]
}
fn default_player_leds() -> u8 {
    0x04
}
fn default_true() -> bool {
    true
}

impl ProfileConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        let clean_id = sanitize_profile_id(&self.id)?;
        if self.id != clean_id {
            return Err(CoreError::InvalidInput(
                "profile.id must not contain leading or trailing whitespace".into(),
            ));
        }
        if self.name.trim().is_empty()
            || self.name.chars().count() > 80
            || self.name.chars().any(is_disallowed_text_char)
        {
            return Err(CoreError::InvalidInput("invalid profile name".into()));
        }
        if self.description.chars().count() > 240
            || self.description.chars().any(is_disallowed_text_char)
        {
            return Err(CoreError::InvalidInput(
                "invalid profile description".into(),
            ));
        }
        if self.player_leds > 0x1F || self.mute_led > 2 {
            return Err(CoreError::InvalidInput(
                "invalid player_leds or mute_led".into(),
            ));
        }
        if self.headphone_volume.is_some_and(|v| v > 127)
            || self.mic_volume.is_some_and(|v| v > 64)
            || self.led_brightness.is_some_and(|v| v > 2)
        {
            return Err(CoreError::InvalidInput(
                "hardware control value out of range".into(),
            ));
        }
        if let Some(ref lm) = self.led_mode
            && !VALID_PROFILE_LED_MODES.contains(&lm.as_str())
        {
            return Err(CoreError::InvalidInput(format!(
                "invalid profile led_mode '{lm}'"
            )));
        }
        self.left_trigger.to_effect()?;
        self.right_trigger.to_effect()?;
        if let Some(ref deck_ov) = self.deck_overrides {
            deck_ov.validate()?;
        }
        for v in self.extra.values() {
            check_json_depth_iterative(v, MAX_CONFIG_JSON_DEPTH.saturating_sub(1))?;
        }
        Ok(())
    }

    pub fn to_output_command(&self) -> Result<OutputCommand, CoreError> {
        // BUG-017: validate all fields before conversion so out-of-range mute_led/led_brightness/volumes
        // are NEVER silently coerced.
        self.validate()?;
        let lt = self.left_trigger.to_effect()?;
        let rt = self.right_trigger.to_effect()?;
        let allow_unofficial = lt.mode.is_unofficial() || rt.mode.is_unofficial();
        let mut cmd = OutputCommand::new();
        cmd.left_trigger = Some(lt);
        cmd.right_trigger = Some(rt);
        cmd.lightbar_rgb = Some(self.lightbar_rgb);
        cmd.player_leds = Some(self.player_leds);
        cmd.led_brightness = match self.led_brightness {
            None | Some(0) => LedBrightness::High,
            Some(1) => LedBrightness::Medium,
            Some(2) => LedBrightness::Low,
            Some(other) => {
                return Err(CoreError::InvalidInput(format!(
                    "led_brightness out of range: {other}"
                )));
            }
        };
        cmd.explicit_led_brightness = self.led_brightness.is_some();
        cmd.mute_led = Some(match self.mute_led {
            0 => MuteLedMode::Off,
            1 => MuteLedMode::On,
            2 => MuteLedMode::Pulse,
            other => {
                return Err(CoreError::InvalidInput(format!(
                    "mute_led out of range: {other}"
                )));
            }
        });
        cmd.speaker_volume = self.speaker_volume;
        cmd.headphone_volume = self.headphone_volume;
        cmd.mic_volume = self.mic_volume;
        cmd.audio_control = self.audio_control;
        cmd.audio_control2 = self.audio_control2;
        cmd.motor_power_reduction = self.motor_power_reduction;
        cmd.haptic_lpf = Some(self.haptic_lpf);
        cmd.preserve_audio_haptics = Some(self.preserve_audio_haptics);
        cmd.allow_unofficial_triggers = allow_unofficial;
        cmd.validate()?;
        Ok(cmd)
    }
}

pub fn builtin_profiles() -> BTreeMap<String, ProfileConfig> {
    let mut map = BTreeMap::new();
    let specs = [
        (
            "default",
            "Default Balanced",
            "Neutral triggers, PS Blue lightbar, audio-haptics preserved.",
            TriggerEffect::off(),
            TriggerEffect::off(),
            [0, 112, 243],
            0x04,
        ),
        (
            "fps_shooter",
            "FPS Tactical Rifle",
            "Crisp ADS resistance on L2 + sharp weapon snap on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 4,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 5,
                strength: 7,
                ..TriggerEffect::off()
            },
            [230, 57, 70],
            0x0A,
        ),
        (
            "racing_sim",
            "Racing Brake & ABS",
            "Progressive 10-zone brake pedal on L2 + 28 Hz ABS vibration on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                zones: Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 8]),
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Vibration,
                position: 4,
                strength: 6,
                frequency: 28,
                ..TriggerEffect::off()
            },
            [16, 185, 129],
            0x15,
        ),
        (
            "bow_adventure",
            "Bow & Adventure",
            "Smooth focus pull on L2 + bow draw & snap release on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 3,
                strength: 3,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Bow,
                position: 1,
                end_position: 7,
                strength: 6,
                snap_force: 7,
                ..TriggerEffect::off()
            },
            [245, 158, 11],
            0x04,
        ),
        (
            "cyberpunk_2077",
            "Cyberpunk 2077 (Auto-Profile)",
            "Heavy cyber-optic ADS on L2 + rapid SMG machine recoil on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 5,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Machine,
                position: 2,
                end_position: 8,
                amplitude_a: 3,
                amplitude_b: 7,
                frequency: 30,
                period: 3,
                ..TriggerEffect::off()
            },
            [6, 182, 212],
            0x11,
        ),
        (
            "spiderman_pc",
            "Marvel's Spider-Man (Auto-Profile)",
            "Elastic web-swing resistance on R2 + soft zip on L2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 3,
                strength: 4,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Bow,
                position: 2,
                end_position: 8,
                strength: 5,
                snap_force: 6,
                ..TriggerEffect::off()
            },
            [220, 38, 38],
            0x0E,
        ),
        (
            "tlou_stealth",
            "The Last of Us / Stealth Action",
            "Steady aim resistance on L2 + crisp bow/revolver on R2 (BT fallback).",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 4,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Bow,
                position: 2,
                end_position: 7,
                strength: 6,
                snap_force: 7,
                ..TriggerEffect::off()
            },
            [132, 204, 22],
            0x04,
        ),
        (
            "rdr2_western",
            "RDR2 Western Revolver & Bow",
            "Heavy Dead-Eye aim pull on L2 + single-action revolver break on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 1,
                strength: 5,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 3,
                end_position: 6,
                strength: 8,
                ..TriggerEffect::off()
            },
            [185, 28, 28],
            0x11,
        ),
        (
            "gta_action",
            "GTA V / GTA VI Action & Driving",
            "Progressive brake/ADS on L2 + responsive weapon/throttle resistance on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                zones: Some([0, 1, 2, 3, 4, 4, 5, 6, 6, 7]),
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 6,
                strength: 6,
                ..TriggerEffect::off()
            },
            [249, 115, 22],
            0x0A,
        ),
        (
            "survival_horror",
            "Survival Horror (SH2 / Alan Wake 2 / Dead Space)",
            "Tense heavy aim on L2 + deliberate firearm snap on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 6,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 3,
                end_position: 6,
                strength: 7,
                ..TriggerEffect::off()
            },
            [147, 51, 234],
            0x04,
        ),
        (
            "action_rpg",
            "Action RPG (GoW / Witcher / FFXVI / Expedition 33)",
            "Tactile guard/parry resistance on L2 + weighty strike feedback on R2.",
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 5,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 3,
                strength: 6,
                ..TriggerEffect::off()
            },
            [59, 130, 246],
            0x0E,
        ),
        (
            "melee_souls",
            "Souls & Heavy Melee (Elden Ring / Wukong)",
            "Crisp parry wall on L2 + charged heavy attack resistance on R2.",
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 4,
                strength: 6,
                ..TriggerEffect::off()
            },
            TriggerEffect {
                mode: TriggerMode::Feedback,
                zones: Some([0, 0, 2, 3, 4, 5, 6, 7, 8, 8]),
                ..TriggerEffect::off()
            },
            [234, 179, 8],
            0x15,
        ),
    ];

    for (id, name, desc, lt, rt, rgb, player_leds) in specs {
        map.insert(
            id.to_string(),
            ProfileConfig {
                id: id.to_string(),
                name: name.to_string(),
                description: desc.to_string(),
                left_trigger: TriggerConfig::from_effect(&lt),
                right_trigger: TriggerConfig::from_effect(&rt),
                lightbar_rgb: rgb,
                player_leds,
                mute_led: 0,
                preserve_audio_haptics: true,
                speaker_volume: None,
                headphone_volume: None,
                mic_volume: None,
                audio_control: None,
                audio_control2: None,
                led_brightness: None,
                motor_power_reduction: None,
                haptic_lpf: false,
                led_mode: None,
                deck_overrides: None,
                extra: BTreeMap::new(),
            },
        );
    }
    map
}

#[derive(Default)]
struct CachedProfileLists {
    profiles: Option<SharedList<ProfileConfig>>,
    ids: Option<SharedList<String>>,
}

pub struct ProfileStore {
    dir: Option<PathBuf>,
    builtins: BTreeMap<String, ProfileConfig>,
    profiles: BTreeMap<String, ProfileConfig>,
    disk_ids: BTreeSet<String>,
    raw_disk_json: BTreeMap<String, String>,
    quarantined_files: Vec<String>,
    cache: RefCell<CachedProfileLists>,
}

impl ProfileStore {
    /// Pure in-memory store preloaded with built-in profiles (zero filesystem access).
    pub fn in_memory_builtins() -> Self {
        let builtins = builtin_profiles();
        Self {
            dir: None,
            profiles: builtins.clone(),
            builtins,
            disk_ids: BTreeSet::new(),
            raw_disk_json: BTreeMap::new(),
            quarantined_files: Vec::new(),
            cache: RefCell::new(CachedProfileLists::default()),
        }
    }

    pub fn open(dir: impl AsRef<Path>) -> Result<Self, CoreError> {
        let dir = dir.as_ref().to_path_buf();
        refuse_symlink_or_reparse(&dir)?;
        if let Ok(meta) = fs::symlink_metadata(&dir)
            && !meta.is_dir()
        {
            return Err(CoreError::Storage(format!(
                "profile path is not a directory: {}",
                dir.display()
            )));
        }
        let builtins = builtin_profiles();
        let mut store = Self {
            dir: Some(dir),
            profiles: builtins.clone(),
            builtins,
            disk_ids: BTreeSet::new(),
            raw_disk_json: BTreeMap::new(),
            quarantined_files: Vec::new(),
            cache: RefCell::new(CachedProfileLists::default()),
        };
        store.load_disk_profiles()?;
        Ok(store)
    }

    fn invalidate_cache(&mut self) {
        let mut c = self.cache.borrow_mut();
        c.profiles = None;
        c.ids = None;
    }

    /// Returns `Some(existing_id)` if `candidate` differs in casing from an existing profile key
    /// (`builtins` or `disk_ids`) that maps to the same case-insensitive NTFS filename (`BUG-015`).
    fn find_case_collision(&self, candidate: &str) -> Option<&str> {
        self.profiles
            .keys()
            .find(|k| k.as_str() != candidate && k.eq_ignore_ascii_case(candidate))
            .map(String::as_str)
    }

    fn load_disk_profiles(&mut self) -> Result<(), CoreError> {
        let Some(ref dir) = self.dir else {
            return Ok(());
        };
        refuse_symlink_or_reparse(dir)?;
        if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            return Ok(());
        }
        let entries = fs::read_dir(dir)
            .map_err(|e| CoreError::Storage(format!("read_dir {}: {e}", dir.display())))?;
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            })
            .take(MAX_DISK_PROFILES * 2 + 64)
            .collect();
        paths.sort();

        for path in paths {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();

            let text = match read_bounded_json_classified(&path, MAX_PROFILE_JSON_BYTES) {
                BoundedReadOutcome::Text(t) => t,
                // BUG-017: never quarantine or report refused symlinks or transient WinError 32 locks!
                BoundedReadOutcome::RefusedSafety
                | BoundedReadOutcome::NotFound
                | BoundedReadOutcome::LockedOrIo(_) => continue,
                BoundedReadOutcome::Corrupt(_) => {
                    if try_quarantine_corrupt_file(&path)
                        && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    {
                        self.quarantined_files.push(name.to_string());
                    }
                    continue;
                }
            };

            let loaded = (|| -> Result<ProfileConfig, CoreError> {
                check_raw_json_depth(&text, MAX_CONFIG_JSON_DEPTH)?;
                let val: Value = serde_json::from_str(&text)
                    .map_err(|e| CoreError::InvalidInput(format!("parse profile JSON: {e}")))?;
                check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)?;
                let profile: ProfileConfig = serde_json::from_value(val)
                    .map_err(|e| CoreError::InvalidInput(format!("parse profile schema: {e}")))?;
                profile.validate()?;
                if profile.id != stem {
                    return Err(CoreError::InvalidInput(format!(
                        "profile id '{}' != filename stem '{stem}'",
                        profile.id
                    )));
                }
                if let Some(existing) = self.find_case_collision(&profile.id) {
                    return Err(CoreError::InvalidInput(format!(
                        "profile id '{}' collides case-insensitively with '{existing}'",
                        profile.id
                    )));
                }
                profile.to_output_command()?;
                Ok(profile)
            })();

            match loaded {
                Ok(p) => {
                    if !self.disk_ids.contains(&p.id) && self.disk_ids.len() >= MAX_DISK_PROFILES {
                        // Enforce max custom disk profile count without deleting valid files.
                        continue;
                    }
                    self.disk_ids.insert(p.id.clone());
                    self.raw_disk_json.insert(p.id.clone(), text);
                    self.profiles.insert(p.id.clone(), p);
                }
                Err(_) => {
                    if try_quarantine_corrupt_file(&path)
                        && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    {
                        self.quarantined_files.push(name.to_string());
                    }
                }
            }
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn list(&self) -> Vec<&ProfileConfig> {
        self.profiles.values().collect()
    }

    /// O(1) `Arc`-backed profile collection for 125 Hz snapshots (`PERF-003`).
    pub(crate) fn shared_profiles(&self) -> SharedList<ProfileConfig> {
        let mut c = self.cache.borrow_mut();
        if let Some(ref list) = c.profiles {
            return list.clone();
        }
        let built = SharedList::new(self.profiles.values().cloned().collect());
        c.profiles = Some(built.clone());
        built
    }

    /// O(1) `Arc`-backed profile ID collection for 125 Hz snapshots (`PERF-003`).
    pub(crate) fn shared_profile_ids(&self) -> SharedList<String> {
        let mut c = self.cache.borrow_mut();
        if let Some(ref ids) = c.ids {
            return ids.clone();
        }
        let built = SharedList::new(self.profiles.keys().cloned().collect());
        c.ids = Some(built.clone());
        built
    }

    pub fn get(&self, id: &str) -> Result<&ProfileConfig, CoreError> {
        let clean = sanitize_profile_id(id)?;
        if id != clean {
            return Err(CoreError::InvalidInput(
                "profile_id must not contain leading or trailing whitespace".into(),
            ));
        }
        self.profiles
            .get(&clean)
            .ok_or(CoreError::ProfileNotFound(clean))
    }

    /// Returns the `ProfileOrigin` for a sanitized, existing profile ID (`BUG-017`).
    pub fn origin(&self, id: &str) -> Result<ProfileOrigin, CoreError> {
        let clean = sanitize_profile_id(id)?;
        if id != clean {
            return Err(CoreError::InvalidInput(
                "profile_id must not contain leading or trailing whitespace".into(),
            ));
        }
        if !self.profiles.contains_key(&clean) {
            return Err(CoreError::ProfileNotFound(clean));
        }
        let is_builtin = self.builtins.contains_key(&clean);
        let is_disk = self.disk_ids.contains(&clean);
        Ok(match (is_builtin, is_disk) {
            (true, false) => ProfileOrigin::Builtin,
            (true, true) => ProfileOrigin::BuiltinOverride,
            (false, _) => ProfileOrigin::Custom,
        })
    }

    pub fn quarantined_files(&self) -> &[String] {
        &self.quarantined_files
    }

    pub fn save(&mut self, profile: ProfileConfig) -> Result<(), CoreError> {
        profile.validate()?;
        if let Some(existing) = self.find_case_collision(&profile.id) {
            return Err(CoreError::InvalidInput(format!(
                "profile_id '{}' collides case-insensitively with existing profile '{existing}'",
                profile.id
            )));
        }
        if !self.disk_ids.contains(&profile.id) && self.disk_ids.len() >= MAX_DISK_PROFILES {
            return Err(CoreError::InvalidInput(format!(
                "maximum disk profile count ({MAX_DISK_PROFILES}) reached"
            )));
        }
        profile.to_output_command()?;
        let val = serde_json::to_value(&profile)
            .map_err(|e| CoreError::Storage(format!("serialize profile value: {e}")))?;
        check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)?;
        let json = serde_json::to_string_pretty(&val)
            .map_err(|e| CoreError::Storage(format!("serialize profile: {e}")))?;
        if json.len() > MAX_PROFILE_JSON_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "profile JSON ({} B) exceeds {MAX_PROFILE_JSON_BYTES} B cap",
                json.len()
            )));
        }
        if let Some(ref dir) = self.dir {
            let dest = dir.join(format!("{}.json", profile.id));
            atomic_write_json_file_bounded(&dest, &json, MAX_PROFILE_JSON_BYTES)?;
        }
        self.disk_ids.insert(profile.id.clone());
        self.raw_disk_json.insert(profile.id.clone(), json);
        self.profiles.insert(profile.id.clone(), profile);
        self.invalidate_cache();
        Ok(())
    }

    /// Save validated raw profile JSON verbatim (used by crash-safe replace rollback, `BUG-030`).
    pub fn save_raw_json(&mut self, id: &str, raw_json: &str) -> Result<(), CoreError> {
        let clean = sanitize_profile_id(id)?;
        if id != clean {
            return Err(CoreError::InvalidInput(
                "profile_id must not contain leading or trailing whitespace".into(),
            ));
        }
        if raw_json.len() > MAX_PROFILE_JSON_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "raw profile JSON ({} B) exceeds {MAX_PROFILE_JSON_BYTES} B cap",
                raw_json.len()
            )));
        }
        check_raw_json_depth(raw_json, MAX_CONFIG_JSON_DEPTH)?;
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|e| CoreError::InvalidInput(format!("invalid profile rollback JSON: {e}")))?;
        check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH)?;
        let profile: ProfileConfig = serde_json::from_value(val).map_err(|e| {
            CoreError::InvalidInput(format!("invalid profile rollback schema: {e}"))
        })?;
        profile.validate()?;
        if profile.id != clean {
            return Err(CoreError::InvalidInput(
                "rollback profile id mismatch".into(),
            ));
        }
        if let Some(existing) = self.find_case_collision(&clean) {
            return Err(CoreError::InvalidInput(format!(
                "profile_id '{clean}' collides case-insensitively with existing profile '{existing}'"
            )));
        }
        if !self.disk_ids.contains(&clean) && self.disk_ids.len() >= MAX_DISK_PROFILES {
            return Err(CoreError::InvalidInput(format!(
                "maximum disk profile count ({MAX_DISK_PROFILES}) reached"
            )));
        }
        profile.to_output_command()?;
        if let Some(ref dir) = self.dir {
            let dest = dir.join(format!("{clean}.json"));
            atomic_write_json_file_bounded(&dest, raw_json, MAX_PROFILE_JSON_BYTES)?;
        }
        self.disk_ids.insert(clean.clone());
        self.raw_disk_json
            .insert(clean.clone(), raw_json.to_string());
        self.profiles.insert(clean, profile);
        self.invalidate_cache();
        Ok(())
    }

    pub fn delete(&mut self, id: &str) -> Result<(), CoreError> {
        let clean = sanitize_profile_id(id)?;
        if id != clean {
            return Err(CoreError::InvalidInput(
                "profile_id must not contain leading or trailing whitespace".into(),
            ));
        }
        if self.find_case_collision(&clean).is_some() || !self.disk_ids.contains(&clean) {
            return Err(CoreError::ProfileNotFound(clean));
        }
        if let Some(ref dir) = self.dir {
            let dest = dir.join(format!("{clean}.json"));
            remove_file_with_retry(&dest, 6).map_err(|e| match e {
                SafetyError::Io(msg) => CoreError::Storage(format!("remove {}: {msg}", dest.display())),
                other => CoreError::Safety(other),
            })?;
        }
        self.disk_ids.remove(&clean);
        self.raw_disk_json.remove(&clean);
        if let Some(builtin) = self.builtins.get(&clean).cloned() {
            self.profiles.insert(clean, builtin);
        } else {
            self.profiles.remove(&clean);
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn disk_profile_ids(&self) -> Vec<String> {
        self.disk_ids.iter().cloned().collect()
    }

    /// Snapshot raw verbatim disk JSON payloads for crash-safe replace rollback (`BUG-007/030`).
    pub fn snapshot_raw_disk_profiles(&self) -> BTreeMap<String, String> {
        self.raw_disk_json.clone()
    }

    pub fn export_disk_profiles_json(&self) -> Vec<Value> {
        self.disk_ids
            .iter()
            .filter_map(|id| {
                self.raw_disk_json
                    .get(id)
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .or_else(|| {
                        self.profiles
                            .get(id)
                            .and_then(|p| serde_json::to_value(p).ok())
                    })
            })
            .collect()
    }
}
