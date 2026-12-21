//! Board revisions (BDM-010..060), DualSense Edge read-only telemetry, and DS5Dongle parsers.

use serde::{Deserialize, Serialize};

use crate::constants::{
    DUALSENSE_EDGE_PID, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
};
use crate::error::ProtocolError;
use crate::reports::InputState;

const DS5_DONGLE_CONFIG_VERSION: u8 = 5;
const DS5_DONGLE_CONFIG_MIN_BODY: usize = 24;
const DS5_DONGLE_MIN_FW: (u32, u32, u32, u8) = (0, 8, 0, 1);
const DS5_DONGLE_WEAK_RSSI_DBM: i8 = -78;

const DS_BUTTONS2_MUTE: u8 = 0x04;
const EDGE_BUTTONS2_FN_L: u8 = 0x10;
const EDGE_BUTTONS2_FN_R: u8 = 0x20;
const EDGE_BUTTONS2_PADDLE_LEFT: u8 = 0x40;
const EDGE_BUTTONS2_PADDLE_RIGHT: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayerLedLayout {
    Full,
    Mirrored,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardRevisionInfo {
    pub bdm_revision: String,
    pub hw_rev_code: u8,
    pub is_edge: bool,
    pub player_led_layout: PlayerLedLayout,
    pub supports_improved_rumble: bool,
    pub firmware_advisory: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ds5DongleConfig {
    pub config_version: u8,
    pub lock_volume: Option<u8>,
    pub trigger_reduce: Option<u8>,
    pub mic_select: Option<u8>,
    pub speaker_select: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ds5DongleSnapshot {
    pub detected: bool,
    pub feature_0xf8_supported: bool,
    pub feature_0xf7_supported: bool,
    pub feature_0xf9_supported: bool,
    pub firmware_version: String,
    pub config_version: Option<u8>,
    pub rssi_dbm: Option<i8>,
    pub lock_volume: Option<u8>,
    pub trigger_reduce: Option<u8>,
    pub mic_select: Option<u8>,
    pub speaker_select: Option<u8>,
    pub mic_active: bool,
    pub speaker_active: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerStopLevel {
    Full,
    Medium,
    Short,
    #[default]
    Unknown,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EdgeTelemetryState {
    pub is_edge: bool,
    pub fn_left: bool,
    pub fn_right: bool,
    pub paddle_left: bool,
    pub paddle_right: bool,
    pub active_profile_slot: Option<u8>,
    pub left_trigger_stop: TriggerStopLevel,
    pub right_trigger_stop: TriggerStopLevel,
}

pub fn decode_board_revision(
    hardware_info: u32,
    pid: u16,
    update_version: u16,
) -> BoardRevisionInfo {
    let hw_rev_code = ((hardware_info >> 8) & 0xFF) as u8;
    let is_edge = pid == DUALSENSE_EDGE_PID;
    let bdm_revision = if is_edge {
        "DualSense Edge".to_string()
    } else {
        match hw_rev_code {
            0x03 => "BDM-010".to_string(),
            0x04 => "BDM-020".to_string(),
            0x05 => "BDM-030".to_string(),
            0x06 => "BDM-040".to_string(),
            0x07 | 0x08 => "BDM-050".to_string(),
            0x09 => "BDM-060R".to_string(),
            0x11 => "BDM-060M".to_string(),
            0x13 => "BDM-060X".to_string(),
            other => format!("Unknown (0x{other:02X})"),
        }
    };
    // BDM-010 (0x03) uses full 5-LED mask; BDM-020 (0x04) through BDM-060 (0x13) use mirrored layout (PROTO-003).
    let mirrored = matches!(
        hw_rev_code,
        0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x11 | 0x13
    );
    let player_led_layout = if !is_edge && mirrored {
        PlayerLedLayout::Mirrored
    } else {
        PlayerLedLayout::Full
    };
    let firmware_advisory = if !is_edge && update_version > 0 && update_version < 0x0224 {
        Some(format!(
            "Доступна более новая прошивка контроллера (текущая 0x{update_version:04X}). \
             Обновление через официальное приложение PlayStation Accessories улучшает вибрацию."
        ))
    } else {
        None
    };

    BoardRevisionInfo {
        bdm_revision,
        hw_rev_code,
        is_edge,
        player_led_layout,
        supports_improved_rumble: is_edge || update_version >= 0x0224,
        firmware_advisory,
    }
}

fn parse_semver_prefix(version: &str) -> Option<(u32, u32, u32, u8)> {
    let mut cleaned = version.trim();
    if let Some(rest) = cleaned
        .strip_prefix('v')
        .or_else(|| cleaned.strip_prefix('V'))
    {
        cleaned = rest;
    }
    if cleaned.is_empty() || cleaned.chars().any(char::is_whitespace) {
        return None;
    }
    let without_build = match cleaned.split_once('+') {
        Some((head, meta)) if !meta.is_empty() && !meta.contains('+') => head,
        Some(_) => return None,
        None => cleaned,
    };
    let (core, is_prerelease) = match without_build.split_once('-') {
        Some((head, pre)) if !pre.is_empty() => (head, true),
        Some(_) => return None,
        None => (without_build, false),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u32; 3];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[idx] = part.parse::<u32>().ok()?;
    }
    Some((nums[0], nums[1], nums[2], u8::from(!is_prerelease)))
}

pub fn compute_ds5_dongle_warnings(
    firmware_version: &str,
    rssi_dbm: Option<i8>,
    lock_volume: Option<u8>,
    trigger_reduce: Option<u8>,
    mic_select: Option<u8>,
    speaker_select: Option<u8>,
) -> Vec<String> {
    let mut warns = Vec::new();
    if lock_volume.is_some_and(|v| v > 0) {
        warns.push("DONGLE_LOCK_VOLUME".to_string());
    }
    if trigger_reduce.is_some_and(|v| v > 0) {
        warns.push("DONGLE_TRIGGER_REDUCE".to_string());
    }
    if mic_select.is_some_and(|v| v != 0) {
        warns.push("DONGLE_FORCED_MIC".to_string());
    }
    if speaker_select.is_some_and(|v| v != 0) {
        warns.push("DONGLE_FORCED_SPEAKER".to_string());
    }
    if parse_semver_prefix(firmware_version).is_some_and(|fw| fw < DS5_DONGLE_MIN_FW) {
        warns.push("DONGLE_OUTDATED_FW".to_string());
    }
    if rssi_dbm.is_some_and(|r| (-127..DS5_DONGLE_WEAK_RSSI_DBM).contains(&r)) {
        warns.push("DONGLE_WEAK_RSSI".to_string());
    }
    warns
}

pub fn parse_ds5_dongle_version(raw: &[u8]) -> Result<String, ProtocolError> {
    if raw.len() < 2 {
        return Err(ProtocolError::InvalidLength {
            kind: "dongle_0xf8",
            expected: 2,
            actual: raw.len(),
        });
    }
    if raw[0] != FEATURE_REPORT_DS5_DONGLE_VERSION_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
            actual: raw[0],
        });
    }
    let slice = &raw[1..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let cleaned: String = slice[..end]
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b))
        .map(|&b| char::from(b))
        .collect();
    Ok(cleaned.trim().chars().take(32).collect())
}

pub fn parse_ds5_dongle_config(raw: &[u8]) -> Result<Ds5DongleConfig, ProtocolError> {
    if raw.len() < 2 {
        return Err(ProtocolError::InvalidLength {
            kind: "dongle_0xf7",
            expected: 2,
            actual: raw.len(),
        });
    }
    if raw[0] != FEATURE_REPORT_DS5_DONGLE_CONFIG_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
            actual: raw[0],
        });
    }
    let body = &raw[1..];
    let cfg_ver = body[0];
    if cfg_ver != DS5_DONGLE_CONFIG_VERSION || body.len() < DS5_DONGLE_CONFIG_MIN_BODY {
        return Ok(Ds5DongleConfig {
            config_version: cfg_ver,
            ..Ds5DongleConfig::default()
        });
    }
    Ok(Ds5DongleConfig {
        config_version: cfg_ver,
        mic_select: Some(body[15]),
        speaker_select: Some(body[16]),
        trigger_reduce: Some(body[18]),
        lock_volume: Some(body[19]),
    })
}

pub fn parse_ds5_dongle_telemetry(raw: &[u8]) -> Result<(i8, bool, bool), ProtocolError> {
    if raw.len() < 2 {
        return Err(ProtocolError::InvalidLength {
            kind: "dongle_0xf9",
            expected: 2,
            actual: raw.len(),
        });
    }
    if raw[0] != FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            actual: raw[0],
        });
    }
    let rssi_dbm = raw[1] as i8;
    let flags = raw.get(2).copied().unwrap_or(0);
    let valid = (flags & 0x80) != 0;
    Ok((
        rssi_dbm,
        valid && (flags & 0x01) != 0,
        valid && (flags & 0x02) != 0,
    ))
}

pub fn is_dualsense_edge_pid(pid: u16) -> bool {
    pid == DUALSENSE_EDGE_PID
}

pub fn is_mute_button_pressed(state: &InputState) -> bool {
    (state.buttons_2 & DS_BUTTONS2_MUTE) != 0
}

pub fn decode_edge_telemetry(state: &InputState, pid: u16) -> EdgeTelemetryState {
    if !is_dualsense_edge_pid(pid) {
        return EdgeTelemetryState::default();
    }
    let b2 = state.buttons_2;
    EdgeTelemetryState {
        is_edge: true,
        fn_left: (b2 & EDGE_BUTTONS2_FN_L) != 0,
        fn_right: (b2 & EDGE_BUTTONS2_FN_R) != 0,
        paddle_left: (b2 & EDGE_BUTTONS2_PADDLE_LEFT) != 0,
        paddle_right: (b2 & EDGE_BUTTONS2_PADDLE_RIGHT) != 0,
        active_profile_slot: None,
        left_trigger_stop: TriggerStopLevel::Unsupported,
        right_trigger_stop: TriggerStopLevel::Unsupported,
    }
}
