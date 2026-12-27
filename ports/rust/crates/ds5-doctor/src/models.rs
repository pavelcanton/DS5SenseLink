#![forbid(unsafe_code)]

//! Domain models for System Doctor read-only checks and allowlisted guided repair actions.

use ds5_core::EngineSnapshot;
use ds5_transport::{ConnectionMode, JitterSnapshot};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub summary: String,
    pub recommendation: String,
    pub suggested_action: Option<DoctorActionId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub schema_version: u32,
    pub windows_build: u32,
    pub port_3240_active: bool,
    pub ok_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub checks: Vec<DiagnosticCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorActionId {
    OpenWindowsSound,
    OpenWindowsBluetooth,
    OpenWindowsStartup,
    OpenSteamGameProperties,
    FixDualSenseHapticsVolume,
    FixDualSenseMicGain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorActionResult {
    pub ok: bool,
    pub action: DoctorActionId,
    pub changed: bool,
    pub message: String,
}

/// Enriched WASAPI endpoint descriptor recording actual channel count (never masking failures as 4),
/// sample rate, mute state, and volume scalar with `#[serde(default)]` compatibility (`QW-FEAT-04`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DoctorAudioEndpoint {
    pub id: String,
    pub friendly_name: String,
    pub is_dualsense: bool,
    pub is_default: bool,
    #[serde(default)]
    pub channels: u16,
    #[serde(default)]
    pub sample_rate_hz: Option<u32>,
    #[serde(default)]
    pub muted: Option<bool>,
    #[serde(default)]
    pub volume_scalar: Option<f32>,
}

/// Read-only runtime controller, BDM board revision, DS5Dongle (`0xF7`/`0xF8`/`0xF9`), and
/// Bluetooth link health context passed to `run_diagnostics_with_runtime` (`QW-FEAT-04`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RuntimeDiagnosticContext {
    pub connected: bool,
    pub connection_mode: ConnectionMode,
    pub is_edge: bool,
    pub is_ds5_dongle: bool,
    pub firmware_version: Option<String>,
    pub bdm_revision: Option<String>,
    pub firmware_advisory: Option<String>,
    pub dongle_detected: bool,
    pub dongle_firmware: Option<String>,
    pub dongle_rssi_dbm: Option<i8>,
    pub dongle_warnings: Vec<String>,
    pub jitter: Option<JitterSnapshot>,
}

impl RuntimeDiagnosticContext {
    pub fn from_snapshot(snap: &EngineSnapshot) -> Self {
        Self {
            connected: snap.connected,
            connection_mode: snap.device.connection_mode,
            is_edge: snap.device.is_edge,
            is_ds5_dongle: snap.device.is_ds5_dongle,
            firmware_version: snap
                .device
                .update_version
                .clone()
                .or_else(|| snap.device.firmware_version.clone()),
            bdm_revision: snap.board_revision.as_ref().map(|b| b.bdm_revision.clone()),
            firmware_advisory: snap
                .board_revision
                .as_ref()
                .and_then(|b| b.firmware_advisory.clone()),
            dongle_detected: snap.ds5_dongle.detected || snap.device.is_ds5_dongle,
            dongle_firmware: (!snap.ds5_dongle.firmware_version.is_empty())
                .then(|| snap.ds5_dongle.firmware_version.clone()),
            dongle_rssi_dbm: snap.ds5_dongle.rssi_dbm,
            dongle_warnings: snap.ds5_dongle.warnings.clone(),
            jitter: (snap.jitter.sample_count > 0).then_some(snap.jitter),
        }
    }
}
