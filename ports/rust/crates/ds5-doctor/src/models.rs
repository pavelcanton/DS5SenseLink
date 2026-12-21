//! Domain models for System Doctor read-only checks and allowlisted guided repair actions.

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
