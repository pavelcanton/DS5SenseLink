use ds5_protocol::hardware::Ds5DongleSnapshot;
use ds5_protocol::reports::{InputState, OutputCommand};
use serde::{Deserialize, Serialize};

use crate::error::TransportError;
use crate::jitter::JitterSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    #[default]
    Usb,
    Bluetooth,
    Mock,
}

impl ConnectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Bluetooth => "bluetooth",
            Self::Mock => "mock",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub path: String,
    pub vid: u16,
    pub pid: u16,
    pub product_name: String,
    pub connection_mode: ConnectionMode,
    pub serial: String,
    pub is_edge: bool,
    pub is_ds5_dongle: bool,
    pub firmware_version: Option<String>,
    pub update_version: Option<String>,
    pub hardware_info: Option<String>,
    pub build_date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentReportRecord {
    pub sequence: u64,
    pub mode: ConnectionMode,
    pub command: OutputCommand,
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct SimulatedInputPatch {
    pub lx: Option<u8>,
    pub ly: Option<u8>,
    pub rx: Option<u8>,
    pub ry: Option<u8>,
    pub l2: Option<u8>,
    pub r2: Option<u8>,
    pub buttons_0: Option<u8>,
    pub buttons_1: Option<u8>,
    pub buttons_2: Option<u8>,
    pub dpad: Option<u8>,
    pub gyro: Option<[i16; 3]>,
    pub accel: Option<[i16; 3]>,
    pub battery_percent: Option<u8>,
}

/// Core hardware-agnostic DualSense controller transport contract.
pub trait ControllerTransport: Send + Sync {
    fn device_info(&self) -> DeviceInfo;
    fn wire_mode(&self) -> ConnectionMode;
    fn is_connected(&self) -> bool;
    fn open(&self) -> Result<(), TransportError>;
    fn close(&self) -> Result<(), TransportError>;
    fn read_input(&self, timeout_ms: u32) -> Result<Option<InputState>, TransportError>;
    fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError>;
    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError>;
    fn raw_imu_calibration(&self) -> Option<Vec<u8>>;

    fn ds5_dongle_snapshot(&self) -> Ds5DongleSnapshot {
        Ds5DongleSnapshot::default()
    }

    fn jitter_snapshot(&self) -> JitterSnapshot {
        JitterSnapshot::default()
    }

    fn apply_simulated_input(&self, _patch: SimulatedInputPatch) -> bool {
        false
    }

    fn set_mock_wire_mode(&self, _wire_mode: ConnectionMode) -> bool {
        false
    }

    /// True when the last HID `open()` attempt was blocked by OS sharing/access denial
    /// (e.g., Steam Input / DS4Windows exclusive lock, ARCH-001 / BUG-017).
    fn is_hid_open_blocked(&self) -> bool {
        false
    }
}
