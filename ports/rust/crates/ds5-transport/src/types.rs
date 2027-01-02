#![forbid(unsafe_code)]

use std::fmt;

use ds5_protocol::hardware::Ds5DongleSnapshot;
use ds5_protocol::reports::{InputState, OutputCommand};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};

use crate::error::TransportError;
use crate::jitter::JitterSnapshot;

const MAX_HID_DEVICE_PATH_LEN: usize = 1024;
const WIN32_HID_PATH_PREFIX: &str = r"\\?\hid#";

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

/// Strictly validates a Win32 HID device interface path before passing it to `CreateFileW` (`SEC-012`).
pub fn validate_hid_device_path(path: &str) -> Result<(), TransportError> {
    if path.is_empty()
        || path.len() > MAX_HID_DEVICE_PATH_LEN
        || path.contains('\0')
        || path.contains("..")
        || !path.to_ascii_lowercase().starts_with(WIN32_HID_PATH_PREFIX)
    {
        return Err(TransportError::Unsupported(
            "rejected non-HID device interface path".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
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

impl DeviceInfo {
    fn redacted_path(&self) -> &str {
        if self.path.is_empty() {
            ""
        } else if self.connection_mode == ConnectionMode::Mock && self.path.starts_with("mock://")
        {
            &self.path
        } else {
            "<redacted>"
        }
    }

    fn redacted_serial(&self) -> &str {
        if self.serial.is_empty() {
            ""
        } else {
            "<redacted>"
        }
    }
}

impl fmt::Debug for DeviceInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceInfo")
            .field("path", &self.redacted_path())
            .field("vid", &self.vid)
            .field("pid", &self.pid)
            .field("product_name", &self.product_name)
            .field("connection_mode", &self.connection_mode)
            .field("serial", &self.redacted_serial())
            .field("is_edge", &self.is_edge)
            .field("is_ds5_dongle", &self.is_ds5_dongle)
            .field("firmware_version", &self.firmware_version)
            .field("update_version", &self.update_version)
            .field("hardware_info", &self.hardware_info)
            .field("build_date", &self.build_date)
            .finish()
    }
}

impl Serialize for DeviceInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut st = serializer.serialize_struct("DeviceInfo", 12)?;
        st.serialize_field("path", self.redacted_path())?;
        st.serialize_field("vid", &self.vid)?;
        st.serialize_field("pid", &self.pid)?;
        st.serialize_field("product_name", &self.product_name)?;
        st.serialize_field("connection_mode", &self.connection_mode)?;
        st.serialize_field("serial", self.redacted_serial())?;
        st.serialize_field("is_edge", &self.is_edge)?;
        st.serialize_field("is_ds5_dongle", &self.is_ds5_dongle)?;
        st.serialize_field("firmware_version", &self.firmware_version)?;
        st.serialize_field("update_version", &self.update_version)?;
        st.serialize_field("hardware_info", &self.hardware_info)?;
        st.serialize_field("build_date", &self.build_date)?;
        st.end()
    }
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

    /// Transmits the initial 142-byte Bluetooth `0x32` state-TLV (`0x90 0x3F`) haptics setup
    /// packet (`PROTO-005`) before streaming `0x91 0x07 + 0x92 0x40` PCM audio frames.
    fn prime_bt_audio(&self) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::UnsupportedMode)
    }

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

    /// Returns the parsed Feature `0x09` controller Bluetooth MAC in canonical OUI-first
    /// byte order (`[b0, b1, b2, b3, b4, b5]`), strictly for internal BT disconnect use.
    /// Rejects all-zero and broadcast MACs; NEVER expose raw bytes in logs, errors, or IPC.
    fn controller_bt_mac_bytes(&self) -> Option<[u8; 6]> {
        None
    }

    /// Returns the controller Bluetooth MAC packed as a 48-bit Windows `BTH_ADDR` (`u64`),
    /// strictly for programmatic `IOCTL_BTH_DISCONNECT_DEVICE` ACL disconnect.
    ///
    /// **Zero-PII invariant:** NEVER log, display, or emit this raw integer; use
    /// [`Self::masked_bt_mac`] for user-facing display or diagnostics.
    fn bt_disconnect_addr(&self) -> Option<u64> {
        self.controller_bt_mac_bytes()
            .and_then(crate::bt_disconnect::pack_bt_mac_to_bth_addr)
    }

    /// Returns the Zero-PII OUI-masked Bluetooth MAC (`AA:BB:CC:**:**:**`) suitable for
    /// UI display, IPC responses, and diagnostic logs.
    fn masked_bt_mac(&self) -> Option<String> {
        self.controller_bt_mac_bytes()
            .filter(|&mac| crate::bt_disconnect::is_valid_bt_mac_bytes(mac))
            .map(crate::bt_disconnect::mask_bt_mac_bytes)
    }
}
