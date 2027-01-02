//! DualSense controller transports: Mock simulator, Win32 HID, hotplug, BT disconnect, and jitter analyzer (Layer 1).

pub mod bt_disconnect;
pub mod error;
pub mod hotplug;
pub mod jitter;
pub mod mock;
pub mod types;
pub mod win32_enum;
pub mod win32_hid;

pub use bt_disconnect::{
    BtDisconnectBackend, BtDisconnectError, BtDisconnectOutcome, IOCTL_BTH_DISCONNECT_DEVICE,
    SYNTHETIC_MOCK_BT_MAC_BYTES, SYNTHETIC_MOCK_BTH_ADDR, Win32BtDisconnectBackend,
    is_valid_bt_mac_bytes, is_valid_bth_addr, mask_bt_mac_bytes, mask_bth_addr,
    pack_bt_mac_to_bth_addr, parse_bt_mac_str, unpack_bth_addr_to_bt_mac,
};
pub use error::TransportError;
pub use hotplug::{HotplugEvent, HotplugWatcher};
pub use jitter::{JitterSnapshot, JitterTracker};
pub use mock::{MockTransport, SimulatedInputPatch};
pub use types::{ConnectionMode, ControllerTransport, DeviceInfo, SentReportRecord};
pub use win32_enum::{
    DongleConnectionKind, DongleProbeStatus, enumerate_dualsense_devices, probe_ds5_dongle_status,
};
pub use win32_hid::Win32HidTransport;

/// Testable multi-controller open fallback (`BUG-003`): tries every enumerated DualSense candidate
/// in order, returning the first successfully opened transport WITHOUT closing and re-opening it,
/// or falling back to `MockTransport` with `hid_open_blocked` if any candidate was access-blocked.
pub fn open_transport_with<E, F>(
    prefer_mock: bool,
    wire_mode: ConnectionMode,
    enumerate_fn: E,
    mut make_transport: F,
) -> Box<dyn ControllerTransport>
where
    E: FnOnce() -> Result<Vec<DeviceInfo>, TransportError>,
    F: FnMut(DeviceInfo) -> Result<Box<dyn ControllerTransport>, TransportError>,
{
    let mut any_blocked = false;
    if !prefer_mock
        && let Ok(devices) = enumerate_fn()
    {
        for dev in devices {
            if let Ok(hid) = make_transport(dev) {
                if hid.open().is_ok() {
                    return hid;
                }
                any_blocked |= hid.is_hid_open_blocked();
            }
        }
    }
    Box::new(MockTransport::new(wire_mode).with_hid_open_blocked(any_blocked))
}

pub fn make_win32_transport(
    dev: DeviceInfo,
) -> Result<Box<dyn ControllerTransport>, TransportError> {
    let hid = Win32HidTransport::new(dev)?;
    Ok(Box::new(hid))
}

/// Open the first available real Sony DualSense / Edge controller (iterating across all enumerated
/// candidates without close/reopen, `BUG-003`), or fall back to `MockTransport` while propagating
/// `hid_open_blocked` if exclusive OS HID access was denied (`ARCH-001` / `BUG-017`).
pub fn open_transport(
    prefer_mock: bool,
    wire_mode: ConnectionMode,
) -> Box<dyn ControllerTransport> {
    open_transport_with(
        prefer_mock,
        wire_mode,
        enumerate_dualsense_devices,
        make_win32_transport,
    )
}
