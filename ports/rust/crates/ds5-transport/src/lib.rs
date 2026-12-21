//! DualSense controller transports: Mock simulator, Win32 HID, hotplug, and jitter analyzer (Layer 1).

pub mod error;
pub mod hotplug;
pub mod jitter;
pub mod mock;
pub mod types;
pub mod win32_enum;
pub mod win32_hid;

pub use error::TransportError;
pub use hotplug::{HotplugEvent, HotplugWatcher};
pub use jitter::{JitterSnapshot, JitterTracker};
pub use mock::{MockTransport, SimulatedInputPatch};
pub use types::{ConnectionMode, ControllerTransport, DeviceInfo, SentReportRecord};
pub use win32_enum::{
    DongleConnectionKind, DongleProbeStatus, enumerate_dualsense_devices, probe_ds5_dongle_status,
};
pub use win32_hid::Win32HidTransport;

/// Open the first connected real Sony DualSense / Edge controller, or fall back to MockTransport
/// while propagating `hid_open_blocked` if exclusive OS HID access was denied (ARCH-001 / BUG-017).
pub fn open_transport(
    prefer_mock: bool,
    wire_mode: ConnectionMode,
) -> Box<dyn ControllerTransport> {
    let mut blocked = false;
    if !prefer_mock
        && let Ok(devices) = enumerate_dualsense_devices()
        && let Some(first) = devices.into_iter().next()
        && let Ok(hid) = Win32HidTransport::new(first)
    {
        if hid.open().is_ok() {
            let _ = hid.close();
            return Box::new(hid);
        }
        blocked = hid.is_hid_open_blocked();
    }
    Box::new(MockTransport::new(wire_mode).with_hid_open_blocked(blocked))
}
