//! Injectable OS hardware/audio platform boundary (`ARCH-001`, `TEST-007`) decoupling `ds5-core`
//! orchestration from concrete Win32 HID enumeration, hotplug watchers, and WASAPI stream factories.

use std::sync::Arc;

use ds5_audio::LiveStreamFactory;
use ds5_transport::{
    ConnectionMode, ControllerTransport, DeviceInfo, HotplugEvent, HotplugWatcher,
    Win32HidTransport, enumerate_dualsense_devices, open_transport,
};

/// Narrow runtime dependency seam for primary/secondary DualSense HID opening, OS hotplug
/// notifications, and live audio stream creation (`ARCH-001`, `TEST-007`).
pub trait EnginePlatform: Send + Sync {
    /// Opens a primary controller transport candidate (`prefer_mock` or real HID with mock fallback).
    fn open_primary_transport(
        &self,
        prefer_mock: bool,
        wire_mode: ConnectionMode,
    ) -> Arc<dyn ControllerTransport>;

    /// Enumerates unopened candidate transports for Multi-Pad secondary slots P2..P4.
    fn enumerate_secondary_transports(&self) -> Vec<Arc<dyn ControllerTransport>>;

    /// Enumerates currently attached DualSense `DeviceInfo` descriptors (used by `HidRemoval` check).
    fn enumerate_attached_devices(&self) -> Option<Vec<DeviceInfo>> {
        enumerate_dualsense_devices().ok()
    }

    /// Optional custom `LiveStreamFactory` override (returns `None` on production Win32 WASAPI).
    fn make_live_stream_factory(&self) -> Option<Box<dyn LiveStreamFactory>> {
        None
    }

    /// Starts an OS device arrival/removal watcher if supported in this environment.
    fn start_hotplug_watcher(
        &self,
        on_event: Arc<dyn Fn(HotplugEvent) + Send + Sync>,
    ) -> Option<HotplugWatcher> {
        HotplugWatcher::start(on_event).ok()
    }
}

/// Default production Win32 HID + WASAPI platform implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32EnginePlatform;

impl EnginePlatform for Win32EnginePlatform {
    fn open_primary_transport(
        &self,
        prefer_mock: bool,
        wire_mode: ConnectionMode,
    ) -> Arc<dyn ControllerTransport> {
        Arc::from(open_transport(prefer_mock, wire_mode))
    }

    fn enumerate_secondary_transports(&self) -> Vec<Arc<dyn ControllerTransport>> {
        let Ok(devices) = enumerate_dualsense_devices() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for dev in devices {
            if let Ok(hid) = Win32HidTransport::new(dev) {
                out.push(Arc::new(hid) as Arc<dyn ControllerTransport>);
            }
        }
        out
    }
}

/// Returns `true` when `transport` is a simulated `MockTransport` (`BUG-022`: `MockTransport::wire_mode()`
/// returns `Usb` or `Bluetooth`, while `device_info().connection_mode` is `ConnectionMode::Mock`).
pub(super) fn transport_is_mock(transport: &dyn ControllerTransport) -> bool {
    transport.device_info().connection_mode == ConnectionMode::Mock
        || transport.wire_mode() == ConnectionMode::Mock
}
