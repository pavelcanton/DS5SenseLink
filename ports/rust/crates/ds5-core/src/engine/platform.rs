//! Injectable OS hardware/audio platform boundary (`ARCH-001`, `TEST-007`) decoupling `ds5-core`
//! orchestration from concrete Win32 HID enumeration, hotplug watchers, and WASAPI stream factories.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ds5_audio::{AudioError, ChannelTestTarget, LiveStreamFactory};
use ds5_mods::{HttpFetcher, ModCatalogEntry, SafeRustlsFetcher};
use ds5_transport::{
    BtDisconnectBackend, ConnectionMode, ControllerTransport, DeviceInfo, HotplugEvent,
    HotplugWatcher, Win32BtDisconnectBackend, Win32HidTransport, enumerate_dualsense_devices,
    open_transport,
};

use crate::error::CoreError;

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

    /// Injectable programmatic Bluetooth ACL disconnect backend (defaults to Win32 `IOCTL_BTH_DISCONNECT_DEVICE`).
    fn bt_disconnect_backend(&self) -> Arc<dyn BtDisconnectBackend> {
        Arc::new(Win32BtDisconnectBackend::new())
    }

    /// Executes a 4-channel USB WASAPI channel test off-tick (defaults to `ds5_audio::run_channel_test_cancellable`).
    fn run_usb_channel_test(
        &self,
        target: ChannelTestTarget,
        duration_ms: u32,
        cancel: &AtomicBool,
    ) -> Result<(), AudioError> {
        ds5_audio::run_channel_test_cancellable(target, duration_ms, None, Some(cancel))
    }

    /// Plays a bounded stereo 48 kHz VCM burst into the DualSense USB 4-channel WASAPI render sink.
    fn play_usb_vcm_burst(
        &self,
        frames: &[(f32, f32)],
        cancel: &AtomicBool,
    ) -> Result<(), AudioError> {
        ds5_audio::play_usb_vcm_burst_stereo_48k(frames, Some(cancel))
    }

    /// Injectable HTTP fetcher for Mod Hub bundle downloads (defaults to `SafeRustlsFetcher`).
    fn mod_http_fetcher(&self) -> Result<Arc<dyn HttpFetcher>, CoreError> {
        SafeRustlsFetcher::new()
            .map(|f| Arc::new(f) as Arc<dyn HttpFetcher>)
            .map_err(CoreError::from)
    }

    /// Optional synthetic mod catalog entries override for deterministic Mod Bundle tests.
    fn mod_catalog_override(&self) -> Option<Vec<ModCatalogEntry>> {
        None
    }

    /// Optional synthetic monotonic clock offset in milliseconds (0 in production; test seam for PowerGuardian timers).
    fn clock_offset_ms(&self) -> u64 {
        0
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
