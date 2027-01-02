//! Overlapped Win32 HID transport for USB (0x01/0x02) & Bluetooth (0x31/0x32) DualSense.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ds5_protocol::ProtocolError;
use ds5_protocol::constants::{
    BT_CRC_SEED_FEATURE_GET, BT_INPUT_REPORT_ID, BT_INPUT_REPORT_SIZE, DUALSENSE_EDGE_PID,
    DUALSENSE_PID, FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE,
    FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
    FEATURE_REPORT_DS5_DONGLE_VERSION_ID, FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE,
    FEATURE_REPORT_PAIRING_ID, FEATURE_REPORT_PAIRING_SIZE, SONY_VID, USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
};
use ds5_protocol::crc32::extract_bt_feature_report;
use ds5_protocol::hardware::{
    Ds5DongleSnapshot, compute_ds5_dongle_warnings, parse_ds5_dongle_config,
    parse_ds5_dongle_telemetry, parse_ds5_dongle_version,
};
use ds5_protocol::reports::{
    BtInputPacket, BtOutputOptions, InputState, OutputCommand, build_bt_haptics_report,
    build_bt_output_report, build_usb_output_report, parse_bt_compat_input_report,
    parse_bt_input_report, parse_feature_firmware_info, parse_feature_pairing_info,
    parse_usb_input_report,
};

use crate::bt_disconnect::{is_valid_bt_mac_bytes, parse_bt_mac_str};
use crate::error::TransportError;
use crate::jitter::{JitterSnapshot, JitterTracker};
use crate::mock::build_bt_haptics_prime_report;
use crate::types::{ConnectionMode, ControllerTransport, DeviceInfo, validate_hid_device_path};
use crate::win32_enum::{
    HID_USAGE_GAMEPAD, HID_USAGE_PAGE_GENERIC_DESKTOP, is_allowed_dongle_ro_feature_id,
};

pub type RawHidHandle = isize;

pub const WIN32_ERROR_FILE_NOT_FOUND: u32 = 2;
pub const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
pub const WIN32_ERROR_INVALID_HANDLE: u32 = 6;
pub const WIN32_ERROR_BAD_COMMAND: u32 = 22;
pub const WIN32_ERROR_GEN_FAILURE: u32 = 31;
pub const WIN32_ERROR_SHARING_VIOLATION: u32 = 32;
pub const WIN32_ERROR_NO_SUCH_DEVICE: u32 = 433;
pub const WIN32_ERROR_OPERATION_ABORTED: u32 = 995;
pub const WIN32_ERROR_IO_INCOMPLETE: u32 = 996;
pub const WIN32_ERROR_IO_PENDING: u32 = 997;
pub const WIN32_ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;
pub const WIN32_WAIT_OBJECT_0: u32 = 0;
pub const WIN32_WAIT_TIMEOUT: u32 = 0x0000_0102;

/// Upper bound on blocking `read_input` wait so threads never stall indefinitely (`CONCURRENCY-003`).
pub const MAX_READ_TIMEOUT_MS: u32 = 250;
const WRITE_TIMEOUT_MS: u32 = 250;
const FEATURE_TIMEOUT_MS: u32 = 250;
const MIN_BT_FEATURE_BUF_LEN: usize = 68;
const MIN_USB_FEATURE_BUF_LEN: usize = 64;

/// Default USB HID output report byte length by controller model (`PROTO-005`):
/// DualSense Edge (`PID 0x0DF2`) requires 64-byte USB output reports; standard DualSense uses 48 bytes.
pub fn default_usb_output_report_len(pid: u16, is_edge: bool) -> usize {
    if is_edge || pid == DUALSENSE_EDGE_PID {
        64
    } else {
        48
    }
}

pub fn is_fatal_disconnect_error(win32_err: u32) -> bool {
    matches!(
        win32_err,
        WIN32_ERROR_DEVICE_NOT_CONNECTED
            | WIN32_ERROR_GEN_FAILURE
            | WIN32_ERROR_INVALID_HANDLE
            | WIN32_ERROR_NO_SUCH_DEVICE
            | WIN32_ERROR_BAD_COMMAND
            | WIN32_ERROR_FILE_NOT_FOUND
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidHardwareIdentity {
    pub vid: u16,
    pub pid: u16,
    pub usage_page: u16,
    pub usage: u16,
    pub input_report_len: usize,
    pub output_report_len: usize,
    pub feature_report_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DongleFeatureSupport {
    pub f7_config: bool,
    pub f8_version: bool,
    pub f9_telemetry: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoStartOutcome {
    CompletedSync,
    Pending,
    Failed(u32),
}

/// Heap-allocated overlapped IRP context bundling `OVERLAPPED` and the DMA buffer (`BUG-002`).
/// Keeping both off the stack ensures that even if a catastrophic broken driver refuses to reap
/// after `CancelIoEx`, `std::mem::forget` prevents any stack/heap UAF during unwinding.
pub struct OverlappedIoSlot {
    #[cfg(windows)]
    pub(crate) ov: windows::Win32::System::IO::OVERLAPPED,
    pub buf: Vec<u8>,
}

impl OverlappedIoSlot {
    pub fn new(event: RawHidHandle, buf: Vec<u8>) -> Box<Self> {
        #[cfg(windows)]
        let ov = windows::Win32::System::IO::OVERLAPPED {
            hEvent: windows::Win32::Foundation::HANDLE(event as *mut std::ffi::c_void),
            ..Default::default()
        };
        #[cfg(not(windows))]
        let _ = event;
        Box::new(Self {
            #[cfg(windows)]
            ov,
            buf,
        })
    }
}

/// Narrow OS backend seam for overlapped Win32 HID operations (`TEST-008`).
pub trait HidOsBackend: Send + Sync + 'static {
    fn open_device(&self, path: &str) -> Result<RawHidHandle, u32>;
    fn create_manual_event(&self) -> Result<RawHidHandle, u32>;
    fn reset_event(&self, event: RawHidHandle) -> Result<(), u32>;
    fn close_handle(&self, handle: RawHidHandle);
    fn set_num_input_buffers(&self, device: RawHidHandle, count: u32);
    fn query_identity(&self, device: RawHidHandle) -> Option<HidHardwareIdentity>;
    fn query_dongle_features(&self, device: RawHidHandle) -> DongleFeatureSupport;
    fn cancel_io(&self, device: RawHidHandle, slot: Option<&OverlappedIoSlot>) -> Result<(), u32>;
    fn start_read(&self, device: RawHidHandle, slot: &mut OverlappedIoSlot) -> IoStartOutcome;
    fn start_write(
        &self,
        device: RawHidHandle,
        slot: &mut OverlappedIoSlot,
        write_len: usize,
    ) -> IoStartOutcome;
    fn start_get_feature(&self, device: RawHidHandle, slot: &mut OverlappedIoSlot)
    -> IoStartOutcome;
    fn wait_event(&self, event: RawHidHandle, timeout_ms: u32) -> u32;
    fn get_overlapped_result(
        &self,
        device: RawHidHandle,
        slot: &OverlappedIoSlot,
        wait: bool,
    ) -> Result<usize, u32>;
}

struct OwnedBackendHandle<'a> {
    backend: &'a dyn HidOsBackend,
    handle: Option<RawHidHandle>,
}

impl<'a> OwnedBackendHandle<'a> {
    fn new(backend: &'a dyn HidOsBackend, handle: RawHidHandle) -> Self {
        Self {
            backend,
            handle: Some(handle),
        }
    }

    fn raw(&self) -> RawHidHandle {
        self.handle.unwrap_or(0)
    }

    fn into_raw(mut self) -> RawHidHandle {
        self.handle.take().unwrap_or(0)
    }
}

impl Drop for OwnedBackendHandle<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.backend.close_handle(h);
        }
    }
}

struct WriterState {
    bt_seq: u8,
    bt_audio_pkt: u8,
    bt_primed: bool,
}

/// Ref-counted active HID session decoupling read, write, feature, and immediate `close()`
/// cancellation locks (`CONCURRENCY-003` / `HW-003`).
struct HidSession {
    backend: Arc<dyn HidOsBackend>,
    device: RawHidHandle,
    read_event: RawHidHandle,
    write_event: RawHidHandle,
    feature_event: RawHidHandle,
    closed: AtomicBool,
    is_bt: bool,
    input_len: usize,
    output_len: usize,
    feature_len: usize,
    read_io_lock: Mutex<()>,
    write_io_lock: Mutex<WriterState>,
    feature_io_lock: Mutex<()>,
}

impl HidSession {
    fn cancel_now(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.backend.cancel_io(self.device, None);
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }
}

impl Drop for HidSession {
    fn drop(&mut self) {
        let _ = self.backend.cancel_io(self.device, None);
        self.backend.close_handle(self.read_event);
        self.backend.close_handle(self.write_event);
        self.backend.close_handle(self.feature_event);
        self.backend.close_handle(self.device);
    }
}

enum ReapOutcome {
    Completed(Box<OverlappedIoSlot>, usize),
    TimedOut,
    Failed { code: u32, msg: String },
}

/// Strictly reaps any started overlapped IRP (`BUG-002`):
/// - Checks `GetOverlappedResult(..., false)` on sync/signaled completion.
/// - Executes `CancelIoEx` + `GetOverlappedResult(..., true)` on ANY non-success outcome
///   (including `ERROR_IO_INCOMPLETE`, `WAIT_TIMEOUT`, or `WAIT_FAILED`).
/// - Returns validly completed bytes if the IRP beat `CancelIoEx` on a `WAIT_TIMEOUT` race.
/// - Intentionally leaks `slot` via `std::mem::forget` if a broken driver refuses to reap
///   (`ERROR_IO_INCOMPLETE` / `ERROR_IO_PENDING`), guaranteeing zero kernel DMA UAF.
fn drive_overlapped_io(
    backend: &dyn HidOsBackend,
    device: RawHidHandle,
    event: RawHidHandle,
    slot: Box<OverlappedIoSlot>,
    start: IoStartOutcome,
    timeout_ms: u32,
) -> ReapOutcome {
    match start {
        IoStartOutcome::Failed(code) => ReapOutcome::Failed {
            code,
            msg: format!("Win32 HID I/O start failed (error {code})"),
        },
        IoStartOutcome::CompletedSync => match backend.get_overlapped_result(device, &slot, false) {
            Ok(n) => ReapOutcome::Completed(slot, n),
            Err(WIN32_ERROR_IO_INCOMPLETE | WIN32_ERROR_IO_PENDING) => {
                reap_pending_irp(backend, device, slot, false)
            }
            Err(code) => ReapOutcome::Failed {
                code,
                msg: format!("GetOverlappedResult sync failed (error {code})"),
            },
        },
        IoStartOutcome::Pending => {
            let wait = backend.wait_event(event, timeout_ms);
            if wait == WIN32_WAIT_OBJECT_0 {
                match backend.get_overlapped_result(device, &slot, false) {
                    Ok(n) => return ReapOutcome::Completed(slot, n),
                    Err(code)
                        if code != WIN32_ERROR_IO_INCOMPLETE && code != WIN32_ERROR_IO_PENDING =>
                    {
                        // Reap with wait=true anyway to be 100% certain the kernel released `ov`.
                        return reap_pending_irp(backend, device, slot, false);
                    }
                    Err(_) => {}
                }
            }
            reap_pending_irp(backend, device, slot, wait == WIN32_WAIT_TIMEOUT)
        }
    }
}

fn reap_pending_irp(
    backend: &dyn HidOsBackend,
    device: RawHidHandle,
    slot: Box<OverlappedIoSlot>,
    was_timeout: bool,
) -> ReapOutcome {
    let _ = backend.cancel_io(device, Some(&slot));
    match backend.get_overlapped_result(device, &slot, true) {
        // IRP completed before CancelIoEx took effect — never drop valid completed transfers!
        Ok(n) => ReapOutcome::Completed(slot, n),
        Err(code @ (WIN32_ERROR_IO_INCOMPLETE | WIN32_ERROR_IO_PENDING)) => {
            // Catastrophic un-reaped IRP: leak heap slot rather than letting kernel DMA into freed memory.
            std::mem::forget(slot);
            ReapOutcome::Failed {
                code,
                msg: format!("un-reapable overlapped HID IRP (error {code}); buffer leaked safely"),
            }
        }
        Err(WIN32_ERROR_OPERATION_ABORTED) if was_timeout => ReapOutcome::TimedOut,
        Err(code) => ReapOutcome::Failed {
            code,
            msg: format!("overlapped HID I/O failed (error {code})"),
        },
    }
}

fn io_get_feature_report(
    backend: &dyn HidOsBackend,
    device: RawHidHandle,
    event: RawHidHandle,
    report_id: u8,
    min_len: usize,
    caps_feature_len: usize,
) -> Result<(Option<Vec<u8>>, Option<u32>), TransportError> {
    if let Err(code) = backend.reset_event(event) {
        return Err(TransportError::Io(format!(
            "ResetEvent failed before HID feature 0x{report_id:02X} (error {code})"
        )));
    }
    let alloc_len = min_len.max(caps_feature_len).max(MIN_USB_FEATURE_BUF_LEN);
    let mut raw_buf = vec![0u8; alloc_len];
    raw_buf[0] = report_id;
    let mut slot = OverlappedIoSlot::new(event, raw_buf);
    let start = backend.start_get_feature(device, &mut slot);
    match drive_overlapped_io(backend, device, event, slot, start, FEATURE_TIMEOUT_MS) {
        ReapOutcome::Completed(mut done_slot, n) => {
            // BUG-002 / PROTO-003: reject zero-byte or 1-byte (ID-only) feature report responses!
            if n < 2 || done_slot.buf.first().copied() != Some(report_id) {
                return Err(TransportError::Io(format!(
                    "short or mismatched HID feature 0x{report_id:02X} response ({n} bytes)"
                )));
            }
            let valid_len = n.min(done_slot.buf.len());
            done_slot.buf.truncate(valid_len);
            Ok((Some(done_slot.buf), None))
        }
        ReapOutcome::TimedOut => Ok((None, None)),
        ReapOutcome::Failed { code, msg } => {
            if is_fatal_disconnect_error(code) {
                Ok((None, Some(code)))
            } else {
                Err(TransportError::Io(msg))
            }
        }
    }
}

/// Zero-pads `raw` to `output_len` (`PROTO-001`), fails fast if `raw.len() > output_len`,
/// passes `None` byte-count pointer to `WriteFile`, and verifies `raw.len() <= n_written <= padded.len()` (`PROTO-003`).
fn io_write_padded_report(
    backend: &dyn HidOsBackend,
    device: RawHidHandle,
    event: RawHidHandle,
    raw: &[u8],
    output_len: usize,
) -> Result<(), (TransportError, Option<u32>)> {
    if raw.is_empty() {
        return Err((
            TransportError::Protocol(ProtocolError::InvalidLength {
                kind: "hid_output",
                expected: output_len,
                actual: 0,
            }),
            None,
        ));
    }
    if raw.len() > output_len {
        return Err((
            TransportError::Protocol(ProtocolError::CapacityExceeded(format!(
                "HID output report ({} B) exceeds device OutputReportByteLength ({output_len} B)",
                raw.len()
            ))),
            None,
        ));
    }
    if let Err(code) = backend.reset_event(event) {
        return Err((
            TransportError::Io(format!("ResetEvent failed before WriteFile (error {code})")),
            if is_fatal_disconnect_error(code) {
                Some(code)
            } else {
                None
            },
        ));
    }

    let mut padded = vec![0u8; output_len];
    padded[..raw.len()].copy_from_slice(raw);
    let padded_len = padded.len();
    let mut slot = OverlappedIoSlot::new(event, padded);
    let start = backend.start_write(device, &mut slot, padded_len);
    match drive_overlapped_io(backend, device, event, slot, start, WRITE_TIMEOUT_MS) {
        ReapOutcome::Completed(_done_slot, n_written) => {
            if n_written < raw.len() || n_written > padded_len {
                return Err((
                    TransportError::Io(format!(
                        "short HID WriteFile completion ({n_written} B, expected {}..={padded_len} B)",
                        raw.len()
                    )),
                    None,
                ));
            }
            Ok(())
        }
        ReapOutcome::TimedOut => Err((TransportError::Io("HID write timed out".into()), None)),
        ReapOutcome::Failed { code, msg } => Err((
            TransportError::Io(msg),
            if is_fatal_disconnect_error(code) {
                Some(code)
            } else {
                None
            },
        )),
    }
}

struct ControlState {
    info: DeviceInfo,
    session: Option<Arc<HidSession>>,
    raw_imu_calibration: Option<Vec<u8>>,
    controller_bt_mac: Option<[u8; 6]>,
    dongle_snapshot: Ds5DongleSnapshot,
    last_dongle_poll: Option<Instant>,
    jitter: JitterTracker,
    epoch: Instant,
    hid_open_blocked: bool,
}

pub struct Win32HidTransport {
    backend: Arc<dyn HidOsBackend>,
    state: Mutex<ControlState>,
}

impl Win32HidTransport {
    pub fn new(device_info: DeviceInfo) -> Result<Self, TransportError> {
        #[cfg(windows)]
        {
            Self::with_backend(device_info, Arc::new(win32_os::Win32HidOsBackend))
        }
        #[cfg(not(windows))]
        {
            Self::with_backend(device_info, Arc::new(UnsupportedHidOsBackend))
        }
    }

    pub fn with_backend(
        device_info: DeviceInfo,
        backend: Arc<dyn HidOsBackend>,
    ) -> Result<Self, TransportError> {
        if device_info.connection_mode == ConnectionMode::Mock {
            return Err(TransportError::Unsupported(
                "Win32HidTransport requires Usb or Bluetooth connection mode".into(),
            ));
        }
        Ok(Self {
            backend,
            state: Mutex::new(ControlState {
                info: device_info,
                session: None,
                raw_imu_calibration: None,
                controller_bt_mac: None,
                dongle_snapshot: Ds5DongleSnapshot::default(),
                last_dongle_poll: None,
                jitter: JitterTracker::new(512),
                epoch: Instant::now(),
                hid_open_blocked: false,
            }),
        })
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ControlState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn active_session(&self) -> Result<Arc<HidSession>, TransportError> {
        let g = self.lock_state();
        match g.session {
            Some(ref s) if s.is_open() => Ok(Arc::clone(s)),
            _ => Err(TransportError::NotConnected),
        }
    }

    fn disconnect_session(&self, target: &Arc<HidSession>) {
        target.cancel_now();
        let mut g = self.lock_state();
        if let Some(ref cur) = g.session
            && Arc::ptr_eq(cur, target)
        {
            g.session = None;
        }
    }

    fn refresh_dynamic_dongle_telemetry(&self, sess: &Arc<HidSession>) {
        if sess.is_bt {
            return;
        }
        let should_poll = {
            let g = self.lock_state();
            g.dongle_snapshot.detected
                && g.dongle_snapshot.feature_0xf9_supported
                && g.last_dongle_poll
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        };
        if !should_poll {
            return;
        }
        let Ok(_feat_guard) = sess.feature_io_lock.try_lock() else {
            return;
        };
        if !is_allowed_dongle_ro_feature_id(FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID) {
            return;
        }
        match io_get_feature_report(
            sess.backend.as_ref(),
            sess.device,
            sess.feature_event,
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            MIN_USB_FEATURE_BUF_LEN,
            sess.feature_len,
        ) {
            Ok((Some(raw), _)) => {
                if let Ok((rssi, mic, spk)) = parse_ds5_dongle_telemetry(&raw) {
                    let mut g = self.lock_state();
                    g.dongle_snapshot.rssi_dbm = Some(rssi);
                    g.dongle_snapshot.mic_active = mic;
                    g.dongle_snapshot.speaker_active = spk;
                    g.dongle_snapshot.warnings = compute_ds5_dongle_warnings(
                        &g.dongle_snapshot.firmware_version,
                        g.dongle_snapshot.rssi_dbm,
                        g.dongle_snapshot.lock_volume,
                        g.dongle_snapshot.trigger_reduce,
                        g.dongle_snapshot.mic_select,
                        g.dongle_snapshot.speaker_select,
                    );
                    g.last_dongle_poll = Some(Instant::now());
                }
            }
            Ok((None, Some(_fatal))) => {
                self.disconnect_session(sess);
            }
            Ok((None, None)) | Err(_) => {
                self.lock_state().last_dongle_poll = Some(Instant::now());
            }
        }
    }
}

fn probe_initial_dongle_snapshot(
    backend: &dyn HidOsBackend,
    device: RawHidHandle,
    feature_event: RawHidHandle,
    feature_len: usize,
) -> Ds5DongleSnapshot {
    let mut snap = Ds5DongleSnapshot::default();
    let ids = [
        FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
        FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
        FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
    ];
    if !ids.iter().all(|&id| is_allowed_dongle_ro_feature_id(id)) {
        return snap;
    }
    let sup = backend.query_dongle_features(device);
    snap.feature_0xf7_supported = sup.f7_config;
    snap.feature_0xf8_supported = sup.f8_version;
    snap.feature_0xf9_supported = sup.f9_telemetry;

    if !(snap.feature_0xf7_supported || snap.feature_0xf8_supported || snap.feature_0xf9_supported)
    {
        return snap;
    }
    snap.detected = true;

    // Static 0xF8 (version) & 0xF7 (config) are read ONCE at open() and cached (`BUG-002` / `CONCURRENCY-003`).
    if snap.feature_0xf8_supported
        && let Ok((Some(raw), None)) = io_get_feature_report(
            backend,
            device,
            feature_event,
            FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
            MIN_USB_FEATURE_BUF_LEN,
            feature_len,
        )
        && let Ok(ver) = parse_ds5_dongle_version(&raw)
    {
        snap.firmware_version = ver;
    }
    if snap.feature_0xf7_supported
        && let Ok((Some(raw), None)) = io_get_feature_report(
            backend,
            device,
            feature_event,
            FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
            MIN_USB_FEATURE_BUF_LEN,
            feature_len,
        )
        && let Ok(cfg) = parse_ds5_dongle_config(&raw)
    {
        snap.config_version = Some(cfg.config_version);
        snap.lock_volume = cfg.lock_volume;
        snap.trigger_reduce = cfg.trigger_reduce;
        snap.mic_select = cfg.mic_select;
        snap.speaker_select = cfg.speaker_select;
    }
    if snap.feature_0xf9_supported
        && let Ok((Some(raw), None)) = io_get_feature_report(
            backend,
            device,
            feature_event,
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            MIN_USB_FEATURE_BUF_LEN,
            feature_len,
        )
        && let Ok((rssi, mic, spk)) = parse_ds5_dongle_telemetry(&raw)
    {
        snap.rssi_dbm = Some(rssi);
        snap.mic_active = mic;
        snap.speaker_active = spk;
    }
    snap.warnings = compute_ds5_dongle_warnings(
        &snap.firmware_version,
        snap.rssi_dbm,
        snap.lock_volume,
        snap.trigger_reduce,
        snap.mic_select,
        snap.speaker_select,
    );
    snap
}

impl ControllerTransport for Win32HidTransport {
    fn device_info(&self) -> DeviceInfo {
        self.lock_state().info.clone()
    }

    fn wire_mode(&self) -> ConnectionMode {
        self.lock_state().info.connection_mode
    }

    fn is_connected(&self) -> bool {
        self.lock_state()
            .session
            .as_ref()
            .is_some_and(|s| s.is_open())
    }

    fn open(&self) -> Result<(), TransportError> {
        // Idempotent when already open (`BUG-003`: open_transport returns already-open transport).
        let base_info = {
            let mut g = self.lock_state();
            if g.session.as_ref().is_some_and(|s| s.is_open()) {
                return Ok(());
            }
            g.hid_open_blocked = false;
            g.info.clone()
        };

        // SEC-012: Strictly validate `\\?\hid#` device interface path prefix BEFORE CreateFileW!
        validate_hid_device_path(&base_info.path)?;

        let raw_dev = match self.backend.open_device(&base_info.path) {
            Ok(h) => h,
            Err(code) => {
                let blocked =
                    code == WIN32_ERROR_ACCESS_DENIED || code == WIN32_ERROR_SHARING_VIOLATION;
                self.lock_state().hid_open_blocked = blocked;
                return Err(TransportError::Io(format!(
                    "CreateFileW failed (Win32 error {code})"
                )));
            }
        };
        let dev_guard = OwnedBackendHandle::new(self.backend.as_ref(), raw_dev);

        // SEC-012: Verify Sony VID, DualSense/Edge PID, and HID Generic Desktop Gamepad Usage BEFORE any HID writes!
        let Some(id) = self.backend.query_identity(dev_guard.raw()) else {
            return Err(TransportError::Unsupported(
                "failed querying HID attributes/capabilities".into(),
            ));
        };
        if id.vid != SONY_VID || (id.pid != DUALSENSE_PID && id.pid != DUALSENSE_EDGE_PID) {
            return Err(TransportError::Unsupported(format!(
                "rejected non-DualSense HID VID:PID {:04X}:{:04X}",
                id.vid, id.pid
            )));
        }
        if id.usage_page != HID_USAGE_PAGE_GENERIC_DESKTOP || id.usage != HID_USAGE_GAMEPAD {
            return Err(TransportError::Unsupported(format!(
                "rejected non-gamepad HID UsagePage:Usage {:04X}:{:04X}",
                id.usage_page, id.usage
            )));
        }

        let read_guard = OwnedBackendHandle::new(
            self.backend.as_ref(),
            self.backend
                .create_manual_event()
                .map_err(|c| TransportError::Io(format!("CreateEventW(read) failed ({c})")))?,
        );
        let write_guard = OwnedBackendHandle::new(
            self.backend.as_ref(),
            self.backend
                .create_manual_event()
                .map_err(|c| TransportError::Io(format!("CreateEventW(write) failed ({c})")))?,
        );
        let feature_guard = OwnedBackendHandle::new(
            self.backend.as_ref(),
            self.backend
                .create_manual_event()
                .map_err(|c| TransportError::Io(format!("CreateEventW(feature) failed ({c})")))?,
        );

        self.backend.set_num_input_buffers(dev_guard.raw(), 2);

        let is_bt = base_info.connection_mode == ConnectionMode::Bluetooth;
        let is_edge = id.pid == DUALSENSE_EDGE_PID;
        let default_usb_out = default_usb_output_report_len(id.pid, is_edge);

        // PROTO-002: Enforce minimum 78 B read buffer on BT and 64 B on USB.
        let input_len = if is_bt {
            id.input_report_len.max(BT_INPUT_REPORT_SIZE)
        } else {
            id.input_report_len.max(USB_INPUT_REPORT_SIZE)
        };
        let output_len = if is_bt {
            if id.output_report_len > 0 {
                id.output_report_len
            } else {
                547
            }
        } else {
            id.output_report_len.max(default_usb_out)
        };
        let min_feat = if is_bt {
            MIN_BT_FEATURE_BUF_LEN
        } else {
            MIN_USB_FEATURE_BUF_LEN
        };
        let feature_len = id.feature_report_len.max(min_feat);

        // Feature 0x05 switches BT into full 0x31 reporting AND returns factory IMU calibration.
        let mut cal_05 = None;
        if let Ok((Some(raw_05), None)) = io_get_feature_report(
            self.backend.as_ref(),
            dev_guard.raw(),
            feature_guard.raw(),
            FEATURE_REPORT_CALIBRATION_ID,
            FEATURE_REPORT_CALIBRATION_SIZE,
            feature_len,
        ) && (!is_bt
            || extract_bt_feature_report(
                &raw_05,
                FEATURE_REPORT_CALIBRATION_SIZE,
                BT_CRC_SEED_FEATURE_GET,
            )
            .is_some())
        {
            cal_05 = Some(raw_05);
        }

        // Feature 0x20: read-only firmware & board revision metadata.
        let mut updated_info = base_info;
        updated_info.vid = id.vid;
        updated_info.pid = id.pid;
        updated_info.is_edge = is_edge;
        if let Ok((Some(raw_20), None)) = io_get_feature_report(
            self.backend.as_ref(),
            dev_guard.raw(),
            feature_guard.raw(),
            FEATURE_REPORT_FIRMWARE_ID,
            FEATURE_REPORT_FIRMWARE_SIZE,
            feature_len,
        ) && let Ok(fw) = parse_feature_firmware_info(&raw_20, is_bt)
        {
            updated_info.firmware_version = Some(fw.firmware_version_hex());
            updated_info.update_version = Some(fw.update_version_str());
            updated_info.hardware_info = Some(fw.hardware_info_hex());
            updated_info.build_date = Some(fw.build_date);
        }

        // Feature 0x09: best-effort controller Bluetooth MAC read (strictly internal for
        // IOCTL_BTH_DISCONNECT_DEVICE; never fails open if unsupported on USB/dongle/mock).
        let mut controller_bt_mac = None;
        if let Ok((Some(raw_09), None)) = io_get_feature_report(
            self.backend.as_ref(),
            dev_guard.raw(),
            feature_guard.raw(),
            FEATURE_REPORT_PAIRING_ID,
            FEATURE_REPORT_PAIRING_SIZE,
            feature_len,
        ) && let Ok(pairing) = parse_feature_pairing_info(&raw_09, is_bt)
        {
            controller_bt_mac = parse_bt_mac_str(&pairing.mac_address);
        }

        // Read-only DS5Dongle initial probe (caches static 0xF8/0xF7 metadata once, BUG-002).
        let dongle_snapshot = if is_bt {
            Ds5DongleSnapshot::default()
        } else {
            probe_initial_dongle_snapshot(
                self.backend.as_ref(),
                dev_guard.raw(),
                feature_guard.raw(),
                feature_len,
            )
        };
        updated_info.is_ds5_dongle = dongle_snapshot.detected;

        // PROTO-001: On Bluetooth, zero-pad initial 0x31 LIGHT_OUT report to `output_len` (547 B)!
        let mut initial_bt_seq = 0u8;
        if is_bt {
            let mut init_cmd = OutputCommand::new();
            init_cmd.lightbar_fade_out = true;
            let pkt = build_bt_output_report(
                &init_cmd,
                BtOutputOptions {
                    seq: 0,
                    ..Default::default()
                },
            )?;
            if pkt.len() > output_len {
                return Err(TransportError::Protocol(ProtocolError::CapacityExceeded(
                    format!(
                        "BT 0x31 report ({} B) exceeds device OutputReportByteLength ({output_len} B)",
                        pkt.len()
                    ),
                )));
            }
            if io_write_padded_report(
                self.backend.as_ref(),
                dev_guard.raw(),
                write_guard.raw(),
                &pkt,
                output_len,
            )
            .is_ok()
            {
                initial_bt_seq = 1;
            }
        }

        let session = Arc::new(HidSession {
            backend: Arc::clone(&self.backend),
            device: dev_guard.into_raw(),
            read_event: read_guard.into_raw(),
            write_event: write_guard.into_raw(),
            feature_event: feature_guard.into_raw(),
            closed: AtomicBool::new(false),
            is_bt,
            input_len,
            output_len,
            feature_len,
            read_io_lock: Mutex::new(()),
            write_io_lock: Mutex::new(WriterState {
                bt_seq: initial_bt_seq,
                bt_audio_pkt: 0,
                bt_primed: false,
            }),
            feature_io_lock: Mutex::new(()),
        });

        let mut g = self.lock_state();
        if let Some(old) = g.session.take() {
            old.cancel_now();
        }
        g.info = updated_info;
        g.raw_imu_calibration = cal_05;
        g.controller_bt_mac = controller_bt_mac;
        g.dongle_snapshot = dongle_snapshot;
        g.last_dongle_poll = Some(Instant::now());
        g.jitter.reset();
        g.epoch = Instant::now();
        g.hid_open_blocked = false;
        g.session = Some(session);
        Ok(())
    }

    fn close(&self) -> Result<(), TransportError> {
        let prev = self.lock_state().session.take();
        // CONCURRENCY-003: CancelIoEx runs immediately outside read_io_lock / write_io_lock!
        if let Some(sess) = prev {
            sess.cancel_now();
        }
        Ok(())
    }

    fn read_input(&self, timeout_ms: u32) -> Result<Option<InputState>, TransportError> {
        let sess = self.active_session()?;
        let capped_timeout = timeout_ms.min(MAX_READ_TIMEOUT_MS);
        let _read_guard = sess
            .read_io_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !sess.is_open() {
            return Err(TransportError::NotConnected);
        }

        if let Err(code) = sess.backend.reset_event(sess.read_event) {
            if is_fatal_disconnect_error(code) {
                self.disconnect_session(&sess);
            }
            return Err(TransportError::Io(format!(
                "ResetEvent failed before ReadFile (error {code})"
            )));
        }

        let min_buf = if sess.is_bt {
            BT_INPUT_REPORT_SIZE
        } else {
            USB_INPUT_REPORT_SIZE
        };
        let buf = vec![0u8; sess.input_len.max(min_buf)];
        let mut slot = OverlappedIoSlot::new(sess.read_event, buf);
        let start = sess.backend.start_read(sess.device, &mut slot);
        let (done_slot, n) = match drive_overlapped_io(
            sess.backend.as_ref(),
            sess.device,
            sess.read_event,
            slot,
            start,
            capped_timeout,
        ) {
            ReapOutcome::Completed(s, n) => (s, n),
            ReapOutcome::TimedOut => {
                if !sess.is_open() {
                    return Err(TransportError::NotConnected);
                }
                return Ok(None);
            }
            ReapOutcome::Failed { code, msg } => {
                if is_fatal_disconnect_error(code) {
                    self.disconnect_session(&sess);
                }
                if !sess.is_open() && code == WIN32_ERROR_OPERATION_ABORTED {
                    return Err(TransportError::NotConnected);
                }
                return Err(TransportError::Io(msg));
            }
        };

        let clamped_n = n.min(done_slot.buf.len());
        if clamped_n == 0 {
            return Ok(None);
        }
        let slice = &done_slot.buf[..clamped_n];

        // PROTO-002: Dispatch 0x01 by `sess.is_bt` so 78B padded BT compat reports never hit USB parser!
        let parsed_gameplay = match (sess.is_bt, slice[0]) {
            (true, USB_INPUT_REPORT_ID) if slice.len() >= 10 => {
                Some(parse_bt_compat_input_report(slice)?)
            }
            (false, USB_INPUT_REPORT_ID) if slice.len() >= USB_INPUT_REPORT_SIZE => {
                Some(parse_usb_input_report(slice)?)
            }
            (_, BT_INPUT_REPORT_ID) if slice.len() >= BT_INPUT_REPORT_SIZE => {
                match parse_bt_input_report(slice, true)? {
                    BtInputPacket::Gameplay(st) => Some(st),
                    BtInputPacket::Mic(_) => None,
                }
            }
            _ => None,
        };

        // PROTO-002: Record JitterTracker timestamps strictly on parsed gameplay frames!
        if parsed_gameplay.is_some() {
            let mut g = self.lock_state();
            let ts_us = g.epoch.elapsed().as_micros() as u64;
            g.jitter.record_timestamp_us(ts_us);
        }

        // Dynamic 1 Hz 0xF9-only DS5Dongle telemetry refresh (never re-reads static 0xF8/0xF7).
        self.refresh_dynamic_dongle_telemetry(&sess);

        Ok(parsed_gameplay)
    }

    fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
        let sess = self.active_session()?;
        let mut writer = sess
            .write_io_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !sess.is_open() {
            return Err(TransportError::NotConnected);
        }

        let seq = writer.bt_seq & 0x0F;
        let raw = if sess.is_bt {
            build_bt_output_report(
                cmd,
                BtOutputOptions {
                    seq,
                    ..Default::default()
                },
            )?
        } else {
            build_usb_output_report(cmd)?.to_vec()
        };

        match io_write_padded_report(
            sess.backend.as_ref(),
            sess.device,
            sess.write_event,
            &raw,
            sess.output_len,
        ) {
            Ok(()) => {
                if sess.is_bt {
                    writer.bt_seq = (seq + 1) & 0x0F;
                }
                Ok(raw)
            }
            Err((err, fatal_code)) => {
                if fatal_code.is_some() {
                    drop(writer);
                    self.disconnect_session(&sess);
                }
                Err(err)
            }
        }
    }

    fn prime_bt_audio(&self) -> Result<Vec<u8>, TransportError> {
        let sess = self.active_session()?;
        if !sess.is_bt {
            return Err(TransportError::UnsupportedMode);
        }
        let mut writer = sess
            .write_io_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !sess.is_open() {
            return Err(TransportError::NotConnected);
        }

        let seq = writer.bt_seq & 0x0F;
        let raw = build_bt_haptics_prime_report(seq)?;
        match io_write_padded_report(
            sess.backend.as_ref(),
            sess.device,
            sess.write_event,
            &raw,
            sess.output_len,
        ) {
            Ok(()) => {
                writer.bt_seq = (seq + 1) & 0x0F;
                writer.bt_audio_pkt = 0;
                writer.bt_primed = true;
                Ok(raw)
            }
            Err((err, fatal_code)) => {
                if fatal_code.is_some() {
                    drop(writer);
                    self.disconnect_session(&sess);
                }
                Err(err)
            }
        }
    }

    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
        let sess = self.active_session()?;
        // PROTO-004: Reject BT 0x32 haptics on USB connections!
        if !sess.is_bt {
            return Err(TransportError::UnsupportedMode);
        }
        let mut writer = sess
            .write_io_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !sess.is_open() {
            return Err(TransportError::NotConnected);
        }

        // PROTO-005: Guarantee initial 0x32 (0x90 0x3F state TLV) prime setup packet precedes PCM frames!
        if !writer.bt_primed {
            let prime_seq = writer.bt_seq & 0x0F;
            let prime_raw = build_bt_haptics_prime_report(prime_seq)?;
            if let Err((err, fatal_code)) = io_write_padded_report(
                sess.backend.as_ref(),
                sess.device,
                sess.write_event,
                &prime_raw,
                sess.output_len,
            ) {
                if fatal_code.is_some() {
                    drop(writer);
                    self.disconnect_session(&sess);
                }
                return Err(err);
            }
            writer.bt_seq = (prime_seq + 1) & 0x0F;
            writer.bt_audio_pkt = 0;
            writer.bt_primed = true;
        }

        // PROTO-004: Advance bt_seq / bt_audio_pkt strictly AFTER report build and WriteFile succeed!
        let seq = writer.bt_seq & 0x0F;
        let pkt = writer.bt_audio_pkt;
        let raw = build_bt_haptics_report(seq, pkt, tlv_64b)?.to_vec();
        match io_write_padded_report(
            sess.backend.as_ref(),
            sess.device,
            sess.write_event,
            &raw,
            sess.output_len,
        ) {
            Ok(()) => {
                writer.bt_seq = (seq + 1) & 0x0F;
                writer.bt_audio_pkt = pkt.wrapping_add(1);
                Ok(raw)
            }
            Err((err, fatal_code)) => {
                if fatal_code.is_some() {
                    drop(writer);
                    self.disconnect_session(&sess);
                }
                Err(err)
            }
        }
    }

    fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
        self.lock_state().raw_imu_calibration.clone()
    }

    fn ds5_dongle_snapshot(&self) -> Ds5DongleSnapshot {
        self.lock_state().dongle_snapshot.clone()
    }

    fn jitter_snapshot(&self) -> JitterSnapshot {
        let g = self.lock_state();
        g.jitter
            .snapshot(g.info.connection_mode == ConnectionMode::Bluetooth)
    }

    fn is_hid_open_blocked(&self) -> bool {
        self.lock_state().hid_open_blocked
    }

    fn controller_bt_mac_bytes(&self) -> Option<[u8; 6]> {
        self.lock_state()
            .controller_bt_mac
            .filter(|&m| is_valid_bt_mac_bytes(m))
    }
}

#[cfg(not(windows))]
struct UnsupportedHidOsBackend;

#[cfg(not(windows))]
impl HidOsBackend for UnsupportedHidOsBackend {
    fn open_device(&self, _path: &str) -> Result<RawHidHandle, u32> {
        Err(WIN32_ERROR_GEN_FAILURE)
    }
    fn create_manual_event(&self) -> Result<RawHidHandle, u32> {
        Err(WIN32_ERROR_GEN_FAILURE)
    }
    fn reset_event(&self, _event: RawHidHandle) -> Result<(), u32> {
        Err(WIN32_ERROR_GEN_FAILURE)
    }
    fn close_handle(&self, _handle: RawHidHandle) {}
    fn set_num_input_buffers(&self, _device: RawHidHandle, _count: u32) {}
    fn query_identity(&self, _device: RawHidHandle) -> Option<HidHardwareIdentity> {
        None
    }
    fn query_dongle_features(&self, _device: RawHidHandle) -> DongleFeatureSupport {
        DongleFeatureSupport::default()
    }
    fn cancel_io(&self, _device: RawHidHandle, _slot: Option<&OverlappedIoSlot>) -> Result<(), u32> {
        Ok(())
    }
    fn start_read(&self, _device: RawHidHandle, _slot: &mut OverlappedIoSlot) -> IoStartOutcome {
        IoStartOutcome::Failed(WIN32_ERROR_GEN_FAILURE)
    }
    fn start_write(
        &self,
        _device: RawHidHandle,
        _slot: &mut OverlappedIoSlot,
        _write_len: usize,
    ) -> IoStartOutcome {
        IoStartOutcome::Failed(WIN32_ERROR_GEN_FAILURE)
    }
    fn start_get_feature(
        &self,
        _device: RawHidHandle,
        _slot: &mut OverlappedIoSlot,
    ) -> IoStartOutcome {
        IoStartOutcome::Failed(WIN32_ERROR_GEN_FAILURE)
    }
    fn wait_event(&self, _event: RawHidHandle, _timeout_ms: u32) -> u32 {
        WIN32_WAIT_TIMEOUT
    }
    fn get_overlapped_result(
        &self,
        _device: RawHidHandle,
        _slot: &OverlappedIoSlot,
        _wait: bool,
    ) -> Result<usize, u32> {
        Err(WIN32_ERROR_GEN_FAILURE)
    }
}

#[cfg(windows)]
pub use win32_os::Win32HidOsBackend;

#[cfg(windows)]
mod win32_os {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use ds5_protocol::constants::{
        FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
        FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    };
    use windows::Win32::Devices::HumanInterfaceDevice::{
        HIDD_ATTRIBUTES, HidD_GetAttributes, HidD_SetNumInputBuffers,
    };
    use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile, WriteFile,
    };
    use windows::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows::core::PCWSTR;

    use super::{
        DongleFeatureSupport, HidHardwareIdentity, HidOsBackend, IoStartOutcome, OverlappedIoSlot,
        RawHidHandle, WIN32_ERROR_GEN_FAILURE, WIN32_ERROR_IO_PENDING,
    };
    use crate::win32_enum::{collect_feature_report_ids, query_hid_caps_and_usage};

    const IOCTL_HID_GET_FEATURE: u32 = 0x000B_0192;

    fn to_handle(raw: RawHidHandle) -> HANDLE {
        HANDLE(raw as *mut c_void)
    }

    fn from_handle(h: HANDLE) -> RawHidHandle {
        h.0 as RawHidHandle
    }

    fn decode_win32_err(e: &windows::core::Error, last_err: u32) -> u32 {
        if last_err != 0 {
            return last_err;
        }
        let hr = e.code().0 as u32;
        if (hr & 0xFFFF_0000) == 0x8007_0000 {
            (hr & 0xFFFF).max(1)
        } else if hr != 0 {
            hr
        } else {
            WIN32_ERROR_GEN_FAILURE
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct Win32HidOsBackend;

    impl HidOsBackend for Win32HidOsBackend {
        fn open_device(&self, path: &str) -> Result<RawHidHandle, u32> {
            let mut wide: Vec<u16> = std::ffi::OsStr::new(path).encode_wide().collect();
            wide.push(0);
            // SAFETY: [WAIVER-002] `wide` is NUL-terminated UTF-16 validated to begin with `\\?\hid#`.
            let res = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
            };
            match res {
                Ok(h) => Ok(from_handle(h)),
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after failed CreateFileW.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }

        fn create_manual_event(&self) -> Result<RawHidHandle, u32> {
            // SAFETY: [WAIVER-002] Creating unnamed manual-reset event object owned by caller guard.
            match unsafe { CreateEventW(None, true, false, None) } {
                Ok(h) => Ok(from_handle(h)),
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after failed CreateEventW.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }

        fn reset_event(&self, event: RawHidHandle) -> Result<(), u32> {
            // SAFETY: [WAIVER-002] `event` is a live manual-reset event handle owned by `HidSession`.
            match unsafe { ResetEvent(to_handle(event)) } {
                Ok(()) => Ok(()),
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after failed ResetEvent.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }

        fn close_handle(&self, handle: RawHidHandle) {
            if handle != 0 && handle != -1 {
                // SAFETY: [WAIVER-002] Closing an owned kernel handle once after all IRPs are reaped.
                let _ = unsafe { CloseHandle(to_handle(handle)) };
            }
        }

        fn set_num_input_buffers(&self, device: RawHidHandle, count: u32) {
            // SAFETY: [WAIVER-002] `device` is a verified open Sony DualSense HID handle.
            let _ = unsafe { HidD_SetNumInputBuffers(to_handle(device), count) };
        }

        fn query_identity(&self, device: RawHidHandle) -> Option<HidHardwareIdentity> {
            let h = to_handle(device);
            let mut attrs = HIDD_ATTRIBUTES {
                Size: std::mem::size_of::<HIDD_ATTRIBUTES>() as u32,
                ..Default::default()
            };
            // SAFETY: [WAIVER-002] `h` is an open handle and `attrs.Size` is initialized.
            if unsafe { HidD_GetAttributes(h, &mut attrs) } == 0 {
                return None;
            }
            let (usage_page, usage, in_len, out_len, feat_len) = query_hid_caps_and_usage(h)?;
            Some(HidHardwareIdentity {
                vid: attrs.VendorID,
                pid: attrs.ProductID,
                usage_page,
                usage,
                input_report_len: in_len,
                output_report_len: out_len,
                feature_report_len: feat_len,
            })
        }

        fn query_dongle_features(&self, device: RawHidHandle) -> DongleFeatureSupport {
            let ids = collect_feature_report_ids(to_handle(device));
            DongleFeatureSupport {
                f7_config: ids.contains(&FEATURE_REPORT_DS5_DONGLE_CONFIG_ID),
                f8_version: ids.contains(&FEATURE_REPORT_DS5_DONGLE_VERSION_ID),
                f9_telemetry: ids.contains(&FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID),
            }
        }

        fn cancel_io(
            &self,
            device: RawHidHandle,
            slot: Option<&OverlappedIoSlot>,
        ) -> Result<(), u32> {
            let ov_ptr: Option<*const OVERLAPPED> = slot.map(|s| &raw const s.ov);
            // SAFETY: [WAIVER-002] `device` is live in `Arc<HidSession>` and optional `ov` lives in heap `Box`.
            match unsafe { CancelIoEx(to_handle(device), ov_ptr) } {
                Ok(()) => Ok(()),
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after CancelIoEx.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }

        fn start_read(&self, device: RawHidHandle, slot: &mut OverlappedIoSlot) -> IoStartOutcome {
            // SAFETY: [WAIVER-002] `slot.buf` and `slot.ov` live on the heap until `drive_overlapped_io` reaps; `lpNumberOfBytesRead` is `None` per Microsoft overlapped contract.
            let res = unsafe {
                ReadFile(
                    to_handle(device),
                    Some(&mut slot.buf),
                    None,
                    Some(&mut slot.ov),
                )
            };
            match res {
                Ok(()) => IoStartOutcome::CompletedSync,
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after overlapped ReadFile.
                    let last = unsafe { GetLastError().0 };
                    let code = decode_win32_err(&e, last);
                    if code == WIN32_ERROR_IO_PENDING {
                        IoStartOutcome::Pending
                    } else {
                        IoStartOutcome::Failed(code)
                    }
                }
            }
        }

        fn start_write(
            &self,
            device: RawHidHandle,
            slot: &mut OverlappedIoSlot,
            write_len: usize,
        ) -> IoStartOutcome {
            let len = write_len.min(slot.buf.len());
            // SAFETY: [WAIVER-002] `slot.buf[..len]` and `slot.ov` live on the heap until reaped; `lpNumberOfBytesWritten` is `None` per Microsoft overlapped contract.
            let res = unsafe {
                WriteFile(
                    to_handle(device),
                    Some(&slot.buf[..len]),
                    None,
                    Some(&mut slot.ov),
                )
            };
            match res {
                Ok(()) => IoStartOutcome::CompletedSync,
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after overlapped WriteFile.
                    let last = unsafe { GetLastError().0 };
                    let code = decode_win32_err(&e, last);
                    if code == WIN32_ERROR_IO_PENDING {
                        IoStartOutcome::Pending
                    } else {
                        IoStartOutcome::Failed(code)
                    }
                }
            }
        }

        fn start_get_feature(
            &self,
            device: RawHidHandle,
            slot: &mut OverlappedIoSlot,
        ) -> IoStartOutcome {
            let out_len = slot.buf.len() as u32;
            let out_ptr = slot.buf.as_mut_ptr().cast::<c_void>();
            // SAFETY: [WAIVER-002] `slot.buf` and `slot.ov` live on the heap until reaped; `lpBytesReturned` is `None` per Microsoft overlapped contract.
            let res = unsafe {
                DeviceIoControl(
                    to_handle(device),
                    IOCTL_HID_GET_FEATURE,
                    None,
                    0,
                    Some(out_ptr),
                    out_len,
                    None,
                    Some(&mut slot.ov),
                )
            };
            match res {
                Ok(()) => IoStartOutcome::CompletedSync,
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after overlapped DeviceIoControl.
                    let last = unsafe { GetLastError().0 };
                    let code = decode_win32_err(&e, last);
                    if code == WIN32_ERROR_IO_PENDING {
                        IoStartOutcome::Pending
                    } else {
                        IoStartOutcome::Failed(code)
                    }
                }
            }
        }

        fn wait_event(&self, event: RawHidHandle, timeout_ms: u32) -> u32 {
            // SAFETY: [WAIVER-002] `event` is a live manual-reset event handle owned by `HidSession`.
            unsafe { WaitForSingleObject(to_handle(event), timeout_ms).0 }
        }

        fn get_overlapped_result(
            &self,
            device: RawHidHandle,
            slot: &OverlappedIoSlot,
            wait: bool,
        ) -> Result<usize, u32> {
            let mut xfer = 0u32;
            // SAFETY: [WAIVER-002] `device` is live in `Arc<HidSession>` and `slot.ov` is heap-pinned.
            match unsafe { GetOverlappedResult(to_handle(device), &slot.ov, &mut xfer, wait) } {
                Ok(()) => Ok(xfer as usize),
                Err(e) => {
                    // SAFETY: [WAIVER-002] Reading immediate thread-local Win32 error after GetOverlappedResult.
                    let last = unsafe { GetLastError().0 };
                    Err(decode_win32_err(&e, last))
                }
            }
        }
    }
}
