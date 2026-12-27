//! Comprehensive offline & Windows seam coverage suite for `ds5-transport` (`TEST-008` >= 85%):
//! Exercises `Win32HidTransport` (`HidOsBackend`), `win32_enum` (`SetupApiBackend`),
//! `HotplugWatcher` (`CfgMgrBackend`), `open_transport_with`, `MockTransport`, `DeviceInfo`, and `JitterTracker`.

use std::collections::VecDeque;
use std::error::Error;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use ds5_protocol::calibration::{CalibrationBuildParams, build_feature_calibration_report};
use ds5_protocol::constants::{
    BT_CRC_SEED_FEATURE_GET, BT_CRC_SEED_INPUT, BT_CRC_SEED_OUTPUT, BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE, BT_INPUT_SUBTYPE_GAMEPLAY, BT_INPUT_SUBTYPE_MIC, DUALSENSE_EDGE_PID,
    DUALSENSE_PID, FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE, SONY_VID, USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
};
use ds5_protocol::crc32::{verify_bt_crc32, write_bt_crc32_into};
use ds5_protocol::reports::OutputCommand;
use ds5_transport::hotplug::{
    CM_ACTION_ARRIVAL, CM_ACTION_OTHER, CM_ACTION_REMOVAL, CM_CR_SUCCESS, CfgMgrBackend,
    HotplugEvent, HotplugWatcher, RawNotifyHandle, dispatch_cm_notification,
};
use ds5_transport::jitter::{JitterTracker, MAX_JITTER_WINDOW, MIN_JITTER_WINDOW};
use ds5_transport::types::validate_hid_device_path;
use ds5_transport::win32_enum::{
    DongleConnectionKind, HID_USAGE_GAMEPAD, HID_USAGE_PAGE_GENERIC_DESKTOP, HidProbeRecord,
    InterfaceEnumStep, MAX_HID_FEATURE_CAPS, SetupApiBackend, clean_utf16_buf,
    collect_enumerated_interface_paths, collect_feature_ids_with_caps,
    decode_interface_detail_words, enumerate_dualsense_with_backend, has_any_dongle_ro_feature,
    is_non_sony_path, probe_ds5_dongle_status, probe_ds5_dongle_status_with_backend,
};
use ds5_transport::win32_hid::{
    DongleFeatureSupport, HidHardwareIdentity, HidOsBackend, IoStartOutcome, OverlappedIoSlot,
    RawHidHandle, WIN32_ERROR_ACCESS_DENIED, WIN32_ERROR_DEVICE_NOT_CONNECTED,
    WIN32_ERROR_GEN_FAILURE, WIN32_ERROR_IO_INCOMPLETE, WIN32_ERROR_OPERATION_ABORTED,
    WIN32_ERROR_SHARING_VIOLATION, WIN32_WAIT_OBJECT_0, WIN32_WAIT_TIMEOUT, Win32HidTransport,
    is_fatal_disconnect_error,
};
use ds5_transport::{
    ConnectionMode, ControllerTransport, DeviceInfo, MockTransport, SimulatedInputPatch,
    TransportError, open_transport_with,
};

type TestResult = Result<(), Box<dyn Error>>;

const VALID_USB_PATH: &str =
    r"\\?\hid#vid_054c&pid_0ce6&mi_03#7&11223344&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
const VALID_BT_PATH: &str = r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c_pid&0ce6#8&aabbccdd&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";

fn make_dev(path: &str, mode: ConnectionMode, pid: u16) -> DeviceInfo {
    DeviceInfo {
        path: path.to_string(),
        vid: SONY_VID,
        pid,
        product_name: "DualSense".to_string(),
        connection_mode: mode,
        serial: "aa:bb:cc:dd:ee:ff".to_string(),
        is_edge: pid == DUALSENSE_EDGE_PID,
        is_ds5_dongle: false,
        firmware_version: None,
        update_version: None,
        hardware_info: None,
        build_date: None,
    }
}

fn make_firmware_feature_0x20(sign_bt: bool) -> Vec<u8> {
    let mut raw = vec![0u8; FEATURE_REPORT_FIRMWARE_SIZE];
    raw[0] = FEATURE_REPORT_FIRMWARE_ID;
    raw[1..12].copy_from_slice(b"Sep 12 2024");
    raw[12..20].copy_from_slice(b"12:34:56");
    raw[24..28].copy_from_slice(&0x0000_0313u32.to_le_bytes());
    raw[28..32].copy_from_slice(&0x0001_0042u32.to_le_bytes());
    raw[44..46].copy_from_slice(&0x0458u16.to_le_bytes());
    if sign_bt {
        let _ = write_bt_crc32_into(&mut raw, BT_CRC_SEED_FEATURE_GET);
    }
    raw
}

fn make_bt_0x31_packet(subtype: u8, lx: u8, r2: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; BT_INPUT_REPORT_SIZE];
    pkt[0] = BT_INPUT_REPORT_ID;
    pkt[1] = subtype;
    pkt[2] = lx; // body[0] = lx
    pkt[7] = r2; // body[5] = r2
    pkt[9] = 0x08; // dpad neutral
    let _ = write_bt_crc32_into(&mut pkt, BT_CRC_SEED_INPUT);
    pkt
}

#[derive(Clone)]
struct ScriptedOp {
    start: IoStartOutcome,
    wait_ret: u32,
    ov_nonwait: Result<usize, u32>,
    ov_wait: Result<usize, u32>,
    payload: Vec<u8>,
}

impl ScriptedOp {
    fn sync_ok(payload: Vec<u8>, n: usize) -> Self {
        Self {
            start: IoStartOutcome::CompletedSync,
            wait_ret: WIN32_WAIT_OBJECT_0,
            ov_nonwait: Ok(n),
            ov_wait: Ok(n),
            payload,
        }
    }

    fn async_ok(payload: Vec<u8>, n: usize) -> Self {
        Self {
            start: IoStartOutcome::Pending,
            wait_ret: WIN32_WAIT_OBJECT_0,
            ov_nonwait: Ok(n),
            ov_wait: Ok(n),
            payload,
        }
    }
}

struct FakeHidState {
    open_result: Result<RawHidHandle, u32>,
    event_fail_at: Option<usize>,
    events_created: usize,
    reset_fail_code: Option<u32>,
    identity: Option<HidHardwareIdentity>,
    dongle: DongleFeatureSupport,
    features: VecDeque<(u8, ScriptedOp)>,
    reads: VecDeque<ScriptedOp>,
    writes: VecDeque<ScriptedOp>,
    written_buffers: Vec<Vec<u8>>,
    closed_handles: Vec<RawHidHandle>,
    cancel_calls: usize,
    block_read_until_cancel: bool,
}

struct FakeHidBackend {
    next_handle: AtomicUsize,
    cancelled_flag: AtomicBool,
    cancel_cv: Condvar,
    cancel_mu: Mutex<bool>,
    st: Mutex<FakeHidState>,
}

impl FakeHidBackend {
    fn new(identity: Option<HidHardwareIdentity>) -> Arc<Self> {
        Arc::new(Self {
            next_handle: AtomicUsize::new(100),
            cancelled_flag: AtomicBool::new(false),
            cancel_cv: Condvar::new(),
            cancel_mu: Mutex::new(false),
            st: Mutex::new(FakeHidState {
                open_result: Ok(42),
                event_fail_at: None,
                events_created: 0,
                reset_fail_code: None,
                identity,
                dongle: DongleFeatureSupport::default(),
                features: VecDeque::new(),
                reads: VecDeque::new(),
                writes: VecDeque::new(),
                written_buffers: Vec::new(),
                closed_handles: Vec::new(),
                cancel_calls: 0,
                block_read_until_cancel: false,
            }),
        })
    }

    fn lock_st(&self) -> std::sync::MutexGuard<'_, FakeHidState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn usb_identity() -> HidHardwareIdentity {
        HidHardwareIdentity {
            vid: SONY_VID,
            pid: DUALSENSE_PID,
            usage_page: HID_USAGE_PAGE_GENERIC_DESKTOP,
            usage: HID_USAGE_GAMEPAD,
            input_report_len: 64,
            output_report_len: 48,
            feature_report_len: 64,
        }
    }

    fn bt_identity() -> HidHardwareIdentity {
        HidHardwareIdentity {
            vid: SONY_VID,
            pid: DUALSENSE_PID,
            usage_page: HID_USAGE_PAGE_GENERIC_DESKTOP,
            usage: HID_USAGE_GAMEPAD,
            input_report_len: 10, // intentionally < 78 to verify PROTO-002 min-78B floor!
            output_report_len: 547,
            feature_report_len: 64,
        }
    }
}

impl HidOsBackend for FakeHidBackend {
    fn open_device(&self, _path: &str) -> Result<RawHidHandle, u32> {
        self.lock_st().open_result
    }

    fn create_manual_event(&self) -> Result<RawHidHandle, u32> {
        let mut g = self.lock_st();
        let idx = g.events_created;
        g.events_created += 1;
        if g.event_fail_at == Some(idx) {
            return Err(WIN32_ERROR_GEN_FAILURE);
        }
        Ok(self.next_handle.fetch_add(1, Ordering::Relaxed) as RawHidHandle)
    }

    fn reset_event(&self, _event: RawHidHandle) -> Result<(), u32> {
        if let Some(code) = self.lock_st().reset_fail_code {
            return Err(code);
        }
        Ok(())
    }

    fn close_handle(&self, handle: RawHidHandle) {
        self.lock_st().closed_handles.push(handle);
    }

    fn set_num_input_buffers(&self, _device: RawHidHandle, _count: u32) {}

    fn query_identity(&self, _device: RawHidHandle) -> Option<HidHardwareIdentity> {
        self.lock_st().identity
    }

    fn query_dongle_features(&self, _device: RawHidHandle) -> DongleFeatureSupport {
        self.lock_st().dongle
    }

    fn cancel_io(
        &self,
        _device: RawHidHandle,
        _slot: Option<&OverlappedIoSlot>,
    ) -> Result<(), u32> {
        self.lock_st().cancel_calls += 1;
        self.cancelled_flag.store(true, Ordering::SeqCst);
        let mut c = self.cancel_mu.lock().unwrap_or_else(|p| p.into_inner());
        *c = true;
        self.cancel_cv.notify_all();
        Ok(())
    }

    fn start_read(&self, _device: RawHidHandle, slot: &mut OverlappedIoSlot) -> IoStartOutcome {
        let g = self.lock_st();
        if g.block_read_until_cancel {
            return IoStartOutcome::Pending;
        }
        let Some(op) = g.reads.front() else {
            return IoStartOutcome::Pending;
        };
        let copy_len = op.payload.len().min(slot.buf.len());
        slot.buf[..copy_len].copy_from_slice(&op.payload[..copy_len]);
        op.start
    }

    fn start_write(
        &self,
        _device: RawHidHandle,
        slot: &mut OverlappedIoSlot,
        write_len: usize,
    ) -> IoStartOutcome {
        let mut g = self.lock_st();
        g.written_buffers
            .push(slot.buf[..write_len.min(slot.buf.len())].to_vec());
        if let Some(op) = g.writes.front() {
            op.start
        } else {
            IoStartOutcome::CompletedSync
        }
    }

    fn start_get_feature(
        &self,
        _device: RawHidHandle,
        slot: &mut OverlappedIoSlot,
    ) -> IoStartOutcome {
        let req_id = slot.buf[0];
        let g = self.lock_st();
        if let Some((_, op)) = g.features.iter().find(|(id, _)| *id == req_id) {
            let copy_len = op.payload.len().min(slot.buf.len());
            slot.buf[..copy_len].copy_from_slice(&op.payload[..copy_len]);
            op.start
        } else {
            IoStartOutcome::Failed(WIN32_ERROR_GEN_FAILURE)
        }
    }

    fn wait_event(&self, _event: RawHidHandle, timeout_ms: u32) -> u32 {
        let block_cancel = self.lock_st().block_read_until_cancel;
        if block_cancel {
            let guard = self.cancel_mu.lock().unwrap_or_else(|p| p.into_inner());
            let _ = self
                .cancel_cv
                .wait_timeout_while(guard, Duration::from_millis(u64::from(timeout_ms)), |c| !*c)
                .unwrap_or_else(|p| p.into_inner());
            return WIN32_WAIT_TIMEOUT;
        }
        let g = self.lock_st();
        if let Some(op) = g.reads.front() {
            return op.wait_ret;
        }
        if let Some(op) = g.writes.front() {
            return op.wait_ret;
        }
        if let Some((_, op)) = g.features.front() {
            return op.wait_ret;
        }
        WIN32_WAIT_TIMEOUT
    }

    fn get_overlapped_result(
        &self,
        _device: RawHidHandle,
        slot: &OverlappedIoSlot,
        wait: bool,
    ) -> Result<usize, u32> {
        let mut g = self.lock_st();
        let report_id = slot.buf.first().copied().unwrap_or(0);
        if g.block_read_until_cancel && report_id != 0x02 {
            return Err(WIN32_ERROR_OPERATION_ABORTED);
        }
        if matches!(
            report_id,
            FEATURE_REPORT_CALIBRATION_ID
                | FEATURE_REPORT_FIRMWARE_ID
                | FEATURE_REPORT_DS5_DONGLE_CONFIG_ID
                | FEATURE_REPORT_DS5_DONGLE_VERSION_ID
                | FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID
        ) && let Some(pos) = g.features.iter().position(|(id, _)| *id == report_id)
        {
            let res = if wait {
                if let Some((_, op)) = g.features.remove(pos) {
                    op.ov_wait
                } else {
                    Err(WIN32_ERROR_GEN_FAILURE)
                }
            } else {
                let res = g.features[pos].1.ov_nonwait;
                if res.is_ok() {
                    let _ = g.features.remove(pos);
                }
                res
            };
            return res;
        }
        if matches!(report_id, 0x02 | 0x31 | 0x32) && !g.writes.is_empty() && g.reads.is_empty() {
            return if wait {
                g.writes
                    .pop_front()
                    .map_or(Ok(slot.buf.len()), |op| op.ov_wait)
            } else {
                let r = g
                    .writes
                    .front()
                    .map_or(Ok(slot.buf.len()), |op| op.ov_nonwait);
                if r.is_ok() {
                    let _ = g.writes.pop_front();
                }
                r
            };
        }
        if !g.reads.is_empty() && matches!(report_id, 0x00 | 0x01 | 0x31 | 0x99) {
            return if wait {
                g.reads
                    .pop_front()
                    .map_or(Ok(slot.buf.len()), |op| op.ov_wait)
            } else {
                let r = g
                    .reads
                    .front()
                    .map_or(Ok(slot.buf.len()), |op| op.ov_nonwait);
                if r.is_ok() {
                    let _ = g.reads.pop_front();
                }
                r
            };
        }
        if !g.writes.is_empty() {
            return if wait {
                g.writes
                    .pop_front()
                    .map_or(Ok(slot.buf.len()), |op| op.ov_wait)
            } else {
                let r = g
                    .writes
                    .front()
                    .map_or(Ok(slot.buf.len()), |op| op.ov_nonwait);
                if r.is_ok() {
                    let _ = g.writes.pop_front();
                }
                r
            };
        }
        Ok(slot.buf.len())
    }
}

#[test]
fn sec_012_and_open_error_matrix_on_win32_hid_transport() -> TestResult {
    assert!(validate_hid_device_path("").is_err());
    assert!(validate_hid_device_path("\\\\?\\hid#vid_054c\0bad").is_err());
    assert!(validate_hid_device_path(r"\\?\hid#..\escape").is_err());
    assert!(validate_hid_device_path(&"a".repeat(1025)).is_err());
    assert!(validate_hid_device_path(VALID_USB_PATH).is_ok());

    assert!(Win32HidTransport::new(make_dev("mock://x", ConnectionMode::Mock, DUALSENSE_PID)).is_err());

    // 1. Access denied & sharing violation set is_hid_open_blocked
    for (err_code, expect_blocked) in [
        (WIN32_ERROR_ACCESS_DENIED, true),
        (WIN32_ERROR_SHARING_VIOLATION, true),
        (WIN32_ERROR_GEN_FAILURE, false),
    ] {
        let b = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));
        b.lock_st().open_result = Err(err_code);
        let tr = Win32HidTransport::with_backend(
            make_dev(VALID_USB_PATH, ConnectionMode::Usb, DUALSENSE_PID),
            b,
        )?;
        assert!(tr.open().is_err());
        assert_eq!(tr.is_hid_open_blocked(), expect_blocked);
    }

    // 2. Identity rejections: None, wrong VID, wrong PID, wrong UsagePage/Usage — all close handle with 0 writes!
    let bad_identities = [
        None,
        Some(HidHardwareIdentity {
            vid: 0x045E,
            ..FakeHidBackend::usb_identity()
        }),
        Some(HidHardwareIdentity {
            pid: 0x05C4,
            ..FakeHidBackend::usb_identity()
        }),
        Some(HidHardwareIdentity {
            usage_page: 0x0C,
            usage: 0x01,
            ..FakeHidBackend::usb_identity()
        }),
    ];
    for ident in bad_identities {
        let b = FakeHidBackend::new(ident);
        let tr = Win32HidTransport::with_backend(
            make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth, DUALSENSE_PID),
            b.clone(),
        )?;
        assert!(tr.open().is_err());
        assert!(!tr.is_connected());
        let st = b.lock_st();
        assert!(st.written_buffers.is_empty(), "must never write to non-DualSense device");
        assert_eq!(st.closed_handles, vec![42], "must close rejected device handle immediately");
    }

    // 3. CreateEventW failures at index 0, 1, 2 close already-created handles via RAII OwnedBackendHandle
    for fail_idx in 0..3 {
        let b = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));
        b.lock_st().event_fail_at = Some(fail_idx);
        let tr = Win32HidTransport::with_backend(
            make_dev(VALID_USB_PATH, ConnectionMode::Usb, DUALSENSE_PID),
            b.clone(),
        )?;
        assert!(tr.open().is_err());
        assert_eq!(b.lock_st().closed_handles.len(), 1 + fail_idx);
    }
    Ok(())
}

#[test]
fn proto_001_002_003_004_005_and_bug_002_bluetooth_overlapped_pipeline() -> TestResult {
    let b = FakeHidBackend::new(Some(FakeHidBackend::bt_identity()));
    let cal_bt = build_feature_calibration_report(CalibrationBuildParams {
        sign_bt_crc: true,
        ..Default::default()
    })?;
    let fw_bt = make_firmware_feature_0x20(true);
    {
        let mut st = b.lock_st();
        st.features
            .push_back((FEATURE_REPORT_CALIBRATION_ID, ScriptedOp::async_ok(cal_bt, 41)));
        st.features
            .push_back((FEATURE_REPORT_FIRMWARE_ID, ScriptedOp::sync_ok(fw_bt, 64)));
    }

    let tr = Win32HidTransport::with_backend(
        make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth, DUALSENSE_PID),
        b.clone(),
    )?;
    assert_eq!(tr.wire_mode(), ConnectionMode::Bluetooth);
    tr.open()?;
    // Idempotent second open() (`BUG-003`) does not re-open or re-send LIGHT_OUT!
    tr.open()?;
    assert!(tr.is_connected());
    assert!(tr.raw_imu_calibration().is_some());
    assert_eq!(
        tr.device_info().firmware_version.as_deref(),
        Some("0x00010042")
    );

    // PROTO-001: Initial BT 0x31 LIGHT_OUT in open() MUST be padded to 547 B with valid logical 78B CRC!
    {
        let st = b.lock_st();
        assert_eq!(st.written_buffers.len(), 1);
        let init_pkt = &st.written_buffers[0];
        assert_eq!(init_pkt.len(), 547);
        assert_eq!(init_pkt[0], 0x31);
        assert!(verify_bt_crc32(&init_pkt[..78], BT_CRC_SEED_OUTPUT));
        assert!(init_pkt[78..].iter().all(|&x| x == 0));
    }

    // PROTO-002: 78-byte Windows-padded Bluetooth 0x01 compat report MUST route to parse_bt_compat_input_report!
    let mut bt_compat_78 = vec![0u8; 78];
    bt_compat_78[0] = USB_INPUT_REPORT_ID; // 0x01
    bt_compat_78[1] = 210; // lx
    bt_compat_78[8] = 175; // l2 in BT compat layout (byte 8, NOT byte 5!)
    bt_compat_78[9] = 240; // r2 in BT compat layout (byte 9, NOT byte 6!)
    b.lock_st()
        .reads
        .push_back(ScriptedOp::sync_ok(bt_compat_78, 78));
    let compat_state = tr.read_input(10)?.ok_or("expected BT compat state")?;
    assert_eq!(compat_state.lx, 210);
    assert_eq!(compat_state.l2, 175);
    assert_eq!(compat_state.r2, 240);

    // PROTO-002: BT 0x31 Mic packet MUST NOT increment JitterTracker, whereas Gameplay 0x31 DOES!
    let mic_pkt = make_bt_0x31_packet(BT_INPUT_SUBTYPE_MIC, 0, 0);
    b.lock_st()
        .reads
        .push_back(ScriptedOp::async_ok(mic_pkt, 78));
    std::thread::sleep(Duration::from_millis(1));
    assert!(tr.read_input(10)?.is_none());
    let samples_after_mic = tr.jitter_snapshot().sample_count;

    // BUG-002: IRP racing WAIT_TIMEOUT (wait returns WAIT_TIMEOUT, but GetOverlappedResult(true) returns Ok(78))
    // MUST return the validly completed gameplay frame rather than dropping it!
    let gp_pkt = make_bt_0x31_packet(BT_INPUT_SUBTYPE_GAMEPLAY, 99, 222);
    b.lock_st().reads.push_back(ScriptedOp {
        start: IoStartOutcome::Pending,
        wait_ret: WIN32_WAIT_TIMEOUT,
        ov_nonwait: Err(WIN32_ERROR_IO_INCOMPLETE),
        ov_wait: Ok(78),
        payload: gp_pkt,
    });
    std::thread::sleep(Duration::from_millis(1));
    let raced_gp = tr.read_input(5)?.ok_or("WAIT_TIMEOUT race dropped valid IRP!")?;
    assert_eq!(raced_gp.lx, 99);
    assert_eq!(raced_gp.r2, 222);
    assert_eq!(tr.jitter_snapshot().sample_count, samples_after_mic + 1);

    // BUG-002: WAIT_OBJECT_0 with spurious ERROR_IO_INCOMPLETE falls through to CancelIoEx + reap
    b.lock_st().reads.push_back(ScriptedOp {
        start: IoStartOutcome::Pending,
        wait_ret: WIN32_WAIT_OBJECT_0,
        ov_nonwait: Err(WIN32_ERROR_IO_INCOMPLETE),
        ov_wait: Err(WIN32_ERROR_OPERATION_ABORTED),
        payload: vec![0u8; 78],
    });
    assert!(tr.read_input(5).is_err());

    // PROTO-003 + PROTO-004: Short write (< raw.len()) fails and MUST NOT advance bt_seq / bt_audio_pkt!
    b.lock_st().writes.push_back(ScriptedOp {
        start: IoStartOutcome::CompletedSync,
        wait_ret: WIN32_WAIT_OBJECT_0,
        ov_nonwait: Ok(10), // short write < 142!
        ov_wait: Ok(10),
        payload: Vec::new(),
    });
    assert!(tr.prime_bt_audio().is_err());

    // PROTO-005 + PROTO-001: send_bt_haptics auto-sends 547B-padded 0x32 prime packet (0x90 0x3F state TLV, seq=1)
    // followed by 547B-padded 0x32 audio haptics packet (0x91 0x07 + 0x92 0x40, seq=2, pkt=0)!
    b.lock_st().written_buffers.clear();
    let hap_raw = tr.send_bt_haptics(&[0x5A; 64])?;
    assert_eq!(hap_raw.len(), 142);
    {
        let st = b.lock_st();
        assert_eq!(st.written_buffers.len(), 2, "expected prime 0x32 + audio 0x32");
        let prime_wire = &st.written_buffers[0];
        let audio_wire = &st.written_buffers[1];
        assert_eq!(prime_wire.len(), 547);
        assert_eq!(prime_wire[0], 0x32);
        assert_eq!(prime_wire[1], 0x10); // seq = 1 (unchanged after failed short write above!)
        assert_eq!(&prime_wire[2..4], &[0x90, 0x3F]); // State TLV 63 B!
        assert!(verify_bt_crc32(&prime_wire[..142], BT_CRC_SEED_OUTPUT));

        assert_eq!(audio_wire.len(), 547);
        assert_eq!(audio_wire[0], 0x32);
        assert_eq!(audio_wire[1], 0x20); // seq = 2
        assert_eq!(&audio_wire[2..4], &[0x91, 0x07]); // AudioSync TLV 7 B
        assert_eq!(audio_wire[10], 0x00); // pkt_counter = 0
        assert_eq!(&audio_wire[11..13], &[0x92, 0x40]); // Haptics3kHz TLV 64 B
        assert!(verify_bt_crc32(&audio_wire[..142], BT_CRC_SEED_OUTPUT));
    }

    // Explicit prime_bt_audio() + send_output() over BT (547B padded)
    let explicit_prime = tr.prime_bt_audio()?;
    assert_eq!(explicit_prime.len(), 142);
    let out_bt = tr.send_output(&OutputCommand::new())?;
    assert_eq!(out_bt.len(), 78);

    // BUG-002 catastrophic un-reapable IRP (ERROR_IO_INCOMPLETE on wait=true) leaks slot safely without UAF
    b.lock_st().reads.push_back(ScriptedOp {
        start: IoStartOutcome::CompletedSync,
        wait_ret: WIN32_WAIT_OBJECT_0,
        ov_nonwait: Err(WIN32_ERROR_IO_INCOMPLETE),
        ov_wait: Err(WIN32_ERROR_IO_INCOMPLETE),
        payload: vec![0u8; 78],
    });
    assert!(tr.read_input(5).is_err());

    tr.close()?;
    assert!(!tr.is_connected());
    Ok(())
}

#[test]
fn usb_dongle_caching_concurrency_003_nonblocking_close_and_hw_003_disconnect() -> TestResult {
    assert!(is_fatal_disconnect_error(WIN32_ERROR_DEVICE_NOT_CONNECTED));
    assert!(is_fatal_disconnect_error(WIN32_ERROR_GEN_FAILURE));
    assert!(!is_fatal_disconnect_error(WIN32_ERROR_ACCESS_DENIED));

    let mut usb_id = FakeHidBackend::usb_identity();
    usb_id.pid = DUALSENSE_EDGE_PID;
    usb_id.output_report_len = 64;
    let b = FakeHidBackend::new(Some(usb_id));
    {
        let mut st = b.lock_st();
        st.dongle = DongleFeatureSupport {
            f7_config: true,
            f8_version: true,
            f9_telemetry: true,
        };
        // Zero-byte 0x05 feature report response MUST be rejected cleanly (`BUG-002`)!
        st.features.push_back((
            FEATURE_REPORT_CALIBRATION_ID,
            ScriptedOp::sync_ok(vec![FEATURE_REPORT_CALIBRATION_ID, 0, 0], 0),
        ));
        let mut f8 = vec![0u8; 64];
        f8[0] = FEATURE_REPORT_DS5_DONGLE_VERSION_ID;
        f8[1..3].copy_from_slice(&1u16.to_le_bytes());
        f8[3..5].copy_from_slice(&3u16.to_le_bytes());
        f8[5..7].copy_from_slice(&0u16.to_le_bytes());
        st.features.push_back((
            FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
            ScriptedOp::sync_ok(f8, 64),
        ));

        let mut f7 = vec![0u8; 64];
        f7[0] = FEATURE_REPORT_DS5_DONGLE_CONFIG_ID;
        f7[1] = 2; // config_version
        f7[2] = 1; // lock_volume
        st.features.push_back((
            FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
            ScriptedOp::sync_ok(f7, 64),
        ));

        let mut f9 = vec![0u8; 64];
        f9[0] = FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID;
        f9[1] = (-58i8) as u8;
        f9[2] = 1;
        f9[3] = 1;
        st.features.push_back((
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            ScriptedOp::sync_ok(f9, 64),
        ));
    }

    let tr = Arc::new(Win32HidTransport::with_backend(
        make_dev(VALID_USB_PATH, ConnectionMode::Usb, DUALSENSE_EDGE_PID),
        b.clone(),
    )?);
    tr.open()?;
    assert!(tr.raw_imu_calibration().is_none(), "0-byte feature 0x05 must be rejected");
    let dsnap = tr.ds5_dongle_snapshot();
    assert!(dsnap.detected);
    assert_eq!(dsnap.rssi_dbm, Some(-58));

    // PROTO-004: USB rejects prime_bt_audio and send_bt_haptics with UnsupportedMode!
    assert_eq!(tr.prime_bt_audio(), Err(TransportError::UnsupportedMode));
    assert_eq!(
        tr.send_bt_haptics(&[0u8; 64]),
        Err(TransportError::UnsupportedMode)
    );

    // Edge USB output report is zero-padded to 64 B (`PROTO-001`)
    let usb_out = tr.send_output(&OutputCommand::new())?;
    assert_eq!(usb_out.len(), 48);
    assert_eq!(b.lock_st().written_buffers[0].len(), 64);

    // Valid USB 0x01 input read
    let mut usb_in = vec![0u8; USB_INPUT_REPORT_SIZE];
    usb_in[0] = USB_INPUT_REPORT_ID;
    usb_in[1] = 144;
    usb_in[8] = 0x08;
    b.lock_st()
        .reads
        .push_back(ScriptedOp::sync_ok(usb_in, 64));
    let inp = tr.read_input(10)?.ok_or("missing USB input")?;
    assert_eq!(inp.lx, 144);

    // CONCURRENCY-003: Blocking read_input on Thread 1 MUST NOT block send_output or close() on Thread 2!
    b.lock_st().block_read_until_cancel = true;
    let tr_reader = Arc::clone(&tr);
    let reader_jh = thread::spawn(move || tr_reader.read_input(5_000));
    thread::sleep(Duration::from_millis(15));

    // Concurrent send_output succeeds immediately while reader is blocked!
    assert!(tr.send_output(&OutputCommand::new()).is_ok());
    // close() immediately triggers CancelIoEx and unblocks reader_jh!
    tr.close()?;
    let read_after_close = reader_jh
        .join()
        .map_err(|_| "reader thread panicked")?;
    assert!(matches!(read_after_close, Err(TransportError::NotConnected) | Ok(None)));
    assert!(!tr.is_connected());

    // HW-003: Re-open and verify fatal disconnect error (ERROR_DEVICE_NOT_CONNECTED) on send_output
    // automatically clears `is_connected()` and closes handles!
    b.lock_st().block_read_until_cancel = false;
    *b.cancel_mu.lock().unwrap_or_else(|p| p.into_inner()) = false;
    tr.open()?;
    assert!(tr.is_connected());
    b.lock_st().writes.push_back(ScriptedOp {
        start: IoStartOutcome::Failed(WIN32_ERROR_DEVICE_NOT_CONNECTED),
        wait_ret: WIN32_WAIT_OBJECT_0,
        ov_nonwait: Err(WIN32_ERROR_DEVICE_NOT_CONNECTED),
        ov_wait: Err(WIN32_ERROR_DEVICE_NOT_CONNECTED),
        payload: Vec::new(),
    });
    assert!(tr.send_output(&OutputCommand::new()).is_err());
    assert!(
        !tr.is_connected(),
        "HW-003: fatal write disconnect error left is_connected() == true!"
    );

    // Also verify PROTO-001 fail-fast when raw.len() > output_len (e.g. malformed 32B BT output_len)
    let mut tiny_bt = FakeHidBackend::bt_identity();
    tiny_bt.output_report_len = 32; // < 78 B!
    let b_tiny = FakeHidBackend::new(Some(tiny_bt));
    let tr_tiny = Win32HidTransport::with_backend(
        make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth, DUALSENSE_PID),
        b_tiny,
    )?;
    assert!(matches!(tr_tiny.open(), Err(TransportError::Protocol(_))));

    // ResetEvent failure on read_input with fatal error disconnects cleanly
    let b_rst = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));
    let tr_rst = Win32HidTransport::with_backend(
        make_dev(VALID_USB_PATH, ConnectionMode::Usb, DUALSENSE_PID),
        b_rst.clone(),
    )?;
    tr_rst.open()?;
    b_rst.lock_st().reset_fail_code = Some(WIN32_ERROR_DEVICE_NOT_CONNECTED);
    assert!(tr_rst.read_input(5).is_err());
    assert!(!tr_rst.is_connected());
    Ok(())
}

#[cfg(windows)]
#[test]
fn win32_hid_os_backend_live_event_and_error_shims() -> TestResult {
    use ds5_transport::win32_hid::Win32HidOsBackend;
    let os = Win32HidOsBackend;
    assert!(
        os.open_device(r"\\?\hid#vid_054c&pid_0ce6#nonexistent_cc7_test")
            .is_err()
    );
    let ev = os.create_manual_event().map_err(|e| format!("CreateEventW {e}"))?;
    assert!(os.reset_event(ev).is_ok());
    assert_eq!(os.wait_event(ev, 0), WIN32_WAIT_TIMEOUT);
    os.close_handle(ev);

    // Invalid handle (-1) error paths execute safely and decode Win32 error codes cleanly
    let mut slot = OverlappedIoSlot::new(0, vec![1u8; 64]);
    assert!(os.query_identity(-1).is_none());
    let _ = os.query_dongle_features(-1);
    assert!(os.cancel_io(-1, Some(&slot)).is_err());
    assert!(matches!(os.start_read(-1, &mut slot), IoStartOutcome::Failed(_)));
    assert!(matches!(
        os.start_write(-1, &mut slot, 64),
        IoStartOutcome::Failed(_)
    ));
    assert!(matches!(
        os.start_get_feature(-1, &mut slot),
        IoStartOutcome::Failed(_)
    ));
    assert!(os.get_overlapped_result(-1, &slot, false).is_err());
    Ok(())
}

struct FakeSetupBackend {
    hid_paths: Result<Vec<String>, TransportError>,
    usb_paths: Result<Vec<String>, TransportError>,
    records: Vec<(String, HidProbeRecord)>,
    volumes: Vec<String>,
}

impl SetupApiBackend for FakeSetupBackend {
    fn list_interface_paths(&self, usb_device_class: bool) -> Result<Vec<String>, TransportError> {
        if usb_device_class {
            self.usb_paths.clone()
        } else {
            self.hid_paths.clone()
        }
    }

    fn probe_hid_device(&self, path: &str) -> Option<HidProbeRecord> {
        self.records
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, r)| r.clone())
    }

    fn removable_volume_labels(&self) -> Vec<String> {
        self.volumes.clone()
    }
}

#[test]
fn bug_003_and_proto_031_setupapi_enumeration_feature_caps_and_open_transport_fallback()
-> TestResult {
    // 1. SetupAPI error propagation (`BUG-003`)
    let err_backend = FakeSetupBackend {
        hid_paths: Err(TransportError::Io("SetupDiGetClassDevsW failed".into())),
        usb_paths: Ok(Vec::new()),
        records: Vec::new(),
        volumes: Vec::new(),
    };
    assert!(enumerate_dualsense_with_backend(&err_backend).is_err());

    // 2. >512 interfaces iteration + EndOfList vs OsError (`BUG-003`)
    let many = collect_enumerated_interface_paths(2_000, |idx| {
        if idx < 600 {
            InterfaceEnumStep::Item(Some(format!("path_{idx}")))
        } else if idx == 600 {
            InterfaceEnumStep::Item(None)
        } else {
            InterfaceEnumStep::EndOfList
        }
    })?;
    assert_eq!(many.len(), 600);
    assert!(
        collect_enumerated_interface_paths(10, |_| InterfaceEnumStep::OsError {
            index: 0,
            code: 13,
            msg: "invalid data".into(),
        })
        .is_err()
    );

    // 3. SP_DEVICE_INTERFACE_DETAIL_DATA_W word decoding & UTF-16 cleaner
    assert!(decode_interface_detail_words(&[]).is_none());
    assert!(decode_interface_detail_words(&[8, 0]).is_none());
    let words = [8u32, u32::from(b'h') | (u32::from(b'i') << 16), u32::from(b'd')];
    assert_eq!(decode_interface_detail_words(&words).as_deref(), Some("hid"));
    assert_eq!(clean_utf16_buf(&[b'A' as u16, 0x0007, b'B' as u16, 0]), "AB");
    assert!(is_non_sony_path(r"\\?\hid#vid_045e&pid_028e#1"));
    assert!(!is_non_sony_path(VALID_USB_PATH));

    // 4. PROTO-031: >1024 value caps without truncation + button feature caps + malformed >16384 guard
    let ids = collect_feature_ids_with_caps(
        1_500,
        2,
        |n| {
            assert_eq!(n, 1_500);
            Some(vec![0x05, 0x20, 0x05])
        },
        |b| {
            assert_eq!(b, 2);
            Some(vec![FEATURE_REPORT_DS5_DONGLE_CONFIG_ID]) // 0xF7 via HidP_GetButtonCaps!
        },
    );
    assert_eq!(ids, vec![0x05, 0x20, 0xF7]);
    assert!(has_any_dongle_ro_feature(&ids));

    let malformed_ids = collect_feature_ids_with_caps(
        MAX_HID_FEATURE_CAPS + 1,
        MAX_HID_FEATURE_CAPS + 1,
        |_| Some(vec![0xF8]),
        |_| Some(vec![0xF9]),
    );
    assert!(malformed_ids.is_empty());

    // 5. Enumeration sorting (USB before BT), Edge default name, and 0xF7/0xF9 dongle detection
    let bt_edge_path = VALID_BT_PATH.to_string();
    let usb_dongle_path = VALID_USB_PATH.to_string();
    let non_sony = r"\\?\hid#vid_046d&pid_c52b#1".to_string();
    let wrong_usage = r"\\?\hid#vid_054c&pid_0ce6&col02#1".to_string();
    let fake_enum = FakeSetupBackend {
        hid_paths: Ok(vec![
            non_sony,
            wrong_usage.clone(),
            bt_edge_path.clone(),
            usb_dongle_path.clone(),
        ]),
        usb_paths: Ok(vec![r"\\?\usb#vid_2e8a&pid_000a#pico".to_string()]),
        records: vec![
            (
                wrong_usage,
                HidProbeRecord {
                    vid: SONY_VID,
                    pid: DUALSENSE_PID,
                    usage_page: 0x0C,
                    usage: 0x01,
                    input_report_len: 64,
                    output_report_len: 48,
                    feature_report_len: 64,
                    product_string: None,
                    serial_string: None,
                    feature_report_ids: Vec::new(),
                },
            ),
            (
                bt_edge_path,
                HidProbeRecord {
                    vid: SONY_VID,
                    pid: DUALSENSE_EDGE_PID,
                    usage_page: HID_USAGE_PAGE_GENERIC_DESKTOP,
                    usage: HID_USAGE_GAMEPAD,
                    input_report_len: 78,
                    output_report_len: 547,
                    feature_report_len: 64,
                    product_string: Some("   ".into()),
                    serial_string: Some("112233".into()),
                    feature_report_ids: Vec::new(),
                },
            ),
            (
                usb_dongle_path,
                HidProbeRecord {
                    vid: SONY_VID,
                    pid: DUALSENSE_PID,
                    usage_page: HID_USAGE_PAGE_GENERIC_DESKTOP,
                    usage: HID_USAGE_GAMEPAD,
                    input_report_len: 64,
                    output_report_len: 48,
                    feature_report_len: 64,
                    product_string: None,
                    serial_string: None,
                    feature_report_ids: vec![FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID], // 0xF9 only!
                },
            ),
        ],
        volumes: vec!["rp2350".to_string()],
    };
    let devs = enumerate_dualsense_with_backend(&fake_enum)?;
    assert_eq!(devs.len(), 2);
    assert_eq!(devs[0].connection_mode, ConnectionMode::Usb);
    assert!(devs[0].is_ds5_dongle, "PROTO-031: 0xF9 alone must detect DS5Dongle");
    assert_eq!(devs[1].connection_mode, ConnectionMode::Bluetooth);
    assert!(devs[1].is_edge);
    assert_eq!(devs[1].product_name, "DualSense Edge Wireless Controller");

    let bootsel_only = FakeSetupBackend {
        hid_paths: Ok(Vec::new()),
        usb_paths: Ok(Vec::new()),
        records: Vec::new(),
        volumes: vec!["RPI-RP2".to_string()],
    };
    let status = probe_ds5_dongle_status_with_backend(&bootsel_only);
    assert_eq!(status.connection_kind, DongleConnectionKind::PicoBootsel);
    assert!(status.pico_bootsel_detected);

    // Live Windows dongle probe executes USB & volume scan cleanly
    let _ = probe_ds5_dongle_status();
    #[cfg(windows)]
    {
        use ds5_transport::win32_enum::Win32SetupApiBackend;
        let os_enum = Win32SetupApiBackend;
        if let Ok(paths) = os_enum.list_interface_paths(false)
            && let Some(first) = paths.first()
        {
            let _ = os_enum.probe_hid_device(first);
        }
    }

    // 6. BUG-003: open_transport_with skips blocked candidate[0], opens candidate[1] WITHOUT close/reopen!
    let b0 = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));
    b0.lock_st().open_result = Err(WIN32_ERROR_SHARING_VIOLATION);
    let b1 = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));

    let d0 = make_dev(VALID_USB_PATH, ConnectionMode::Usb, DUALSENSE_PID);
    let d1 = make_dev(
        r"\\?\hid#vid_054c&pid_0ce6&mi_03#7&99999999&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}",
        ConnectionMode::Usb,
        DUALSENSE_PID,
    );
    let backends = Mutex::new(VecDeque::from([Arc::clone(&b0), Arc::clone(&b1)]));
    let opened = open_transport_with(
        false,
        ConnectionMode::Usb,
        || Ok(vec![d0.clone(), d1.clone()]),
        |dev| {
            let be = backends
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pop_front()
                .ok_or_else(|| TransportError::Io("exhausted fake backends".into()))?;
            Ok(Box::new(Win32HidTransport::with_backend(dev, be)?))
        },
    );
    assert!(
        opened.is_connected(),
        "BUG-003: open_transport must return the already-open transport without closing it!"
    );
    assert!(
        b1.lock_st().closed_handles.is_empty(),
        "BUG-003: open_transport must never close healthy handle!"
    );

    // Fallback when ALL candidates are access-blocked propagates `is_hid_open_blocked() == true`!
    let b_blocked = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));
    b_blocked.lock_st().open_result = Err(WIN32_ERROR_ACCESS_DENIED);
    let fallback = open_transport_with(
        false,
        ConnectionMode::Bluetooth,
        || Ok(vec![d0]),
        |dev| Ok(Box::new(Win32HidTransport::with_backend(dev, b_blocked.clone())?)),
    );
    assert_eq!(fallback.device_info().connection_mode, ConnectionMode::Mock);
    assert!(fallback.is_hid_open_blocked());
    Ok(())
}

struct FakeCmBackend {
    tid: AtomicU32,
    fail_audio_reg: bool,
    null_handle: bool,
    unregister_ret: u32,
    contexts: Mutex<Vec<(bool, RawNotifyHandle, usize)>>,
    unregistered_on_tids: Mutex<Vec<u32>>,
}

impl FakeCmBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tid: AtomicU32::new(777),
            fail_audio_reg: false,
            null_handle: false,
            unregister_ret: CM_CR_SUCCESS,
            contexts: Mutex::new(Vec::new()),
            unregistered_on_tids: Mutex::new(Vec::new()),
        })
    }
}

impl CfgMgrBackend for FakeCmBackend {
    fn current_thread_id(&self) -> u32 {
        self.tid.load(Ordering::Acquire)
    }

    fn register_interface_notify(
        &self,
        is_hid: bool,
        ctx_ptr: *mut c_void,
    ) -> Result<RawNotifyHandle, u32> {
        if !is_hid && self.fail_audio_reg {
            return Err(0x13);
        }
        if self.null_handle {
            return Ok(0);
        }
        let mut g = self.contexts.lock().unwrap_or_else(|p| p.into_inner());
        let h = g.len() + 1;
        g.push((is_hid, h, ctx_ptr as usize));
        Ok(h)
    }

    fn unregister_notify(&self, _handle: RawNotifyHandle) -> u32 {
        self.unregistered_on_tids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(self.current_thread_id());
        self.unregister_ret
    }
}

#[test]
fn concurrency_002_hotplug_zeroed_filter_unregister_leak_guard_and_reentrant_drop() -> TestResult {
    #[cfg(windows)]
    {
        use ds5_transport::hotplug::win32_cm::build_zeroed_interface_filter;
        use windows::core::GUID;
        let g = GUID::from_u128(0x4D1E55B2_F16F_11CF_88CB_001111000030);
        let f = build_zeroed_interface_filter(g);
        assert_eq!(f.cbSize as usize, std::mem::size_of_val(&f));
        assert_eq!(f.Flags, 0);
        assert_eq!(f.Reserved, 0);
    }

    // 1. Partial registration failure & null handle failure
    let mut fail_be = FakeCmBackend::new();
    Arc::get_mut(&mut fail_be)
        .ok_or("unique FakeCmBackend")?
        .fail_audio_reg = true;
    assert!(HotplugWatcher::start_with_backend(Arc::new(|_| {}), fail_be).is_err());

    let mut null_be = FakeCmBackend::new();
    Arc::get_mut(&mut null_be)
        .ok_or("unique FakeCmBackend")?
        .null_handle = true;
    assert!(HotplugWatcher::start_with_backend(Arc::new(|_| {}), null_be).is_err());

    // 2. All 4 events + null context + unknown action + panicking callback caught
    let events = Arc::new(Mutex::new(Vec::new()));
    let ev_clone = Arc::clone(&events);
    let cm = FakeCmBackend::new();
    let watcher = HotplugWatcher::start_with_backend(
        Arc::new(move |ev| {
            ev_clone
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(ev);
            if ev == HotplugEvent::AudioRenderRemoval {
                #[allow(clippy::panic)]
                {
                    std::panic::panic_any("user callback panic must be caught");
                }
            }
        }),
        cm.clone(),
    )?;
    assert_eq!(watcher.active_count(), 2);

    let reg_snapshot = cm
        .contexts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    // SAFETY: Testing null context guard + live registered contexts while `watcher` is alive.
    unsafe {
        dispatch_cm_notification(std::ptr::null(), CM_ACTION_ARRIVAL, 777);
        for &(_is_hid, _h, ptr_num) in &reg_snapshot {
            let p = ptr_num as *const c_void;
            dispatch_cm_notification(p, CM_ACTION_ARRIVAL, 777);
            dispatch_cm_notification(p, CM_ACTION_REMOVAL, 777);
            dispatch_cm_notification(p, CM_ACTION_OTHER, 777);
        }
    }
    assert_eq!(
        *events.lock().unwrap_or_else(|p| p.into_inner()),
        vec![
            HotplugEvent::HidArrival,
            HotplugEvent::HidRemoval,
            HotplugEvent::AudioRenderArrival,
            HotplugEvent::AudioRenderRemoval,
        ]
    );
    drop(watcher);
    assert_eq!(
        cm.unregistered_on_tids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len(),
        2
    );

    // 3. CONCURRENCY-002: When CM_Unregister_Notification fails, CallbackContext MUST be leaked (not freed!)
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let dropped_cnt = Arc::new(AtomicUsize::new(0));
    let dc = DropCounter(Arc::clone(&dropped_cnt));
    let mut fail_unreg = FakeCmBackend::new();
    Arc::get_mut(&mut fail_unreg)
        .ok_or("unique FakeCmBackend")?
        .unregister_ret = 0x19; // CR_FAILURE
    let w_leak = HotplugWatcher::start_with_backend(
        Arc::new(move |_| {
            let _keep = &dc;
        }),
        fail_unreg,
    )?;
    drop(w_leak);
    assert_eq!(
        dropped_cnt.load(Ordering::SeqCst),
        0,
        "CONCURRENCY-002: CallbackContext was freed despite failed CM_Unregister_Notification!"
    );

    // 4. CONCURRENCY-002: Re-entrant Drop from INSIDE the active callback thread must defer off callback thread!
    let reent_cm = FakeCmBackend::new();
    let slot: Arc<Mutex<Option<HotplugWatcher>>> = Arc::new(Mutex::new(None));
    let slot_cb = Arc::clone(&slot);
    let reent_cm_cb = Arc::clone(&reent_cm);
    let w_reent = HotplugWatcher::start_with_backend(
        Arc::new(move |_| {
            // Switch tid on background thread simulation: callback is executing on tid 777
            let taken = slot_cb.lock().unwrap_or_else(|p| p.into_inner()).take();
            reent_cm_cb.tid.store(777, Ordering::Release);
            drop(taken); // Re-entrant drop right inside callback!
        }),
        reent_cm.clone(),
    )?;
    let hid_ctx_addr = reent_cm
        .contexts
        .lock()
        .unwrap_or_else(|p| p.into_inner())[0]
        .2;
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(w_reent);
    // Trigger re-entrant drop on tid 777, then switch fake tid to 888 for the helper thread
    let cm_switcher = Arc::clone(&reent_cm);
    let switcher = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        cm_switcher.tid.store(888, Ordering::Release);
    });
    // SAFETY: `hid_ctx_addr` is live until helper thread unregisters after `dispatch_cm_notification` returns.
    unsafe {
        dispatch_cm_notification(hid_ctx_addr as *const c_void, CM_ACTION_ARRIVAL, 777);
    }
    switcher.join().map_err(|_| "switcher panicked")?;
    thread::sleep(Duration::from_millis(40));
    let tids = reent_cm
        .unregistered_on_tids
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(tids.len(), 2);
    Ok(())
}

#[test]
fn mock_transport_jitter_tracker_and_default_trait_methods_full_coverage() -> TestResult {
    // 1. JitterTracker bounds, caching, idle filter, and reset
    let small = JitterTracker::new(1);
    assert_eq!(small.capacity(), MIN_JITTER_WINDOW);
    let huge = JitterTracker::new(999_999);
    assert_eq!(huge.capacity(), MAX_JITTER_WINDOW);

    let mut jt = JitterTracker::new(16);
    assert_eq!(jt.snapshot(false).sample_count, 0);
    for i in 0..24u64 {
        jt.record_timestamp_us(1_000 + i * 1_250);
    }
    // Duplicate timestamp & >250ms idle pause ignored
    jt.record_timestamp_us(1_000 + 23 * 1_250);
    jt.record_timestamp_us(1_000 + 23 * 1_250 + 500_000);
    let s_usb1 = jt.snapshot(false);
    let s_usb2 = jt.snapshot(false); // O(1) cache hit!
    let s_bt = jt.snapshot(true); // mode miss -> recompute BT ACL %
    assert_eq!(s_usb1, s_usb2);
    assert!(s_bt.bt_acl_quantized_pct > 99.0);
    jt.reset();
    assert_eq!(jt.snapshot(false).sample_count, 0);

    // 2. MockTransport full patch, history ring eviction, prime_bt_audio, and trait adapters
    let mock = MockTransport::new(ConnectionMode::Mock);
    assert!(!mock.is_bt_primed());
    assert_eq!(mock.prime_bt_audio(), Err(TransportError::NotConnected));
    assert_eq!(
        mock.send_output(&OutputCommand::new()),
        Err(TransportError::NotConnected)
    );
    assert_eq!(
        mock.send_bt_haptics(&[0u8; 64]),
        Err(TransportError::NotConnected)
    );

    mock.open()?;
    mock.open()?; // idempotent
    assert_eq!(mock.wire_mode(), ConnectionMode::Usb);
    assert_eq!(mock.prime_bt_audio(), Err(TransportError::UnsupportedMode));

    assert!(mock.apply_simulated_input(SimulatedInputPatch {
        lx: Some(10),
        ly: Some(20),
        rx: Some(30),
        ry: Some(40),
        l2: Some(50),
        r2: Some(60),
        buttons_0: Some(0xFF),
        buttons_1: Some(0x55),
        buttons_2: Some(0x03),
        dpad: Some(99),
        gyro: Some([1, 2, 3]),
        accel: Some([4, 5, 6]),
        battery_percent: Some(150),
    }));
    let st = mock.read_input(0)?.ok_or("missing mock input")?;
    assert_eq!(st.dpad, 8);
    assert_eq!(st.battery_percent, 100);
    assert_eq!(st.buttons_0, 0xF0);

    for _ in 0..70 {
        let _ = mock.send_output(&OutputCommand::new())?;
    }
    assert_eq!(mock.sent_reports().len(), 64);

    assert!(mock.set_mock_wire_mode(ConnectionMode::Bluetooth));
    let prime_pkt = mock.prime_bt_audio()?;
    assert_eq!(prime_pkt.len(), 142);
    assert!(mock.is_bt_primed());
    assert_eq!(mock.bt_prime_count(), 1);
    let _ = mock.send_bt_haptics(&[1u8; 64])?;
    assert_eq!(mock.bt_prime_count(), 1, "already primed must not double-prime");
    let (bseq, bpkt) = mock.bt_sequence();
    assert_eq!(bseq, 3);
    assert_eq!(bpkt, 1);

    // Default trait methods on MockTransport & DeviceInfo empty/mock redaction paths
    let _ = mock.ds5_dongle_snapshot();
    let _ = mock.jitter_snapshot();
    let mock_dbg = format!("{:?}", mock.device_info());
    assert!(mock_dbg.contains("mock://dualsense/bluetooth"));
    assert!(!mock_dbg.contains("MOCK-DS5-0001"));

    let empty_dev = DeviceInfo {
        path: String::new(),
        serial: String::new(),
        ..make_dev("", ConnectionMode::Usb, DUALSENSE_PID)
    };
    let empty_dbg = format!("{empty_dev:?}");
    assert!(empty_dbg.contains("path: \"\""));
    assert!(empty_dbg.contains("serial: \"\""));
    assert_eq!(ConnectionMode::Mock.as_str(), "mock");

    // Live open_transport(false, ...) + make_win32_transport + open_transport_with Err candidate
    let _ = ds5_transport::open_transport(false, ConnectionMode::Usb);
    assert!(
        ds5_transport::make_win32_transport(make_dev(
            VALID_USB_PATH,
            ConnectionMode::Usb,
            DUALSENSE_PID
        ))
        .is_ok()
    );
    let err_cand = open_transport_with(
        false,
        ConnectionMode::Usb,
        || Ok(vec![make_dev("mock://bad", ConnectionMode::Mock, DUALSENSE_PID)]),
        ds5_transport::make_win32_transport,
    );
    assert_eq!(err_cand.device_info().connection_mode, ConnectionMode::Mock);

    // Exercise default trait methods on a minimal ControllerTransport implementor (`types.rs`)
    struct MinimalDummyTransport(DeviceInfo);
    impl ControllerTransport for MinimalDummyTransport {
        fn device_info(&self) -> DeviceInfo {
            self.0.clone()
        }
        fn wire_mode(&self) -> ConnectionMode {
            ConnectionMode::Usb
        }
        fn is_connected(&self) -> bool {
            false
        }
        fn open(&self) -> Result<(), TransportError> {
            Ok(())
        }
        fn close(&self) -> Result<(), TransportError> {
            Ok(())
        }
        fn read_input(
            &self,
            _timeout_ms: u32,
        ) -> Result<Option<ds5_protocol::reports::InputState>, TransportError> {
            Ok(None)
        }
        fn send_output(&self, _cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
            Ok(Vec::new())
        }
        fn send_bt_haptics(&self, _tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
            Err(TransportError::UnsupportedMode)
        }
        fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
            None
        }
    }
    let dummy = MinimalDummyTransport(empty_dev);
    assert_eq!(dummy.prime_bt_audio(), Err(TransportError::UnsupportedMode));
    assert!(!dummy.ds5_dongle_snapshot().detected);
    assert_eq!(dummy.jitter_snapshot().sample_count, 0);
    assert!(!dummy.apply_simulated_input(SimulatedInputPatch::default()));
    assert!(!dummy.set_mock_wire_mode(ConnectionMode::Bluetooth));
    assert!(!dummy.is_hid_open_blocked());

    // Exercise 1 Hz dynamic 0xF9-only DS5Dongle refresh + sync/timeout/disconnect edge paths in win32_hid.rs
    let b_dyn = FakeHidBackend::new(Some(FakeHidBackend::usb_identity()));
    {
        let mut st = b_dyn.lock_st();
        st.dongle = DongleFeatureSupport {
            f7_config: false,
            f8_version: false,
            f9_telemetry: true,
        };
        let mut f9_a = vec![0u8; 64];
        f9_a[0] = FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID;
        f9_a[1] = (-52i8) as u8;
        let mut f9_b = vec![0u8; 64];
        f9_b[0] = FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID;
        f9_b[1] = (-64i8) as u8;
        st.features.push_back((
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            ScriptedOp::sync_ok(f9_a, 64),
        ));
        st.features.push_back((
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
            ScriptedOp::sync_ok(f9_b, 64),
        ));
    }
    let tr_dyn = Win32HidTransport::with_backend(
        make_dev(VALID_USB_PATH, ConnectionMode::Usb, DUALSENSE_PID),
        b_dyn.clone(),
    )?;
    tr_dyn.open()?;
    assert_eq!(tr_dyn.ds5_dongle_snapshot().rssi_dbm, Some(-52));
    thread::sleep(Duration::from_millis(1_020));
    let mut usb_in2 = vec![0u8; USB_INPUT_REPORT_SIZE];
    usb_in2[0] = USB_INPUT_REPORT_ID;
    usb_in2[8] = 0x08;
    b_dyn
        .lock_st()
        .reads
        .push_back(ScriptedOp::sync_ok(usb_in2, 64));
    let _ = tr_dyn.read_input(10)?;
    assert_eq!(
        tr_dyn.ds5_dongle_snapshot().rssi_dbm,
        Some(-64),
        "1 Hz dynamic 0xF9 poll must update RSSI without re-reading 0xF8/0xF7"
    );

    // CompletedSync returning terminal error + write timeout + prime/haptics fatal disconnect
    let b_err = FakeHidBackend::new(Some(FakeHidBackend::bt_identity()));
    let tr_err = Win32HidTransport::with_backend(
        make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth, DUALSENSE_PID),
        b_err.clone(),
    )?;
    tr_err.open()?;
    // CompletedSync error on read
    b_err.lock_st().reads.push_back(ScriptedOp {
        start: IoStartOutcome::CompletedSync,
        wait_ret: WIN32_WAIT_OBJECT_0,
        ov_nonwait: Err(WIN32_ERROR_GEN_FAILURE),
        ov_wait: Err(WIN32_ERROR_GEN_FAILURE),
        payload: vec![0x31; 78],
    });
    assert!(tr_err.read_input(5).is_err());
    assert!(!tr_err.is_connected());

    tr_err.open()?;
    // Write timeout
    b_err.lock_st().writes.push_back(ScriptedOp {
        start: IoStartOutcome::Pending,
        wait_ret: WIN32_WAIT_TIMEOUT,
        ov_nonwait: Err(WIN32_ERROR_IO_INCOMPLETE),
        ov_wait: Err(WIN32_ERROR_OPERATION_ABORTED),
        payload: Vec::new(),
    });
    assert!(tr_err.prime_bt_audio().is_err());

    // Fatal disconnect on send_bt_haptics
    b_err.lock_st().writes.push_back(ScriptedOp {
        start: IoStartOutcome::Failed(WIN32_ERROR_DEVICE_NOT_CONNECTED),
        wait_ret: WIN32_WAIT_OBJECT_0,
        ov_nonwait: Err(WIN32_ERROR_DEVICE_NOT_CONNECTED),
        ov_wait: Err(WIN32_ERROR_DEVICE_NOT_CONNECTED),
        payload: Vec::new(),
    });
    assert!(tr_err.send_bt_haptics(&[0u8; 64]).is_err());
    assert!(!tr_err.is_connected());
    Ok(())
}
