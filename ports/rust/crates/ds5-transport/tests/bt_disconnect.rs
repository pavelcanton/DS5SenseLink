//! Focused unit & seam tests for Feature `0x09` pairing MAC extraction (Zero-PII)
//! and Win32 `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041_000C`) ACL disconnect (Zero-Unpair).

use std::collections::VecDeque;
use std::error::Error;
use std::sync::{Arc, Mutex};

use ds5_protocol::constants::{
    BT_CRC_SEED_FEATURE_GET, DUALSENSE_PID, FEATURE_REPORT_PAIRING_ID, FEATURE_REPORT_PAIRING_SIZE,
    SONY_VID,
};
use ds5_protocol::crc32::write_bt_crc32_into;
use ds5_protocol::reports::parse_feature_pairing_info;
use ds5_transport::bt_disconnect::{
    BtDisconnectBackend, BtDisconnectError, BtDisconnectOutcome, BtRadioOsOps,
    IOCTL_BTH_DISCONNECT_DEVICE, REDACTED_BT_MAC, RawBtHandle, SYNTHETIC_MOCK_BT_MAC_BYTES,
    SYNTHETIC_MOCK_BTH_ADDR, WIN32_BT_ERROR_ACCESS_DENIED, WIN32_BT_ERROR_DEVICE_NOT_CONNECTED,
    WIN32_BT_ERROR_GEN_FAILURE, WIN32_BT_ERROR_NO_MORE_ITEMS, WIN32_BT_ERROR_NOT_FOUND,
    WIN32_BT_ERROR_SERVICE_NOT_ACTIVE, Win32BtDisconnectBackend, disconnect_bt_device_with_ops,
    is_valid_bt_mac_bytes, is_valid_bth_addr, mask_bt_mac_bytes, mask_bth_addr,
    pack_bt_mac_to_bth_addr, parse_bt_mac_str, unpack_bth_addr_to_bt_mac,
};
use ds5_transport::win32_enum::{HID_USAGE_GAMEPAD, HID_USAGE_PAGE_GENERIC_DESKTOP};
use ds5_transport::win32_hid::{
    DongleFeatureSupport, HidHardwareIdentity, HidOsBackend, IoStartOutcome, OverlappedIoSlot,
    RawHidHandle, WIN32_ERROR_GEN_FAILURE, WIN32_WAIT_OBJECT_0, WIN32_WAIT_TIMEOUT,
    Win32HidTransport,
};
use ds5_transport::{ConnectionMode, ControllerTransport, DeviceInfo, MockTransport};

type TestResult = Result<(), Box<dyn Error>>;

const VALID_BT_PATH: &str = r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c_pid&0ce6#8&aabbccdd&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
const VALID_USB_PATH: &str =
    r"\\?\hid#vid_054c&pid_0ce6&mi_03#7&11223344&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";

fn make_dev(path: &str, mode: ConnectionMode) -> DeviceInfo {
    DeviceInfo {
        path: path.to_string(),
        vid: SONY_VID,
        pid: DUALSENSE_PID,
        product_name: "DualSense Wireless Controller".to_string(),
        connection_mode: mode,
        serial: String::new(),
        is_edge: false,
        is_ds5_dongle: false,
        firmware_version: None,
        update_version: None,
        hardware_info: None,
        build_date: None,
    }
}

/// Builds a 20-byte DualSense Feature `0x09` pairing report with reversed wire MAC octets.
fn make_feature_0x09(controller_mac: [u8; 6], host_mac: [u8; 6], sign_bt_crc: bool) -> Vec<u8> {
    let mut raw = vec![0u8; FEATURE_REPORT_PAIRING_SIZE];
    raw[0] = FEATURE_REPORT_PAIRING_ID;
    for (i, &b) in controller_mac.iter().rev().enumerate() {
        raw[1 + i] = b;
    }
    raw[7] = 0x08;
    raw[8] = 0x25;
    for (i, &b) in host_mac.iter().rev().enumerate() {
        raw[10 + i] = b;
    }
    if sign_bt_crc {
        let _ = write_bt_crc32_into(&mut raw, BT_CRC_SEED_FEATURE_GET);
    }
    raw
}

struct PairingHidBackend {
    identity: HidHardwareIdentity,
    feature_0x09: Mutex<Option<Vec<u8>>>,
    next_event: Mutex<RawHidHandle>,
}

impl PairingHidBackend {
    fn new(is_bt: bool, feature_0x09: Option<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            identity: HidHardwareIdentity {
                vid: SONY_VID,
                pid: DUALSENSE_PID,
                usage_page: HID_USAGE_PAGE_GENERIC_DESKTOP,
                usage: HID_USAGE_GAMEPAD,
                input_report_len: if is_bt { 78 } else { 64 },
                output_report_len: if is_bt { 547 } else { 48 },
                feature_report_len: 64,
            },
            feature_0x09: Mutex::new(feature_0x09),
            next_event: Mutex::new(200),
        })
    }
}

impl HidOsBackend for PairingHidBackend {
    fn open_device(&self, _path: &str) -> Result<RawHidHandle, u32> {
        Ok(77)
    }

    fn create_manual_event(&self) -> Result<RawHidHandle, u32> {
        let mut g = self.next_event.lock().unwrap_or_else(|p| p.into_inner());
        let h = *g;
        *g += 1;
        Ok(h)
    }

    fn reset_event(&self, _event: RawHidHandle) -> Result<(), u32> {
        Ok(())
    }

    fn close_handle(&self, _handle: RawHidHandle) {}

    fn set_num_input_buffers(&self, _device: RawHidHandle, _count: u32) {}

    fn query_identity(&self, _device: RawHidHandle) -> Option<HidHardwareIdentity> {
        Some(self.identity)
    }

    fn query_dongle_features(&self, _device: RawHidHandle) -> DongleFeatureSupport {
        DongleFeatureSupport::default()
    }

    fn cancel_io(
        &self,
        _device: RawHidHandle,
        _slot: Option<&OverlappedIoSlot>,
    ) -> Result<(), u32> {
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
        IoStartOutcome::CompletedSync
    }

    fn start_get_feature(
        &self,
        _device: RawHidHandle,
        slot: &mut OverlappedIoSlot,
    ) -> IoStartOutcome {
        if slot.buf.first().copied() == Some(FEATURE_REPORT_PAIRING_ID)
            && let Some(ref payload) = *self.feature_0x09.lock().unwrap_or_else(|p| p.into_inner())
        {
            let n = payload.len().min(slot.buf.len());
            slot.buf[..n].copy_from_slice(&payload[..n]);
            return IoStartOutcome::CompletedSync;
        }
        IoStartOutcome::Failed(WIN32_ERROR_GEN_FAILURE)
    }

    fn wait_event(&self, _event: RawHidHandle, _timeout_ms: u32) -> u32 {
        WIN32_WAIT_TIMEOUT
    }

    fn get_overlapped_result(
        &self,
        _device: RawHidHandle,
        slot: &OverlappedIoSlot,
        _wait: bool,
    ) -> Result<usize, u32> {
        if slot.buf.first().copied() == Some(FEATURE_REPORT_PAIRING_ID)
            && let Some(ref payload) = *self.feature_0x09.lock().unwrap_or_else(|p| p.into_inner())
        {
            return Ok(payload.len());
        }
        if matches!(slot.buf.first().copied(), Some(0x02 | 0x31 | 0x32)) {
            return Ok(slot.buf.len());
        }
        let _ = WIN32_WAIT_OBJECT_0;
        Err(WIN32_ERROR_GEN_FAILURE)
    }
}

struct FakeRadioOsState {
    first_result: Result<(RawBtHandle, RawBtHandle), u32>,
    next_results: VecDeque<Result<Option<RawBtHandle>, u32>>,
    ioctl_results: VecDeque<Result<(), u32>>,
    find_calls: usize,
    ioctl_payloads: Vec<(RawBtHandle, [u8; 8])>,
    closed_finds: Vec<RawBtHandle>,
    closed_radios: Vec<RawBtHandle>,
}

struct FakeRadioOsOps {
    st: Mutex<FakeRadioOsState>,
}

impl FakeRadioOsOps {
    fn new(
        first_result: Result<(RawBtHandle, RawBtHandle), u32>,
        next_results: Vec<Result<Option<RawBtHandle>, u32>>,
        ioctl_results: Vec<Result<(), u32>>,
    ) -> Self {
        Self {
            st: Mutex::new(FakeRadioOsState {
                first_result,
                next_results: VecDeque::from(next_results),
                ioctl_results: VecDeque::from(ioctl_results),
                find_calls: 0,
                ioctl_payloads: Vec::new(),
                closed_finds: Vec::new(),
                closed_radios: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeRadioOsState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl BtRadioOsOps for FakeRadioOsOps {
    fn find_first_radio(&self) -> Result<(RawBtHandle, RawBtHandle), u32> {
        let mut g = self.lock();
        g.find_calls += 1;
        g.first_result
    }

    fn find_next_radio(&self, _find_handle: RawBtHandle) -> Result<Option<RawBtHandle>, u32> {
        self.lock().next_results.pop_front().unwrap_or(Ok(None))
    }

    fn close_radio_find(&self, find_handle: RawBtHandle) {
        self.lock().closed_finds.push(find_handle);
    }

    fn ioctl_disconnect_device(
        &self,
        radio_handle: RawBtHandle,
        bth_addr_le: &[u8; 8],
    ) -> Result<(), u32> {
        let mut g = self.lock();
        g.ioctl_payloads.push((radio_handle, *bth_addr_le));
        g.ioctl_results
            .pop_front()
            .unwrap_or(Err(WIN32_BT_ERROR_DEVICE_NOT_CONNECTED))
    }

    fn close_radio_handle(&self, radio_handle: RawBtHandle) {
        self.lock().closed_radios.push(radio_handle);
    }
}

struct MockBtDisconnectBackend {
    response: Result<BtDisconnectOutcome, BtDisconnectError>,
    seen_addrs: Mutex<Vec<u64>>,
}

impl MockBtDisconnectBackend {
    fn new(response: Result<BtDisconnectOutcome, BtDisconnectError>) -> Self {
        Self {
            response,
            seen_addrs: Mutex::new(Vec::new()),
        }
    }
}

impl BtDisconnectBackend for MockBtDisconnectBackend {
    fn disconnect_bt_device(
        &self,
        bth_addr: u64,
    ) -> Result<BtDisconnectOutcome, BtDisconnectError> {
        if !is_valid_bth_addr(bth_addr) {
            return Err(BtDisconnectError::InvalidAddress);
        }
        self.seen_addrs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(bth_addr);
        self.response.clone()
    }
}

#[test]
fn mac_packing_to_bth_addr_and_invalid_mac_rejection() -> TestResult {
    assert_eq!(IOCTL_BTH_DISCONNECT_DEVICE, 0x0041_000C);

    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    assert_eq!(mac, SYNTHETIC_MOCK_BT_MAC_BYTES);
    assert!(is_valid_bt_mac_bytes(mac));

    let packed = pack_bt_mac_to_bth_addr(mac).ok_or("expected valid BTH_ADDR")?;
    assert_eq!(packed, SYNTHETIC_MOCK_BTH_ADDR);
    assert_eq!(packed, 0x0000_0211_2233_4455);
    assert_eq!(
        packed.to_le_bytes(),
        [0x55, 0x44, 0x33, 0x22, 0x11, 0x02, 0x00, 0x00]
    );
    assert_eq!(unpack_bth_addr_to_bt_mac(packed), Some(mac));
    assert_eq!(parse_bt_mac_str("02:11:22:33:44:55"), Some(mac));
    assert_eq!(parse_bt_mac_str("02:11:22:33:44:55".to_ascii_lowercase().as_str()), Some(mac));

    // Reject all-zero and broadcast MACs across every helper.
    assert!(!is_valid_bt_mac_bytes([0x00; 6]));
    assert!(!is_valid_bt_mac_bytes([0xFF; 6]));
    assert_eq!(pack_bt_mac_to_bth_addr([0x00; 6]), None);
    assert_eq!(pack_bt_mac_to_bth_addr([0xFF; 6]), None);
    assert_eq!(parse_bt_mac_str("00:00:00:00:00:00"), None);
    assert_eq!(parse_bt_mac_str("FF:FF:FF:FF:FF:FF"), None);
    assert_eq!(parse_bt_mac_str("ff:ff:ff:ff:ff:ff"), None);
    assert!(!is_valid_bth_addr(0));
    assert!(!is_valid_bth_addr(0x0000_FFFF_FFFF_FFFF));
    assert!(!is_valid_bth_addr(0x0001_0211_2233_4455));
    assert!(!is_valid_bth_addr(u64::MAX));
    assert_eq!(unpack_bth_addr_to_bt_mac(0), None);
    assert_eq!(unpack_bth_addr_to_bt_mac(0x0000_FFFF_FFFF_FFFF), None);
    assert_eq!(unpack_bth_addr_to_bt_mac(0x0001_0000_0000_0001), None);

    // Reject malformed MAC strings.
    for bad in [
        "",
        "02-11-22-33-44-55",
        "021122334455",
        "02:11:22:33:44",
        "02:11:22:33:44:55:66",
        "GG:11:22:33:44:55",
    ] {
        assert_eq!(parse_bt_mac_str(bad), None, "expected rejection for {bad}");
    }

    // Zero-PII OUI masking hides the last 3 octets.
    assert_eq!(mask_bt_mac_bytes(mac), "02:11:22:**:**:**");
    assert_eq!(mask_bth_addr(packed), "02:11:22:**:**:**");
    assert_eq!(mask_bt_mac_bytes([0x00; 6]), REDACTED_BT_MAC);
    assert_eq!(mask_bt_mac_bytes([0xFF; 6]), REDACTED_BT_MAC);
    assert_eq!(mask_bth_addr(0), REDACTED_BT_MAC);
    assert_eq!(mask_bth_addr(u64::MAX), REDACTED_BT_MAC);
    Ok(())
}

#[test]
fn feature_0x09_pairing_info_zero_pii_redaction_and_win32_hid_probe() -> TestResult {
    let ctrl_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let host_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

    // 1. PairingInfo Debug redacts both controller & host MACs.
    let raw_bt = make_feature_0x09(ctrl_mac, host_mac, true);
    let pairing = parse_feature_pairing_info(&raw_bt, true)?;
    let pairing_dbg = format!("{pairing:?}");
    assert!(
        !pairing_dbg.contains("02:11:22")
            && !pairing_dbg.contains("33:44:55")
            && !pairing_dbg.contains("40:50:60"),
        "PairingInfo Debug leaked raw MAC: {pairing_dbg}"
    );
    assert!(pairing_dbg.contains("<redacted>"));

    // 2. Win32HidTransport BT open reads CRC-verified Feature 0x09 & exposes narrow accessors only.
    let bt_be = PairingHidBackend::new(true, Some(raw_bt));
    let bt_tr = Win32HidTransport::with_backend(
        make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth),
        bt_be,
    )?;
    assert_eq!(bt_tr.bt_disconnect_addr(), None);
    bt_tr.open()?;
    assert!(bt_tr.is_connected());
    assert_eq!(bt_tr.controller_bt_mac_bytes(), Some(ctrl_mac));
    assert_eq!(bt_tr.bt_disconnect_addr(), Some(SYNTHETIC_MOCK_BTH_ADDR));
    assert_eq!(bt_tr.masked_bt_mac().as_deref(), Some("02:11:22:**:**:**"));

    let info_dbg = format!("{:?}", bt_tr.device_info());
    assert!(
        !info_dbg.contains("33:44:55") && !info_dbg.contains("02:11:22:33:44:55"),
        "DeviceInfo Debug leaked Feature 0x09 MAC: {info_dbg}"
    );

    // MAC stays available immediately after close() so disarm -> close -> IOCTL disconnect works cleanly.
    bt_tr.close()?;
    assert!(!bt_tr.is_connected());
    assert_eq!(bt_tr.bt_disconnect_addr(), Some(SYNTHETIC_MOCK_BTH_ADDR));

    // 3. Corrupted BT CRC on Feature 0x09 is rejected without failing open().
    let mut bad_crc = make_feature_0x09(ctrl_mac, host_mac, true);
    bad_crc[19] ^= 0xFF;
    let bad_crc_tr = Win32HidTransport::with_backend(
        make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth),
        PairingHidBackend::new(true, Some(bad_crc)),
    )?;
    bad_crc_tr.open()?;
    assert!(bad_crc_tr.is_connected());
    assert_eq!(bad_crc_tr.bt_disconnect_addr(), None);
    assert_eq!(bad_crc_tr.masked_bt_mac(), None);

    // 4. USB handle with valid Feature 0x09 succeeds without BT CRC; unsupported 0x09 also succeeds.
    let usb_with_09 = Win32HidTransport::with_backend(
        make_dev(VALID_USB_PATH, ConnectionMode::Usb),
        PairingHidBackend::new(false, Some(make_feature_0x09(ctrl_mac, host_mac, false))),
    )?;
    usb_with_09.open()?;
    assert_eq!(usb_with_09.bt_disconnect_addr(), Some(SYNTHETIC_MOCK_BTH_ADDR));

    let usb_without_09 = Win32HidTransport::with_backend(
        make_dev(VALID_USB_PATH, ConnectionMode::Usb),
        PairingHidBackend::new(false, None),
    )?;
    usb_without_09.open()?;
    assert!(usb_without_09.is_connected());
    assert_eq!(usb_without_09.bt_disconnect_addr(), None);

    // 5. All-zero and broadcast MACs inside Feature 0x09 are rejected while open() succeeds.
    for reserved in [[0x00; 6], [0xFF; 6]] {
        let tr = Win32HidTransport::with_backend(
            make_dev(VALID_BT_PATH, ConnectionMode::Bluetooth),
            PairingHidBackend::new(true, Some(make_feature_0x09(reserved, host_mac, true))),
        )?;
        tr.open()?;
        assert!(tr.is_connected());
        assert_eq!(tr.controller_bt_mac_bytes(), None);
        assert_eq!(tr.bt_disconnect_addr(), None);
        assert_eq!(tr.masked_bt_mac(), None);
    }
    Ok(())
}

#[test]
fn mock_transport_optional_synthetic_bt_mac() -> TestResult {
    let default_mock = MockTransport::new(ConnectionMode::Bluetooth);
    assert_eq!(default_mock.controller_bt_mac_bytes(), None);
    assert_eq!(default_mock.bt_disconnect_addr(), None);
    assert_eq!(default_mock.masked_bt_mac(), None);

    let mock = MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac();
    mock.open()?;
    assert_eq!(mock.controller_bt_mac_bytes(), Some(SYNTHETIC_MOCK_BT_MAC_BYTES));
    assert_eq!(mock.bt_disconnect_addr(), Some(SYNTHETIC_MOCK_BTH_ADDR));
    assert_eq!(mock.masked_bt_mac().as_deref(), Some("02:11:22:**:**:**"));
    assert!(!format!("{:?}", mock.device_info()).contains("33:44:55"));

    // Invalid reserved MACs are rejected on setter/builder.
    mock.set_bt_mac(Some([0x00; 6]));
    assert_eq!(mock.bt_disconnect_addr(), None);
    mock.set_bt_mac(Some([0xFF; 6]));
    assert_eq!(mock.bt_disconnect_addr(), None);

    let custom = MockTransport::new(ConnectionMode::Bluetooth)
        .with_bt_mac(Some([0x06, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]));
    assert_eq!(custom.bt_disconnect_addr(), Some(0x0000_06AA_BBCC_DDEE));
    assert_eq!(custom.masked_bt_mac().as_deref(), Some("06:AA:BB:**:**:**"));
    Ok(())
}

#[test]
fn radio_ops_disconnect_success_multi_radio_errors_and_raii_cleanup() -> TestResult {
    let addr = SYNTHETIC_MOCK_BTH_ADDR;
    let expected_le = [0x55, 0x44, 0x33, 0x22, 0x11, 0x02, 0x00, 0x00];

    // 1. Multi-radio failover: radio 1 returns NotConnected, radio 2 succeeds -> closes all handles!
    let ok_ops = FakeRadioOsOps::new(
        Ok((10, 101)),
        vec![Ok(Some(102)), Ok(None)],
        vec![Err(WIN32_BT_ERROR_DEVICE_NOT_CONNECTED), Ok(())],
    );
    let outcome = disconnect_bt_device_with_ops(&ok_ops, addr)?;
    assert_eq!(
        outcome,
        BtDisconnectOutcome {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 2,
        }
    );
    {
        let st = ok_ops.lock();
        assert_eq!(st.ioctl_payloads, vec![(101, expected_le), (102, expected_le)]);
        assert_eq!(st.closed_radios, vec![101, 102]);
        assert_eq!(st.closed_finds, vec![10]);
    }

    // 2. ERROR_ACCESS_DENIED (5) -> AccessDenied + Zero-PII Display/Debug + RAII handle close.
    let denied_ops = FakeRadioOsOps::new(
        Ok((20, 201)),
        vec![Ok(None)],
        vec![Err(WIN32_BT_ERROR_ACCESS_DENIED)],
    );
    let denied_err = disconnect_bt_device_with_ops(&denied_ops, addr)
        .err()
        .ok_or("expected AccessDenied")?;
    assert_eq!(
        denied_err,
        BtDisconnectError::AccessDenied {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
        }
    );
    let err_txt = format!("{denied_err} | {denied_err:?}");
    assert!(err_txt.contains("02:11:22:**:**:**"));
    assert!(
        !err_txt.contains("33:44:55") && !err_txt.contains("334455"),
        "AccessDenied leaked raw MAC octets: {err_txt}"
    );
    assert_eq!(denied_ops.lock().closed_radios, vec![201]);
    assert_eq!(denied_ops.lock().closed_finds, vec![20]);

    // 3. NotConnected across multiple radios (1167 + 1168) -> NotConnected + all handles closed.
    let not_conn_ops = FakeRadioOsOps::new(
        Ok((30, 301)),
        vec![Ok(Some(302)), Err(WIN32_BT_ERROR_NO_MORE_ITEMS)],
        vec![
            Err(WIN32_BT_ERROR_DEVICE_NOT_CONNECTED),
            Err(WIN32_BT_ERROR_NOT_FOUND),
        ],
    );
    assert_eq!(
        disconnect_bt_device_with_ops(&not_conn_ops, addr),
        Err(BtDisconnectError::NotConnected {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 2,
        })
    );
    assert_eq!(not_conn_ops.lock().closed_radios, vec![301, 302]);
    assert_eq!(not_conn_ops.lock().closed_finds, vec![30]);

    // 4. NoBluetoothRadio on ERROR_NO_MORE_ITEMS and ERROR_SERVICE_NOT_ACTIVE, plus invalid find handle cleanup.
    for code in [WIN32_BT_ERROR_NO_MORE_ITEMS, WIN32_BT_ERROR_SERVICE_NOT_ACTIVE] {
        let no_radio = FakeRadioOsOps::new(Err(code), vec![], vec![]);
        assert_eq!(
            disconnect_bt_device_with_ops(&no_radio, addr),
            Err(BtDisconnectError::NoBluetoothRadio)
        );
    }
    let stray_radio = FakeRadioOsOps::new(Ok((0, 401)), vec![], vec![]);
    assert_eq!(
        disconnect_bt_device_with_ops(&stray_radio, addr),
        Err(BtDisconnectError::NoBluetoothRadio)
    );
    assert_eq!(stray_radio.lock().closed_radios, vec![401]);

    // 5. Unexpected OS error -> BtDisconnectError::Io.
    let io_ops = FakeRadioOsOps::new(
        Ok((50, 501)),
        vec![Ok(None)],
        vec![Err(WIN32_BT_ERROR_GEN_FAILURE)],
    );
    assert_eq!(
        disconnect_bt_device_with_ops(&io_ops, addr),
        Err(BtDisconnectError::Io {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
            os_error: WIN32_BT_ERROR_GEN_FAILURE,
        })
    );
    assert_eq!(io_ops.lock().closed_radios, vec![501]);
    assert_eq!(io_ops.lock().closed_finds, vec![50]);

    // 6. Invalid BTH_ADDR fails fast BEFORE calling find_first_radio.
    let untouched = FakeRadioOsOps::new(Ok((60, 601)), vec![], vec![Ok(())]);
    for bad in [0u64, 0x0000_FFFF_FFFF_FFFF, 0x0001_0211_2233_4455] {
        assert_eq!(
            disconnect_bt_device_with_ops(&untouched, bad),
            Err(BtDisconnectError::InvalidAddress)
        );
    }
    assert_eq!(untouched.lock().find_calls, 0);

    // 7. AccessDenied during find_first_radio and during find_next_radio.
    let denied_first = FakeRadioOsOps::new(Err(WIN32_BT_ERROR_ACCESS_DENIED), vec![], vec![]);
    assert_eq!(
        disconnect_bt_device_with_ops(&denied_first, addr),
        Err(BtDisconnectError::AccessDenied {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 0,
        })
    );

    let denied_next = FakeRadioOsOps::new(
        Ok((70, 701)),
        vec![Err(WIN32_BT_ERROR_ACCESS_DENIED)],
        vec![Err(WIN32_BT_ERROR_DEVICE_NOT_CONNECTED)],
    );
    assert_eq!(
        disconnect_bt_device_with_ops(&denied_next, addr),
        Err(BtDisconnectError::AccessDenied {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
        })
    );
    assert_eq!(denied_next.lock().closed_radios, vec![701]);
    assert_eq!(denied_next.lock().closed_finds, vec![70]);
    Ok(())
}

#[test]
fn zero_unpair_invariant_forbids_bluetooth_remove_device_in_transport_src() -> TestResult {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    for entry in std::fs::read_dir(&src_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = std::fs::read_to_string(&path)?;
            assert!(
                !content.contains("BluetoothRemoveDevice"),
                "Zero-Unpair violation: BluetoothRemoveDevice found in {}",
                path.display()
            );
        }
    }
    Ok(())
}

#[test]
fn mock_bt_disconnect_backend_trait_paths_and_win32_invalid_addr() -> TestResult {
    let ok_backend: Arc<dyn BtDisconnectBackend> = Arc::new(MockBtDisconnectBackend::new(Ok(
        BtDisconnectOutcome {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
        },
    )));
    assert_eq!(
        ok_backend.disconnect_bt_device(SYNTHETIC_MOCK_BTH_ADDR)?,
        BtDisconnectOutcome {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
        }
    );

    let denied_backend: Arc<dyn BtDisconnectBackend> = Arc::new(MockBtDisconnectBackend::new(Err(
        BtDisconnectError::AccessDenied {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
        },
    )));
    assert!(matches!(
        denied_backend.disconnect_bt_device(SYNTHETIC_MOCK_BTH_ADDR),
        Err(BtDisconnectError::AccessDenied { .. })
    ));

    let not_conn_backend: Arc<dyn BtDisconnectBackend> = Arc::new(MockBtDisconnectBackend::new(
        Err(BtDisconnectError::NotConnected {
            masked_mac: "02:11:22:**:**:**".to_string(),
            radios_tried: 1,
        }),
    ));
    assert!(matches!(
        not_conn_backend.disconnect_bt_device(SYNTHETIC_MOCK_BTH_ADDR),
        Err(BtDisconnectError::NotConnected { .. })
    ));

    // Production Win32BtDisconnectBackend rejects reserved addresses before any OS calls
    // and never panics on a synthetic unconnected locally-administered address.
    let win32 = Win32BtDisconnectBackend::new();
    assert_eq!(
        win32.disconnect_bt_device(0),
        Err(BtDisconnectError::InvalidAddress)
    );
    assert_eq!(
        win32.disconnect_bt_device(0x0000_FFFF_FFFF_FFFF),
        Err(BtDisconnectError::InvalidAddress)
    );
    let live_res = win32.disconnect_bt_device(SYNTHETIC_MOCK_BTH_ADDR);
    assert!(
        live_res.is_err(),
        "synthetic locally-administered test MAC should not be actively connected: {live_res:?}"
    );
    Ok(())
}
