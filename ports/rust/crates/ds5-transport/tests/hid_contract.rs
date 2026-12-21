use std::error::Error;

use ds5_protocol::constants::{
    DUALSENSE_EDGE_PID, DUALSENSE_PID, FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    FORBIDDEN_DS5_DONGLE_FLASH_IDS,
};
use ds5_transport::jitter::JitterTracker;
use ds5_transport::win32_enum::{
    DongleConnectionKind, classify_dongle_probe, infer_connection_mode,
    is_allowed_dongle_ro_feature_id,
};
use ds5_transport::win32_hid::default_usb_output_report_len;
use ds5_transport::{ConnectionMode, DeviceInfo, enumerate_dualsense_devices, open_transport};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn jitter_tracker_computes_1000hz_usb_and_800hz_bt_acl_metrics() {
    let mut usb = JitterTracker::new(256);
    for i in 0..200u64 {
        // 1000 us nominal with +/- 20 us jitter
        let jitter = if i % 2 == 0 { 10 } else { 0 };
        usb.record_timestamp_us(i * 1000 + jitter);
    }
    let snap = usb.snapshot(false);
    assert_eq!(snap.sample_count, 199);
    assert!(
        (snap.polling_hz - 1000.0).abs() < 15.0,
        "hz={}",
        snap.polling_hz
    );
    assert!(snap.p99_us <= 1020);
    assert!(snap.max_jitter_us <= 20);

    let mut bt = JitterTracker::new(256);
    for i in 0..100u64 {
        // 800 Hz BT ACL slot quantization: 1250 us slots
        bt.record_timestamp_us(i * 1250);
    }
    let bsnap = bt.snapshot(true);
    assert!(
        (bsnap.polling_hz - 800.0).abs() < 10.0,
        "bt hz={}",
        bsnap.polling_hz
    );
    assert!(bsnap.bt_acl_quantized_pct > 95.0);
}

#[test]
fn dongle_feature_firewall_blocks_all_flash_write_ids() {
    for flash_id in FORBIDDEN_DS5_DONGLE_FLASH_IDS {
        assert!(
            !is_allowed_dongle_ro_feature_id(flash_id),
            "flash ID 0x{flash_id:02X} must NEVER be allowed"
        );
    }
    assert!(is_allowed_dongle_ro_feature_id(
        FEATURE_REPORT_DS5_DONGLE_CONFIG_ID
    ));
    assert!(is_allowed_dongle_ro_feature_id(
        FEATURE_REPORT_DS5_DONGLE_VERSION_ID
    ));
    assert!(is_allowed_dongle_ro_feature_id(
        FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID
    ));
}

#[test]
fn connection_mode_inference_and_dongle_probe_classification() -> TestResult {
    assert_eq!(
        infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#abc", 64),
        ConnectionMode::Usb
    );
    assert_eq!(
        infer_connection_mode(r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}#abc", 64),
        ConnectionMode::Bluetooth
    );
    assert_eq!(
        infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#abc", 78),
        ConnectionMode::Bluetooth
    );

    let bootsel = classify_dongle_probe(&[], &["vid_2e8a&pid_000f"], false);
    assert_eq!(bootsel.connection_kind, DongleConnectionKind::PicoBootsel);
    assert!(bootsel.pico_bootsel_detected);

    let usb_dev = DeviceInfo {
        path: "mock://usb".into(),
        vid: 0x054C,
        pid: 0x0CE6,
        product_name: "DualSense".into(),
        connection_mode: ConnectionMode::Usb,
        serial: String::new(),
        is_edge: false,
        is_ds5_dongle: false,
        firmware_version: None,
        update_version: None,
        hardware_info: None,
        build_date: None,
    };
    let usb_status = classify_dongle_probe(&[usb_dev], &[], false);
    assert_eq!(
        usb_status.connection_kind,
        DongleConnectionKind::UsbOrDongle
    );
    assert_eq!(usb_status.dualsense_usb_count, 1);

    let mock = open_transport(true, ConnectionMode::Usb);
    assert_eq!(mock.device_info().connection_mode, ConnectionMode::Mock);

    // Live Windows enumeration must never panic even with 0 controllers attached.
    let _ = enumerate_dualsense_devices();

    // Real Windows 11 zero-HWND cfgmgr32 hotplug watcher registers HID + Audio Render & drops cleanly.
    let watcher = ds5_transport::HotplugWatcher::start(std::sync::Arc::new(|_| {}))?;
    assert_eq!(watcher.active_count(), 2);
    drop(watcher);
    Ok(())
}

#[test]
fn dualsense_edge_usb_output_report_length_proto_005() {
    assert_eq!(default_usb_output_report_len(DUALSENSE_PID, false), 48);
    assert_eq!(default_usb_output_report_len(DUALSENSE_EDGE_PID, false), 64);
    assert_eq!(default_usb_output_report_len(DUALSENSE_EDGE_PID, true), 64);
    assert_eq!(default_usb_output_report_len(0x0000, true), 64);
}
