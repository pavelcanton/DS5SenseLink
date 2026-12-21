use std::error::Error;

use ds5_protocol::constants::BT_CRC_SEED_OUTPUT;
use ds5_protocol::crc32::verify_bt_crc32;
use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::trigger_preset;
use ds5_transport::{ConnectionMode, ControllerTransport, MockTransport, SimulatedInputPatch};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn mock_transport_usb_and_bt_roundtrip() -> TestResult {
    let mock = MockTransport::new(ConnectionMode::Usb);
    assert!(!mock.is_connected());
    assert!(!mock.is_hid_open_blocked());
    assert!(mock.read_input(16).is_err());

    mock.open()?;
    assert!(mock.is_connected());
    assert!(mock.raw_imu_calibration().is_some());

    mock.set_simulated_input(SimulatedInputPatch {
        lx: Some(200),
        r2: Some(180),
        battery_percent: Some(75),
        ..Default::default()
    });
    let st = mock.read_input(16)?.ok_or("missing mock state")?;
    assert_eq!(st.lx, 200);
    assert_eq!(st.r2, 180);
    assert_eq!(st.battery_percent, 75);

    let mut cmd = OutputCommand::new();
    cmd.right_trigger = trigger_preset("heavy_rifle");
    let usb = mock.send_output(&cmd)?;
    assert_eq!(usb.len(), 48);
    assert_eq!(usb[0], 0x02);

    mock.set_wire_mode(ConnectionMode::Bluetooth);
    let bt = mock.send_output(&cmd)?;
    assert_eq!(bt.len(), 78);
    assert_eq!(bt[0], 0x31);
    assert!(verify_bt_crc32(&bt, BT_CRC_SEED_OUTPUT));

    let hap = mock.send_bt_haptics(&[7u8; 64])?;
    assert_eq!(hap.len(), 142);
    assert_eq!(hap[0], 0x32);
    assert!(verify_bt_crc32(&hap, BT_CRC_SEED_OUTPUT));
    assert_eq!(mock.bt_haptics_count(), 1);
    assert_eq!(mock.sent_reports().len(), 2);

    mock.close()?;
    assert!(!mock.is_connected());
    Ok(())
}

#[test]
fn mock_transport_hid_open_blocked_flag_arch_001() -> TestResult {
    let blocked = MockTransport::new(ConnectionMode::Usb).with_hid_open_blocked(true);
    assert!(blocked.is_hid_open_blocked());
    // Mock fallback opens cleanly while preserving `is_hid_open_blocked() == true` for Doctor/Hero UI.
    blocked.open()?;
    assert!(blocked.is_connected());
    assert!(blocked.is_hid_open_blocked());

    blocked.set_hid_open_blocked(false);
    assert!(!blocked.is_hid_open_blocked());
    Ok(())
}
