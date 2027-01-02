#![forbid(unsafe_code)]

//! Deterministic interactive Mock DualSense transport for testing and hardware-free Studio.

use std::collections::VecDeque;
use std::sync::Mutex;

use ds5_protocol::calibration::{CalibrationBuildParams, build_feature_calibration_report};
use ds5_protocol::constants::{
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS, AUDIO_CONTROL2_DEFAULT, DUALSENSE_PID, SONY_VID,
};
use ds5_protocol::reports::{
    BatteryStatus, BtOutputOptions, InputState, OutputCommand, build_bt_haptics_report,
    build_bt_output_report, build_usb_output_report,
};

use crate::bt_disconnect::{SYNTHETIC_MOCK_BT_MAC_BYTES, is_valid_bt_mac_bytes};
use crate::error::TransportError;
pub use crate::types::SimulatedInputPatch;
use crate::types::{ConnectionMode, ControllerTransport, DeviceInfo, SentReportRecord};

const DEFAULT_HISTORY_LIMIT: usize = 64;

/// Builds the mandatory 142-byte Bluetooth `0x32` state-TLV (`0x90 0x3F`) setup packet
/// required to unlock and route DualSense Bluetooth audio haptics (`PROTO-005`).
pub(crate) fn build_bt_haptics_prime_report(seq: u8) -> Result<Vec<u8>, TransportError> {
    let mut prime_cmd = OutputCommand::new();
    prime_cmd.speaker_volume = Some(0);
    prime_cmd.headphone_volume = Some(0x7F);
    prime_cmd.audio_control = Some(AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS);
    prime_cmd.audio_control2 = Some(AUDIO_CONTROL2_DEFAULT);
    prime_cmd.motor_power_reduction = Some(0);
    prime_cmd.haptic_lpf = Some(true);
    let raw = build_bt_output_report(
        &prime_cmd,
        BtOutputOptions {
            seq: seq & 0x0F,
            report_id: 0x32,
            include_state: true,
            ..Default::default()
        },
    )?;
    Ok(raw)
}

struct MockInner {
    wire_mode: ConnectionMode,
    info: DeviceInfo,
    connected: bool,
    seq: u8,
    bt_seq: u8,
    bt_audio_pkt: u8,
    bt_primed: bool,
    bt_prime_count: u64,
    bt_haptics_count: u64,
    next_record_seq: u64,
    state: InputState,
    raw_imu_calibration: Option<Vec<u8>>,
    controller_bt_mac: Option<[u8; 6]>,
    history: VecDeque<SentReportRecord>,
    history_limit: usize,
    hid_open_blocked: bool,
}

pub struct MockTransport {
    inner: Mutex<MockInner>,
}

impl MockTransport {
    pub fn new(wire_mode: ConnectionMode) -> Self {
        let effective_wire = match wire_mode {
            ConnectionMode::Bluetooth => ConnectionMode::Bluetooth,
            ConnectionMode::Usb | ConnectionMode::Mock => ConnectionMode::Usb,
        };
        let is_usb = effective_wire == ConnectionMode::Usb;
        let cal = build_feature_calibration_report(CalibrationBuildParams {
            sign_bt_crc: true,
            ..Default::default()
        })
        .ok();
        let state = InputState {
            battery_raw: 9,
            battery_percent: 90,
            battery_status: if is_usb {
                BatteryStatus::Charging
            } else {
                BatteryStatus::Discharging
            },
            usb_data: is_usb,
            usb_power: is_usb,
            ..InputState::default()
        };
        let info = DeviceInfo {
            path: format!("mock://dualsense/{}", effective_wire.as_str()),
            vid: SONY_VID,
            pid: DUALSENSE_PID,
            product_name: "DualSense Wireless Controller (Mock Simulator)".to_string(),
            connection_mode: ConnectionMode::Mock,
            serial: "MOCK-DS5-0001".to_string(),
            is_edge: false,
            is_ds5_dongle: false,
            firmware_version: Some("0x00000400".to_string()),
            update_version: Some("0x0400".to_string()),
            hardware_info: Some("0x00001100".to_string()),
            build_date: Some("Mock".to_string()),
        };
        Self {
            inner: Mutex::new(MockInner {
                wire_mode: effective_wire,
                info,
                connected: false,
                seq: 0,
                bt_seq: if is_usb { 0 } else { 1 },
                bt_audio_pkt: 0,
                bt_primed: false,
                bt_prime_count: 0,
                bt_haptics_count: 0,
                next_record_seq: 0,
                state,
                raw_imu_calibration: cal,
                controller_bt_mac: None,
                history: VecDeque::with_capacity(DEFAULT_HISTORY_LIMIT),
                history_limit: DEFAULT_HISTORY_LIMIT,
                hid_open_blocked: false,
            }),
        }
    }

    /// Builder configuring deterministic HID-open-blocked state for diagnostics/tests (ARCH-001).
    pub fn with_hid_open_blocked(self, blocked: bool) -> Self {
        self.set_hid_open_blocked(blocked);
        self
    }

    /// Toggle simulated HID sharing/access lock (ARCH-001 / BUG-017).
    pub fn set_hid_open_blocked(&self, blocked: bool) {
        self.lock_inner().hid_open_blocked = blocked;
    }

    /// Builder configuring an optional simulated controller Bluetooth MAC for deterministic tests.
    /// Rejects reserved all-zero (`00:..:00`) and broadcast (`FF:..:FF`) MACs (stored as `None`).
    pub fn with_bt_mac(self, mac: Option<[u8; 6]>) -> Self {
        self.set_bt_mac(mac);
        self
    }

    /// Builder enabling the deterministic locally-administered test MAC
    /// (`02:11:22:33:44:55` / `0x02_11_22_33_44_55`).
    pub fn with_synthetic_bt_mac(self) -> Self {
        self.set_bt_mac(Some(SYNTHETIC_MOCK_BT_MAC_BYTES));
        self
    }

    /// Sets or clears the simulated controller Bluetooth MAC (strictly internal; never leaked
    /// into `DeviceInfo`, logs, or wiretap). Rejects all-zero and broadcast MACs.
    pub fn set_bt_mac(&self, mac: Option<[u8; 6]>) {
        self.lock_inner().controller_bt_mac = mac.filter(|&m| is_valid_bt_mac_bytes(m));
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, MockInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_wire_mode(&self, wire_mode: ConnectionMode) -> DeviceInfo {
        let effective = match wire_mode {
            ConnectionMode::Bluetooth => ConnectionMode::Bluetooth,
            ConnectionMode::Usb | ConnectionMode::Mock => ConnectionMode::Usb,
        };
        let is_usb = effective == ConnectionMode::Usb;
        let mut g = self.lock_inner();
        g.wire_mode = effective;
        g.bt_seq = if is_usb { 0 } else { 1 };
        g.bt_audio_pkt = 0;
        g.bt_primed = false;
        g.info.path = format!("mock://dualsense/{}", effective.as_str());
        g.state.battery_status = if is_usb {
            BatteryStatus::Charging
        } else {
            BatteryStatus::Discharging
        };
        g.state.usb_data = is_usb;
        g.state.usb_power = is_usb;
        g.info.clone()
    }

    pub fn set_simulated_input(&self, patch: SimulatedInputPatch) -> InputState {
        let mut g = self.lock_inner();
        if let Some(v) = patch.lx {
            g.state.lx = v;
        }
        if let Some(v) = patch.ly {
            g.state.ly = v;
        }
        if let Some(v) = patch.rx {
            g.state.rx = v;
        }
        if let Some(v) = patch.ry {
            g.state.ry = v;
        }
        if let Some(v) = patch.l2 {
            g.state.l2 = v;
        }
        if let Some(v) = patch.r2 {
            g.state.r2 = v;
        }
        if let Some(v) = patch.buttons_0 {
            g.state.buttons_0 = v & 0xF0;
        }
        if let Some(v) = patch.buttons_1 {
            g.state.buttons_1 = v;
        }
        if let Some(v) = patch.buttons_2 {
            g.state.buttons_2 = v;
        }
        if let Some(v) = patch.dpad {
            g.state.dpad = v.min(8);
        }
        if let Some(v) = patch.gyro {
            g.state.gyro = v;
        }
        if let Some(v) = patch.accel {
            g.state.accel = v;
        }
        if let Some(pct) = patch.battery_percent {
            let clamped = pct.min(100);
            g.state.battery_percent = clamped;
            g.state.battery_raw = (clamped / 10).min(10);
        }
        g.state.clone()
    }

    pub fn sent_reports(&self) -> Vec<SentReportRecord> {
        self.lock_inner().history.iter().cloned().collect()
    }

    pub fn bt_haptics_count(&self) -> u64 {
        self.lock_inner().bt_haptics_count
    }

    pub fn bt_prime_count(&self) -> u64 {
        self.lock_inner().bt_prime_count
    }

    pub fn is_bt_primed(&self) -> bool {
        self.lock_inner().bt_primed
    }

    pub fn bt_sequence(&self) -> (u8, u8) {
        let g = self.lock_inner();
        (g.bt_seq, g.bt_audio_pkt)
    }
}

impl ControllerTransport for MockTransport {
    fn device_info(&self) -> DeviceInfo {
        self.lock_inner().info.clone()
    }

    fn wire_mode(&self) -> ConnectionMode {
        self.lock_inner().wire_mode
    }

    fn is_connected(&self) -> bool {
        self.lock_inner().connected
    }

    fn open(&self) -> Result<(), TransportError> {
        let mut g = self.lock_inner();
        if g.connected {
            return Ok(());
        }
        g.connected = true;
        g.bt_seq = if g.wire_mode == ConnectionMode::Bluetooth {
            1
        } else {
            0
        };
        g.bt_audio_pkt = 0;
        g.bt_primed = false;
        Ok(())
    }

    fn close(&self) -> Result<(), TransportError> {
        let mut g = self.lock_inner();
        g.connected = false;
        g.bt_primed = false;
        Ok(())
    }

    fn read_input(&self, _timeout_ms: u32) -> Result<Option<InputState>, TransportError> {
        let mut g = self.lock_inner();
        if !g.connected {
            return Err(TransportError::NotConnected);
        }
        g.seq = g.seq.wrapping_add(1);
        g.state.seq = g.seq;
        g.state.sensor_timestamp = g.state.sensor_timestamp.wrapping_add(12_000);
        Ok(Some(g.state.clone()))
    }

    fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
        let mut g = self.lock_inner();
        if !g.connected {
            return Err(TransportError::NotConnected);
        }
        let raw = match g.wire_mode {
            ConnectionMode::Bluetooth => {
                let seq = g.bt_seq & 0x0F;
                let pkt = build_bt_output_report(
                    cmd,
                    BtOutputOptions {
                        seq,
                        ..Default::default()
                    },
                )?;
                g.bt_seq = (seq + 1) & 0x0F;
                pkt
            }
            ConnectionMode::Usb | ConnectionMode::Mock => build_usb_output_report(cmd)?.to_vec(),
        };
        let rec_seq = g.next_record_seq;
        g.next_record_seq += 1;
        if g.history.len() >= g.history_limit {
            g.history.pop_front();
        }
        let mode = g.wire_mode;
        g.history.push_back(SentReportRecord {
            sequence: rec_seq,
            mode,
            command: cmd.clone(),
            raw_bytes: raw.clone(),
        });
        Ok(raw)
    }

    fn prime_bt_audio(&self) -> Result<Vec<u8>, TransportError> {
        let mut g = self.lock_inner();
        if !g.connected {
            return Err(TransportError::NotConnected);
        }
        if g.wire_mode != ConnectionMode::Bluetooth {
            return Err(TransportError::UnsupportedMode);
        }
        let seq = g.bt_seq & 0x0F;
        let raw = build_bt_haptics_prime_report(seq)?;
        g.bt_seq = (seq + 1) & 0x0F;
        g.bt_audio_pkt = 0;
        g.bt_primed = true;
        g.bt_prime_count = g.bt_prime_count.saturating_add(1);
        Ok(raw)
    }

    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
        let mut g = self.lock_inner();
        if !g.connected {
            return Err(TransportError::NotConnected);
        }
        if g.wire_mode != ConnectionMode::Bluetooth {
            return Err(TransportError::UnsupportedMode);
        }
        if !g.bt_primed {
            let prime_seq = g.bt_seq & 0x0F;
            let _ = build_bt_haptics_prime_report(prime_seq)?;
            g.bt_seq = (prime_seq + 1) & 0x0F;
            g.bt_audio_pkt = 0;
            g.bt_primed = true;
            g.bt_prime_count = g.bt_prime_count.saturating_add(1);
        }
        let seq = g.bt_seq & 0x0F;
        let pkt = g.bt_audio_pkt;
        let raw = build_bt_haptics_report(seq, pkt, tlv_64b)?.to_vec();
        g.bt_seq = (seq + 1) & 0x0F;
        g.bt_audio_pkt = pkt.wrapping_add(1);
        g.bt_haptics_count += 1;
        Ok(raw)
    }

    fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
        self.lock_inner().raw_imu_calibration.clone()
    }

    fn apply_simulated_input(&self, patch: SimulatedInputPatch) -> bool {
        let _ = self.set_simulated_input(patch);
        true
    }

    fn set_mock_wire_mode(&self, wire_mode: ConnectionMode) -> bool {
        let _ = self.set_wire_mode(wire_mode);
        true
    }

    fn is_hid_open_blocked(&self) -> bool {
        self.lock_inner().hid_open_blocked
    }

    fn controller_bt_mac_bytes(&self) -> Option<[u8; 6]> {
        self.lock_inner()
            .controller_bt_mac
            .filter(|&m| is_valid_bt_mac_bytes(m))
    }
}
