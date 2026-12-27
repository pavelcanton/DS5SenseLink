#![forbid(unsafe_code)]

//! CemuHook / DSU v1001 4-slot Motion UDP server (`127.0.0.1:26760` loopback-only).
//! Defaults to raw factory-calibrated DualSense IMU with independent drift & 1-Euro toggles.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crc32fast::Hasher;
use ds5_protocol::calibration::{ImuCalibration, calibrate_input_state};
use ds5_protocol::reports::{BatteryStatus, InputState};
use ds5_safety::net::{validate_loopback_host, validate_port};
use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};

use crate::error::TelemetryError;
use crate::imu_fusion::{
    GyroActivationGate, ImuFilterConfig, OneEuroFilter3, StationaryGyroDriftEstimator,
    apply_gyro_gate_and_deadzone,
};
use crate::models::canonical_zero;
use crate::receivers::{
    SystemTelemetryClock, TelemetryClock, UdpRecvErrorAction, classify_udp_recv_error,
    lock_unpoisoned,
};

pub const DSU_DEFAULT_PORT: u16 = 26760;
pub const DSU_PROTOCOL_VERSION: u16 = 1001;
pub const DSU_DEFAULT_SERVER_ID: u32 = 0x4453_3501;
pub const DSU_MSG_VERSION: u32 = 0x0010_0000;
pub const DSU_MSG_PORTS_INFO: u32 = 0x0010_0001;
pub const DSU_MSG_PAD_DATA: u32 = 0x0010_0002;
pub const DSU_MAX_SLOTS: usize = 4;
pub const DSU_PAD_DATA_PACKET_SIZE: usize = 100;
const DSU_MAX_DATAGRAM_BYTES: usize = 1024;
const DSU_CLIENT_TTL_S: f64 = 10.0;
const DSU_MAX_CLIENTS: usize = 64;
const DSU_MAX_CLIENTS_PER_IP: usize = 16;
const SENSOR_TICKS_PER_US: u64 = 3;
const SENSOR_JITTER_BACK_WINDOW_TICKS: u32 = 3_000_000; // 1.0 s @ 3 MHz
const NOMINAL_RECONNECT_STEP_TICKS: u64 = 12_000; // 4 ms @ 3 MHz

pub const DSU_VIRTUAL_SLOT_MACS: [[u8; 6]; DSU_MAX_SLOTS] = [
    [0, 0, 0, 0, 0, 1],
    [0, 0, 0, 0, 0, 2],
    [0, 0, 0, 0, 0, 3],
    [0, 0, 0, 0, 0, 4],
];
const ZERO_MAC: [u8; 6] = [0; 6];

const DPAD_LUT: [(u8, u8, u8, u8, u8); 9] = [
    (0x10, 0, 0, 0, 255),
    (0x30, 0, 0, 255, 255),
    (0x20, 0, 0, 255, 0),
    (0x60, 0, 255, 255, 0),
    (0x40, 0, 255, 0, 0),
    (0xC0, 255, 255, 0, 0),
    (0x80, 255, 0, 0, 0),
    (0x90, 255, 0, 0, 255),
    (0x00, 0, 0, 0, 0),
];

/// Monotonic 64-bit DualSense 3 MHz `sensor_timestamp` unwrapper (`PROTO-012`).
/// Accumulates modular `u32::wrapping_sub` tick deltas BEFORE dividing by `3 ticks/us` so
/// `timestamp_us` never jumps backwards by `-1,431.65 s` every 23.86 minutes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SensorTimestampUnwrapper {
    last_raw_ticks: Option<u32>,
    accum_ticks: u64,
}

impl SensorTimestampUnwrapper {
    pub fn reset(&mut self) {
        self.last_raw_ticks = None;
        self.accum_ticks = 0;
    }

    /// Re-anchors hardware tick tracking across a controller disconnect without letting
    /// emitted `timestamp_us` move backwards.
    pub fn on_disconnect(&mut self) {
        self.last_raw_ticks = None;
    }

    pub fn unwrap_us(&mut self, raw_ticks: u32) -> u64 {
        match self.last_raw_ticks {
            None => {
                self.last_raw_ticks = Some(raw_ticks);
                if self.accum_ticks == 0 {
                    self.accum_ticks = u64::from(raw_ticks);
                } else {
                    self.accum_ticks = self.accum_ticks.saturating_add(NOMINAL_RECONNECT_STEP_TICKS);
                }
            }
            Some(prev) => {
                let delta = raw_ticks.wrapping_sub(prev);
                if delta == 0 {
                    // Duplicate hardware tick: keep current accumulator unchanged.
                } else if delta < 0x8000_0000 {
                    self.last_raw_ticks = Some(raw_ticks);
                    self.accum_ticks = self.accum_ticks.saturating_add(u64::from(delta));
                } else {
                    let back = 0u32.wrapping_sub(delta);
                    if back > SENSOR_JITTER_BACK_WINDOW_TICKS {
                        // Hardware counter reset (e.g., power-cycled pad): re-anchor monotonically.
                        self.last_raw_ticks = Some(raw_ticks);
                        self.accum_ticks =
                            self.accum_ticks.saturating_add(NOMINAL_RECONNECT_STEP_TICKS);
                    }
                    // Small out-of-order BT packet (`<= 1 s`): ignore regression without moving `prev`.
                }
            }
        }
        self.accum_ticks / SENSOR_TICKS_PER_US
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsuClientPacket {
    pub protocol_version: u16,
    pub client_id: u32,
    pub msg_type: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DsuServerStatus {
    pub running: bool,
    pub bound_port: u16,
    pub active_clients: usize,
    pub packets_received: u64,
    pub packets_sent: u64,
    pub bad_crc_dropped: u64,
    pub filter_config: ImuFilterConfig,
}

/// Parameters required to encode a 100-byte DSU `0x100002` Pad Data packet.
#[derive(Debug, Clone, Copy)]
pub struct DsuPadFrame<'a> {
    pub slot_id: u8,
    pub connected: bool,
    pub mode: ConnectionMode,
    pub state: &'a InputState,
    pub packet_counter: u32,
    pub timestamp_us: u64,
    pub accel_g: [f64; 3],
    pub gyro_dps: [f64; 3],
    pub server_id: u32,
}

fn safe_f32(v: f64) -> f32 {
    if !v.is_finite() {
        return 0.0;
    }
    let c = v.clamp(-1.0e6, 1.0e6) as f32;
    if c.abs() < f32::MIN_POSITIVE { 0.0 } else { c }
}

pub fn encode_dsu_battery(state: &InputState, connected: bool) -> u8 {
    if !connected {
        return 0x00;
    }
    match state.battery_status {
        BatteryStatus::Error | BatteryStatus::Unknown => 0x00,
        BatteryStatus::Charging => 0xEE,
        BatteryStatus::Full => {
            if state.usb_power {
                0xEF
            } else {
                0x05
            }
        }
        BatteryStatus::Discharging => {
            if state.battery_percent <= 10 {
                0x01
            } else if state.battery_percent <= 30 {
                0x02
            } else if state.battery_percent <= 60 {
                0x03
            } else if state.battery_percent <= 90 {
                0x04
            } else {
                0x05
            }
        }
    }
}

pub fn build_dsu_packet(
    msg_type: u32,
    payload: &[u8],
    server_id: u32,
) -> Result<Vec<u8>, TelemetryError> {
    let body_len = 4usize.saturating_add(payload.len());
    if body_len > usize::from(u16::MAX) {
        return Err(TelemetryError::InvalidPacket(
            "DSU payload too large".into(),
        ));
    }
    let mut buf = vec![0u8; 20 + payload.len()];
    buf[0..4].copy_from_slice(b"DSUS");
    buf[4..6].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&(body_len as u16).to_le_bytes());
    buf[12..16].copy_from_slice(&server_id.to_le_bytes());
    buf[16..20].copy_from_slice(&msg_type.to_le_bytes());
    buf[20..].copy_from_slice(payload);

    let mut hasher = Hasher::new();
    hasher.update(&buf);
    let crc = hasher.finalize();
    buf[8..12].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

/// Parses a CemuHook DSU v1001 client datagram (`PROTO-036`: accepts trailing UDP padding bytes
/// when `raw.len() >= 16 + payload_len` and verifies CRC-32 strictly over `&raw[..16 + payload_len]`).
pub fn parse_dsu_client_packet(raw: &[u8]) -> Result<DsuClientPacket, TelemetryError> {
    if !(20..=DSU_MAX_DATAGRAM_BYTES).contains(&raw.len()) {
        return Err(TelemetryError::InvalidPacket(
            "DSU datagram length out of bounds".into(),
        ));
    }
    if &raw[0..4] != b"DSUC" {
        return Err(TelemetryError::InvalidPacket("invalid DSU magic".into()));
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != DSU_PROTOCOL_VERSION {
        return Err(TelemetryError::InvalidPacket(format!(
            "unsupported DSU version {version}"
        )));
    }
    let payload_len = usize::from(u16::from_le_bytes([raw[6], raw[7]]));
    let packet_end = 16usize.saturating_add(payload_len);
    if payload_len < 4 || raw.len() < packet_end {
        return Err(TelemetryError::InvalidPacket("DSU length mismatch".into()));
    }
    let packet = &raw[..packet_end];
    let expected_crc = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
    let mut hasher = Hasher::new();
    hasher.update(&packet[0..8]);
    hasher.update(&[0u8; 4]);
    hasher.update(&packet[12..]);
    if hasher.finalize() != expected_crc {
        return Err(TelemetryError::CrcMismatch);
    }
    let client_id = u32::from_le_bytes([packet[12], packet[13], packet[14], packet[15]]);
    let msg_type = u32::from_le_bytes([packet[16], packet[17], packet[18], packet[19]]);
    Ok(DsuClientPacket {
        protocol_version: version,
        client_id,
        msg_type,
        payload: packet[20..].to_vec(),
    })
}

/// Build an exact 32-byte DSU `0x100001` Ports Info packet for `slot_id` (`0..4`, `BUG-010`).
pub fn build_port_info_packet(
    slot_id: u8,
    connected: bool,
    mode: ConnectionMode,
    state: &InputState,
    server_id: u32,
) -> Result<Vec<u8>, TelemetryError> {
    let idx = usize::from(slot_id);
    if idx >= DSU_MAX_SLOTS {
        return Err(TelemetryError::InvalidPacket(format!(
            "DSU slot_id {slot_id} out of range 0..{DSU_MAX_SLOTS}"
        )));
    }
    let st = if connected { 2u8 } else { 0u8 };
    let conn = if !connected {
        0u8
    } else if mode == ConnectionMode::Bluetooth {
        2u8
    } else {
        1u8
    };
    let mac = if connected {
        DSU_VIRTUAL_SLOT_MACS[idx]
    } else {
        ZERO_MAC
    };
    let bat = encode_dsu_battery(state, connected);
    let mut body = [0u8; 12];
    body[0] = slot_id;
    body[1] = st;
    body[2] = st;
    body[3] = conn;
    body[4..10].copy_from_slice(&mac);
    body[10] = bat;
    body[11] = 0;
    build_dsu_packet(DSU_MSG_PORTS_INFO, &body, server_id)
}

/// Build an exact 100-byte DSU `0x100002` Pad Data packet matching CemuHook & Python parity.
pub fn build_pad_data_packet(frame: &DsuPadFrame<'_>) -> Result<Vec<u8>, TelemetryError> {
    let slot_id = frame.slot_id;
    let idx = usize::from(slot_id);
    if idx >= DSU_MAX_SLOTS {
        return Err(TelemetryError::InvalidPacket(format!(
            "DSU slot_id {slot_id} out of range 0..{DSU_MAX_SLOTS}"
        )));
    }
    let connected = frame.connected;
    let mode = frame.mode;
    let state = frame.state;
    let packet_counter = frame.packet_counter;
    let timestamp_us = frame.timestamp_us;
    let accel_g = frame.accel_g;
    let gyro_dps = frame.gyro_dps;
    let server_id = frame.server_id;
    let neutral = InputState::default();
    let eff = if connected { state } else { &neutral };
    let st = if connected { 2u8 } else { 0u8 };
    let conn = if !connected {
        0u8
    } else if mode == ConnectionMode::Bluetooth {
        2u8
    } else {
        1u8
    };
    let mac = if connected {
        DSU_VIRTUAL_SLOT_MACS[idx]
    } else {
        ZERO_MAC
    };
    let bat = encode_dsu_battery(eff, connected);

    let (d_bits, dl_a, dd_a, dr_a, du_a) = DPAD_LUT[usize::from(eff.dpad.min(8))];
    let sqr = eff.buttons_0 & 0x10 != 0;
    let cro = eff.buttons_0 & 0x20 != 0;
    let cir = eff.buttons_0 & 0x40 != 0;
    let tri = eff.buttons_0 & 0x80 != 0;
    let l1 = eff.buttons_1 & 0x01 != 0;
    let r1 = eff.buttons_1 & 0x02 != 0;
    let l2_d = eff.buttons_1 & 0x04 != 0;
    let r2_d = eff.buttons_1 & 0x08 != 0;

    let dsu_b1 = d_bits
        | if eff.buttons_1 & 0x10 != 0 { 0x01 } else { 0 }
        | if eff.buttons_1 & 0x40 != 0 { 0x02 } else { 0 }
        | if eff.buttons_1 & 0x80 != 0 { 0x04 } else { 0 }
        | if eff.buttons_1 & 0x20 != 0 { 0x08 } else { 0 };
    let dsu_b2 = if l2_d { 0x01 } else { 0 }
        | if r2_d { 0x02 } else { 0 }
        | if l1 { 0x04 } else { 0 }
        | if r1 { 0x08 } else { 0 }
        | if tri { 0x10 } else { 0 }
        | if cir { 0x20 } else { 0 }
        | if cro { 0x40 } else { 0 }
        | if sqr { 0x80 } else { 0 };
    let home = u8::from(eff.buttons_2 & 0x01 != 0);
    let touch_btn = u8::from(eff.buttons_2 & 0x02 != 0);

    let (s0, s1, s2, s3) = if connected {
        (
            eff.lx,
            255u8.wrapping_sub(eff.ly),
            eff.rx,
            255u8.wrapping_sub(eff.ry),
        )
    } else {
        (128, 128, 128, 128)
    };

    let (f0, f1, f2, f3, f4, f5) = if connected {
        (
            safe_f32(-accel_g[0]),
            safe_f32(-accel_g[1]),
            safe_f32(-accel_g[2]),
            safe_f32(gyro_dps[0]),
            safe_f32(-gyro_dps[1]),
            safe_f32(-gyro_dps[2]),
        )
    } else {
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    };

    let mut body = [0u8; 80];
    body[0] = slot_id;
    body[1] = st;
    body[2] = st;
    body[3] = conn;
    body[4..10].copy_from_slice(&mac);
    body[10] = bat;
    body[11] = u8::from(connected);
    body[12..16].copy_from_slice(&packet_counter.to_le_bytes());
    body[16] = dsu_b1;
    body[17] = dsu_b2;
    body[18] = home;
    body[19] = touch_btn;
    body[20] = s0;
    body[21] = s1;
    body[22] = s2;
    body[23] = s3;
    let analog = [
        dl_a,
        dd_a,
        dr_a,
        du_a,
        if sqr { 255 } else { 0 },
        if cro { 255 } else { 0 },
        if cir { 255 } else { 0 },
        if tri { 255 } else { 0 },
        if r1 { 255 } else { 0 },
        if l1 { 255 } else { 0 },
        eff.r2,
        eff.l2,
    ];
    body[24..36].copy_from_slice(&analog);

    body[36] = u8::from(eff.touch_0.active);
    body[37] = eff.touch_0.contact_id & 0x7F;
    body[38..40].copy_from_slice(&eff.touch_0.x.to_le_bytes());
    body[40..42].copy_from_slice(&eff.touch_0.y.to_le_bytes());

    body[42] = u8::from(eff.touch_1.active);
    body[43] = eff.touch_1.contact_id & 0x7F;
    body[44..46].copy_from_slice(&eff.touch_1.x.to_le_bytes());
    body[46..48].copy_from_slice(&eff.touch_1.y.to_le_bytes());

    body[48..56].copy_from_slice(&timestamp_us.to_le_bytes());
    body[56..60].copy_from_slice(&f0.to_le_bytes());
    body[60..64].copy_from_slice(&f1.to_le_bytes());
    body[64..68].copy_from_slice(&f2.to_le_bytes());
    body[68..72].copy_from_slice(&f3.to_le_bytes());
    body[72..76].copy_from_slice(&f4.to_le_bytes());
    body[76..80].copy_from_slice(&f5.to_le_bytes());

    build_dsu_packet(DSU_MSG_PAD_DATA, &body, server_id)
}

#[derive(Default)]
struct SlotRuntime {
    connected: bool,
    mode: ConnectionMode,
    state: InputState,
    packet_counter: u32,
    timestamp_us: u64,
    ts_unwrapper: SensorTimestampUnwrapper,
    accel_g: [f64; 3],
    gyro_dps: [f64; 3],
    drift: StationaryGyroDriftEstimator,
    one_euro: OneEuroFilter3,
    prev_gate_active: bool,
    slot_tare_bias_dps: [f64; 3],
    last_push: Option<Instant>,
}

impl SlotRuntime {
    fn encode_next_pad_packet(&mut self, slot_idx: usize) -> Option<Vec<u8>> {
        let pkt_cnt = self.packet_counter;
        self.packet_counter = pkt_cnt.wrapping_add(1);
        build_pad_data_packet(&DsuPadFrame {
            slot_id: slot_idx as u8,
            connected: self.connected,
            mode: self.mode,
            state: &self.state,
            packet_counter: pkt_cnt,
            timestamp_us: self.timestamp_us,
            accel_g: self.accel_g,
            gyro_dps: self.gyro_dps,
            server_id: DSU_DEFAULT_SERVER_ID,
        })
        .ok()
    }
}

fn is_gyro_gate_active(gate: GyroActivationGate, state: &InputState) -> bool {
    match gate {
        GyroActivationGate::Always => true,
        GyroActivationGate::L2Hold => state.l2 >= 40,
        GyroActivationGate::TouchpadTouch => state.touch_0.active || state.touch_1.active,
        GyroActivationGate::EdgePaddle => (state.buttons_2 & 0xC0) != 0,
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

struct SharedDsuState {
    slots: [SlotRuntime; DSU_MAX_SLOTS],
    filter_cfg: ImuFilterConfig,
    status: DsuServerStatus,
    subscribers: HashMap<SocketAddr, (Instant, [bool; DSU_MAX_SLOTS])>,
    per_ip_counts: HashMap<IpAddr, usize>,
    tx_socket: Option<Arc<UdpSocket>>,
}

impl SharedDsuState {
    fn evict_expired_subscribers(&mut self, now: Instant) {
        let per_ip = &mut self.per_ip_counts;
        self.subscribers.retain(|peer, (last, _)| {
            let keep = now.saturating_duration_since(*last).as_secs_f64() <= DSU_CLIENT_TTL_S;
            if !keep {
                let cip = canonical_ip(peer.ip());
                if let Some(cnt) = per_ip.get_mut(&cip) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        per_ip.remove(&cip);
                    }
                }
            }
            keep
        });
        self.status.active_clients = self.subscribers.len();
    }
}

struct DsuWorkerExitGuard {
    shared: Arc<Mutex<SharedDsuState>>,
}

impl Drop for DsuWorkerExitGuard {
    fn drop(&mut self) {
        let mut g = lock_unpoisoned(&self.shared);
        g.status.running = false;
        g.status.bound_port = 0;
        g.status.active_clients = 0;
        g.subscribers.clear();
        g.per_ip_counts.clear();
        g.tx_socket = None;
    }
}

pub struct DsuServer {
    shared: Arc<Mutex<SharedDsuState>>,
    stop_flag: Arc<AtomicBool>,
    clock: Arc<dyn TelemetryClock>,
    /// Serializes `start()` and `stop()` so socket teardown finishes before rebind (`CONCURRENCY-009`).
    lifecycle: Mutex<Option<JoinHandle<()>>>,
}

impl Default for DsuServer {
    fn default() -> Self {
        Self::new()
    }
}

impl DsuServer {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemTelemetryClock))
    }

    pub fn with_clock(clock: Arc<dyn TelemetryClock>) -> Self {
        Self {
            shared: Arc::new(Mutex::new(SharedDsuState {
                slots: std::array::from_fn(|_| SlotRuntime::default()),
                filter_cfg: ImuFilterConfig::default(),
                status: DsuServerStatus::default(),
                subscribers: HashMap::new(),
                per_ip_counts: HashMap::new(),
                tx_socket: None,
            })),
            stop_flag: Arc::new(AtomicBool::new(false)),
            clock,
            lifecycle: Mutex::new(None),
        }
    }

    pub fn set_filter_config(&self, cfg: ImuFilterConfig) {
        let clean = cfg.sanitized();
        let mut g = lock_unpoisoned(&self.shared);
        g.filter_cfg = clean;
        g.status.filter_config = clean;
    }

    /// Sets per-slot software desk-stillness gyro tare bias in deg/s (Zero-NVS, `QW-FEAT-03`).
    pub fn set_slot_gyro_tare(&self, slot_id: usize, bias_dps: [f64; 3]) {
        if slot_id >= DSU_MAX_SLOTS {
            return;
        }
        let clean = bias_dps.map(|v| {
            if v.is_finite() {
                canonical_zero(v.clamp(-1_000.0, 1_000.0))
            } else {
                0.0
            }
        });
        let mut g = lock_unpoisoned(&self.shared);
        g.slots[slot_id].slot_tare_bias_dps = clean;
    }

    /// Calibrates, filters (`drift -> gate/deadzone -> 1-Euro` with gate/disconnect resets, `BUG-010`),
    /// unwraps 64-bit `sensor_timestamp` (`PROTO-012`), and streams outbound `0x100002` packets
    /// directly without waiting on `recv_from` timer quanta (`PERF-012`).
    pub fn push_slot_input(
        &self,
        slot_id: usize,
        state: &InputState,
        connected: bool,
        mode: ConnectionMode,
        calibration: Option<&ImuCalibration>,
    ) {
        if slot_id >= DSU_MAX_SLOTS {
            return;
        }
        let now = self.clock.now();
        let outbound: Option<(Arc<UdpSocket>, Vec<SocketAddr>, Vec<u8>)> = {
            let mut g = lock_unpoisoned(&self.shared);
            g.evict_expired_subscribers(now);

            let cfg = g.filter_cfg;
            let slot = &mut g.slots[slot_id];
            let dt_s = slot
                .last_push
                .map(|prev| now.saturating_duration_since(prev).as_secs_f64().clamp(0.0005, 0.1))
                .unwrap_or(0.004);
            slot.last_push = Some(now);

            if !connected {
                slot.one_euro.reset();
                slot.prev_gate_active = false;
                slot.ts_unwrapper.on_disconnect();
                slot.connected = false;
                slot.mode = mode;
                slot.state = InputState::default();
                slot.accel_g = [0.0; 3];
                slot.gyro_dps = [0.0; 3];
            } else {
                if !slot.connected {
                    slot.one_euro.reset();
                    slot.prev_gate_active = false;
                }
                let cal = calibrate_input_state(state, calibration);
                let accel = cal.accel_g;

                // 1. Subtract fixed software tare biases once before drift estimation.
                let mut gyro = [0.0; 3];
                for i in 0..3 {
                    let raw_g = cal.gyro_dps[i];
                    let tare = slot.slot_tare_bias_dps[i] + cfg.gyro_tare_bias_dps[i];
                    let diff = raw_g - tare;
                    gyro[i] = if raw_g.is_finite() && tare.is_finite() && diff.is_finite() {
                        canonical_zero(diff)
                    } else {
                        0.0
                    };
                }

                // 2. BUG-010: Run stationary drift estimator BEFORE deadzone, even while hold-gate is idle!
                if cfg.drift_calibration {
                    gyro = slot.drift.update_and_correct(accel, gyro);
                }

                // 3. Apply activation gate + spherical deadzone, resetting 1-Euro on gate edges.
                let gate_active = is_gyro_gate_active(cfg.activation_gate, state);
                if !gate_active {
                    slot.one_euro.reset();
                    slot.prev_gate_active = false;
                    gyro = [0.0; 3];
                } else {
                    if !slot.prev_gate_active {
                        slot.one_euro.reset();
                    }
                    slot.prev_gate_active = true;
                    let dz_only_cfg = ImuFilterConfig {
                        gyro_tare_bias_dps: [0.0; 3],
                        ..cfg
                    };
                    gyro = apply_gyro_gate_and_deadzone(gyro, true, &dz_only_cfg);
                    if cfg.one_euro_filter {
                        gyro = slot.one_euro.filter(gyro, dt_s);
                    }
                }

                slot.connected = true;
                slot.mode = mode;
                slot.state = state.clone();
                slot.timestamp_us = slot.ts_unwrapper.unwrap_us(state.sensor_timestamp);
                slot.accel_g = accel;
                slot.gyro_dps = gyro;
            }

            let targets: Vec<SocketAddr> = g
                .subscribers
                .iter()
                .filter_map(|(&peer, (_, mask))| if mask[slot_id] { Some(peer) } else { None })
                .collect();
            if targets.is_empty() {
                None
            } else if let Some(ref tx_sock) = g.tx_socket {
                let sock_clone = Arc::clone(tx_sock);
                g.slots[slot_id]
                    .encode_next_pad_packet(slot_id)
                    .map(|pkt| (sock_clone, targets, pkt))
            } else {
                None
            }
        };

        // PERF-012: Transmit directly outside `shared` mutex without blocking behind `recv_from`.
        if let Some((tx_sock, targets, pkt)) = outbound {
            let mut sent = 0u64;
            for target in targets {
                if tx_sock.send_to(&pkt, target).is_ok() {
                    sent = sent.saturating_add(1);
                }
            }
            if sent > 0 {
                let mut g = lock_unpoisoned(&self.shared);
                g.status.packets_sent = g.status.packets_sent.saturating_add(sent);
            }
        }
    }

    pub fn status(&self) -> DsuServerStatus {
        let now = self.clock.now();
        let mut g = lock_unpoisoned(&self.shared);
        if g.status.running && !g.subscribers.is_empty() {
            g.evict_expired_subscribers(now);
        }
        g.status.clone()
    }

    fn stop_locked(&self, guard: &mut Option<JoinHandle<()>>) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = guard.take() {
            let _ = h.join();
        }
        let mut g = lock_unpoisoned(&self.shared);
        g.status.running = false;
        g.status.bound_port = 0;
        g.status.active_clients = 0;
        g.subscribers.clear();
        g.per_ip_counts.clear();
        g.tx_socket = None;
    }

    pub fn start(&self, host: &str, port: u16) -> Result<u16, TelemetryError> {
        let clean_host = host.trim();
        validate_loopback_host(clean_host)?;
        if port != 0 {
            validate_port(port, true)?;
        }
        let mut lifecycle = lock_unpoisoned(&self.lifecycle);
        self.stop_locked(&mut lifecycle);

        let bind_addr = if clean_host == "::1" || clean_host == "[::1]" {
            format!("[::1]:{port}")
        } else {
            format!("{clean_host}:{port}")
        };
        let sock = UdpSocket::bind(&bind_addr)
            .map_err(|e| TelemetryError::Io(format!("DSU bind {bind_addr} failed: {e}")))?;
        let local = sock
            .local_addr()
            .map_err(|e| TelemetryError::Io(e.to_string()))?;
        if !local.ip().is_loopback() || local.port() == 3240 {
            return Err(TelemetryError::InvalidPacket(
                "DSU bound to non-loopback or forbidden port 3240".into(),
            ));
        }
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .map_err(|e| TelemetryError::Io(e.to_string()))?;
        let tx_sock = Arc::new(
            sock.try_clone()
                .map_err(|e| TelemetryError::Io(format!("DSU clone TX socket: {e}")))?,
        );

        let bound_port = local.port();
        self.stop_flag.store(false, Ordering::SeqCst);

        {
            let mut g = lock_unpoisoned(&self.shared);
            g.subscribers.clear();
            g.per_ip_counts.clear();
            g.tx_socket = Some(tx_sock);
            g.status.running = true;
            g.status.bound_port = bound_port;
            g.status.active_clients = 0;
        }

        let reset_shared = Arc::clone(&self.shared);
        let shared = Arc::clone(&self.shared);
        let stop_flag = Arc::clone(&self.stop_flag);
        let clock = Arc::clone(&self.clock);
        let jh = thread::Builder::new()
            .name("ds5-dsu-udp".to_string())
            .spawn(move || run_dsu_loop(sock, shared, stop_flag, clock))
            .inspect_err(|_| {
                let mut g = lock_unpoisoned(&reset_shared);
                g.status.running = false;
                g.status.bound_port = 0;
                g.tx_socket = None;
            })
            .map_err(|e| TelemetryError::Io(format!("spawn DSU thread: {e}")))?;

        *lifecycle = Some(jh);
        Ok(bound_port)
    }

    pub fn stop(&self) {
        let mut lifecycle = lock_unpoisoned(&self.lifecycle);
        self.stop_locked(&mut lifecycle);
    }
}

impl Drop for DsuServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn decode_pad_data_mask(payload: &[u8]) -> [bool; DSU_MAX_SLOTS] {
    let flags = payload[0];
    let req_slot = usize::from(payload[1]);
    if flags == 0 {
        return [true; DSU_MAX_SLOTS];
    }
    let mut mask = [false; DSU_MAX_SLOTS];
    if (flags & 0x01) != 0 && req_slot < DSU_MAX_SLOTS {
        mask[req_slot] = true;
    }
    if (flags & 0x02) != 0 {
        for (i, mac) in DSU_VIRTUAL_SLOT_MACS.iter().enumerate() {
            if payload[2..8] == *mac {
                mask[i] = true;
            }
        }
    }
    mask
}

fn run_dsu_loop(
    sock: UdpSocket,
    shared: Arc<Mutex<SharedDsuState>>,
    stop_flag: Arc<AtomicBool>,
    clock: Arc<dyn TelemetryClock>,
) {
    let _exit_guard = DsuWorkerExitGuard {
        shared: Arc::clone(&shared),
    };
    let mut buf = [0u8; DSU_MAX_DATAGRAM_BYTES];
    let mut pending_replies: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(8);
    let mut consecutive_errors = 0u32;

    while !stop_flag.load(Ordering::Relaxed) {
        pending_replies.clear();

        match sock.recv_from(&mut buf) {
            Ok((len, peer)) => {
                consecutive_errors = 0;
                if !peer.ip().is_loopback() || peer.port() == 3240 {
                    continue;
                }
                let now = clock.now();
                {
                    let mut g = lock_unpoisoned(&shared);
                    // BUG-010: Always evict expired subscribers BEFORE capacity checks and sync active_clients.
                    g.evict_expired_subscribers(now);
                    g.status.packets_received = g.status.packets_received.saturating_add(1);

                    match parse_dsu_client_packet(&buf[..len]) {
                        Ok(pkt) => match pkt.msg_type {
                            DSU_MSG_VERSION => {
                                let ver_payload = [
                                    (DSU_PROTOCOL_VERSION & 0xFF) as u8,
                                    (DSU_PROTOCOL_VERSION >> 8) as u8,
                                    0,
                                    0,
                                ];
                                if let Ok(reply) = build_dsu_packet(
                                    DSU_MSG_VERSION,
                                    &ver_payload,
                                    DSU_DEFAULT_SERVER_ID,
                                ) {
                                    pending_replies.push((peer, reply));
                                }
                            }
                            DSU_MSG_PORTS_INFO if pkt.payload.len() >= 4 => {
                                let count = i32::from_le_bytes([
                                    pkt.payload[0],
                                    pkt.payload[1],
                                    pkt.payload[2],
                                    pkt.payload[3],
                                ]);
                                if (0..=4).contains(&count)
                                    && pkt.payload.len() >= 4 + count as usize
                                {
                                    // PROTO-013: Deduplicate repeated slot IDs within a PORTS_INFO request.
                                    let mut seen = [false; DSU_MAX_SLOTS];
                                    for &slot_b in &pkt.payload[4..4 + count as usize] {
                                        let idx = usize::from(slot_b);
                                        if idx < DSU_MAX_SLOTS && !seen[idx] {
                                            seen[idx] = true;
                                            let s = &g.slots[idx];
                                            if let Ok(reply) = build_port_info_packet(
                                                slot_b,
                                                s.connected,
                                                s.mode,
                                                &s.state,
                                                DSU_DEFAULT_SERVER_ID,
                                            ) {
                                                pending_replies.push((peer, reply));
                                            }
                                        }
                                    }
                                }
                            }
                            DSU_MSG_PAD_DATA if pkt.payload.len() >= 8 => {
                                let mask = decode_pad_data_mask(&pkt.payload);
                                // BUG-010 / PROTO-013: Reject empty-mask packets without consuming subscriber quota!
                                if mask.iter().any(|&b| b) {
                                    let admitted =
                                        if let Some((last_seen, existing)) = g.subscribers.get_mut(&peer)
                                        {
                                            *last_seen = now;
                                            for (dst, &src) in existing.iter_mut().zip(mask.iter()) {
                                                *dst |= src;
                                            }
                                            true
                                        } else {
                                            let cip = canonical_ip(peer.ip());
                                            let ip_cnt =
                                                g.per_ip_counts.get(&cip).copied().unwrap_or(0);
                                            if g.subscribers.len() < DSU_MAX_CLIENTS
                                                && ip_cnt < DSU_MAX_CLIENTS_PER_IP
                                            {
                                                g.subscribers.insert(peer, (now, mask));
                                                *g.per_ip_counts.entry(cip).or_insert(0) += 1;
                                                true
                                            } else {
                                                false
                                            }
                                        };
                                    g.status.active_clients = g.subscribers.len();

                                    // PROTO-013: Immediately enqueue current slot Pad Data snapshot(s) on subscribe!
                                    if admitted {
                                        for (slot_idx, &want) in mask.iter().enumerate() {
                                            if want
                                                && let Some(snap_pkt) =
                                                    g.slots[slot_idx].encode_next_pad_packet(slot_idx)
                                            {
                                                pending_replies.push((peer, snap_pkt));
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        },
                        Err(TelemetryError::CrcMismatch) => {
                            g.status.bad_crc_dropped = g.status.bad_crc_dropped.saturating_add(1);
                        }
                        Err(_) => {}
                    }
                }

                // Send replies outside `shared` mutex (`PERF-007`).
                let mut sent_delta = 0u64;
                for (target, payload) in pending_replies.drain(..) {
                    if sock.send_to(&payload, target).is_ok() {
                        sent_delta = sent_delta.saturating_add(1);
                    }
                }
                if sent_delta > 0 {
                    let mut g = lock_unpoisoned(&shared);
                    g.status.packets_sent = g.status.packets_sent.saturating_add(sent_delta);
                }
            }
            Err(err) => match classify_udp_recv_error(&err, &mut consecutive_errors) {
                UdpRecvErrorAction::Timeout => {
                    let now = clock.now();
                    let mut g = lock_unpoisoned(&shared);
                    g.evict_expired_subscribers(now);
                }
                UdpRecvErrorAction::Backoff(delay) => thread::sleep(delay),
                UdpRecvErrorAction::ExitWorker => break,
            },
        }
    }
}
