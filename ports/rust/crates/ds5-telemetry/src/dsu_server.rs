#![deny(unsafe_code)]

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
    if payload_len < 4 || 16 + payload_len != raw.len() {
        return Err(TelemetryError::InvalidPacket("DSU length mismatch".into()));
    }
    let expected_crc = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let mut hasher = Hasher::new();
    hasher.update(&raw[0..8]);
    hasher.update(&[0u8; 4]);
    hasher.update(&raw[12..]);
    if hasher.finalize() != expected_crc {
        return Err(TelemetryError::CrcMismatch);
    }
    let client_id = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let msg_type = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    Ok(DsuClientPacket {
        protocol_version: version,
        client_id,
        msg_type,
        payload: raw[20..].to_vec(),
    })
}

/// Build an exact 32-byte DSU `0x100001` Ports Info packet for `slot_id` (0..4).
pub fn build_port_info_packet(
    slot_id: u8,
    connected: bool,
    mode: ConnectionMode,
    state: &InputState,
    server_id: u32,
) -> Result<Vec<u8>, TelemetryError> {
    let idx = usize::from(slot_id);
    let st = if connected { 2u8 } else { 0u8 };
    let conn = if !connected {
        0u8
    } else if mode == ConnectionMode::Bluetooth {
        2u8
    } else {
        1u8
    };
    let mac = if connected && idx < DSU_MAX_SLOTS {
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
    let idx = usize::from(slot_id);
    let st = if connected { 2u8 } else { 0u8 };
    let conn = if !connected {
        0u8
    } else if mode == ConnectionMode::Bluetooth {
        2u8
    } else {
        1u8
    };
    let mac = if connected && idx < DSU_MAX_SLOTS {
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
    accel_g: [f64; 3],
    gyro_dps: [f64; 3],
    drift: StationaryGyroDriftEstimator,
    one_euro: OneEuroFilter3,
    slot_tare_bias_dps: [f64; 3],
    last_push: Option<Instant>,
    dirty: bool,
}

fn is_gyro_gate_active(gate: GyroActivationGate, state: &InputState) -> bool {
    match gate {
        GyroActivationGate::Always => true,
        GyroActivationGate::L2Hold => state.l2 >= 40,
        GyroActivationGate::TouchpadTouch => state.touch_0.active || state.touch_1.active,
        GyroActivationGate::EdgePaddle => (state.buttons_2 & 0xC0) != 0,
    }
}

struct SharedDsuState {
    slots: [SlotRuntime; DSU_MAX_SLOTS],
    filter_cfg: ImuFilterConfig,
    status: DsuServerStatus,
}

pub struct DsuServer {
    shared: Arc<Mutex<SharedDsuState>>,
    stop_flag: Arc<AtomicBool>,
    /// Serializes `start()` and `stop()` so socket teardown finishes before rebind (CONCURRENCY-009).
    lifecycle: Mutex<Option<JoinHandle<()>>>,
}

impl Default for DsuServer {
    fn default() -> Self {
        Self::new()
    }
}

impl DsuServer {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(Mutex::new(SharedDsuState {
                slots: std::array::from_fn(|_| SlotRuntime::default()),
                filter_cfg: ImuFilterConfig::default(),
                status: DsuServerStatus::default(),
            })),
            stop_flag: Arc::new(AtomicBool::new(false)),
            lifecycle: Mutex::new(None),
        }
    }

    pub fn set_filter_config(&self, cfg: ImuFilterConfig) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.filter_cfg = cfg;
        g.status.filter_config = cfg;
    }

    /// Sets per-slot software desk-stillness gyro tare bias in deg/s (Zero-NVS, QW-FEAT-03).
    pub fn set_slot_gyro_tare(&self, slot_id: usize, bias_dps: [f64; 3]) {
        if slot_id >= DSU_MAX_SLOTS {
            return;
        }
        let clean = [
            if bias_dps[0].is_finite() {
                bias_dps[0]
            } else {
                0.0
            },
            if bias_dps[1].is_finite() {
                bias_dps[1]
            } else {
                0.0
            },
            if bias_dps[2].is_finite() {
                bias_dps[2]
            } else {
                0.0
            },
        ];
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.slots[slot_id].slot_tare_bias_dps = clean;
    }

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
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        let cfg = g.filter_cfg;
        let slot = &mut g.slots[slot_id];
        let now = Instant::now();
        let dt_s = slot
            .last_push
            .map(|prev| now.duration_since(prev).as_secs_f64().clamp(0.0005, 0.1))
            .unwrap_or(0.004);
        slot.last_push = Some(now);

        let cal = calibrate_input_state(state, calibration);
        let accel = cal.accel_g;
        let mut gyro = [
            cal.gyro_dps[0] - slot.slot_tare_bias_dps[0],
            cal.gyro_dps[1] - slot.slot_tare_bias_dps[1],
            cal.gyro_dps[2] - slot.slot_tare_bias_dps[2],
        ];
        let gate_active = is_gyro_gate_active(cfg.activation_gate, state);
        gyro = apply_gyro_gate_and_deadzone(gyro, gate_active, &cfg);
        if cfg.drift_calibration && gate_active {
            gyro = slot.drift.update_and_correct(accel, gyro);
        }
        if cfg.one_euro_filter && gate_active {
            gyro = slot.one_euro.filter(gyro, dt_s);
        }

        slot.connected = connected;
        slot.mode = mode;
        slot.state = state.clone();
        slot.timestamp_us = u64::from(state.sensor_timestamp) / 3;
        slot.accel_g = accel;
        slot.gyro_dps = gyro;
        slot.dirty = true;
    }

    pub fn status(&self) -> DsuServerStatus {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .status
            .clone()
    }

    fn stop_locked(&self, guard: &mut Option<JoinHandle<()>>) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = guard.take() {
            let _ = h.join();
        }
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.running = false;
        g.status.bound_port = 0;
        g.status.active_clients = 0;
    }

    pub fn start(&self, host: &str, port: u16) -> Result<u16, TelemetryError> {
        validate_loopback_host(host)?;
        if port != 0 {
            validate_port(port, true)?;
        }
        let mut lifecycle = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut lifecycle);

        let bind_addr = if host.trim() == "::1" {
            format!("[::1]:{port}")
        } else {
            format!("{host}:{port}")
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
        sock.set_read_timeout(Some(Duration::from_millis(5)))
            .map_err(|e| TelemetryError::Io(e.to_string()))?;

        let bound_port = local.port();
        self.stop_flag.store(false, Ordering::SeqCst);

        let shared = Arc::clone(&self.shared);
        let stop_flag = Arc::clone(&self.stop_flag);
        let jh = thread::Builder::new()
            .name("ds5-dsu-udp".to_string())
            .spawn(move || run_dsu_loop(sock, shared, stop_flag))
            .map_err(|e| TelemetryError::Io(format!("spawn DSU thread: {e}")))?;

        {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.bound_port = bound_port;
        }
        *lifecycle = Some(jh);
        Ok(bound_port)
    }

    pub fn stop(&self) {
        let mut lifecycle = self.lifecycle.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut lifecycle);
    }
}

impl Drop for DsuServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn run_dsu_loop(sock: UdpSocket, shared: Arc<Mutex<SharedDsuState>>, stop_flag: Arc<AtomicBool>) {
    let mut subscribers: HashMap<SocketAddr, (Instant, [bool; DSU_MAX_SLOTS])> = HashMap::new();
    // O(1) per-canonical-IP subscriber count (PERF-007).
    let mut per_ip_counts: HashMap<IpAddr, usize> = HashMap::new();
    let mut buf = [0u8; DSU_MAX_DATAGRAM_BYTES];
    let mut pending_replies: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(8);
    let mut pending_frames: Vec<(usize, Vec<u8>)> = Vec::with_capacity(DSU_MAX_SLOTS);

    while !stop_flag.load(Ordering::Relaxed) {
        let mut sent_delta = 0u64;
        pending_replies.clear();

        if let Ok((len, peer)) = sock.recv_from(&mut buf)
            && peer.ip().is_loopback()
            && peer.port() != 3240
        {
            {
                let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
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
                            if (0..=4).contains(&count) && pkt.payload.len() >= 4 + count as usize {
                                for &slot_b in &pkt.payload[4..4 + count as usize] {
                                    let idx = usize::from(slot_b);
                                    if idx < DSU_MAX_SLOTS {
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
                            let flags = pkt.payload[0];
                            let req_slot = usize::from(pkt.payload[1]);
                            let mut mask = [false; DSU_MAX_SLOTS];
                            if flags == 0 {
                                mask = [true; DSU_MAX_SLOTS];
                            } else {
                                if (flags & 0x01) != 0 && req_slot < DSU_MAX_SLOTS {
                                    mask[req_slot] = true;
                                }
                                if (flags & 0x02) != 0 {
                                    for (i, mac) in DSU_VIRTUAL_SLOT_MACS.iter().enumerate() {
                                        if pkt.payload[2..8] == *mac {
                                            mask[i] = true;
                                        }
                                    }
                                }
                            }
                            if let Some((last_seen, existing)) = subscribers.get_mut(&peer) {
                                *last_seen = Instant::now();
                                for (dst, &src) in existing.iter_mut().zip(mask.iter()) {
                                    *dst |= src;
                                }
                            } else {
                                let cip = canonical_ip(peer.ip());
                                let ip_cnt = per_ip_counts.get(&cip).copied().unwrap_or(0);
                                if subscribers.len() < DSU_MAX_CLIENTS
                                    && ip_cnt < DSU_MAX_CLIENTS_PER_IP
                                {
                                    subscribers.insert(peer, (Instant::now(), mask));
                                    *per_ip_counts.entry(cip).or_insert(0) += 1;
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

            // Send replies strictly outside the shared mutex (PERF-007).
            for (target, payload) in pending_replies.drain(..) {
                if sock.send_to(&payload, target).is_ok() {
                    sent_delta = sent_delta.saturating_add(1);
                }
            }
        }

        // Expire stale subscribers and maintain O(1) per-IP counts.
        let now = Instant::now();
        subscribers.retain(|peer, (last, _)| {
            let keep = now.duration_since(*last).as_secs_f64() <= DSU_CLIENT_TTL_S;
            if !keep {
                let cip = canonical_ip(peer.ip());
                if let Some(cnt) = per_ip_counts.get_mut(&cip) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        per_ip_counts.remove(&cip);
                    }
                }
            }
            keep
        });

        pending_frames.clear();
        if !subscribers.is_empty() {
            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
            for (slot_idx, s) in g.slots.iter_mut().enumerate() {
                if !s.dirty {
                    continue;
                }
                s.dirty = false;
                let pkt_cnt = s.packet_counter;
                s.packet_counter = pkt_cnt.wrapping_add(1);
                let frame = DsuPadFrame {
                    slot_id: slot_idx as u8,
                    connected: s.connected,
                    mode: s.mode,
                    state: &s.state,
                    packet_counter: pkt_cnt,
                    timestamp_us: s.timestamp_us,
                    accel_g: s.accel_g,
                    gyro_dps: s.gyro_dps,
                    server_id: DSU_DEFAULT_SERVER_ID,
                };
                if let Ok(packet) = build_pad_data_packet(&frame) {
                    pending_frames.push((slot_idx, packet));
                }
            }
        }

        for (slot_idx, packet) in pending_frames.drain(..) {
            for (&peer, (_, mask)) in &subscribers {
                if mask[slot_idx] && sock.send_to(&packet, peer).is_ok() {
                    sent_delta = sent_delta.saturating_add(1);
                }
            }
        }

        // Single batched status update per loop tick (PERF-007).
        if sent_delta > 0 || subscribers.is_empty() {
            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.active_clients = subscribers.len();
            g.status.packets_sent = g.status.packets_sent.saturating_add(sent_delta);
        }
    }
}
