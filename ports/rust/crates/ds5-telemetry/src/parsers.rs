#![forbid(unsafe_code)]

//! Verified binary parsers for Forza, F1 23/24/25/26+, Assetto Corsa / ACC / EVO,
//! BeamNG.drive OutGauge, Codemasters UDP (DiRT/WRC), and SCS Truck Sim SHM (ETS2/ATS).

use crate::models::{TelemetryFrame, TelemetrySource, canonical_zero, clamp_unit, finite_float};

pub const FORZA_SLED_LEN: usize = 232;
pub const FORZA_FM7_LEN: usize = 311;
pub const FORZA_FH456_LEN: usize = 324;
pub const FORZA_FM2023_LEN: usize = 331;

pub const F1_HEADER_LEN: usize = 29;
pub const F1_MIN_PACKET_FORMAT: u16 = 2023;
pub const F1_MAX_PACKET_FORMAT: u16 = 2030;
pub const F1_PACKET_CAR_TELEMETRY: u8 = 6;
pub const F1_PACKET_CAR_STATUS: u8 = 7;
pub const F1_PACKET_MOTION_EX: u8 = 13;
const F1_DEFAULT_MAX_RPM: f64 = 13_500.0;
const F1_MAX_PACKET_LEN: usize = 2048;
const F1_MOTION_EX_MIN_LEN: usize = F1_HEADER_LEN + 96;
const F1_MOTION_EX_MAX_LEN: usize = 512;
const F1_OOO_JITTER_WINDOW: u32 = 60;
const F1_SLIP_STALE_FRAME_GAP: u32 = 5;

pub const AC_PHYSICS_MIN_LEN: usize = 256;
pub const AC_PHYSICS_FULL_LEN: usize = 800;
const AC_OFFSET_END_MAX_RPM: usize = 592;
const AC_OFFSET_END_SLIP_RATIO: usize = 656;
const AC_OFFSET_END_TC_IN_ACTION: usize = 676;
const AC_OFFSET_END_ABS_IN_ACTION: usize = 680;
const AC_OFFSET_END_BRAKE_PRESSURE: usize = 732;
const AC_OFFSET_END_KERB_VIB: usize = 788;
const AC_OFFSET_END_SLIP_VIB: usize = 792;
const AC_OFFSET_END_G_VIB: usize = 796;
const AC_OFFSET_END_ABS_VIB: usize = 800;

pub const BEAMNG_OUTGAUGE_LEN_92: usize = 92;
pub const BEAMNG_OUTGAUGE_LEN_96: usize = 96;
const BEAMNG_LIGHT_SHIFT: u32 = 0x0001;
const BEAMNG_LIGHT_HANDBRAKE: u32 = 0x0004;
const BEAMNG_LIGHT_TC: u32 = 0x0010;
const BEAMNG_LIGHT_ABS: u32 = 0x0400;

pub const CODEMASTERS_UDP_MIN_LEN: usize = 264;
pub const CODEMASTERS_UDP_MAX_LEN: usize = 1024;

pub const SCS_SHM_MIN_LEN: usize = 1640;
pub const SCS_SHM_READ_LEN: usize = 2000;
const SCS_GAME_ETS2: u32 = 1;
const SCS_GAME_ATS: u32 = 2;

const MAX_F32_NARROW_SAFE: f64 = f32::MAX as f64;

#[inline]
fn read_i32_le(data: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
#[inline]
fn read_u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}
#[inline]
fn read_u64_le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}
#[inline]
fn read_u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}
#[inline]
fn read_f32_le(data: &[u8], off: usize) -> f32 {
    f32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

/// Ensures an `f64` computed from raw UDP/SHM `f32` scalars remains finite even when narrowed
/// back to `f32` by downstream UI/JSON consumers (`MATH-009`), and normalizes `-0.0` (`MATH-017`).
#[inline]
fn finite_f32_safe(v: f64, default: f64) -> f64 {
    if v.is_finite() && v.abs() <= MAX_F32_NARROW_SAFE && (v as f32).is_finite() {
        canonical_zero(v)
    } else if default.is_finite() {
        canonical_zero(default)
    } else {
        0.0
    }
}

#[inline]
fn hypot3_f32(a: f32, b: f32, c: f32) -> f64 {
    let x = finite_float(a, 0.0);
    let y = finite_float(b, 0.0);
    let z = finite_float(c, 0.0);
    x.hypot(y).hypot(z)
}

#[inline]
fn avg_abs_pair(a: f32, b: f32) -> f64 {
    (finite_float(a, 0.0).abs() + finite_float(b, 0.0).abs()) * 0.5
}

#[inline]
fn round1(v: f64) -> f64 {
    let clean = finite_f32_safe(v, 0.0);
    let scaled = clean * 10.0;
    if scaled.is_finite() {
        finite_f32_safe(scaled.round() / 10.0, clean)
    } else {
        clean
    }
}

#[inline]
fn round2(v: f64) -> f64 {
    let clean = finite_f32_safe(v, 0.0);
    let scaled = clean * 100.0;
    if scaled.is_finite() {
        finite_f32_safe(scaled.round() / 100.0, clean)
    } else {
        clean
    }
}

/// Parse Forza Sled (232B), FM7 (311B), FH4/5/6 (324B), or FM2023 (331B) UDP packet.
pub fn parse_forza_packet(data: &[u8]) -> Option<TelemetryFrame> {
    let fmt_tag = match data.len() {
        FORZA_SLED_LEN => "forza_sled_232",
        FORZA_FM7_LEN => "forza_fm7_311",
        FORZA_FH456_LEN => "forza_fh456_324",
        FORZA_FM2023_LEN => "forza_fm2023_331",
        _ => return None,
    };

    let is_race_on = read_i32_le(data, 0);
    if is_race_on <= 0 {
        return Some(TelemetryFrame::inactive(TelemetrySource::Forza, fmt_tag));
    }
    let max_rpm = read_f32_le(data, 8);
    let cur_rpm = read_f32_le(data, 16);
    let ax = read_f32_le(data, 20);
    let ay = read_f32_le(data, 24);
    let az = read_f32_le(data, 28);
    let vx = read_f32_le(data, 32);
    let vy = read_f32_le(data, 36);
    let vz = read_f32_le(data, 40);

    let slip_fl = read_f32_le(data, 84);
    let slip_fr = read_f32_le(data, 88);
    let slip_rl = read_f32_le(data, 92);
    let slip_rr = read_f32_le(data, 96);

    let sr_fl = read_f32_le(data, 148);
    let sr_fr = read_f32_le(data, 152);
    let sr_rl = read_f32_le(data, 156);
    let sr_rr = read_f32_le(data, 160);

    let comb_fl = read_f32_le(data, 180);
    let comb_fr = read_f32_le(data, 184);
    let comb_rl = read_f32_le(data, 188);
    let comb_rr = read_f32_le(data, 192);

    let (speed_kmh, throttle, brake, handbrake, gear) = if data.len() < FORZA_FM7_LEN {
        let v_ms = hypot3_f32(vx, vy, vz);
        (finite_f32_safe(v_ms * 3.6, 0.0), 0.0, 0.0, false, 1)
    } else {
        let base = if data.len() == FORZA_FH456_LEN {
            244
        } else {
            232
        };
        let speed_ms = finite_float(read_f32_le(data, base + 12), 0.0).max(0.0);
        let accel_b = data[base + 71];
        let brake_b = data[base + 72];
        let hb_b = data[base + 74];
        let gear_b = data[base + 75];
        let g = if gear_b == 0 {
            -1
        } else if gear_b == 11 {
            0
        } else {
            i32::from(gear_b)
        };
        (
            finite_f32_safe(speed_ms * 3.6, 0.0),
            f64::from(accel_b) / 255.0,
            f64::from(brake_b) / 255.0,
            hb_b > 20,
            g,
        )
    };

    let rpm = finite_f32_safe(finite_float(cur_rpm, 0.0).max(0.0), 0.0);
    let raw_max = finite_f32_safe(finite_float(max_rpm, 8000.0), 8000.0);
    let safe_max_rpm = if raw_max > 100.0 { raw_max } else { 8000.0 };
    let slip_f = clamp_unit(avg_abs_pair(slip_fl, slip_fr).max(avg_abs_pair(comb_fl, comb_fr)));
    let slip_r = clamp_unit(avg_abs_pair(slip_rl, slip_rr).max(avg_abs_pair(comb_rl, comb_rr)));
    let kerb_vib = clamp_unit(avg_abs_pair(sr_fl, sr_fr).max(avg_abs_pair(sr_rl, sr_rr)));
    let impact_g = hypot3_f32(ax, ay, az) / 9.81;

    Some(TelemetryFrame {
        source: TelemetrySource::Forza,
        is_race_on: true,
        speed_kmh: round1(speed_kmh),
        rpm,
        max_rpm: safe_max_rpm,
        gear,
        throttle: clamp_unit(throttle),
        brake: clamp_unit(brake),
        brake_pressure: clamp_unit(brake),
        abs_active: brake > 0.35 && slip_f > 0.72,
        tc_active: throttle > 0.35 && slip_r > 0.72,
        handbrake,
        shift_light: (rpm / safe_max_rpm) >= 0.88,
        wheel_slip_front: slip_f,
        wheel_slip_rear: slip_r,
        kerb_vibration: kerb_vib,
        abs_vibration: 0.0,
        impact_g: round2(impact_g),
        format_tag: fmt_tag.to_string(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F1PacketHeader {
    pub packet_format: u16,
    pub packet_id: u8,
    pub player_car_index: u8,
    pub session_uid: u64,
    pub frame_identifier: u32,
}

pub fn parse_f1_header(data: &[u8]) -> Option<F1PacketHeader> {
    if data.len() < F1_HEADER_LEN {
        return None;
    }
    let packet_format = read_u16_le(data, 0);
    let packet_id = data[6];
    let session_uid = read_u64_le(data, 7);
    let frame_identifier = read_u32_le(data, 19);
    let player_car_index = data[27];
    let max_idx = if packet_format >= 2026 { 23 } else { 21 };
    if !(F1_MIN_PACKET_FORMAT..=F1_MAX_PACKET_FORMAT).contains(&packet_format)
        || player_car_index > max_idx
    {
        return None;
    }
    Some(F1PacketHeader {
        packet_format,
        packet_id,
        player_car_index,
        session_uid,
        frame_identifier,
    })
}

pub struct F1TelemetryAssembler {
    session_uid: Option<u64>,
    player_car_index: Option<u8>,
    packet_format: Option<u16>,
    last_frame_id: u32,
    slip_front: f64,
    slip_rear: f64,
    slip_frame_id: Option<u32>,
    max_rpm: f64,
    network_paused: bool,
    last_frame: Option<TelemetryFrame>,
    last_telemetry_frame_id: Option<u32>,
}

impl Default for F1TelemetryAssembler {
    fn default() -> Self {
        Self {
            session_uid: None,
            player_car_index: None,
            packet_format: None,
            last_frame_id: 0,
            slip_front: 0.0,
            slip_rear: 0.0,
            slip_frame_id: None,
            max_rpm: F1_DEFAULT_MAX_RPM,
            network_paused: false,
            last_frame: None,
            last_telemetry_frame_id: None,
        }
    }
}

impl F1TelemetryAssembler {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    fn reset_volatile(&mut self, reset_max_rpm: bool) {
        self.slip_front = 0.0;
        self.slip_rear = 0.0;
        self.slip_frame_id = None;
        self.network_paused = false;
        self.last_frame = None;
        self.last_telemetry_frame_id = None;
        if reset_max_rpm {
            self.max_rpm = F1_DEFAULT_MAX_RPM;
        }
    }

    fn sync_session(&mut self, hdr: F1PacketHeader) -> bool {
        if self.session_uid != Some(hdr.session_uid)
            || self.packet_format != Some(hdr.packet_format)
            || self.player_car_index != Some(hdr.player_car_index)
        {
            self.reset_volatile(true);
            self.session_uid = Some(hdr.session_uid);
            self.packet_format = Some(hdr.packet_format);
            self.player_car_index = Some(hdr.player_car_index);
            self.last_frame_id = hdr.frame_identifier;
            return true;
        }
        let delta = hdr.frame_identifier.wrapping_sub(self.last_frame_id);
        if delta == 0 {
            return true;
        }
        if delta < 0x8000_0000 {
            self.last_frame_id = hdr.frame_identifier;
            return true;
        }
        let back = 0u32.wrapping_sub(delta);
        if back <= F1_OOO_JITTER_WINDOW {
            return false;
        }
        self.reset_volatile(hdr.session_uid == 0);
        self.last_frame_id = hdr.frame_identifier;
        true
    }

    pub fn ingest(&mut self, data: &[u8]) -> Option<TelemetryFrame> {
        let hdr = parse_f1_header(data)?;
        match hdr.packet_id {
            F1_PACKET_CAR_STATUS => self.ingest_car_status(data, hdr),
            F1_PACKET_MOTION_EX => self.ingest_motion_ex(data, hdr),
            F1_PACKET_CAR_TELEMETRY => self.ingest_car_telemetry(data, hdr),
            _ => None,
        }
    }

    fn ingest_car_status(&mut self, data: &[u8], hdr: F1PacketHeader) -> Option<TelemetryFrame> {
        let is_2026 = hdr.packet_format >= 2026;
        let cars = if is_2026 { 24 } else { 22 };
        let stride = if is_2026 { 59 } else { 55 };
        let paused_off = if is_2026 { 58 } else { 54 };
        let min_len = F1_HEADER_LEN + cars * stride;
        if !(min_len..=F1_MAX_PACKET_LEN).contains(&data.len()) || !self.sync_session(hdr) {
            return None;
        }
        let base = F1_HEADER_LEN + usize::from(hdr.player_car_index) * stride;
        let max_rpm_raw = f64::from(read_u16_le(data, base + 17));
        if max_rpm_raw > 100.0 {
            self.max_rpm = max_rpm_raw;
        }
        let paused = data[base + paused_off] != 0;
        self.network_paused = paused;
        if paused {
            self.slip_front = 0.0;
            self.slip_rear = 0.0;
            self.slip_frame_id = None;
            self.last_frame = None;
            self.last_telemetry_frame_id = None;
            let mut f = TelemetryFrame::inactive(
                TelemetrySource::F1,
                format!("f1_{}_status", hdr.packet_format),
            );
            f.max_rpm = self.max_rpm;
            return Some(f);
        }
        None
    }

    fn ingest_motion_ex(&mut self, data: &[u8], hdr: F1PacketHeader) -> Option<TelemetryFrame> {
        if !(F1_MOTION_EX_MIN_LEN..=F1_MOTION_EX_MAX_LEN).contains(&data.len())
            || !self.sync_session(hdr)
            || self.network_paused
        {
            return None;
        }
        let b = F1_HEADER_LEN + 64;
        let sr_rl = read_f32_le(data, b);
        let sr_rr = read_f32_le(data, b + 4);
        let sr_fl = read_f32_le(data, b + 8);
        let sr_fr = read_f32_le(data, b + 12);
        let sa_rl = read_f32_le(data, b + 16);
        let sa_rr = read_f32_le(data, b + 20);
        let sa_fl = read_f32_le(data, b + 24);
        let sa_fr = read_f32_le(data, b + 28);

        self.slip_rear = clamp_unit(avg_abs_pair(sr_rl, sr_rr).max(avg_abs_pair(sa_rl, sa_rr)));
        self.slip_front = clamp_unit(avg_abs_pair(sr_fl, sr_fr).max(avg_abs_pair(sa_fl, sa_fr)));
        self.slip_frame_id = Some(hdr.frame_identifier);

        let last_telem_id = self.last_telemetry_frame_id?;
        if hdr.frame_identifier.wrapping_sub(last_telem_id) > F1_SLIP_STALE_FRAME_GAP {
            self.last_frame = None;
            self.last_telemetry_frame_id = None;
            return None;
        }
        let mut updated = self.last_frame.clone()?;
        updated.max_rpm = self.max_rpm;
        updated.wheel_slip_front = self.slip_front;
        updated.wheel_slip_rear = self.slip_rear;
        updated.abs_active = updated.brake > 0.3 && self.slip_front > 0.6;
        updated.tc_active = updated.throttle > 0.3 && self.slip_rear > 0.6;
        self.last_frame = Some(updated.clone());
        Some(updated)
    }

    fn ingest_car_telemetry(&mut self, data: &[u8], hdr: F1PacketHeader) -> Option<TelemetryFrame> {
        let is_2026 = hdr.packet_format >= 2026;
        let cars = if is_2026 { 24 } else { 22 };
        let stride = if is_2026 { 59 } else { 60 };
        let min_len = F1_HEADER_LEN + cars * stride + 3;
        if !(min_len..=F1_MAX_PACKET_LEN).contains(&data.len()) || !self.sync_session(hdr) {
            return None;
        }
        if let Some(sf) = self.slip_frame_id
            && hdr.frame_identifier.wrapping_sub(sf) > F1_SLIP_STALE_FRAME_GAP
        {
            self.slip_front = 0.0;
            self.slip_rear = 0.0;
            self.slip_frame_id = None;
        }
        let fmt_tag = format!("f1_{}_stride{stride}", hdr.packet_format);
        if self.network_paused {
            self.last_frame = None;
            self.last_telemetry_frame_id = None;
            let mut f = TelemetryFrame::inactive(TelemetrySource::F1, fmt_tag);
            f.max_rpm = self.max_rpm;
            return Some(f);
        }
        let base = F1_HEADER_LEN + usize::from(hdr.player_car_index) * stride;
        let speed = f64::from(read_u16_le(data, base));
        let throttle = clamp_unit(finite_float(read_f32_le(data, base + 2), 0.0));
        let brake = clamp_unit(finite_float(read_f32_le(data, base + 10), 0.0));
        let gear = i32::from(data[base + 15] as i8);
        let rpm = f64::from(read_u16_le(data, base + 16));
        let rev_pct = data[base + 19];

        let frame = TelemetryFrame {
            source: TelemetrySource::F1,
            is_race_on: true,
            speed_kmh: speed,
            rpm,
            max_rpm: self.max_rpm,
            gear,
            throttle,
            brake,
            brake_pressure: brake,
            abs_active: brake > 0.3 && self.slip_front > 0.6,
            tc_active: throttle > 0.3 && self.slip_rear > 0.6,
            handbrake: false,
            shift_light: rev_pct >= 88,
            wheel_slip_front: self.slip_front,
            wheel_slip_rear: self.slip_rear,
            kerb_vibration: 0.0,
            abs_vibration: 0.0,
            impact_g: 0.0,
            format_tag: fmt_tag,
        };
        self.last_frame = Some(frame.clone());
        self.last_telemetry_frame_id = Some(hdr.frame_identifier);
        Some(frame)
    }
}

/// Parse Assetto Corsa / ACC (`Local\acpmf_physics`) or AC EVO (`Local\acevo_pmf_physics`).
/// Guards each extended field by its own end offset so 592–799 B AC1/pre-ACC-1.8 buffers retain
/// `max_rpm`, `slipRatio`, `tcInAction`, `absInAction`, and `brakePressure` (`PROTO-011`).
pub fn parse_ac_physics(data: &[u8], source: TelemetrySource) -> Option<TelemetryFrame> {
    if data.len() < AC_PHYSICS_MIN_LEN {
        return None;
    }
    let pkt_id = read_i32_le(data, 0);
    let gas = finite_float(read_f32_le(data, 4), 0.0);
    let brake = finite_float(read_f32_le(data, 8), 0.0);
    let gear_raw = read_i32_le(data, 16);
    let rpms = read_i32_le(data, 20);
    let speed_kmh = finite_f32_safe(finite_float(read_f32_le(data, 28), 0.0).max(0.0), 0.0);
    let ws_fl = read_f32_le(data, 56);
    let ws_fr = read_f32_le(data, 60);
    let ws_rl = read_f32_le(data, 64);
    let ws_rr = read_f32_le(data, 68);
    let tc_val = finite_float(read_f32_le(data, 204), 0.0);
    let abs_val = finite_float(read_f32_le(data, 252), 0.0);

    let mut slip_f = clamp_unit(avg_abs_pair(ws_fl, ws_fr));
    let mut slip_r = clamp_unit(avg_abs_pair(ws_rl, ws_rr));
    let mut max_rpm = 8500.0;
    let mut brake_pressure = clamp_unit(brake);
    let mut kerb_vib = 0.0;
    let mut abs_vib = 0.0;
    let mut impact_g = 0.0;
    let mut tc_act = false;
    let mut abs_act = false;

    if data.len() >= AC_OFFSET_END_MAX_RPM {
        let raw_max = read_i32_le(data, 588);
        if raw_max > 100 {
            max_rpm = f64::from(raw_max);
        }
    }
    if data.len() >= AC_OFFSET_END_SLIP_RATIO {
        slip_f = slip_f.max(clamp_unit(avg_abs_pair(
            read_f32_le(data, 640),
            read_f32_le(data, 644),
        )));
        slip_r = slip_r.max(clamp_unit(avg_abs_pair(
            read_f32_le(data, 648),
            read_f32_le(data, 652),
        )));
    }
    if data.len() >= AC_OFFSET_END_TC_IN_ACTION {
        tc_act = read_i32_le(data, 672) > 0;
    }
    if data.len() >= AC_OFFSET_END_ABS_IN_ACTION {
        abs_act = read_i32_le(data, 676) > 0;
    }
    if data.len() >= AC_OFFSET_END_BRAKE_PRESSURE {
        let max_bp = [716, 720, 724, 728]
            .into_iter()
            .map(|o| finite_float(read_f32_le(data, o), 0.0))
            .fold(0.0_f64, f64::max);
        if max_bp > 0.0 {
            brake_pressure = clamp_unit(max_bp);
        }
    }
    if data.len() >= AC_OFFSET_END_KERB_VIB {
        kerb_vib = clamp_unit(finite_float(read_f32_le(data, 784), 0.0));
    }
    if data.len() >= AC_OFFSET_END_SLIP_VIB {
        let slip_vib = clamp_unit(finite_float(read_f32_le(data, 788), 0.0));
        slip_r = slip_r.max(slip_vib);
    }
    if data.len() >= AC_OFFSET_END_G_VIB {
        impact_g = clamp_unit(finite_float(read_f32_le(data, 792), 0.0)) * 3.0;
    }
    if data.len() >= AC_OFFSET_END_ABS_VIB {
        abs_vib = clamp_unit(finite_float(read_f32_le(data, 796), 0.0));
    }

    let rpm = f64::from(rpms.max(0));
    Some(TelemetryFrame {
        source,
        is_race_on: pkt_id > 0,
        speed_kmh: round1(speed_kmh),
        rpm,
        max_rpm,
        gear: gear_raw.saturating_sub(1),
        throttle: clamp_unit(gas),
        brake: clamp_unit(brake),
        brake_pressure,
        abs_active: abs_val > 0.0 || abs_vib > 0.1 || abs_act,
        tc_active: tc_val > 0.0 || tc_act,
        handbrake: false,
        shift_light: (rpm / max_rpm) >= 0.88,
        wheel_slip_front: slip_f,
        wheel_slip_rear: slip_r,
        kerb_vibration: kerb_vib,
        abs_vibration: abs_vib,
        impact_g: round2(impact_g),
        format_tag: if source == TelemetrySource::AcEvo {
            "ac_evo_shm".to_string()
        } else {
            "ac_acc_800b".to_string()
        },
    })
}

/// Parse BeamNG.drive OutGauge UDP packet (92B or 96B).
pub fn parse_beamng_outgauge(data: &[u8]) -> Option<TelemetryFrame> {
    if data.len() != BEAMNG_OUTGAUGE_LEN_92 && data.len() != BEAMNG_OUTGAUGE_LEN_96 {
        return None;
    }
    let gear = i32::from(data[10]) - 1;
    let speed_ms = finite_float(read_f32_le(data, 12), 0.0).max(0.0);
    let rpm = finite_f32_safe(finite_float(read_f32_le(data, 16), 0.0).max(0.0), 0.0);
    let show_lights = read_u32_le(data, 44);
    let throttle = clamp_unit(finite_float(read_f32_le(data, 48), 0.0));
    let brake = clamp_unit(finite_float(read_f32_le(data, 52), 0.0));
    let abs = (show_lights & BEAMNG_LIGHT_ABS) != 0;
    let tc = (show_lights & BEAMNG_LIGHT_TC) != 0;

    Some(TelemetryFrame {
        source: TelemetrySource::Beamng,
        is_race_on: true,
        speed_kmh: round1(finite_f32_safe(speed_ms * 3.6, 0.0)),
        rpm,
        max_rpm: 7500.0,
        gear,
        throttle,
        brake,
        brake_pressure: brake,
        abs_active: abs,
        tc_active: tc,
        handbrake: (show_lights & BEAMNG_LIGHT_HANDBRAKE) != 0,
        shift_light: (show_lights & BEAMNG_LIGHT_SHIFT) != 0,
        wheel_slip_front: if abs { 0.8 } else { 0.0 },
        wheel_slip_rear: if tc { 0.8 } else { 0.0 },
        kerb_vibration: 0.0,
        abs_vibration: 0.0,
        impact_g: 0.0,
        format_tag: format!("beamng_outgauge_{}b", data.len()),
    })
}

fn compute_wheel_slip(wheel_speed: f64, car_speed: f64) -> f64 {
    let peak = car_speed.max(wheel_speed);
    if !peak.is_finite() || peak <= 0.5 {
        return 0.0;
    }
    let diff = (wheel_speed - car_speed).abs();
    if !diff.is_finite() {
        return 0.0;
    }
    clamp_unit(diff / peak.max(1.0))
}

/// Parse Codemasters UDP packet (DiRT Rally 2.0 / EA WRC / DiRT 4, 264..=1024B).
pub fn parse_codemasters_udp(data: &[u8]) -> Option<TelemetryFrame> {
    if !(CODEMASTERS_UDP_MIN_LEN..=CODEMASTERS_UDP_MAX_LEN).contains(&data.len()) {
        return None;
    }
    let speed_ms = finite_float(read_f32_le(data, 28), 0.0).max(0.0);
    let sv = [84, 88, 92, 96].map(|o| finite_float(read_f32_le(data, o), 0.0).abs());
    let sv_avg = (sv[0] + sv[1] + sv[2] + sv[3]) * 0.25;
    let sv_max = sv[0].max(sv[1]).max(sv[2]).max(sv[3]);
    let kerb_vib = clamp_unit(sv_avg.max(sv_max * 0.6) / 2.0);

    let ws_r = avg_abs_pair(read_f32_le(data, 100), read_f32_le(data, 104));
    let ws_f = avg_abs_pair(read_f32_le(data, 108), read_f32_le(data, 112));
    let slip_f = compute_wheel_slip(ws_f, speed_ms);
    let slip_r = compute_wheel_slip(ws_r, speed_ms);

    let throttle = clamp_unit(finite_float(read_f32_le(data, 116), 0.0));
    let brake = clamp_unit(finite_float(read_f32_le(data, 124), 0.0));
    let gear_f = finite_float(read_f32_le(data, 132), 0.0);
    let gear = if gear_f < 0.0 || gear_f.round() as i32 == 10 {
        -1
    } else if gear_f.round() as i32 == 0 {
        0
    } else {
        (gear_f.round() as i32).clamp(1, 12)
    };
    let g_lat = finite_float(read_f32_le(data, 136), 0.0);
    let g_lon = finite_float(read_f32_le(data, 140), 0.0);
    let impact_g = round2(finite_f32_safe(g_lat.hypot(g_lon), 0.0));
    let rpm = finite_f32_safe(
        (finite_float(read_f32_le(data, 148), 0.0) * 10.0).max(0.0),
        0.0,
    );
    let raw_max = finite_f32_safe(finite_float(read_f32_le(data, 252), 0.0) * 10.0, 0.0);
    let max_rpm = if raw_max > 100.0 { raw_max } else { 8000.0 };
    let speed_kmh = round1(finite_f32_safe(speed_ms * 3.6, 0.0));

    Some(TelemetryFrame {
        source: TelemetrySource::Codemasters,
        is_race_on: speed_kmh > 0.18 || rpm > 100.0 || throttle > 0.01 || brake > 0.01,
        speed_kmh,
        rpm,
        max_rpm,
        gear,
        throttle,
        brake,
        brake_pressure: brake,
        abs_active: brake > 0.30 && slip_f > 0.40,
        tc_active: throttle > 0.30 && slip_r > 0.40,
        handbrake: false,
        shift_light: (rpm / max_rpm) >= 0.88,
        wheel_slip_front: slip_f,
        wheel_slip_rear: slip_r,
        kerb_vibration: kerb_vib,
        abs_vibration: 0.0,
        impact_g,
        format_tag: format!("codemasters_udp_{}b", data.len()),
    })
}

/// Parse RenCloud scs-sdk-plugin (rev 12) `Local\SCSTelemetry` SHM for ETS2 / ATS.
pub fn parse_scs_telemetry(data: &[u8]) -> Option<TelemetryFrame> {
    if data.len() < SCS_SHM_MIN_LEN {
        return None;
    }
    let game_id = read_u32_le(data, 52);
    let fmt_tag = match game_id {
        SCS_GAME_ETS2 => "scs_ets2_shm",
        SCS_GAME_ATS => "scs_ats_shm",
        _ => "scs_shm",
    };
    if data[0] == 0 || data[4] != 0 {
        return Some(TelemetryFrame::inactive(TelemetrySource::Scs, fmt_tag));
    }

    let retarder_steps = read_u32_le(data, 76);
    let retarder_brake = read_u32_le(data, 108);
    let gear = read_i32_le(data, 504);
    let raw_max_rpm = finite_f32_safe(finite_float(read_f32_le(data, 740), 0.0), 0.0);
    let speed_ms = finite_float(read_f32_le(data, 948), 0.0);
    let raw_rpm = finite_f32_safe(finite_float(read_f32_le(data, 952), 0.0).max(0.0), 0.0);
    let user_throttle = clamp_unit(finite_float(read_f32_le(data, 960), 0.0));
    let user_brake = clamp_unit(finite_float(read_f32_le(data, 964), 0.0));
    let game_throttle = clamp_unit(finite_float(read_f32_le(data, 976), 0.0));
    let game_brake = clamp_unit(finite_float(read_f32_le(data, 980), 0.0));

    let park_brake = data[1566] != 0;
    let motor_brake = data[1567] != 0;
    let air_warn = data[1568] != 0;
    let air_emerg = data[1569] != 0;

    let brake = user_brake.max(game_brake);
    let retarder_ratio = if retarder_steps > 0 {
        clamp_unit(f64::from(retarder_brake) / f64::from(retarder_steps))
    } else if retarder_brake > 0 {
        clamp_unit(f64::from(retarder_brake) / 5.0)
    } else {
        0.0
    };
    let air_load = if air_emerg {
        0.90
    } else if air_warn {
        0.45
    } else {
        0.0
    };
    let max_rpm = if raw_max_rpm > 100.0 {
        raw_max_rpm
    } else {
        2500.0
    };
    let impact_g = if data.len() >= 1904 {
        let ax = read_f32_le(data, 1892);
        let ay = read_f32_le(data, 1896);
        let az = read_f32_le(data, 1900);
        round2(hypot3_f32(ax, ay, az) / 9.81)
    } else {
        0.0
    };

    Some(TelemetryFrame {
        source: TelemetrySource::Scs,
        is_race_on: true,
        speed_kmh: round1(finite_f32_safe(speed_ms.abs() * 3.6, 0.0)),
        rpm: raw_rpm,
        max_rpm,
        gear,
        throttle: user_throttle.max(game_throttle),
        brake,
        brake_pressure: clamp_unit(
            brake
                .max(retarder_ratio * 0.75)
                .max(if motor_brake { 0.55 } else { 0.0 })
                .max(air_load),
        ),
        abs_active: air_emerg,
        tc_active: false,
        handbrake: park_brake,
        shift_light: (raw_rpm / max_rpm) >= 0.88,
        wheel_slip_front: 0.0,
        wheel_slip_rear: 0.0,
        kerb_vibration: clamp_unit((retarder_ratio * 0.35).max(if motor_brake {
            0.25
        } else {
            0.0
        })),
        abs_vibration: if air_emerg {
            0.85
        } else if air_warn {
            0.40
        } else {
            0.0
        },
        impact_g,
        format_tag: fmt_tag.to_string(),
    })
}
