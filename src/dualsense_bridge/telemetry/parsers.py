"""Verified binary telemetry parsers: Forza, F1, AC/ACC/EVO, BeamNG, Codemasters, SCS (Layer 2c)."""

from __future__ import annotations

import math
import struct
import threading
from dataclasses import dataclass, replace

from dualsense_bridge.telemetry.models import (
    TelemetryFrame,
    TelemetrySource,
    clamp_unit,
    finite_float,
)

FORZA_SLED_LEN = 232
FORZA_FM7_LEN = 311
FORZA_FH456_LEN = 324
FORZA_FM2023_LEN = 331
FORZA_VALID_LENGTHS = frozenset({FORZA_SLED_LEN, FORZA_FM7_LEN, FORZA_FH456_LEN, FORZA_FM2023_LEN})
_FORZA_FMT_TAGS: dict[int, str] = {
    FORZA_SLED_LEN: "forza_sled_232",
    FORZA_FM7_LEN: "forza_fm7_311",
    FORZA_FH456_LEN: "forza_fh456_324",
    FORZA_FM2023_LEN: "forza_fm2023_331",
}
_BytesLike = bytes | bytearray | memoryview

F1_HEADER_LEN = 29
F1_MIN_PACKET_FORMAT = 2023
F1_MAX_PACKET_FORMAT = 2030
F1_PACKET_CAR_TELEMETRY = 6
F1_PACKET_CAR_STATUS = 7
F1_PACKET_MOTION_EX = 13
F1_CAR_COUNT_LEGACY = 22
F1_CAR_COUNT_2026 = 24
F1_CAR_STRIDE_LEGACY = 60
F1_CAR_STRIDE_2026 = 59
F1_CAR_STATUS_STRIDE = 55
F1_CAR_STATUS_STRIDE_2026 = 59
F1_DEFAULT_MAX_RPM = 13_500.0
F1_MAX_PACKET_LEN = 2048
F1_MOTION_EX_MIN_LEN = F1_HEADER_LEN + 96
F1_MOTION_EX_MAX_LEN = 512
F1_OOO_JITTER_WINDOW = 60
F1_SLIP_STALE_FRAME_GAP = 5

AC_PHYSICS_MIN_LEN = 256
AC_PHYSICS_FULL_LEN = 800

BEAMNG_OUTGAUGE_MIN_LEN = 92
BEAMNG_OUTGAUGE_VALID_LENGTHS = frozenset({92, 96})
BEAMNG_LIGHT_SHIFT = 0x0001
BEAMNG_LIGHT_HANDBRAKE = 0x0004
BEAMNG_LIGHT_TC = 0x0010
BEAMNG_LIGHT_ABS = 0x0400

CODEMASTERS_UDP_MIN_LEN = 264
CODEMASTERS_UDP_MAX_LEN = 1024

SCS_SHM_MIN_LEN = 1640
SCS_SHM_READ_LEN = 2000
SCS_GAME_ETS2 = 1
SCS_GAME_ATS = 2

_I32 = struct.Struct("<i")
_U32 = struct.Struct("<I")
_F32 = struct.Struct("<f")
_2I = struct.Struct("<2i")
_3F = struct.Struct("<3f")
_4F = struct.Struct("<4f")
_FORZA_SLED_PACK = struct.Struct("<i4x3f3f3f40x4f48x4f16x4f")
_FORZA_DASH_PACK = struct.Struct("<12xf55x5B")
_F1_HEADER_PACK = struct.Struct("<H4xBQ4xI4xB")
_F1_CAR_STATUS_PACK = struct.Struct("<17xH35xB")
_F1_CAR_STATUS_PACK_2026 = struct.Struct("<17xH39xB")
_F1_MOTION_EX_PACK = struct.Struct("<8f")
_F1_CAR_TELEM_PACK = struct.Struct("<H3fxbHxB")
_AC_CORE_PACK = struct.Struct("<i2f4x2i4xf24x4f132xf44xf")
_AC_EXT_FULL_PACK = struct.Struct("<i48x4f16x2i36x4f52x4f")
_BEAMNG_PACK = struct.Struct("<10xBx2f24xI2f")
_CODEMASTERS_PACK = struct.Struct("<28xf52x9f4xf4x3f4xf100xf")
_SCS_RETARDER_PACK = struct.Struct("<I28xI")
_SCS_PEDALS_PACK = struct.Struct("<2f4x2f8x2f")


def _as_byte_view(data: _BytesLike) -> _BytesLike:
    if isinstance(data, (bytes, bytearray)):
        return data
    if not isinstance(data, memoryview):
        raise TypeError(f"Telemetry payload must be bytes-like, got {type(data).__name__}")
    if not data.c_contiguous:
        return data.tobytes()
    return data if data.format == "B" and data.ndim == 1 else data.cast("B")


def _avg_abs_pair(a: float, b: float) -> float:
    return (abs(finite_float(a)) + abs(finite_float(b))) * 0.5


def parse_forza_packet(data: _BytesLike) -> TelemetryFrame | None:
    """Parse Forza Sled (232B), FM7 (311B), FH4/5/6 (324B), or FM2023 (331B) UDP packet."""
    view = _as_byte_view(data)
    pkt_len = len(view)
    if pkt_len not in FORZA_VALID_LENGTHS:
        return None
    fmt_tag = _FORZA_FMT_TAGS[pkt_len]
    (
        is_race_on, max_rpm, _idle_rpm, cur_rpm, ax, ay, az, vx, vy, vz,
        slip_fl, slip_fr, slip_rl, slip_rr, sr_fl, sr_fr, sr_rl, sr_rr,
        comb_fl, comb_fr, comb_rl, comb_rr,
    ) = _FORZA_SLED_PACK.unpack_from(view, 0)
    if is_race_on <= 0:
        return TelemetryFrame(source="forza", is_race_on=False, format_tag=fmt_tag)
    if pkt_len < FORZA_FM7_LEN:
        speed_mps = math.hypot(finite_float(vx), finite_float(vy), finite_float(vz))
        speed_kmh = finite_float(speed_mps * 3.6)
        throttle, brake, handbrake, gear = 0.0, 0.0, False, 1
    else:
        dash_base = 244 if pkt_len == FORZA_FH456_LEN else 232
        speed_ms, accel_b, brake_b, _clutch_b, hb_b, gear_b = _FORZA_DASH_PACK.unpack_from(
            view, dash_base
        )
        speed_kmh = max(0.0, finite_float(speed_ms) * 3.6)
        throttle, brake, handbrake = accel_b / 255.0, brake_b / 255.0, hb_b > 20
        gear = -1 if gear_b == 0 else (0 if gear_b == 11 else int(gear_b))
    rpm = max(0.0, finite_float(cur_rpm))
    raw_max = finite_float(max_rpm, 8000.0)
    safe_max_rpm = raw_max if raw_max > 100.0 else 8000.0
    slip_f = clamp_unit(max(_avg_abs_pair(slip_fl, slip_fr), _avg_abs_pair(comb_fl, comb_fr)))
    slip_r = clamp_unit(max(_avg_abs_pair(slip_rl, slip_rr), _avg_abs_pair(comb_rl, comb_rr)))
    kerb_vib = clamp_unit(max(_avg_abs_pair(sr_fl, sr_fr), _avg_abs_pair(sr_rl, sr_rr)))
    impact_g = math.hypot(finite_float(ax), finite_float(ay), finite_float(az)) / 9.81
    return TelemetryFrame(
        source="forza", is_race_on=True, speed_kmh=round(speed_kmh, 1), rpm=rpm,
        max_rpm=safe_max_rpm, gear=gear, throttle=clamp_unit(throttle), brake=clamp_unit(brake),
        abs_active=brake > 0.35 and slip_f > 0.72, tc_active=throttle > 0.35 and slip_r > 0.72,
        handbrake=handbrake, shift_light=(rpm / safe_max_rpm) >= 0.88,
        wheel_slip_front=slip_f, wheel_slip_rear=slip_r, kerb_vibration=kerb_vib,
        impact_g=round(finite_float(impact_g), 2), format_tag=fmt_tag,
    )


@dataclass(frozen=True, slots=True)
class F1PacketHeader:
    """Decoded 29-byte EA SPORTS F1 23/24/25/26 UDP header."""

    packet_format: int
    packet_id: int
    player_car_index: int
    session_uid: int = 0
    frame_identifier: int = 0


def parse_f1_header(data: _BytesLike) -> F1PacketHeader | None:
    """Parse 29-byte F1 23/24/25/26 UDP header (22 cars pre-2026, 24 cars in 2026+)."""
    view = _as_byte_view(data)
    if len(view) < F1_HEADER_LEN:
        return None
    pkt_fmt, pkt_id, session_uid, frame_id, player_idx = _F1_HEADER_PACK.unpack_from(view, 0)
    max_player_idx = 23 if pkt_fmt >= 2026 else 21
    if not (F1_MIN_PACKET_FORMAT <= pkt_fmt <= F1_MAX_PACKET_FORMAT) or player_idx > max_player_idx:
        return None
    return F1PacketHeader(
        packet_format=pkt_fmt,
        packet_id=pkt_id,
        player_car_index=player_idx,
        session_uid=session_uid,
        frame_identifier=frame_id,
    )


class F1TelemetryAssembler:
    """Stateful F1 23/24/25/26 assembler merging Packet 6, Packet 7 (CarStatus), and Packet 13."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._session_uid: int | None = None
        self._player_car_index: int | None = None
        self._packet_format: int | None = None
        self._last_frame_id: int = 0
        self._slip_front: float = 0.0
        self._slip_rear: float = 0.0
        self._slip_frame_id: int | None = None
        self._max_rpm: float = F1_DEFAULT_MAX_RPM
        self._network_paused: bool = False
        self._last_frame: TelemetryFrame | None = None
        self._last_telemetry_frame_id: int | None = None

    def reset(self) -> None:
        """Clear all session, slip, pause, max_rpm, and cached frame state."""
        with self._lock:
            self._session_uid = None
            self._player_car_index = None
            self._packet_format = None
            self._last_frame_id = 0
            self._reset_volatile_state(reset_max_rpm=True)

    def _reset_volatile_state(self, *, reset_max_rpm: bool) -> None:
        self._slip_front = 0.0
        self._slip_rear = 0.0
        self._slip_frame_id = None
        self._network_paused = False
        self._last_frame = None
        self._last_telemetry_frame_id = None
        if reset_max_rpm:
            self._max_rpm = F1_DEFAULT_MAX_RPM

    def _sync_session(self, hdr: F1PacketHeader) -> bool:
        if (
            self._session_uid is None
            or self._session_uid != hdr.session_uid
            or self._packet_format != hdr.packet_format
            or self._player_car_index != hdr.player_car_index
        ):
            self._reset_volatile_state(reset_max_rpm=True)
            self._session_uid = hdr.session_uid
            self._packet_format = hdr.packet_format
            self._player_car_index = hdr.player_car_index
            self._last_frame_id = hdr.frame_identifier
            return True
        delta = (hdr.frame_identifier - self._last_frame_id) & 0xFFFFFFFF
        if delta == 0:
            return True
        if delta < 0x80000000:
            self._last_frame_id = hdr.frame_identifier
            return True
        back = 0x100000000 - delta
        if back <= F1_OOO_JITTER_WINDOW:
            return False
        self._reset_volatile_state(reset_max_rpm=hdr.session_uid == 0)
        self._last_frame_id = hdr.frame_identifier
        return True

    def _expire_stale_slip(self, frame_id: int) -> None:
        slip_fid = self._slip_frame_id
        if slip_fid is None:
            return
        if ((frame_id - slip_fid) & 0xFFFFFFFF) > F1_SLIP_STALE_FRAME_GAP:
            self._slip_front = 0.0
            self._slip_rear = 0.0
            self._slip_frame_id = None

    def ingest(self, data: _BytesLike) -> TelemetryFrame | None:
        """Process an F1 UDP datagram (Packet 6 CarTelemetry, 7 CarStatus, or 13 MotionEx)."""
        view = _as_byte_view(data)
        hdr = parse_f1_header(view)
        if hdr is None:
            return None
        with self._lock:
            if hdr.packet_id == F1_PACKET_MOTION_EX:
                return self._ingest_motion_ex(view, hdr)
            if hdr.packet_id == F1_PACKET_CAR_STATUS:
                return self._ingest_car_status(view, hdr)
            if hdr.packet_id == F1_PACKET_CAR_TELEMETRY:
                return self._ingest_car_telemetry(view, hdr)
            return None

    def _ingest_car_status(self, data: _BytesLike, hdr: F1PacketHeader) -> TelemetryFrame | None:
        is_2026 = hdr.packet_format >= 2026
        car_count = F1_CAR_COUNT_2026 if is_2026 else F1_CAR_COUNT_LEGACY
        stride = F1_CAR_STATUS_STRIDE_2026 if is_2026 else F1_CAR_STATUS_STRIDE
        unpacker = _F1_CAR_STATUS_PACK_2026 if is_2026 else _F1_CAR_STATUS_PACK
        min_len = F1_HEADER_LEN + car_count * stride
        if not (min_len <= len(data) <= F1_MAX_PACKET_LEN):
            return None
        if not self._sync_session(hdr):
            return None
        offset = F1_HEADER_LEN + hdr.player_car_index * stride
        max_rpm_raw, paused_raw = unpacker.unpack_from(data, offset)
        max_rpm = float(max_rpm_raw)
        if max_rpm > 100.0:
            self._max_rpm = max_rpm
        paused = paused_raw != 0
        self._network_paused = paused
        if paused:
            self._slip_front = 0.0
            self._slip_rear = 0.0
            self._slip_frame_id = None
            self._last_frame = None
            self._last_telemetry_frame_id = None
            return TelemetryFrame(
                source="f1",
                is_race_on=False,
                max_rpm=self._max_rpm,
                format_tag=f"f1_{hdr.packet_format}_status",
            )
        return None

    def _ingest_motion_ex(self, data: _BytesLike, hdr: F1PacketHeader) -> TelemetryFrame | None:
        # Packet 13 MotionEx: wheelSlipRatio[4] at header+64 (93), wheelSlipAngle[4] at +80 (109)
        if not (F1_MOTION_EX_MIN_LEN <= len(data) <= F1_MOTION_EX_MAX_LEN):
            return None
        if not self._sync_session(hdr) or self._network_paused:
            return None
        sr_rl, sr_rr, sr_fl, sr_fr, sa_rl, sa_rr, sa_fl, sa_fr = _F1_MOTION_EX_PACK.unpack_from(
            data, F1_HEADER_LEN + 64
        )
        slip_rear = clamp_unit(max(_avg_abs_pair(sr_rl, sr_rr), _avg_abs_pair(sa_rl, sa_rr)))
        slip_front = clamp_unit(max(_avg_abs_pair(sr_fl, sr_fr), _avg_abs_pair(sa_fl, sa_fr)))
        self._slip_rear = slip_rear
        self._slip_front = slip_front
        self._slip_frame_id = hdr.frame_identifier
        last_frame = self._last_frame
        last_telem_id = self._last_telemetry_frame_id
        if last_frame is None or last_telem_id is None:
            return None
        gap = (hdr.frame_identifier - last_telem_id) & 0xFFFFFFFF
        if gap > F1_SLIP_STALE_FRAME_GAP:
            self._last_frame = None
            self._last_telemetry_frame_id = None
            return None
        updated = replace(
            last_frame,
            max_rpm=self._max_rpm,
            wheel_slip_front=slip_front,
            wheel_slip_rear=slip_rear,
            abs_active=last_frame.brake > 0.3 and slip_front > 0.6,
            tc_active=last_frame.throttle > 0.3 and slip_rear > 0.6,
        )
        self._last_frame = updated
        return updated

    def _ingest_car_telemetry(self, data: _BytesLike, hdr: F1PacketHeader) -> TelemetryFrame | None:
        is_2026 = hdr.packet_format >= 2026
        stride = F1_CAR_STRIDE_2026 if is_2026 else F1_CAR_STRIDE_LEGACY
        car_count = F1_CAR_COUNT_2026 if is_2026 else F1_CAR_COUNT_LEGACY
        min_len = F1_HEADER_LEN + car_count * stride + 3
        if not (min_len <= len(data) <= F1_MAX_PACKET_LEN):
            return None
        if not self._sync_session(hdr):
            return None
        self._expire_stale_slip(hdr.frame_identifier)
        fmt_tag = f"f1_{hdr.packet_format}_stride{stride}"
        if self._network_paused:
            self._last_frame = None
            self._last_telemetry_frame_id = None
            return TelemetryFrame(
                source="f1", is_race_on=False, max_rpm=self._max_rpm, format_tag=fmt_tag
            )
        offset = F1_HEADER_LEN + hdr.player_car_index * stride
        speed_raw, throttle, _steer, brake, gear, rpm_raw, rev_pct = _F1_CAR_TELEM_PACK.unpack_from(
            data, offset
        )
        speed = float(speed_raw)
        rpm = float(rpm_raw)
        clamped_throttle = clamp_unit(throttle)
        clamped_brake = clamp_unit(brake)
        frame = TelemetryFrame(
            source="f1",
            is_race_on=True,
            speed_kmh=speed,
            rpm=rpm,
            max_rpm=self._max_rpm,
            gear=gear,
            throttle=clamped_throttle,
            brake=clamped_brake,
            abs_active=clamped_brake > 0.3 and self._slip_front > 0.6,
            tc_active=clamped_throttle > 0.3 and self._slip_rear > 0.6,
            shift_light=rev_pct >= 88,
            wheel_slip_front=self._slip_front,
            wheel_slip_rear=self._slip_rear,
            format_tag=fmt_tag,
        )
        self._last_frame = frame
        self._last_telemetry_frame_id = hdr.frame_identifier
        return frame


def _parse_ac_extended_fields(
    data: _BytesLike, slip_f: float, slip_r: float, brake: float
) -> tuple[float, float, float, float, float, float, float, bool, bool]:
    data_len = len(data)
    if data_len >= AC_PHYSICS_FULL_LEN:
        (
            raw_max, sr_fl, sr_fr, sr_rl, sr_rr, tc_act, abs_act,
            bp0, bp1, bp2, bp3, raw_kerb, raw_slip_vib, raw_g, raw_abs_vib,
        ) = _AC_EXT_FULL_PACK.unpack_from(data, 588)
        max_rpm = float(raw_max) if raw_max > 100 else 8500.0
        slip_f = max(slip_f, clamp_unit(_avg_abs_pair(sr_fl, sr_fr)))
        kerb_vib, slip_vib = clamp_unit(raw_kerb), clamp_unit(raw_slip_vib)
        abs_vib = clamp_unit(raw_abs_vib)
        slip_r = max(slip_r, clamp_unit(_avg_abs_pair(sr_rl, sr_rr)), slip_vib)
        max_bp = max(finite_float(bp0), finite_float(bp1), finite_float(bp2), finite_float(bp3))
        brake_pressure = clamp_unit(max_bp) if max_bp > 0.0 else clamp_unit(brake)
        return (
            max_rpm, slip_f, slip_r, brake_pressure, kerb_vib, abs_vib,
            clamp_unit(raw_g) * 3.0, tc_act > 0, abs_act > 0,
        )
    max_rpm, brake_pressure = 8500.0, clamp_unit(brake)
    tc_in_action = abs_in_action = False
    if data_len >= 592 and (raw_max := _I32.unpack_from(data, 588)[0]) > 100:
        max_rpm = float(raw_max)
    if data_len >= 656:
        sr_fl, sr_fr, sr_rl, sr_rr = _4F.unpack_from(data, 640)
        slip_f = max(slip_f, clamp_unit(_avg_abs_pair(sr_fl, sr_fr)))
        slip_r = max(slip_r, clamp_unit(_avg_abs_pair(sr_rl, sr_rr)))
    if data_len >= 680:
        tc_act, abs_act = _2I.unpack_from(data, 672)
        tc_in_action, abs_in_action = tc_act > 0, abs_act > 0
    if data_len >= 732:
        bp0, bp1, bp2, bp3 = _4F.unpack_from(data, 716)
        max_bp = max(finite_float(bp0), finite_float(bp1), finite_float(bp2), finite_float(bp3))
        if max_bp > 0.0:
            brake_pressure = clamp_unit(max_bp)
    return max_rpm, slip_f, slip_r, brake_pressure, 0.0, 0.0, 0.0, tc_in_action, abs_in_action


def parse_ac_physics(
    data: _BytesLike, *, source: TelemetrySource = "ac_acc"
) -> TelemetryFrame | None:
    """Parse Assetto Corsa / ACC (Local\\acpmf_physics 800B) or AC EVO physics shared memory."""
    view = _as_byte_view(data)
    if len(view) < AC_PHYSICS_MIN_LEN:
        return None
    (
        pkt_id, gas, brake, gear_raw, rpms, speed_raw,
        ws_fl, ws_fr, ws_rl, ws_rr, tc_raw, abs_raw,
    ) = _AC_CORE_PACK.unpack_from(view, 0)
    speed_kmh = finite_float(speed_raw)
    tc_val, abs_val = finite_float(tc_raw), finite_float(abs_raw)

    ext = _parse_ac_extended_fields(
        view,
        clamp_unit(_avg_abs_pair(ws_fl, ws_fr)),
        clamp_unit(_avg_abs_pair(ws_rl, ws_rr)),
        brake,
    )
    max_rpm, slip_f, slip_r, brake_pressure, kerb_vib, abs_vib, impact_g, tc_act, abs_act = ext
    rpm = float(max(0, rpms))
    return TelemetryFrame(
        source=source,
        is_race_on=pkt_id > 0,
        speed_kmh=round(max(0.0, speed_kmh), 1),
        rpm=rpm,
        max_rpm=max_rpm,
        gear=int(gear_raw) - 1,  # AC gear: 0=R, 1=N, 2=1st -> -1, 0, 1
        throttle=clamp_unit(gas),
        brake=clamp_unit(brake),
        brake_pressure=brake_pressure,
        abs_active=abs_val > 0.0 or abs_vib > 0.1 or abs_act,
        tc_active=tc_val > 0.0 or tc_act,
        shift_light=(rpm / max_rpm) >= 0.88,
        wheel_slip_front=slip_f,
        wheel_slip_rear=slip_r,
        kerb_vibration=kerb_vib,
        abs_vibration=abs_vib,
        impact_g=round(impact_g, 2),
        format_tag="ac_evo_shm" if source == "ac_evo" else "ac_acc_800b",
    )


def parse_ac_evo_physics(data: _BytesLike) -> TelemetryFrame | None:
    """Parse Assetto Corsa EVO shared memory (Local\\acevo_pmf_physics)."""
    return parse_ac_physics(data, source="ac_evo")


def parse_beamng_outgauge(data: _BytesLike) -> TelemetryFrame | None:
    """Parse BeamNG.drive OutGauge UDP packet (strictly 92B or 96B, show_lights at offset 44)."""
    view = _as_byte_view(data)
    if len(view) not in BEAMNG_OUTGAUGE_VALID_LENGTHS:
        return None
    gear_raw, speed_raw, rpm_raw, show_lights, throttle_raw, brake_raw = _BEAMNG_PACK.unpack_from(
        view, 0
    )
    gear = int(gear_raw) - 1  # OutGauge: 0=R, 1=N, 2=1st -> -1, 0, 1
    speed_ms = finite_float(speed_raw)
    rpm = finite_float(rpm_raw)
    throttle = clamp_unit(throttle_raw)
    brake = clamp_unit(brake_raw)
    return TelemetryFrame(
        source="beamng",
        is_race_on=True,
        speed_kmh=round(max(0.0, speed_ms * 3.6), 1),
        rpm=max(0.0, rpm),
        max_rpm=7500.0,
        gear=gear,
        throttle=throttle,
        brake=brake,
        abs_active=bool(show_lights & BEAMNG_LIGHT_ABS),
        tc_active=bool(show_lights & BEAMNG_LIGHT_TC),
        handbrake=bool(show_lights & BEAMNG_LIGHT_HANDBRAKE),
        shift_light=bool(show_lights & BEAMNG_LIGHT_SHIFT),
        wheel_slip_front=0.8 if (show_lights & BEAMNG_LIGHT_ABS) else 0.0,
        wheel_slip_rear=0.8 if (show_lights & BEAMNG_LIGHT_TC) else 0.0,
        format_tag=f"beamng_outgauge_{len(view)}b",
    )


def _decode_codemasters_gear(raw_gear: float) -> int:
    gear_f = finite_float(raw_gear)
    if gear_f < 0.0 or round(gear_f) == 10:
        return -1
    rounded = round(gear_f)
    if rounded == 0:
        return 0
    return max(1, min(12, rounded))


def _compute_wheel_slip(wheel_speed: float, car_speed: float) -> float:
    peak = max(car_speed, wheel_speed)
    if peak <= 0.5:
        return 0.0
    return clamp_unit(abs(wheel_speed - car_speed) / max(peak, 1.0))


def parse_codemasters_udp(data: _BytesLike) -> TelemetryFrame | None:
    """Parse Codemasters UDP packet (DiRT Rally 2.0 / EA WRC / DiRT 4, 264..1024B <66f)."""
    view = _as_byte_view(data)
    if not (CODEMASTERS_UDP_MIN_LEN <= len(view) <= CODEMASTERS_UDP_MAX_LEN):
        return None
    (
        f7, sv0, sv1, sv2, sv3, w_rl, w_rr, w_fl, w_fr, f29,
        f31, f33, f34, f35, f37, f63,
    ) = _CODEMASTERS_PACK.unpack_from(view, 0)
    speed_ms = max(0.0, finite_float(f7))
    s0, s1 = abs(finite_float(sv0)), abs(finite_float(sv1))
    s2, s3 = abs(finite_float(sv2)), abs(finite_float(sv3))
    kerb_vib = clamp_unit(max((s0 + s1 + s2 + s3) * 0.25, max(s0, s1, s2, s3) * 0.6) / 2.0)

    ws_r = _avg_abs_pair(w_rl, w_rr)
    ws_f = _avg_abs_pair(w_fl, w_fr)
    slip_f = _compute_wheel_slip(ws_f, speed_ms)
    slip_r = _compute_wheel_slip(ws_r, speed_ms)

    throttle = clamp_unit(f29)
    brake = clamp_unit(f31)
    gear = _decode_codemasters_gear(f33)
    impact_g = round(finite_float(math.hypot(finite_float(f34), finite_float(f35))), 2)
    rpm = max(0.0, finite_float(finite_float(f37) * 10.0))
    raw_max_rpm = finite_float(finite_float(f63) * 10.0)
    max_rpm = raw_max_rpm if raw_max_rpm > 100.0 else 8000.0
    return TelemetryFrame(
        source="codemasters",
        is_race_on=speed_ms > 0.05 or rpm > 100.0 or throttle > 0.01 or brake > 0.01,
        speed_kmh=round(finite_float(speed_ms * 3.6), 1),
        rpm=rpm,
        max_rpm=max_rpm,
        gear=gear,
        throttle=throttle,
        brake=brake,
        abs_active=brake > 0.30 and slip_f > 0.40,
        tc_active=throttle > 0.30 and slip_r > 0.40,
        shift_light=(rpm / max_rpm) >= 0.88,
        wheel_slip_front=slip_f,
        wheel_slip_rear=slip_r,
        kerb_vibration=kerb_vib,
        impact_g=impact_g,
        format_tag=f"codemasters_udp_{len(view)}b",
    )


def _scs_format_tag(game_id: int) -> str:
    if game_id == SCS_GAME_ETS2:
        return "scs_ets2_shm"
    if game_id == SCS_GAME_ATS:
        return "scs_ats_shm"
    return "scs_shm"


def _compute_scs_retarder_ratio(retarder_brake: int, retarder_steps: int) -> float:
    if retarder_steps > 0:
        return clamp_unit(retarder_brake / retarder_steps)
    if retarder_brake > 0:
        return clamp_unit(retarder_brake / 5.0)
    return 0.0


def _parse_scs_impact_g(data: _BytesLike) -> float:
    if len(data) < 1904:
        return 0.0
    ax, ay, az = _3F.unpack_from(data, 1892)
    accel = math.hypot(finite_float(ax), finite_float(ay), finite_float(az))
    return round(finite_float(accel / 9.81), 2)


def parse_scs_telemetry(data: _BytesLike) -> TelemetryFrame | None:
    """Parse RenCloud scs-sdk-plugin (rev 12) Local\\SCSTelemetry SHM for ETS2 / ATS."""
    view = _as_byte_view(data)
    if len(view) < SCS_SHM_MIN_LEN:
        return None
    fmt_tag = _scs_format_tag(_U32.unpack_from(view, 52)[0])
    if view[0] == 0 or view[4] != 0:
        return TelemetryFrame(source="scs", is_race_on=False, format_tag=fmt_tag)

    retarder_steps, retarder_brake = _SCS_RETARDER_PACK.unpack_from(view, 76)
    gear = _I32.unpack_from(view, 504)[0]
    raw_max_rpm = finite_float(_F32.unpack_from(view, 740)[0])
    speed_ms, raw_rpm, user_throttle, user_brake, game_throttle, game_brake = (
        _SCS_PEDALS_PACK.unpack_from(view, 948)
    )
    park_brake = view[1566] != 0
    motor_brake = view[1567] != 0
    air_warn = view[1568] != 0
    air_emerg = view[1569] != 0

    brake = max(clamp_unit(user_brake), clamp_unit(game_brake))
    retarder_ratio = _compute_scs_retarder_ratio(retarder_brake, retarder_steps)
    air_load = 0.90 if air_emerg else (0.45 if air_warn else 0.0)
    max_rpm = raw_max_rpm if raw_max_rpm > 100.0 else 2500.0
    rpm = max(0.0, finite_float(raw_rpm))
    return TelemetryFrame(
        source="scs",
        is_race_on=True,
        speed_kmh=round(finite_float(abs(finite_float(speed_ms)) * 3.6), 1),
        rpm=rpm,
        max_rpm=max_rpm,
        gear=gear,
        throttle=max(clamp_unit(user_throttle), clamp_unit(game_throttle)),
        brake=brake,
        brake_pressure=clamp_unit(
            max(brake, retarder_ratio * 0.75, 0.55 if motor_brake else 0.0, air_load)
        ),
        abs_active=air_emerg,
        handbrake=park_brake,
        shift_light=(rpm / max_rpm) >= 0.88,
        kerb_vibration=clamp_unit(max(retarder_ratio * 0.35, 0.25 if motor_brake else 0.0)),
        abs_vibration=0.85 if air_emerg else (0.40 if air_warn else 0.0),
        impact_g=_parse_scs_impact_g(view),
        format_tag=fmt_tag,
    )
