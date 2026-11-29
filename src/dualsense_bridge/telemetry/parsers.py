"""Verified binary telemetry parsers: Forza, F1, AC/ACC/EVO, BeamNG, Codemasters, SCS (Layer 2c)."""

from __future__ import annotations

import math
import struct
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


def _as_byte_view(data: _BytesLike) -> memoryview:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"Telemetry payload must be bytes-like, got {type(data).__name__}")
    view = memoryview(data)
    if not view.c_contiguous:
        return memoryview(view.tobytes())
    return view if view.format == "B" and view.ndim == 1 else view.cast("B")


def _avg_abs_pair(a: float, b: float) -> float:
    return (abs(finite_float(a)) + abs(finite_float(b))) * 0.5


def _decode_forza_dash(data: memoryview, pkt_len: int) -> tuple[float, float, float, bool, int]:
    if pkt_len < FORZA_FM7_LEN:
        vx, vy, vz = (finite_float(v) for v in struct.unpack_from("<3f", data, 32))
        return finite_float(math.hypot(vx, vy, vz) * 3.6), 0.0, 0.0, False, 1
    dash_base = 244 if pkt_len == FORZA_FH456_LEN else 232
    speed_ms = finite_float(struct.unpack_from("<f", data, dash_base + 12)[0])
    accel_b, brake_b, _clutch_b, hb_b, gear_b = struct.unpack_from("<5B", data, dash_base + 71)
    return max(0.0, speed_ms * 3.6), accel_b / 255.0, brake_b / 255.0, hb_b > 20, int(gear_b)


def parse_forza_packet(data: _BytesLike) -> TelemetryFrame | None:
    """Parse Forza Sled (232B), FM7 (311B), FH4/5/6 (324B), or FM2023 (331B) UDP packet."""
    view = _as_byte_view(data)
    pkt_len = len(view)
    if pkt_len not in FORZA_VALID_LENGTHS:
        return None
    fmt_tag = _FORZA_FMT_TAGS[pkt_len]
    if struct.unpack_from("<i", view, 0)[0] <= 0:
        return TelemetryFrame(source="forza", is_race_on=False, format_tag=fmt_tag)

    max_rpm, _idle_rpm, cur_rpm = struct.unpack_from("<3f", view, 8)
    ax, ay, az = struct.unpack_from("<3f", view, 20)
    slip_fl, slip_fr, slip_rl, slip_rr = struct.unpack_from("<4f", view, 84)
    sr_fl, sr_fr, sr_rl, sr_rr = struct.unpack_from("<4f", view, 148)
    comb_fl, comb_fr, comb_rl, comb_rr = struct.unpack_from("<4f", view, 180)
    speed_kmh, throttle, brake, handbrake, gear = _decode_forza_dash(view, pkt_len)

    rpm = max(0.0, finite_float(cur_rpm))
    raw_max = finite_float(max_rpm, 8000.0)
    safe_max_rpm = raw_max if raw_max > 100.0 else 8000.0
    slip_f = clamp_unit(max(_avg_abs_pair(slip_fl, slip_fr), _avg_abs_pair(comb_fl, comb_fr)))
    slip_r = clamp_unit(max(_avg_abs_pair(slip_rl, slip_rr), _avg_abs_pair(comb_rl, comb_rr)))
    kerb_vib = clamp_unit(max(_avg_abs_pair(sr_fl, sr_fr), _avg_abs_pair(sr_rl, sr_rr)))
    impact_g = math.hypot(finite_float(ax), finite_float(ay), finite_float(az)) / 9.81
    return TelemetryFrame(
        source="forza",
        is_race_on=True,
        speed_kmh=round(speed_kmh, 1),
        rpm=rpm,
        max_rpm=safe_max_rpm,
        gear=gear,
        throttle=clamp_unit(throttle),
        brake=clamp_unit(brake),
        abs_active=brake > 0.35 and slip_f > 0.72,
        tc_active=throttle > 0.35 and slip_r > 0.72,
        handbrake=handbrake,
        shift_light=(rpm / safe_max_rpm) >= 0.88,
        wheel_slip_front=slip_f,
        wheel_slip_rear=slip_r,
        kerb_vibration=kerb_vib,
        impact_g=round(finite_float(impact_g), 2),
        format_tag=fmt_tag,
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
    pkt_fmt = int(struct.unpack_from("<H", view, 0)[0])
    pkt_id = view[6]
    player_idx = view[27]
    max_player_idx = 23 if pkt_fmt >= 2026 else 21
    valid_format = F1_MIN_PACKET_FORMAT <= pkt_fmt <= F1_MAX_PACKET_FORMAT
    if not valid_format or player_idx > max_player_idx:
        return None
    session_uid = int(struct.unpack_from("<Q", view, 7)[0])
    frame_id = int(struct.unpack_from("<I", view, 19)[0])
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
        car_idx_known = hdr.packet_id != F1_PACKET_MOTION_EX or hdr.player_car_index != 0
        car_changed = (
            car_idx_known
            and self._player_car_index is not None
            and self._player_car_index != hdr.player_car_index
        )
        if (
            self._session_uid is None
            or self._session_uid != hdr.session_uid
            or self._packet_format != hdr.packet_format
            or car_changed
        ):
            self._reset_volatile_state(reset_max_rpm=True)
            self._session_uid = hdr.session_uid
            self._packet_format = hdr.packet_format
            self._player_car_index = hdr.player_car_index if car_idx_known else None
            self._last_frame_id = hdr.frame_identifier
            return True
        if car_idx_known and self._player_car_index is None:
            self._player_car_index = hdr.player_car_index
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
        if self._slip_frame_id is None:
            return
        if ((frame_id - self._slip_frame_id) & 0xFFFFFFFF) > F1_SLIP_STALE_FRAME_GAP:
            self._slip_front = 0.0
            self._slip_rear = 0.0
            self._slip_frame_id = None

    def ingest(self, data: _BytesLike) -> TelemetryFrame | None:
        """Process an F1 UDP datagram (Packet 6 CarTelemetry, 7 CarStatus, or 13 MotionEx)."""
        view = _as_byte_view(data)
        hdr = parse_f1_header(view)
        if hdr is None:
            return None
        if hdr.packet_id == F1_PACKET_MOTION_EX:
            return self._ingest_motion_ex(view, hdr)
        if hdr.packet_id == F1_PACKET_CAR_STATUS:
            return self._ingest_car_status(view, hdr)
        if hdr.packet_id == F1_PACKET_CAR_TELEMETRY:
            return self._ingest_car_telemetry(view, hdr)
        return None

    def _ingest_car_status(self, data: memoryview, hdr: F1PacketHeader) -> TelemetryFrame | None:
        car_count = F1_CAR_COUNT_2026 if hdr.packet_format >= 2026 else F1_CAR_COUNT_LEGACY
        min_len = F1_HEADER_LEN + car_count * F1_CAR_STATUS_STRIDE
        if not (min_len <= len(data) <= F1_MAX_PACKET_LEN):
            return None
        if not self._sync_session(hdr):
            return None
        offset = F1_HEADER_LEN + hdr.player_car_index * F1_CAR_STATUS_STRIDE
        max_rpm = float(struct.unpack_from("<H", data, offset + 17)[0])
        if max_rpm > 100.0:
            self._max_rpm = max_rpm
        paused = data[offset + 54] != 0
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

    def _ingest_motion_ex(self, data: memoryview, hdr: F1PacketHeader) -> TelemetryFrame | None:
        # Packet 13 MotionEx: wheelSlipRatio[4] at header+64 (93), wheelSlipAngle[4] at +80 (109)
        if not (F1_MOTION_EX_MIN_LEN <= len(data) <= F1_MOTION_EX_MAX_LEN):
            return None
        if not self._sync_session(hdr) or self._network_paused:
            return None
        sr_rl, sr_rr, sr_fl, sr_fr = struct.unpack_from("<4f", data, F1_HEADER_LEN + 64)
        sa_rl, sa_rr, sa_fl, sa_fr = struct.unpack_from("<4f", data, F1_HEADER_LEN + 80)
        self._slip_rear = clamp_unit(max(_avg_abs_pair(sr_rl, sr_rr), _avg_abs_pair(sa_rl, sa_rr)))
        self._slip_front = clamp_unit(max(_avg_abs_pair(sr_fl, sr_fr), _avg_abs_pair(sa_fl, sa_fr)))
        self._slip_frame_id = hdr.frame_identifier
        if self._last_frame is None or self._last_telemetry_frame_id is None:
            return None
        gap = (hdr.frame_identifier - self._last_telemetry_frame_id) & 0xFFFFFFFF
        if gap > F1_SLIP_STALE_FRAME_GAP:
            self._last_frame = None
            self._last_telemetry_frame_id = None
            return None
        self._last_frame = replace(
            self._last_frame,
            max_rpm=self._max_rpm,
            wheel_slip_front=self._slip_front,
            wheel_slip_rear=self._slip_rear,
            abs_active=self._last_frame.brake > 0.3 and self._slip_front > 0.6,
            tc_active=self._last_frame.throttle > 0.3 and self._slip_rear > 0.6,
        )
        return self._last_frame

    def _ingest_car_telemetry(self, data: memoryview, hdr: F1PacketHeader) -> TelemetryFrame | None:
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
        speed = float(struct.unpack_from("<H", data, offset)[0])
        throttle, _steer, brake = struct.unpack_from("<3f", data, offset + 2)
        gear = int(struct.unpack_from("<b", data, offset + 15)[0])
        rpm = float(struct.unpack_from("<H", data, offset + 16)[0])
        # m_drs remains at +18 and m_revLightsPercent remains at +19 in F1 2026
        # (the 59B stride shrank m_engineTemperature at +38 from uint16 to uint8).
        rev_pct = int(data[offset + 19])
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
    data: memoryview, slip_f: float, slip_r: float, brake: float
) -> tuple[float, float, float, float, float, float, float, bool, bool]:
    max_rpm = 8500.0
    brake_pressure = clamp_unit(brake)
    kerb_vib = 0.0
    abs_vib = 0.0
    impact_g = 0.0
    tc_in_action = False
    abs_in_action = False
    if len(data) >= 592:
        raw_max = int(struct.unpack_from("<i", data, 588)[0])
        if raw_max > 100:
            max_rpm = float(raw_max)
    if len(data) >= 656:
        sr_fl, sr_fr, sr_rl, sr_rr = struct.unpack_from("<4f", data, 640)
        slip_f = max(slip_f, clamp_unit(_avg_abs_pair(sr_fl, sr_fr)))
        slip_r = max(slip_r, clamp_unit(_avg_abs_pair(sr_rl, sr_rr)))
    if len(data) >= 680:
        tc_act, abs_act = struct.unpack_from("<2i", data, 672)
        tc_in_action = int(tc_act) > 0
        abs_in_action = int(abs_act) > 0
    if len(data) >= 732:
        bp = struct.unpack_from("<4f", data, 716)
        max_bp = max(finite_float(x) for x in bp)
        if max_bp > 0.0:
            brake_pressure = clamp_unit(max_bp)
    if len(data) >= AC_PHYSICS_FULL_LEN:
        kerb_vib, slip_vib, g_vib, abs_vib = (
            clamp_unit(v) for v in struct.unpack_from("<4f", data, 784)
        )
        slip_r = max(slip_r, slip_vib)
        impact_g = g_vib * 3.0
    return (
        max_rpm,
        slip_f,
        slip_r,
        brake_pressure,
        kerb_vib,
        abs_vib,
        impact_g,
        tc_in_action,
        abs_in_action,
    )


def parse_ac_physics(
    data: _BytesLike, *, source: TelemetrySource = "ac_acc"
) -> TelemetryFrame | None:
    """Parse Assetto Corsa / ACC (Local\\acpmf_physics 800B) or AC EVO physics shared memory."""
    view = _as_byte_view(data)
    if len(view) < AC_PHYSICS_MIN_LEN:
        return None
    pkt_id = struct.unpack_from("<i", view, 0)[0]
    gas, brake = struct.unpack_from("<2f", view, 4)
    gear_raw, rpms = struct.unpack_from("<2i", view, 16)
    speed_kmh = finite_float(struct.unpack_from("<f", view, 28)[0])
    ws_fl, ws_fr, ws_rl, ws_rr = struct.unpack_from("<4f", view, 56)
    tc_val = finite_float(struct.unpack_from("<f", view, 204)[0])
    abs_val = finite_float(struct.unpack_from("<f", view, 252)[0])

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
    fields = struct.unpack_from("<I4sH2B7f2I3f16s16s", view, 0)
    gear = int(fields[3]) - 1  # OutGauge: 0=R, 1=N, 2=1st -> -1, 0, 1
    speed_ms = finite_float(fields[5])
    rpm = finite_float(fields[6])
    show_lights = int(fields[13])  # Exact offset 44
    throttle = clamp_unit(fields[14])
    brake = clamp_unit(fields[15])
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
    f = struct.unpack_from("<66f", view, 0)
    speed_ms = max(0.0, finite_float(f[7]))
    svs = tuple(abs(finite_float(f[idx])) for idx in (21, 22, 23, 24))
    avg_sv = sum(svs) * 0.25
    kerb_vib = clamp_unit(max(avg_sv, max(svs) * 0.6) / 2.0)

    ws_r = _avg_abs_pair(f[25], f[26])
    ws_f = _avg_abs_pair(f[27], f[28])
    slip_f = _compute_wheel_slip(ws_f, speed_ms)
    slip_r = _compute_wheel_slip(ws_r, speed_ms)

    throttle = clamp_unit(f[29])
    brake = clamp_unit(f[31])
    gear = _decode_codemasters_gear(f[33])
    impact_g = round(finite_float(math.hypot(finite_float(f[34]), finite_float(f[35]))), 2)
    rpm = max(0.0, finite_float(finite_float(f[37]) * 10.0))
    raw_max_rpm = finite_float(finite_float(f[63]) * 10.0)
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


def _parse_scs_impact_g(data: memoryview) -> float:
    if len(data) < 1904:
        return 0.0
    ax, ay, az = (finite_float(v) for v in struct.unpack_from("<3f", data, 1892))
    return round(finite_float(math.hypot(ax, ay, az) / 9.81), 2)


def parse_scs_telemetry(data: _BytesLike) -> TelemetryFrame | None:
    """Parse RenCloud scs-sdk-plugin (rev 12) Local\\SCSTelemetry SHM for ETS2 / ATS."""
    view = _as_byte_view(data)
    if len(view) < SCS_SHM_MIN_LEN:
        return None
    fmt_tag = _scs_format_tag(int(struct.unpack_from("<I", view, 52)[0]))
    if view[0] == 0 or view[4] != 0:
        return TelemetryFrame(source="scs", is_race_on=False, format_tag=fmt_tag)

    retarder_steps = int(struct.unpack_from("<I", view, 76)[0])
    retarder_brake = int(struct.unpack_from("<I", view, 108)[0])
    gear = int(struct.unpack_from("<i", view, 504)[0])
    raw_max_rpm = finite_float(struct.unpack_from("<f", view, 740)[0])
    speed_ms, raw_rpm = struct.unpack_from("<2f", view, 948)
    user_throttle, user_brake = struct.unpack_from("<2f", view, 960)
    game_throttle, game_brake = struct.unpack_from("<2f", view, 976)
    park_brake, motor_brake, air_warn, air_emerg = (view[idx] != 0 for idx in range(1566, 1570))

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
