"""Red-team independent spec, physics & concurrency tests for DualSense racing telemetry."""

from __future__ import annotations

import asyncio
import ctypes
import math
import pathlib
import random
import socket
import struct
import sys
from typing import Any, Literal

import pytest

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    TriggerOpcode,
)
from dualsense_bridge.telemetry.models import (
    TelemetryFrame,
    TelemetrySource,
    clamp_unit,
    finite_float,
    map_telemetry_to_output,
)
from dualsense_bridge.telemetry.parsers import (
    F1TelemetryAssembler,
    parse_ac_evo_physics,
    parse_ac_physics,
    parse_beamng_outgauge,
    parse_f1_header,
    parse_forza_packet,
)
from dualsense_bridge.telemetry.receivers import (
    TelemetryManager,
    _get_kernel32_shm,
    _get_winmm_timer,
    _PersistentWin32ShmView,
    _scoped_winmm_timer_period,
    drain_udp_socket,
    read_win32_shared_memory,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport

# =============================================================================
# INDEPENDENT OFFICIAL SIM BINARY PACKET ENCODERS (SPEC ORACLES)
# Built strictly from official sim wire/SHM documentation byte offsets.
# =============================================================================

ForzaVariant = Literal["sled", "fm7", "fh4", "fm2023"]
_FORZA_SIZES: dict[ForzaVariant, int] = {
    "sled": 232,
    "fm7": 311,
    "fh4": 324,
    "fm2023": 331,
}

# Official OutGauge (Live For Speed / BeamNG.drive) showLights bit flags
_OUTGAUGE_DL_SHIFT = 1 << 0
_OUTGAUGE_DL_FULLBEAM = 1 << 1
_OUTGAUGE_DL_HANDBRAKE = 1 << 2
_OUTGAUGE_DL_TC = 1 << 4
_OUTGAUGE_DL_OILWARN = 1 << 8
_OUTGAUGE_DL_ABS = 1 << 10


def encode_forza_packet(
    variant: ForzaVariant,
    *,
    is_race_on: int = 1,
    timestamp_ms: int = 10_000,
    max_rpm: float = 8500.0,
    idle_rpm: float = 950.0,
    current_rpm: float = 6400.0,
    accel_xyz: tuple[float, float, float] = (0.0, 0.0, 9.81),
    velocity_xyz: tuple[float, float, float] = (0.0, 0.0, 50.0),
    tire_slip_ratio: tuple[float, float, float, float] = (0.1, 0.1, 0.1, 0.1),
    surface_rumble: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    tire_slip_angle: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    tire_combined_slip: tuple[float, float, float, float] = (0.1, 0.1, 0.1, 0.1),
    dash_speed_ms: float = 50.0,
    accel: int = 200,
    brake: int = 0,
    clutch: int = 0,
    handbrake: int = 0,
    gear: int = 3,
) -> bytes:
    """Encode an official Turn 10 Forza Data Out packet from raw byte offsets."""
    size = _FORZA_SIZES[variant]
    buf = bytearray(size)
    # Sled section (0..231), shared across Sled, FM7, FH4/5, FM2023
    struct.pack_into("<iI", buf, 0, is_race_on, timestamp_ms)
    struct.pack_into("<3f", buf, 8, max_rpm, idle_rpm, current_rpm)
    struct.pack_into("<3f", buf, 20, *accel_xyz)
    struct.pack_into("<3f", buf, 32, *velocity_xyz)
    struct.pack_into("<4f", buf, 84, *tire_slip_ratio)
    struct.pack_into("<4f", buf, 148, *surface_rumble)
    struct.pack_into("<4f", buf, 164, *tire_slip_angle)
    struct.pack_into("<4f", buf, 180, *tire_combined_slip)

    if variant != "sled":
        # FH4/FH5 insert a 12-byte Horizon extension at offset 232..243; FM7/FM2023 start at 232
        dash_base = 244 if variant == "fh4" else 232
        struct.pack_into("<f", buf, dash_base + 12, dash_speed_ms)
        struct.pack_into("<5B", buf, dash_base + 71, accel, brake, clutch, handbrake, gear)
    return bytes(buf)


def encode_f1_header(
    *,
    packet_format: int,
    packet_id: int,
    player_car_index: int,
    session_uid: int = 0x1122334455667788,
    session_time: float = 12.5,
    frame_identifier: int = 100,
    overall_frame_identifier: int = 100,
    secondary_player_car_index: int = 255,
) -> bytes:
    """Encode the official 29-byte packed EA SPORTS F1 23/24/25/26 PacketHeader."""
    buf = bytearray(29)
    struct.pack_into(
        "<HBBBBBQfIIBB",
        buf,
        0,
        packet_format,
        packet_format % 100,
        1,
        0,
        1,
        packet_id,
        session_uid,
        session_time,
        frame_identifier,
        overall_frame_identifier,
        player_car_index,
        secondary_player_car_index,
    )
    return bytes(buf)


def encode_f1_car_telemetry(
    *,
    packet_format: int = 2024,
    player_car_index: int = 0,
    speed_kmh: int = 290,
    throttle: float = 0.85,
    steer: float = 0.0,
    brake: float = 0.0,
    clutch: int = 0,
    gear: int = 7,
    engine_rpm: int = 11_800,
    drs: int = 0,
    rev_lights_pct: int = 85,
    session_uid: int = 0x1122334455667788,
    frame_identifier: int = 100,
) -> bytes:
    """Encode a full official EA F1 PacketCarTelemetryData (PacketID=6)."""
    is_2026 = packet_format >= 2026
    car_count = 24 if is_2026 else 22
    stride = 59 if is_2026 else 60
    buf = bytearray(29 + car_count * stride + 3)
    buf[0:29] = encode_f1_header(
        packet_format=packet_format,
        packet_id=6,
        player_car_index=player_car_index,
        session_uid=session_uid,
        frame_identifier=frame_identifier,
    )
    # Populate decoy data in every non-player car slot to catch wrong-index bugs
    for idx in range(car_count):
        off = 29 + idx * stride
        if idx == player_car_index:
            struct.pack_into("<H", buf, off + 0, speed_kmh)
            struct.pack_into("<3f", buf, off + 2, throttle, steer, brake)
            buf[off + 14] = clutch
            struct.pack_into("<b", buf, off + 15, gear)
            struct.pack_into("<H", buf, off + 16, engine_rpm)
            buf[off + 18] = drs
            buf[off + 19] = rev_lights_pct
        else:
            struct.pack_into("<H", buf, off + 0, 55)
            struct.pack_into("<3f", buf, off + 2, 0.05, 0.0, 0.99)
            struct.pack_into("<b", buf, off + 15, 1)
            struct.pack_into("<H", buf, off + 16, 4000)
            buf[off + 18] = 1
            buf[off + 19] = 99
    return bytes(buf)


def encode_f1_car_status(
    *,
    packet_format: int = 2024,
    player_car_index: int = 0,
    traction_control: int = 1,
    anti_lock_brakes: int = 1,
    max_rpm: int = 11_500,
    idle_rpm: int = 3_500,
    network_paused: int = 0,
    session_uid: int = 0x1122334455667788,
    frame_identifier: int = 100,
) -> bytes:
    """Encode a full official EA F1 PacketCarStatusData (PacketID=7, 55B/car)."""
    car_count = 24 if packet_format >= 2026 else 22
    stride = 55
    buf = bytearray(29 + car_count * stride)
    buf[0:29] = encode_f1_header(
        packet_format=packet_format,
        packet_id=7,
        player_car_index=player_car_index,
        session_uid=session_uid,
        frame_identifier=frame_identifier,
    )
    off = 29 + player_car_index * stride
    buf[off + 0] = traction_control
    buf[off + 1] = anti_lock_brakes
    struct.pack_into("<HH", buf, off + 17, max_rpm, idle_rpm)
    buf[off + 54] = network_paused
    return bytes(buf)


def encode_f1_motion_ex(
    *,
    packet_format: int = 2024,
    player_car_index: int = 0,
    wheel_slip_ratio_rl_rr_fl_fr: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    wheel_slip_angle_rl_rr_fl_fr: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    session_uid: int = 0x1122334455667788,
    frame_identifier: int = 100,
) -> bytes:
    """Encode an official EA F1 PacketMotionExData (PacketID=13, 237B)."""
    buf = bytearray(237)
    buf[0:29] = encode_f1_header(
        packet_format=packet_format,
        packet_id=13,
        player_car_index=player_car_index,
        session_uid=session_uid,
        frame_identifier=frame_identifier,
    )
    # Official wheel array order in EA F1 UDP spec: [RL, RR, FL, FR]
    struct.pack_into("<4f", buf, 29 + 64, *wheel_slip_ratio_rl_rr_fl_fr)
    struct.pack_into("<4f", buf, 29 + 80, *wheel_slip_angle_rl_rr_fl_fr)
    return bytes(buf)


def encode_ac_physics(
    *,
    size: int = 800,
    packet_id: int = 10,
    gas: float = 0.5,
    brake: float = 0.0,
    fuel: float = 42.0,
    gear_raw: int = 4,  # Official AC/ACC: 0=R, 1=N, 2=1st, 3=2nd, 4=3rd
    rpms: int = 6800,
    steer_angle: float = 0.0,
    speed_kmh: float = 180.0,
    acc_g: tuple[float, float, float] = (0.0, 0.0, 0.0),
    wheel_slip: tuple[float, float, float, float] = (0.1, 0.1, 0.1, 0.1),
    tc: float = 0.0,
    abs_val: float = 0.0,
    current_max_rpm: int = 8500,
    slip_ratio: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    brake_pressure: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    kerb_vib: float = 0.0,
    slip_vib: float = 0.0,
    g_vib: float = 0.0,
    abs_vib: float = 0.0,
) -> bytes:
    """Encode an official Kunos AC/ACC SPageFilePhysics shared-memory struct."""
    buf = bytearray(size)
    if size >= 256:
        struct.pack_into("<i3f2i2f", buf, 0, packet_id, gas, brake, fuel, gear_raw, rpms,
                         steer_angle, speed_kmh)
        struct.pack_into("<3f", buf, 44, *acc_g)
        struct.pack_into("<4f", buf, 56, *wheel_slip)
        struct.pack_into("<f", buf, 204, tc)
        struct.pack_into("<f", buf, 252, abs_val)
    if size >= 592:
        struct.pack_into("<i", buf, 588, current_max_rpm)
    if size >= 656:
        struct.pack_into("<4f", buf, 640, *slip_ratio)
    if size >= 732:
        struct.pack_into("<4f", buf, 716, *brake_pressure)
    if size >= 800:
        struct.pack_into("<4f", buf, 784, kerb_vib, slip_vib, g_vib, abs_vib)
    return bytes(buf)


def encode_ac_graphics(*, packet_id: int = 10, status: int = 2) -> bytes:
    """Encode Kunos SPageFileGraphic header (0=AC_OFF, 1=AC_REPLAY, 2=AC_LIVE, 3=AC_PAUSE)."""
    buf = bytearray(256)
    struct.pack_into("<ii", buf, 0, packet_id, status)
    return bytes(buf)


def encode_beamng_outgauge(
    *,
    time_ms: int = 5000,
    car: bytes = b"beam",
    flags: int = 0,
    gear_raw: int = 4,  # 0=R, 1=N, 2=1st, 3=2nd, 4=3rd
    plid: int = 0,
    speed_ms: float = 35.0,
    rpm: float = 5200.0,
    turbo: float = 0.8,
    eng_temp: float = 92.0,
    fuel: float = 0.75,
    oil_pressure: float = 3.5,
    oil_temp: float = 98.0,
    dash_lights: int = 0xFFFF,
    show_lights: int = 0,
    throttle: float = 0.65,
    brake: float = 0.15,
    clutch: float = 0.0,
    display1: bytes = b"FUEL",
    display2: bytes = b"SPORT",
    outgauge_id: int | None = None,
) -> bytes:
    """Encode an official LFS / BeamNG.drive OutGauge UDP packet (92B or 96B)."""
    buf = bytearray(96 if outgauge_id is not None else 92)
    struct.pack_into(
        "<I4sH2B7f2I3f16s16s",
        buf,
        0,
        time_ms,
        car,
        flags,
        gear_raw,
        plid,
        speed_ms,
        rpm,
        turbo,
        eng_temp,
        fuel,
        oil_pressure,
        oil_temp,
        dash_lights,
        show_lights,
        throttle,
        brake,
        clutch,
        display1,
        display2,
    )
    if outgauge_id is not None:
        struct.pack_into("<i", buf, 92, outgauge_id)
    return bytes(buf)


# =============================================================================
# 1. FORZA DATA OUT INDEPENDENT SPEC TESTS
# =============================================================================


@pytest.mark.unit
class TestForzaTelemetryOracle:
    @pytest.mark.parametrize(
        ("variant", "expected_tag"),
        [
            ("sled", "forza_sled_232"),
            ("fm7", "forza_fm7_311"),
            ("fh4", "forza_fh456_324"),
            ("fm2023", "forza_fm2023_331"),
        ],
    )
    def test_forza_all_four_variants_active_and_idle(
        self, variant: ForzaVariant, expected_tag: str
    ) -> None:
        pkt = encode_forza_packet(
            variant,
            is_race_on=1,
            max_rpm=9000.0,
            current_rpm=7250.0,
            accel_xyz=(9.81, 0.0, 9.81),  # sqrt(2) * g ~= 1.41 g
            tire_slip_ratio=(0.90, 0.70, 0.30, 0.50),
            tire_combined_slip=(0.90, 0.70, 0.30, 0.50),
            dash_speed_ms=60.0,  # 216.0 km/h
            accel=204,  # 0.8
            brake=153,  # 0.6
            handbrake=25,
            gear=5,
        )
        frame = parse_forza_packet(pkt)
        assert frame is not None
        assert frame.source == "forza"
        assert frame.format_tag == expected_tag
        assert frame.is_race_on is True
        assert frame.rpm == pytest.approx(7250.0)
        assert frame.max_rpm == pytest.approx(9000.0)
        assert frame.wheel_slip_front == pytest.approx(0.80, abs=1e-4)
        assert frame.wheel_slip_rear == pytest.approx(0.40, abs=1e-4)
        assert frame.impact_g == pytest.approx(math.sqrt(2.0), abs=0.02)

        if variant != "sled":
            assert frame.speed_kmh == pytest.approx(216.0, abs=0.1)
            assert frame.throttle == pytest.approx(204 / 255.0, abs=1e-4)
            assert frame.brake == pytest.approx(153 / 255.0, abs=1e-4)
            assert frame.handbrake is True
            assert frame.gear == 5
            assert frame.abs_active is True  # brake 0.6 > 0.35 and slip_f 0.80 > 0.72
            assert frame.tc_active is False

        # IsRaceOn == 0 returns idle/auto-release frame
        paused = parse_forza_packet(encode_forza_packet(variant, is_race_on=0))
        assert paused is not None
        assert paused.is_race_on is False
        assert paused.format_tag == expected_tag

    def test_forza_non_standard_sizes_and_adversarial_floats(self) -> None:
        for bad_size in (0, 1, 64, 231, 233, 310, 312, 323, 325, 330, 332, 512, 1024):
            assert parse_forza_packet(bytes(bad_size)) is None

        # Handbrake threshold boundary (20 -> False, 21 -> True), negative values, zero maxRPM
        f_low = parse_forza_packet(
            encode_forza_packet(
                "fh4",
                max_rpm=0.0,
                current_rpm=-350.0,
                dash_speed_ms=-25.0,
                handbrake=20,
                gear=0,
            )
        )
        assert f_low is not None
        assert f_low.handbrake is False
        assert f_low.rpm == 0.0
        assert f_low.max_rpm >= 1000.0  # Safe non-zero floor
        assert f_low.speed_kmh == 0.0
        assert f_low.gear == 0

        # RPM > maxRPM (over-revving) and throttle wheelspin TC detection
        f_overrev = parse_forza_packet(
            encode_forza_packet(
                "fm2023",
                max_rpm=8000.0,
                current_rpm=9400.0,
                accel=255,
                brake=0,
                handbrake=21,
                tire_slip_ratio=(0.05, 0.05, -0.95, 0.85),
            )
        )
        assert f_overrev is not None
        assert f_overrev.rpm == pytest.approx(9400.0)
        assert f_overrev.rpm > f_overrev.max_rpm
        assert f_overrev.handbrake is True
        assert f_overrev.tc_active is True
        assert f_overrev.wheel_slip_rear == pytest.approx(0.90, abs=1e-4)

        # NaN / +Inf / -Inf floats in every float field MUST sanitize to finite values
        f_bad = parse_forza_packet(
            encode_forza_packet(
                "fm7",
                max_rpm=math.nan,
                current_rpm=math.inf,
                accel_xyz=(math.nan, math.inf, -math.inf),
                tire_slip_ratio=(math.nan, math.inf, -math.inf, math.nan),
                dash_speed_ms=math.nan,
            )
        )
        assert f_bad is not None
        assert math.isfinite(f_bad.rpm) and f_bad.rpm == 0.0
        assert math.isfinite(f_bad.max_rpm) and f_bad.max_rpm == 8000.0
        assert math.isfinite(f_bad.speed_kmh) and f_bad.speed_kmh == 0.0
        assert math.isfinite(f_bad.impact_g) and f_bad.impact_g == 0.0
        assert math.isfinite(f_bad.wheel_slip_front) and math.isfinite(f_bad.wheel_slip_rear)

    def test_bug_forza_sled_232b_extracts_speed_from_velocity_vector(self) -> None:
        """REAL BUG ORACLE: Sled (232B) carries VelocityX/Y/Z at offset 32..43 (m/s).

        Car moving at 50 m/s forward (180 km/h) in Sled format must NOT report 0.0 km/h.
        """
        pkt = encode_forza_packet("sled", velocity_xyz=(30.0, 0.0, 40.0))  # |v| = 50 m/s = 180 km/h
        frame = parse_forza_packet(pkt)
        assert frame is not None
        assert frame.speed_kmh == pytest.approx(180.0, abs=0.2)

    def test_bug_forza_extracts_tire_combined_slip_offset_180(self) -> None:
        """REAL BUG ORACLE: Official Forza TireCombinedSlip sits at offset 180..195.

        Pure lateral slip (TireSlipRatio=0 at offset 84, TireCombinedSlip=0.95 at offset 180)
        must be reflected in wheel_slip_front / wheel_slip_rear.
        """
        pkt = encode_forza_packet(
            "fm2023",
            tire_slip_ratio=(0.0, 0.0, 0.0, 0.0),
            tire_combined_slip=(0.95, 0.85, 0.90, 0.80),
        )
        frame = parse_forza_packet(pkt)
        assert frame is not None
        assert frame.wheel_slip_front == pytest.approx(0.90, abs=0.01)
        assert frame.wheel_slip_rear == pytest.approx(0.85, abs=0.01)


# =============================================================================
# 2. EA F1 23 / 24 / 25 / 26 INDEPENDENT SPEC TESTS
# =============================================================================


@pytest.mark.unit
class TestF1TelemetryOracle:
    @pytest.mark.parametrize("year", [2023, 2024, 2025])
    @pytest.mark.parametrize("player_idx", [0, 10, 21])
    def test_f1_23_24_25_all_player_indices_isolated_from_decoys(
        self, year: int, player_idx: int
    ) -> None:
        asm = F1TelemetryAssembler()
        pkt = encode_f1_car_telemetry(
            packet_format=year,
            player_car_index=player_idx,
            speed_kmh=312,
            throttle=0.92,
            brake=0.05,
            gear=8,
            engine_rpm=12_150,
            drs=1,
            rev_lights_pct=91,
        )
        frame = asm.ingest(pkt)
        assert frame is not None
        assert frame.source == "f1"
        assert frame.format_tag == f"f1_{year}_stride60"
        assert frame.speed_kmh == 312.0
        assert frame.rpm == 12_150.0
        assert frame.gear == 8
        assert frame.throttle == pytest.approx(0.92, abs=1e-4)
        assert frame.brake == pytest.approx(0.05, abs=1e-4)
        assert frame.shift_light is True

    @pytest.mark.parametrize("bad_idx", [22, 23, 255])
    def test_f1_legacy_rejects_out_of_range_player_index(self, bad_idx: int) -> None:
        hdr = encode_f1_header(packet_format=2025, packet_id=6, player_car_index=bad_idx)
        assert parse_f1_header(hdr) is None
        asm = F1TelemetryAssembler()
        assert asm.ingest(hdr + bytes(1400)) is None

    def test_f1_2026_24_car_59b_stride_and_bounds(self) -> None:
        asm = F1TelemetryAssembler()
        # Index 23 valid in 2026 24-car grid; DRS=1 at +18 with rev_pct=40 at +19 -> no shift light
        pkt_23 = encode_f1_car_telemetry(
            packet_format=2026,
            player_car_index=23,
            speed_kmh=338,
            engine_rpm=12_400,
            drs=1,
            rev_lights_pct=40,
            gear=-1,
        )
        frame = asm.ingest(pkt_23)
        assert frame is not None
        assert frame.format_tag == "f1_2026_stride59"
        assert frame.speed_kmh == 338.0
        assert frame.rpm == 12_400.0
        assert frame.gear == -1
        assert frame.shift_light is False

        # Index 24 and 255 rejected even in 2026
        for bad_idx in (24, 255):
            assert parse_f1_header(
                encode_f1_header(packet_format=2026, packet_id=6, player_car_index=bad_idx)
            ) is None

    def test_f1_packet_pairing_wheel_order_truncation_and_nan(self) -> None:
        asm = F1TelemetryAssembler()
        # Packet 13 arriving BEFORE Packet 6 stores slip, returns None until Packet 6 arrives
        # Official EA wheel order: [RL, RR, FL, FR] -> front lockup only!
        assert (
            asm.ingest(
                encode_f1_motion_ex(
                    packet_format=2025,
                    wheel_slip_ratio_rl_rr_fl_fr=(0.05, 0.05, -0.90, -0.80),
                )
            )
            is None
        )
        f1 = asm.ingest(
            encode_f1_car_telemetry(
                packet_format=2025, player_car_index=5, throttle=0.1, brake=0.85
            )
        )
        assert f1 is not None
        assert f1.wheel_slip_front == pytest.approx(0.85, abs=1e-4)
        assert f1.wheel_slip_rear == pytest.approx(0.05, abs=1e-4)
        assert f1.abs_active is True
        assert f1.tc_active is False

        # Packet 13 arriving AFTER Packet 6 immediately updates rear slip angle & clears front lock
        f2 = asm.ingest(
            encode_f1_motion_ex(
                packet_format=2025,
                wheel_slip_ratio_rl_rr_fl_fr=(0.0, 0.0, 0.0, 0.0),
                wheel_slip_angle_rl_rr_fl_fr=(0.88, 0.82, 0.10, 0.10),
            )
        )
        assert f2 is not None
        assert f2.wheel_slip_rear == pytest.approx(0.85, abs=1e-4)
        assert f2.wheel_slip_front == pytest.approx(0.10, abs=1e-4)
        assert f2.abs_active is False

        # Non-telemetry packet IDs (e.g. PacketID=0 Motion) ignored cleanly
        assert (
            asm.ingest(encode_f1_header(packet_format=2024, packet_id=0, player_car_index=0))
            is None
        )
        # Wrong old format year (<2023) and short headers rejected
        assert parse_f1_header(bytes(28)) is None
        assert parse_f1_header(
            encode_f1_header(packet_format=2022, packet_id=6, player_car_index=0)
        ) is None
        # Truncated Packet 13 (< 29+96=125B) and Packet 6 (< offset+20) rejected
        assert asm.ingest(
            encode_f1_header(packet_format=2024, packet_id=13, player_car_index=0) + bytes(95)
        ) is None
        assert asm.ingest(
            encode_f1_header(packet_format=2024, packet_id=6, player_car_index=0) + bytes(19)
        ) is None

        # NaN/Inf throttle & brake sanitize to 0.0 and never false-trigger ABS/TC
        bad_p6 = encode_f1_car_telemetry(
            packet_format=2024,
            player_car_index=0,
            throttle=math.inf,
            brake=math.nan,
            rev_lights_pct=87,
        )
        f_nan = asm.ingest(bad_p6)
        assert f_nan is not None
        assert f_nan.throttle == 0.0 and f_nan.brake == 0.0
        assert f_nan.abs_active is False and f_nan.tc_active is False
        assert f_nan.shift_light is False

    def test_bug_f1_header_rejects_bogus_future_format_year(self) -> None:
        """REAL BUG ORACLE: parse_f1_header has no upper bound on packet_format (accepts 65535!)."""
        for bogus_year in (2099, 9999, 0xFFFF):
            hdr = encode_f1_header(packet_format=bogus_year, packet_id=6, player_car_index=0)
            assert parse_f1_header(hdr) is None

    def test_bug_f1_assembler_pairs_packet7_car_status_max_rpm(self) -> None:
        """REAL BUG ORACLE: PacketID=7 (CarStatus) carries m_maxRPM (e.g. F2 8750 RPM).

        Assembler must pair Packet 7 with Packet 6 instead of permanently hardcoding 13500 RPM.
        """
        asm = F1TelemetryAssembler()
        asm.ingest(encode_f1_car_status(packet_format=2024, player_car_index=3, max_rpm=8750))
        frame = asm.ingest(
            encode_f1_car_telemetry(packet_format=2024, player_car_index=3, engine_rpm=8200)
        )
        assert frame is not None
        assert frame.max_rpm == pytest.approx(8750.0)

    def test_bug_f1_assembler_does_not_leak_stale_slip_across_sessions(self) -> None:
        """REAL BUG ORACLE: MotionEx slip & CarStatus max_rpm from Session A must not poison B."""
        asm = F1TelemetryAssembler()
        asm.ingest(
            encode_f1_motion_ex(
                packet_format=2024,
                wheel_slip_ratio_rl_rr_fl_fr=(0.0, 0.0, -0.95, -0.95),
                session_uid=0xAAAA,
                frame_identifier=500,
            )
        )
        # New session starts (different m_sessionUID); no MotionEx yet for Session B!
        frame_b = asm.ingest(
            encode_f1_car_telemetry(
                packet_format=2024,
                player_car_index=0,
                brake=0.85,
                session_uid=0xBBBB,
                frame_identifier=1,
            )
        )
        assert frame_b is not None
        assert frame_b.wheel_slip_front == 0.0
        assert frame_b.abs_active is False

        # Strict session-UID transition with MONOTONICALLY INCREASING frame_identifier (500 -> 501)
        # so frame_identifier < _last_frame_id cannot mask a broken m_sessionUID check!
        asm_mono = F1TelemetryAssembler()
        asm_mono.ingest(
            encode_f1_car_status(
                packet_format=2024,
                player_car_index=0,
                max_rpm=8750,
                session_uid=0xAAAA,
                frame_identifier=500,
            )
        )
        asm_mono.ingest(
            encode_f1_motion_ex(
                packet_format=2024,
                wheel_slip_ratio_rl_rr_fl_fr=(0.90, 0.90, -0.95, -0.95),
                session_uid=0xAAAA,
                frame_identifier=500,
            )
        )
        frame_a = asm_mono.ingest(
            encode_f1_car_telemetry(
                packet_format=2024,
                player_car_index=0,
                throttle=0.85,
                brake=0.85,
                session_uid=0xAAAA,
                frame_identifier=500,
            )
        )
        assert frame_a is not None
        assert frame_a.max_rpm == pytest.approx(8750.0)
        assert frame_a.wheel_slip_front == pytest.approx(0.95, abs=1e-4)
        assert frame_a.wheel_slip_rear == pytest.approx(0.90, abs=1e-4)
        assert frame_a.abs_active is True and frame_a.tc_active is True

        frame_b_mono = asm_mono.ingest(
            encode_f1_car_telemetry(
                packet_format=2024,
                player_car_index=0,
                throttle=0.85,
                brake=0.85,
                session_uid=0xBBBB,
                frame_identifier=501,
            )
        )
        assert frame_b_mono is not None
        assert frame_b_mono.wheel_slip_front == 0.0
        assert frame_b_mono.wheel_slip_rear == 0.0
        assert frame_b_mono.abs_active is False
        assert frame_b_mono.tc_active is False
        assert frame_b_mono.max_rpm == pytest.approx(13_500.0)

    def test_bug_f1_rejects_half_truncated_car_telemetry_struct(self) -> None:
        """REAL BUG ORACLE: A single CarTelemetryData struct is 60B (29+60=89B minimum for idx 0).

        A truncated 49-byte datagram cuts the player's own car struct in half and must be rejected.
        """
        asm = F1TelemetryAssembler()
        truncated_p6 = encode_f1_car_telemetry(packet_format=2024, player_car_index=0)[:49]
        assert asm.ingest(truncated_p6) is None


# =============================================================================
# 3. ASSETTO CORSA / ACC / AC EVO SHARED MEMORY SPEC & HANDLE LIFECYCLE TESTS
# =============================================================================


@pytest.mark.unit
class TestAssettoCorsaShmOracle:
    def test_ac_acc_and_ac_evo_exact_c_struct_layouts_and_progressive_sizes(self) -> None:
        assert parse_ac_physics(bytes(255)) is None

        # Minimum 256B AC1 layout (paused pkt_id=0, R gear=0 -> -1, negative/NaN fields sanitized)
        raw_256 = encode_ac_physics(
            size=256,
            packet_id=0,
            gas=math.nan,
            brake=math.inf,
            gear_raw=0,
            rpms=-100,
            speed_kmh=-42.0,
            wheel_slip=(0.4, 0.2, 0.1, 0.3),
        )
        f256 = parse_ac_physics(raw_256)
        assert f256 is not None
        assert f256.is_race_on is False
        assert f256.gear == -1
        assert f256.rpm == 0.0
        assert f256.speed_kmh == 0.0
        assert f256.throttle == 0.0 and f256.brake == 0.0
        assert f256.wheel_slip_front == pytest.approx(0.30, abs=1e-4)

        # 656B layout with slipRatio[4] at offset 640
        f656 = parse_ac_physics(
            encode_ac_physics(
                size=656, packet_id=5, wheel_slip=(0.1, 0.1, 0.1, 0.1),
                slip_ratio=(0.82, 0.78, 0.40, 0.50),
            )
        )
        assert f656 is not None and f656.wheel_slip_front == pytest.approx(0.80, abs=1e-4)

        # 732B layout with brakePressure[4] at offset 716 (with NaN lane)
        f732 = parse_ac_physics(
            encode_ac_physics(
                size=732, packet_id=6, brake=0.2, brake_pressure=(math.nan, 0.88, 0.3, 0.4)
            )
        )
        assert f732 is not None and f732.brake_pressure == pytest.approx(0.88, abs=1e-4)

        # Full 800B ACC layout (kerb/slip/g/abs vibrations at 784..799) + AC EVO parser
        raw_800 = encode_ac_physics(
            size=800,
            packet_id=42,
            gas=0.72,
            brake=0.65,
            gear_raw=5,  # 4th gear (5 - 1)
            rpms=7600,
            speed_kmh=228.4,
            tc=0.4,
            abs_val=1.0,
            brake_pressure=(0.91, 0.90, 0.65, 0.65),
            kerb_vib=0.55,
            slip_vib=0.70,
            g_vib=0.80,
            abs_vib=0.60,
        )
        f_acc = parse_ac_physics(raw_800)
        assert f_acc is not None
        assert f_acc.source == "ac_acc" and f_acc.format_tag == "ac_acc_800b"
        assert f_acc.is_race_on is True
        assert f_acc.gear == 4
        assert f_acc.rpm == 7600.0
        assert f_acc.speed_kmh == pytest.approx(228.4, abs=0.1)
        assert f_acc.tc_active is True and f_acc.abs_active is True
        assert f_acc.brake_pressure == pytest.approx(0.91, abs=1e-4)
        assert f_acc.kerb_vibration == pytest.approx(0.55, abs=1e-4)
        assert f_acc.abs_vibration == pytest.approx(0.60, abs=1e-4)
        assert f_acc.wheel_slip_rear == pytest.approx(0.70, abs=1e-4)
        assert f_acc.impact_g == pytest.approx(2.40, abs=0.02)

        f_evo = parse_ac_evo_physics(raw_800)
        assert f_evo is not None
        assert f_evo.source == "ac_evo" and f_evo.format_tag == "ac_evo_shm"

    def test_persistent_shm_handle_reuse_cleanup_and_absent_backoff(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Verify real Win32 read-only path never creates phantom SHM mappings
        if sys.platform == "win32":
            assert _get_kernel32_shm() is not None
            assert read_win32_shared_memory(r"Local\dualsense_absent_oracle_9999", 64) is None

        backing = ctypes.create_string_buffer(encode_ac_physics(packet_id=1), 800)
        ops: list[str] = []
        state = {"open_h": 0x1001, "view_ptr": ctypes.addressof(backing)}

        class _FakeK32:
            def OpenFileMappingW(self, _a: int, _inh: bool, _name: str) -> int:  # noqa: N802
                ops.append("open")
                return state["open_h"]

            def MapViewOfFile(  # noqa: N802
                self, _h: int, _a: int, _hi: int, _lo: int, _sz: int
            ) -> int:
                ops.append("map")
                return state["view_ptr"]

            def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
                ops.append("unmap")
                return True

            def CloseHandle(self, _h: int) -> bool:  # noqa: N802
                ops.append("close")
                return True

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _FakeK32()
        )

        # 1. Persistent view MUST NOT call OpenFileMapping/MapViewOfFile on every frame!
        view = _PersistentWin32ShmView(r"Local\acpmf_physics", 800, absent_probe_interval_s=0.5)
        for i in range(1, 21):
            struct.pack_into("<i", backing, 0, i)
            raw = view.read(now=10.0 + i * (1.0 / 60.0))
            assert raw is not None and int.from_bytes(raw[:4], "little", signed=True) == i
        assert view.is_mapped is True
        assert ops == ["open", "map"]

        # 2. Clean UnmapViewOfFile + CloseHandle on read error
        orig_string_at = ctypes.string_at
        monkeypatch.setattr(
            ctypes, "string_at", lambda *_a: (_ for _ in ()).throw(OSError("access violation"))
        )
        assert view.read(now=20.0) is None
        assert view.is_mapped is False
        assert ops == ["open", "map", "unmap", "close"]
        monkeypatch.setattr(ctypes, "string_at", orig_string_at)

        # 3. Reopen & explicit close() + edge close() branches (only view, only handle, empty)
        assert view.read(now=21.0) is not None
        view.close()
        assert ops.count("unmap") == 2 and ops.count("close") == 2
        view.close()  # Idempotent no-op
        # Exercise partial-state close branches safely
        view._view = 0x1234
        view._handle = None
        view.close()
        view._view = None
        view._handle = 0x5678
        view.close()

        # 4. Absent SHM backoff throttling: 30 polls at 60Hz (<0.5s) MUST NOT hammer OS!
        ops.clear()
        state["open_h"] = 0
        absent_view = _PersistentWin32ShmView(
            r"Local\acpmf_physics", 800, absent_probe_interval_s=0.5
        )
        for tick in range(30):
            assert absent_view.read(now=100.0 + tick * (1.0 / 60.0)) is None
        assert ops == ["open"]  # Exactly 1 probe in 0.483s, NOT 30!
        assert absent_view.read(now=100.51) is None  # Backoff window elapsed -> 2nd probe
        assert ops == ["open", "open"]

        # 5. MapViewOfFile failure closes leaked handle cleanly
        ops.clear()
        state["open_h"] = 0x2002
        state["view_ptr"] = 0
        assert absent_view.read(now=102.0) is None
        assert ops == ["open", "map", "close"]

        # 6. Standalone read_win32_shared_memory covers open=0, map=0, valid read, non-win32
        ops.clear()
        state["open_h"] = 0
        assert read_win32_shared_memory(r"Local\test", 64) is None
        assert ops == ["open"]

        ops.clear()
        state["open_h"] = 0x3003
        state["view_ptr"] = 0
        assert read_win32_shared_memory(r"Local\test", 64) is None
        assert ops == ["open", "map", "close"]

        ops.clear()
        state["view_ptr"] = ctypes.addressof(backing)
        got = read_win32_shared_memory(r"Local\test", 16)
        assert got is not None and len(got) == 16
        assert ops == ["open", "map", "unmap", "close"]

        monkeypatch.setattr(sys, "platform", "linux")
        assert read_win32_shared_memory(r"Local\test", 16) is None
        assert absent_view.read(now=200.0) is None

    def test_bug_persistent_shm_throttles_paused_zero_pkt_id_without_60hz_storm(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REAL BUG ORACLE: When AC/ACC is open in menus (packetId == 0), TelemetryManager
        closes the SHM view on every poll without advancing _next_probe_at, causing a 60 Hz
        OpenFileMappingW/MapViewOfFile/UnmapViewOfFile/CloseHandle storm!
        """
        backing = ctypes.create_string_buffer(encode_ac_physics(packet_id=0), 2000)
        open_calls = 0

        class _CountingK32:
            def OpenFileMappingW(self, _a: int, _inh: bool, _name: str) -> int:  # noqa: N802
                nonlocal open_calls
                open_calls += 1
                return 0x4004

            def MapViewOfFile(  # noqa: N802
                self, _h: int, _a: int, _hi: int, _lo: int, _sz: int
            ) -> int:
                return ctypes.addressof(backing)

            def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
                return True

            def CloseHandle(self, _h: int) -> bool:  # noqa: N802
                return True

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _CountingK32()
        )
        mgr = TelemetryManager(forza_port=-1, f1_port=-1, beamng_port=-1)
        try:
            # Simulate 20 rapid 60 Hz ticks (all within ~0.3s while AC sits in menu with pkt_id=0)
            for _ in range(20):
                mgr.poll_once()
            # Must throttle probes (at most 1 per SHM target = 3), NOT 60 open/map/close cycles!
            assert open_calls <= 3
        finally:
            asyncio.run(mgr.stop())

    def test_bug_ac_in_race_pause_via_acpmf_graphics_releases_triggers(self) -> None:
        """REAL BUG ORACLE: In real AC/ACC, pressing Pause freezes SPageFilePhysics.packetId
        at its last non-zero integer while Local\\acpmf_graphics.status transitions to AC_PAUSE (3).
        """
        shm_store: dict[str, bytes | None] = {
            r"Local\acpmf_physics": encode_ac_physics(packet_id=101, brake=0.9, abs_val=1.0),
            r"Local\acpmf_graphics": encode_ac_graphics(packet_id=101, status=2),  # AC_LIVE
            r"Local\acevo_pmf_physics": None,
        }
        mgr = TelemetryManager(
            forza_port=-1,
            f1_port=-1,
            beamng_port=-1,
            shm_reader=lambda name, _sz: shm_store.get(name),
        )
        f_live = mgr.poll_once()
        assert f_live is not None and f_live.is_race_on is True

        # Player pauses race: physics packetId stays frozen at 101, graphics status -> AC_PAUSE (3)
        shm_store[r"Local\acpmf_graphics"] = encode_ac_graphics(packet_id=102, status=3)
        f_paused = mgr.poll_once()
        assert f_paused is not None and f_paused.is_race_on is False


# =============================================================================
# 4. BEAMNG.DRIVE OUTGAUGE INDEPENDENT SPEC TESTS
# =============================================================================


@pytest.mark.unit
class TestBeamNgOutGaugeOracle:
    @pytest.mark.parametrize("outgauge_id", [None, 42])
    def test_beamng_outgauge_92b_and_96b_exact_spec_fields(self, outgauge_id: int | None) -> None:
        lights = (
            _OUTGAUGE_DL_SHIFT
            | _OUTGAUGE_DL_HANDBRAKE
            | _OUTGAUGE_DL_TC
            | _OUTGAUGE_DL_ABS
        )
        pkt = encode_beamng_outgauge(
            speed_ms=45.0,  # 162.0 km/h
            rpm=6350.0,
            turbo=1.25,
            gear_raw=5,  # 4th gear (5 - 1)
            show_lights=lights,
            throttle=0.82,
            brake=0.64,
            clutch=0.10,
            outgauge_id=outgauge_id,
        )
        expected_len = 96 if outgauge_id is not None else 92
        assert len(pkt) == expected_len
        assert struct.unpack_from("<I", pkt, 44)[0] == lights

        frame = parse_beamng_outgauge(pkt)
        assert frame is not None
        assert frame.source == "beamng"
        assert frame.format_tag == f"beamng_outgauge_{expected_len}b"
        assert frame.speed_kmh == pytest.approx(162.0, abs=0.1)
        assert frame.rpm == pytest.approx(6350.0)
        assert frame.gear == 4
        assert frame.throttle == pytest.approx(0.82, abs=1e-4)
        assert frame.brake == pytest.approx(0.64, abs=1e-4)
        assert frame.abs_active is True
        assert frame.tc_active is True
        assert frame.handbrake is True
        assert frame.shift_light is True
        assert frame.wheel_slip_front > 0.5 and frame.wheel_slip_rear > 0.5

    def test_beamng_individual_flags_truncation_and_nan_sanitization(self) -> None:
        assert parse_beamng_outgauge(bytes(91)) is None

        # Unrelated warning lights (fullbeam, oil warn) MUST NOT false-trigger ABS/TC/handbrake
        f_other = parse_beamng_outgauge(
            encode_beamng_outgauge(
                show_lights=_OUTGAUGE_DL_FULLBEAM | _OUTGAUGE_DL_OILWARN,
                speed_ms=math.nan,
                rpm=-250.0,
                throttle=math.inf,
                brake=-math.inf,
                gear_raw=0,  # Reverse -> -1
            )
        )
        assert f_other is not None
        assert f_other.gear == -1
        assert f_other.speed_kmh == 0.0 and f_other.rpm == 0.0
        assert f_other.throttle == 0.0 and f_other.brake == 0.0
        assert not (
            f_other.abs_active or f_other.tc_active or f_other.handbrake or f_other.shift_light
        )

        for flag, attr in (
            (_OUTGAUGE_DL_ABS, "abs_active"),
            (_OUTGAUGE_DL_TC, "tc_active"),
            (_OUTGAUGE_DL_HANDBRAKE, "handbrake"),
            (_OUTGAUGE_DL_SHIFT, "shift_light"),
        ):
            frame = parse_beamng_outgauge(encode_beamng_outgauge(show_lights=flag))
            assert frame is not None and getattr(frame, attr) is True


# =============================================================================
# 5. INDEPENDENT PHYSICS-TO-HAPTICS MONOTONICITY & SAFETY ORACLES
# =============================================================================


@pytest.mark.unit
class TestPhysicsToHapticsOracle:
    def test_brake_progressive_and_abs_escalation_monotonicity(self) -> None:
        # 1. Progressive hydraulic brake ramp (no ABS): peak zone force monotonically increases
        prev_peak = -1
        for pressure in (0.10, 0.25, 0.50, 0.75, 1.00):
            cmd = map_telemetry_to_output(
                TelemetryFrame(source="ac_acc", brake=pressure, brake_pressure=pressure)
            )
            assert cmd.left_trigger is not None
            assert cmd.left_trigger.mode == "feedback"
            assert cmd.left_trigger.zones is not None and len(cmd.left_trigger.zones) == 10
            # Zones ramp monotonically across trigger travel (0 -> 9)
            assert list(cmd.left_trigger.zones) == sorted(cmd.left_trigger.zones)
            peak = cmd.left_trigger.zones[-1]
            assert peak >= prev_peak
            prev_peak = peak
        assert prev_peak == 8

        # 2. Brake slip / ABS escalation: strength & frequency monotonically non-decreasing
        prev_strength = -1
        prev_freq = -1
        for slip in (0.66, 0.75, 0.85, 0.95, 1.00):
            cmd = map_telemetry_to_output(
                TelemetryFrame(
                    source="forza", brake=0.85, wheel_slip_front=slip, abs_active=False
                )
            )
            assert cmd.left_trigger is not None
            assert cmd.left_trigger.mode == "vibration"
            assert cmd.left_trigger.encode()[0] == TriggerOpcode.VIBRATION
            assert cmd.left_trigger.strength >= prev_strength
            assert cmd.left_trigger.frequency >= prev_freq
            prev_strength = cmd.left_trigger.strength
            prev_freq = cmd.left_trigger.frequency
        assert prev_strength == 8

        # abs_vibration alone triggers vibration even without brake pedal or abs_active flag
        cmd_absvib = map_telemetry_to_output(
            TelemetryFrame(source="ac_acc", abs_vibration=0.65, shift_light=True)
        )
        assert cmd_absvib.left_trigger is not None
        assert cmd_absvib.left_trigger.mode == "vibration"
        assert cmd_absvib.lightbar_rgb == (239, 68, 68)

    def test_throttle_wheelspin_tc_kerb_and_speed_monotonicity(self) -> None:
        # 1. Rear wheelspin / TC escalation drives R2 monotonically
        prev_s, prev_f = -1, -1
        for slip_r in (0.66, 0.78, 0.90, 1.00):
            cmd = map_telemetry_to_output(
                TelemetryFrame(source="f1", throttle=0.85, wheel_slip_rear=slip_r, tc_active=True)
            )
            assert cmd.right_trigger is not None
            assert cmd.right_trigger.mode == "vibration"
            assert cmd.right_trigger.strength >= prev_s
            assert cmd.right_trigger.frequency >= prev_f
            prev_s, prev_f = cmd.right_trigger.strength, cmd.right_trigger.frequency
        assert prev_s == 8

        # 2. High-speed curb/rumble drives R2 vibration + motor intensity monotonically
        prev_ml, prev_mr, prev_rs = -1, -1, -1
        for kerb in (0.20, 0.45, 0.75, 1.00):
            cmd = map_telemetry_to_output(
                TelemetryFrame(source="ac_acc", speed_kmh=220.0, kerb_vibration=kerb)
            )
            assert cmd.right_trigger is not None
            assert cmd.right_trigger.mode == "vibration"
            assert cmd.right_trigger.strength >= prev_rs
            assert cmd.motor_left >= prev_ml and cmd.motor_right >= prev_mr
            assert cmd.enable_rumble is True
            prev_ml, prev_mr, prev_rs = cmd.motor_left, cmd.motor_right, cmd.right_trigger.strength
        assert prev_ml > 0 and prev_mr > 0

        # 3. Clean-grip speed weight on R2 monotonically non-decreasing with speed
        prev_sw = -1
        for spd in (0.0, 90.0, 180.0, 260.0, 350.0):
            cmd = map_telemetry_to_output(TelemetryFrame(source="forza", speed_kmh=spd))
            assert cmd.right_trigger is not None and cmd.right_trigger.mode == "feedback"
            assert cmd.right_trigger.strength >= prev_sw
            prev_sw = cmd.right_trigger.strength
        assert prev_sw == 4

    def test_paused_off_race_resets_triggers_and_lightbar_regimes(self) -> None:
        # Paused frame MUST release triggers to OFF (0x05) even with extreme leftover inputs
        cmd_off = map_telemetry_to_output(
            TelemetryFrame(
                source="forza",
                is_race_on=False,
                abs_active=True,
                tc_active=True,
                brake=1.0,
                throttle=1.0,
                wheel_slip_front=1.0,
                wheel_slip_rear=1.0,
                kerb_vibration=1.0,
                impact_g=10.0,
            )
        )
        assert cmd_off.left_trigger is not None
        assert cmd_off.right_trigger is not None
        assert cmd_off.left_trigger.encode()[0] == TriggerOpcode.OFF
        assert cmd_off.right_trigger.encode()[0] == TriggerOpcode.OFF
        assert cmd_off.motor_left == 0 and cmd_off.motor_right == 0
        assert cmd_off.enable_rumble is True

        # Lightbar regimes: handbrake cyan, emerald low RPM, amber high RPM, red shift, max_rpm<=100
        assert map_telemetry_to_output(
            TelemetryFrame(source="forza", handbrake=True, rpm=7900, shift_light=True)
        ).lightbar_rgb == (56, 189, 248)
        assert map_telemetry_to_output(
            TelemetryFrame(source="forza", rpm=2500, max_rpm=8000)
        ).lightbar_rgb == (16, 185, 129)
        assert map_telemetry_to_output(
            TelemetryFrame(source="forza", rpm=6000, max_rpm=8000)
        ).lightbar_rgb == (245, 158, 11)
        assert map_telemetry_to_output(
            TelemetryFrame(source="forza", rpm=7300, max_rpm=0.0)
        ).lightbar_rgb == (239, 68, 68)

    def test_extreme_nan_inf_negative_inputs_never_violate_uint8_or_opcode_safety(self) -> None:
        # Helpers
        assert finite_float(math.nan, 4.2) == 4.2
        assert finite_float(math.inf, -1.0) == -1.0
        assert clamp_unit(-5.0) == 0.0 and clamp_unit(5.0) == 1.0 and clamp_unit(math.nan) == 0.0

        rng = random.Random(20261128)  # noqa: S311
        extremes = (
            math.nan,
            math.inf,
            -math.inf,
            0.0,
            -0.0,
            -1e30,
            -1.0,
            0.5,
            1.0,
            1e30,
        )
        blocked_opcodes = DANGEROUS_TRIGGER_OPCODES | DEPRECATED_TRIGGER_OPCODES
        for _ in range(300):
            frame = TelemetryFrame(
                source=rng.choice(("forza", "f1", "ac_acc", "ac_evo", "beamng")),
                is_race_on=rng.choice((True, False)),
                speed_kmh=rng.choice(extremes),
                rpm=rng.choice(extremes),
                max_rpm=rng.choice(extremes),
                gear=rng.choice((-5, -1, 0, 1, 8, 999)),
                throttle=rng.choice(extremes),
                brake=rng.choice(extremes),
                brake_pressure=rng.choice(extremes),
                abs_active=rng.choice((True, False)),
                tc_active=rng.choice((True, False)),
                handbrake=rng.choice((True, False)),
                shift_light=rng.choice((True, False)),
                wheel_slip_front=rng.choice(extremes),
                wheel_slip_rear=rng.choice(extremes),
                kerb_vibration=rng.choice(extremes),
                abs_vibration=rng.choice(extremes),
                impact_g=rng.choice(extremes),
            )
            cmd = map_telemetry_to_output(frame)
            assert 0 <= cmd.motor_left <= 255
            assert 0 <= cmd.motor_right <= 255
            assert cmd.lightbar_rgb is not None
            assert all(0 <= c <= 255 for c in cmd.lightbar_rgb)
            assert cmd.left_trigger is not None and cmd.right_trigger is not None
            l_bytes = cmd.left_trigger.encode()
            r_bytes = cmd.right_trigger.encode()
            assert len(l_bytes) == 11 and len(r_bytes) == 11
            assert l_bytes[0] not in blocked_opcodes and r_bytes[0] not in blocked_opcodes

    def test_bug_non_finite_pos_inf_max_rpm_falls_back_cleanly(self) -> None:
        """REAL BUG ORACLE: max_rpm=+inf satisfies `max_rpm > 100.0`, dividing rpm/+inf == 0.0
        and wrongly emitting emerald idle instead of falling back to 8000 RPM red shift light.
        """
        cmd = map_telemetry_to_output(
            TelemetryFrame(source="forza", rpm=7500.0, max_rpm=math.inf)
        )
        assert cmd.lightbar_rgb == (239, 68, 68)


# =============================================================================
# 6. RECEIVER CONCURRENCY, TIMING & ENGINE INTEGRATION ORACLES
# =============================================================================


@pytest.mark.integration
class TestTelemetryReceiverConcurrencyOracle:
    def test_real_loopback_udp_drain_max_packets_cap_and_oserror(self) -> None:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rx.bind(("127.0.0.1", 0))
            rx.setblocking(False)
            port = int(rx.getsockname()[1])
            # Burst flood 120 datagrams into live loopback socket
            for i in range(120):
                tx.sendto(struct.pack("<I", i), ("127.0.0.1", port))

            # First drain capped strictly at 64 so burst never starves polling loop
            batch1 = drain_udp_socket(rx, max_packets=64)
            assert len(batch1) == 64
            batch2 = drain_udp_socket(rx, max_packets=64)
            assert 1 <= len(batch2) <= 56
        finally:
            tx.close()
            rx.close()

        # OSError during recvfrom stops cleanly and preserves packets already drained
        class _FlakySocket:
            def __init__(self) -> None:
                self.calls = 0

            def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
                self.calls += 1
                if self.calls == 1:
                    return b"ok", ("127.0.0.1", 9999)
                raise OSError("WSAEMSGSIZE")

        assert drain_udp_socket(_FlakySocket(), max_packets=8) == [b"ok"]  # type: ignore[arg-type]

    def test_winmm_timer_scoped_lifecycle_and_poll_loop_deadline_catchup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if sys.platform == "win32":
            assert _get_winmm_timer() is not None

        calls: list[tuple[str, int]] = []

        class _FakeWinmm:
            def timeBeginPeriod(self, p: int) -> int:  # noqa: N802
                calls.append(("begin", p))
                return 0

            def timeEndPeriod(self, p: int) -> int:  # noqa: N802
                calls.append(("end", p))
                return 0

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_winmm_timer", lambda: _FakeWinmm()
        )
        with _scoped_winmm_timer_period(1) as active:
            assert active is True
        assert calls == [("begin", 1), ("end", 1)]

        # OSError and non-win32 yield False without crashing
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_winmm_timer",
            lambda: (_ for _ in ()).throw(OSError("winmm unavailable")),
        )
        with _scoped_winmm_timer_period(1) as err_active:
            assert err_active is False

        monkeypatch.setattr(sys, "platform", "linux")
        with _scoped_winmm_timer_period(1) as linux_active:
            assert linux_active is False

        # Re-enable fake winmm and verify TelemetryManager._poll_loop pairs begin/end on stop()
        # AND exercises the deadline catch-up branch (delay <= -3 * interval) + clean loop exit
        calls.clear()
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_winmm_timer", lambda: _FakeWinmm()
        )

        async def _run() -> int:
            mgr = TelemetryManager(
                forza_port=-1,
                f1_port=-1,
                beamng_port=-1,
                codemasters_port=-1,
                shm_reader=lambda _n, _s: None,
            )
            fake_clock = [100.0]
            ticks = 0

            def _fake_perf() -> float:
                return fake_clock[0]

            def _slow_poll() -> TelemetryFrame | None:
                nonlocal ticks
                ticks += 1
                if ticks == 1:
                    # Simulate severe stall > 3 * interval to trigger deadline reset branch
                    fake_clock[0] += 0.50
                elif ticks == 3:
                    # Clean natural exit from while self._running loop
                    mgr._running = False
                else:
                    fake_clock[0] += 0.001
                return None

            monkeypatch.setattr(
                "dualsense_bridge.telemetry.receivers.time.perf_counter", _fake_perf
            )
            monkeypatch.setattr(mgr, "poll_once", _slow_poll)
            await mgr.start(poll_hz=60.0)
            assert mgr._task is not None
            await asyncio.wait_for(mgr._task, timeout=1.0)
            await mgr.stop()
            return ticks

        assert asyncio.run(_run()) == 3
        assert calls == [("begin", 1), ("end", 1)]

    def test_manager_start_stop_restart_zero_leaks_and_engine_integration(
        self, tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        async def _run() -> None:
            blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            blocker.bind(("127.0.0.1", 0))
            busy_port = int(blocker.getsockname()[1])
            try:
                mgr_bind = TelemetryManager(
                    forza_port=busy_port,
                    f1_port=0,
                    beamng_port=-1,
                    codemasters_port=-1,
                    shm_reader=lambda _n, _s: None,
                )
                await mgr_bind.stop()  # Stop before start is idempotent
                st1 = await mgr_bind.start(poll_hz=60.0)
                assert mgr_bind.is_running is True
                assert "f1" in mgr_bind.bound_ports and "beamng" not in mgr_bind.bound_ports
                assert any("forza" in w for w in st1["warnings"])
                opened_socks = list(mgr_bind._sockets.values())
                f1_port = mgr_bind.bound_ports["f1"]

                # Double start is idempotent
                await mgr_bind.start(poll_hz=60.0)
                assert mgr_bind.bound_ports["f1"] == f1_port

                await mgr_bind.stop()
                await mgr_bind.stop()
                assert mgr_bind.is_running is False
                assert mgr_bind._task is None
                assert all(s.fileno() == -1 for s in opened_socks)

                # Clean restart + stop with zero leaked sockets/tasks
                tasks_before = len(asyncio.all_tasks())
                await mgr_bind.start(poll_hz=60.0)
                mgr_bind.simulate_frame("forza")
                await mgr_bind.stop()
                assert len(asyncio.all_tasks()) == tasks_before
            finally:
                blocker.close()

            # Live engine + UDP Forza/F1/BeamNG + SHM AC/EVO + flaky callback isolation
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path, os_build=19045)
            shm_data: dict[str, bytes | None] = {
                r"Local\acpmf_physics": None,
                r"Local\acevo_pmf_physics": None,
            }
            fail_once = [True]

            def _wrapped_cb(frame: TelemetryFrame, cmd: Any) -> None:
                if fail_once[0]:
                    fail_once[0] = False
                    raise RuntimeError("injected downstream fault")
                engine._handle_telemetry_frame(frame, cmd)

            mgr = TelemetryManager(
                on_frame=_wrapped_cb,
                forza_port=0,
                f1_port=0,
                beamng_port=0,
                codemasters_port=-1,
                shm_reader=lambda n, _s: shm_data.get(n),
            )
            await mgr.start(poll_hz=60.0)
            try:
                # Callback exception logged as warning, never crashes manager
                with caplog.at_level("WARNING"):
                    assert mgr.ingest_raw_udp("f1", encode_f1_car_telemetry()) is not None
                assert any("on_frame callback failed" in r.message for r in caplog.records)
                assert mgr._task is not None and not mgr._task.done()

                # Stop background task temporarily to test deterministic poll_once behavior
                mgr._task.cancel()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    # Forza active + F1 ignored packet -> Forza NOT double-dispatched
                    sender.sendto(
                        encode_forza_packet(
                            "fh4", dash_speed_ms=55.0, brake=210,
                            tire_slip_ratio=(0.9, 0.9, 0.2, 0.2),
                        ),
                        ("127.0.0.1", mgr.bound_ports["forza"]),
                    )
                    sender.sendto(
                        encode_f1_header(packet_format=2024, packet_id=0, player_car_index=0),
                        ("127.0.0.1", mgr.bound_ports["f1"]),
                    )
                    sender.sendto(
                        encode_beamng_outgauge(show_lights=_OUTGAUGE_DL_ABS),
                        ("127.0.0.1", mgr.bound_ports["beamng"]),
                    )
                await asyncio.sleep(0.02)
                mgr.poll_once()
                st = mgr.get_status()
                assert st["packets_by_source"]["forza"] == 1
                assert st["packets_by_source"]["beamng"] == 1
                assert engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"

                # Forza IsRaceOn=0 -> immediate OFF trigger auto-release
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(
                        encode_forza_packet("fh4", is_race_on=0),
                        ("127.0.0.1", mgr.bound_ports["forza"]),
                    )
                await asyncio.sleep(0.02)
                mgr.poll_once()
                snap_paused = engine.get_snapshot()
                assert snap_paused["arbitration"]["label"] == "telemetry:forza:paused"
                assert snap_paused["output"]["left_trigger"]["mode"] == "off"
                assert snap_paused["output"]["right_trigger"]["mode"] == "off"

                # Direct malformed UDP returns None
                assert mgr.ingest_raw_udp("forza", b"bad") is None
                assert mgr.ingest_raw_udp("beamng", b"bad") is None

                # Live F1 valid packet over UDP
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(
                        encode_f1_car_telemetry(packet_format=2026, player_car_index=2),
                        ("127.0.0.1", mgr.bound_ports["f1"]),
                    )
                await asyncio.sleep(0.02)
                f_f1 = mgr.poll_once()
                assert f_f1 is not None and f_f1.source == "f1"

                # Corrupt short SHM with pkt_id > 0 must NOT poison deduplication state
                shm_data[r"Local\acpmf_physics"] = struct.pack("<i", 15) + bytes(20)
                assert mgr.poll_once() is None
                shm_data[r"Local\acpmf_physics"] = encode_ac_physics(packet_id=15, kerb_vib=0.5)
                f_ac = mgr.poll_once()
                assert f_ac is not None and f_ac.source == "ac_acc"
                assert mgr.poll_once() is None  # Same pkt_id deduplicated
                # Short <4B SHM while active emits pause; subsequent None doesn't repeat
                shm_data[r"Local\acpmf_physics"] = b"\x00"
                f_ac_pause = mgr.poll_once()
                assert f_ac_pause is not None and f_ac_pause.is_race_on is False
                shm_data[r"Local\acpmf_physics"] = encode_ac_physics(packet_id=0)
                assert mgr.poll_once() is None  # Already inactive

                # AC EVO active -> pkt_id=0 pause -> active -> None pause
                shm_data[r"Local\acpmf_physics"] = None
                shm_data[r"Local\acevo_pmf_physics"] = encode_ac_physics(packet_id=7)
                f_evo = mgr.poll_once()
                assert f_evo is not None and f_evo.source == "ac_evo"
                shm_data[r"Local\acevo_pmf_physics"] = encode_ac_physics(packet_id=0)
                f_evo_p = mgr.poll_once()
                assert f_evo_p is not None and f_evo_p.is_race_on is False
                shm_data[r"Local\acevo_pmf_physics"] = encode_ac_physics(packet_id=8)
                assert mgr.poll_once() is not None
                shm_data[r"Local\acevo_pmf_physics"] = None
                f_evo_closed = mgr.poll_once()
                assert f_evo_closed is not None and f_evo_closed.is_race_on is False

                # simulate_frame across all 5 sources
                sources: tuple[TelemetrySource, ...] = ("forza", "f1", "ac_acc", "ac_evo", "beamng")
                for src in sources:
                    sim_f, sim_cmd = mgr.simulate_frame(src, rpm=7600.0, max_rpm=8000.0)
                    assert sim_f.source == src and sim_f.shift_light is True
                    assert sim_cmd.left_trigger is not None
                sim_off, cmd_off = mgr.simulate_frame("forza", is_race_on=False, max_rpm=0.0)
                assert sim_off.shift_light is False and cmd_off.left_trigger is not None
                assert cmd_off.left_trigger.mode == "off"
            finally:
                await mgr.stop()
                await engine.stop()

        asyncio.run(_run())

    def test_bug_trailing_malformed_udp_datagram_must_not_drop_valid_forza_pause(self) -> None:
        """REAL BUG ORACLE: poll_once() only inspects packets[-1] for Forza/BeamNG.

        A single stray malformed UDP datagram arriving after a valid Forza IsRaceOn=0 packet
        in the same tick silently drops the pause auto-release!
        """
        async def _run() -> TelemetryFrame | None:
            mgr = TelemetryManager(
                forza_port=0,
                f1_port=-1,
                beamng_port=-1,
                codemasters_port=-1,
                shm_reader=lambda _n, _s: None,
            )
            await mgr.start(poll_hz=60.0)
            try:
                assert mgr._task is not None
                mgr._task.cancel()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(
                        encode_forza_packet("fh4", is_race_on=0),
                        ("127.0.0.1", mgr.bound_ports["forza"]),
                    )
                    sender.sendto(b"corrupt-stray-udp", ("127.0.0.1", mgr.bound_ports["forza"]))
                await asyncio.sleep(0.02)
                return mgr.poll_once()
            finally:
                await mgr.stop()

        frame = asyncio.run(_run())
        assert frame is not None and frame.is_race_on is False
