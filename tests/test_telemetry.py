"""Unit & integration tests for Racing Telemetry (Forza, F1 24/25/26, AC/ACC/EVO, BeamNG)."""

from __future__ import annotations

import asyncio
import ctypes
import math
import pathlib
import random
import socket
import struct
import sys
from typing import Any

import pytest

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.protocol.constants import TriggerOpcode
from dualsense_bridge.telemetry.models import (
    TelemetryFrame,
    TelemetrySource,
    clamp_unit,
    finite_float,
    map_telemetry_to_output,
)
from dualsense_bridge.telemetry.parsers import (
    AC_PHYSICS_FULL_LEN,
    BEAMNG_LIGHT_ABS,
    BEAMNG_LIGHT_HANDBRAKE,
    BEAMNG_LIGHT_SHIFT,
    BEAMNG_LIGHT_TC,
    F1_CAR_STRIDE_2026,
    F1_CAR_STRIDE_LEGACY,
    F1_HEADER_LEN,
    F1_PACKET_CAR_TELEMETRY,
    F1_PACKET_MOTION_EX,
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
    drain_udp_socket,
    read_win32_shared_memory,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport


def _make_forza_packet(
    length: int,
    *,
    is_race_on: int = 1,
    rpm: float = 6500.0,
    max_rpm: float = 8000.0,
    speed_ms: float = 50.0,
    accel: int = 200,
    brake: int = 180,
    handbrake: int = 0,
    gear: int = 4,
    slip_f: float = 0.85,
    slip_r: float = 0.20,
) -> bytes:
    buf = bytearray(length)
    struct.pack_into("<i", buf, 0, is_race_on)
    struct.pack_into("<3f", buf, 8, max_rpm, 900.0, rpm)
    struct.pack_into("<3f", buf, 20, 4.9, 0.0, 9.81)
    struct.pack_into("<4f", buf, 84, slip_f, slip_f, slip_r, slip_r)
    if length >= 311:
        base = 244 if length == 324 else 232
        struct.pack_into("<f", buf, base + 12, speed_ms)
        struct.pack_into("<5B", buf, base + 71, accel, brake, 0, handbrake, gear)
    return bytes(buf)


def _make_f1_packet6(
    pkt_format: int,
    *,
    player_idx: int = 2,
    speed: int = 285,
    rpm: int = 12100,
    drs: int = 0,
    rev_pct: int = 92,
) -> bytes:
    is_2026 = pkt_format >= 2026
    stride = F1_CAR_STRIDE_2026 if is_2026 else F1_CAR_STRIDE_LEGACY
    car_count = 24 if is_2026 else 22
    buf = bytearray(F1_HEADER_LEN + car_count * stride + 3)
    struct.pack_into("<H", buf, 0, pkt_format)
    buf[6] = F1_PACKET_CAR_TELEMETRY
    buf[27] = player_idx
    off = F1_HEADER_LEN + player_idx * stride
    struct.pack_into("<H", buf, off, speed)
    struct.pack_into("<3f", buf, off + 2, 0.9, 0.0, 0.8)
    struct.pack_into("<b", buf, off + 15, 7)
    struct.pack_into("<H", buf, off + 16, rpm)
    buf[off + 18] = drs
    buf[off + 19] = rev_pct
    return bytes(buf)


def _make_f1_packet13(
    pkt_format: int, *, slip_rear: float = 0.78, slip_front: float = 0.35
) -> bytes:
    buf = bytearray(F1_HEADER_LEN + 120)
    struct.pack_into("<H", buf, 0, pkt_format)
    buf[6] = F1_PACKET_MOTION_EX
    buf[27] = 0
    struct.pack_into("<4f", buf, F1_HEADER_LEN + 64, slip_rear, slip_rear, slip_front, slip_front)
    struct.pack_into("<4f", buf, F1_HEADER_LEN + 80, 0.1, 0.1, 0.1, 0.1)
    return bytes(buf)


def _make_ac_800b(
    *,
    pkt_id: int = 42,
    gas: float = 0.6,
    brake: float = 0.8,
    gear_raw: int = 5,
    rpms: int = 7400,
    speed_kmh: float = 212.5,
    tc: float = 0.0,
    abs_val: float = 1.0,
    kerb: float = 0.45,
) -> bytes:
    buf = bytearray(AC_PHYSICS_FULL_LEN)
    struct.pack_into("<i", buf, 0, pkt_id)
    struct.pack_into("<2f", buf, 4, gas, brake)
    struct.pack_into("<2i", buf, 16, gear_raw, rpms)
    struct.pack_into("<f", buf, 28, speed_kmh)
    struct.pack_into("<4f", buf, 56, 0.4, 0.4, 0.3, 0.3)
    struct.pack_into("<f", buf, 204, tc)
    struct.pack_into("<f", buf, 252, abs_val)
    struct.pack_into("<4f", buf, 640, 0.7, 0.7, 0.2, 0.2)
    struct.pack_into("<4f", buf, 716, 0.9, 0.9, 0.6, 0.6)
    struct.pack_into("<4f", buf, 784, kerb, 0.2, 0.5, 0.65)
    return bytes(buf)


def _make_beamng_outgauge(
    *, speed_ms: float = 40.0, rpm: float = 5900.0, show_lights: int = 0, extra_id: bool = False
) -> bytes:
    raw = struct.pack(
        "<I4sH2B7f2I3f16s16s",
        1000,
        b"etk8",
        0,
        4,  # 3rd gear (4 - 1)
        0,
        speed_ms,
        rpm,
        0.5,
        90.0,
        0.7,
        3.0,
        95.0,
        0xFFFF,
        show_lights,  # exact offset 44
        0.85,
        0.75,
        0.0,
        b"ETK",
        b"800",
    )
    return raw + (b"\x01\x00\x00\x00" if extra_id else b"")


@pytest.mark.unit
class TestRacingTelemetryParsers:
    @pytest.mark.parametrize("length", [232, 311, 324, 331])
    def test_forza_all_four_packet_sizes_and_nan_sanitization(self, length: int) -> None:
        pkt = _make_forza_packet(length, speed_ms=55.0, brake=210, slip_f=0.88)
        frame = parse_forza_packet(pkt)
        assert frame is not None
        assert frame.is_race_on is True
        assert frame.rpm == pytest.approx(6500.0)
        if length >= 311:
            assert frame.speed_kmh == pytest.approx(198.0, abs=0.2)
            assert frame.abs_active is True

        # NaN/Inf floats must sanitize cleanly without propagating NaN
        bad = bytearray(pkt)
        struct.pack_into("<f", bad, 16, math.nan)
        struct.pack_into("<f", bad, 84, math.inf)
        sanitized = parse_forza_packet(bytes(bad))
        assert sanitized is not None
        assert sanitized.rpm == 0.0 and math.isfinite(sanitized.wheel_slip_front)

        # IsRaceOn == 0 triggers auto-release frame
        paused = parse_forza_packet(_make_forza_packet(length, is_race_on=0))
        assert paused is not None and paused.is_race_on is False
        assert parse_forza_packet(b"\x00" * 100) is None

    def test_f1_2024_60b_vs_2026_59b_stride_and_motion_ex_merge(self) -> None:
        asm = F1TelemetryAssembler()
        # Packet 13 MotionEx slip ratio at header+64
        assert asm.ingest(_make_f1_packet13(2025, slip_rear=0.82, slip_front=0.25)) is None
        f25 = asm.ingest(_make_f1_packet6(2025, player_idx=3, speed=302, rpm=11900))
        assert f25 is not None
        assert f25.format_tag == "f1_2025_stride60"
        assert f25.speed_kmh == 302.0 and f25.tc_active is True and f25.shift_light is True

        # F1 2026: 59B stride, 24-car grid (0..23), m_drs at +18, revLightsPercent at +19!
        f26 = asm.ingest(
            _make_f1_packet6(2026, player_idx=23, speed=331, rpm=12600, drs=0, rev_pct=94)
        )
        assert f26 is not None
        assert f26.format_tag == "f1_2026_stride59"
        assert f26.speed_kmh == 331.0 and f26.rpm == 12600.0 and f26.shift_light is True

        # Regression: drs=1 (+18) with low rev_pct=40 (+19) must NOT trigger shift_light
        f26_low_rev = asm.ingest(
            _make_f1_packet6(2026, player_idx=23, speed=310, rpm=9800, drs=1, rev_pct=40)
        )
        assert f26_low_rev is not None and f26_low_rev.shift_light is False

        # Packet 13 arriving AFTER Packet 6 must immediately update wheel slip & ABS/TC
        f_updated = asm.ingest(_make_f1_packet13(2026, slip_rear=0.15, slip_front=0.88))
        assert f_updated is not None
        assert f_updated.wheel_slip_front == pytest.approx(0.88, abs=0.01)
        assert f_updated.abs_active is True and f_updated.tc_active is False

    def test_ac_acc_800b_and_ac_evo_exact_offsets(self) -> None:
        raw = _make_ac_800b(tc=0.5, abs_val=1.0, kerb=0.6)
        f_ac = parse_ac_physics(raw)
        assert f_ac is not None
        assert f_ac.source == "ac_acc" and f_ac.format_tag == "ac_acc_800b"
        assert f_ac.tc_active is True and f_ac.abs_active is True
        assert f_ac.brake_pressure == pytest.approx(0.9, abs=0.01)
        assert f_ac.kerb_vibration == pytest.approx(0.6, abs=0.01)
        assert f_ac.gear == 4  # 5 - 1

        f_evo = parse_ac_evo_physics(raw)
        assert f_evo is not None
        assert f_evo.source == "ac_evo" and f_evo.format_tag == "ac_evo_shm"
        assert parse_ac_physics(b"\x00" * 40) is None

    def test_beamng_outgauge_92b_and_96b_show_lights_offset_44(self) -> None:
        lights = BEAMNG_LIGHT_SHIFT | BEAMNG_LIGHT_HANDBRAKE | BEAMNG_LIGHT_TC | BEAMNG_LIGHT_ABS
        for extra in (False, True):
            pkt = _make_beamng_outgauge(speed_ms=50.0, show_lights=lights, extra_id=extra)
            assert len(pkt) == (96 if extra else 92)
            assert struct.unpack_from("<I", pkt, 44)[0] == lights
            f = parse_beamng_outgauge(pkt)
            assert f is not None
            assert f.speed_kmh == pytest.approx(180.0, abs=0.1)
            assert f.abs_active and f.tc_active and f.handbrake and f.shift_light
        assert parse_beamng_outgauge(b"\x00" * 50) is None

    def test_map_telemetry_to_output_triggers_and_auto_release(self) -> None:
        # ABS + TC + high RPM
        cmd_active = map_telemetry_to_output(
            TelemetryFrame(
                source="forza",
                is_race_on=True,
                rpm=7600,
                max_rpm=8000,
                brake=0.8,
                throttle=0.7,
                abs_active=True,
                tc_active=True,
                wheel_slip_front=0.9,
                wheel_slip_rear=0.85,
            )
        )
        assert cmd_active.left_trigger is not None
        assert cmd_active.right_trigger is not None
        assert cmd_active.left_trigger.encode()[0] == TriggerOpcode.VIBRATION
        assert cmd_active.right_trigger.encode()[0] == TriggerOpcode.VIBRATION
        assert cmd_active.lightbar_rgb == (239, 68, 68)

        # Race paused -> releases both triggers cleanly to OFF (0x05)
        cmd_off = map_telemetry_to_output(TelemetryFrame(source="forza", is_race_on=False))
        assert cmd_off.left_trigger is not None and cmd_off.left_trigger.encode()[0] == 0x05
        assert cmd_off.right_trigger is not None and cmd_off.right_trigger.encode()[0] == 0x05


@pytest.mark.integration
class TestTelemetryReceiversAndEngine:
    def test_udp_queue_drain_64_shm_poll_and_engine_auto_release(
        self, tmp_path: pathlib.Path
    ) -> None:
        async def _run() -> None:
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            shm_data: dict[str, bytes | None] = {
                r"Local\acpmf_physics": None,
                r"Local\acevo_pmf_physics": None,
            }
            engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path, os_build=19045)
            # Attach custom TelemetryManager bound to ephemeral ports (0) + fake SHM
            mgr = TelemetryManager(
                on_frame=engine._handle_telemetry_frame,
                forza_port=0,
                f1_port=0,
                beamng_port=0,
                shm_reader=lambda name, _sz: shm_data.get(name),
            )
            await mgr.start(poll_hz=60.0)
            try:
                forza_port = mgr.bound_ports["forza"]
                # Flood 70 UDP packets; drain cap (64) keeps latest without crashing
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    for i in range(70):
                        pkt = _make_forza_packet(324, speed_ms=10.0 + i, brake=200, slip_f=0.9)
                        sender.sendto(pkt, ("127.0.0.1", forza_port))
                await asyncio.sleep(0.05)
                mgr.poll_once()
                st = mgr.get_status()
                assert st["packets_by_source"]["forza"] >= 1
                assert engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"

                # Send IsRaceOn=0 -> applies explicit OFF command on TELEMETRY (no heavy fallback!)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(_make_forza_packet(324, is_race_on=0), ("127.0.0.1", forza_port))
                await asyncio.sleep(0.04)
                mgr.poll_once()
                snap_paused = engine.get_snapshot()
                assert snap_paused["arbitration"]["active_source"] == "TELEMETRY"
                assert snap_paused["arbitration"]["label"] == "telemetry:forza:paused"
                assert snap_paused["output"]["left_trigger"]["mode"] == "off"
                assert snap_paused["output"]["right_trigger"]["mode"] == "off"

                # Inject AC EVO shared memory frame, then pkt_id=0 immediate pause release
                shm_data[r"Local\acevo_pmf_physics"] = _make_ac_800b(pkt_id=7, kerb=0.7)
                frame = mgr.poll_once()
                assert frame is not None and frame.source == "ac_evo"
                assert engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"

                shm_data[r"Local\acevo_pmf_physics"] = _make_ac_800b(pkt_id=0)
                pause_f = mgr.poll_once()
                assert pause_f is not None and pause_f.is_race_on is False
                assert engine.get_snapshot()["output"]["left_trigger"]["mode"] == "off"

                # AC EVO closing SHM mapping completely (None) immediately emits pause frame
                shm_data[r"Local\acevo_pmf_physics"] = _make_ac_800b(pkt_id=9, kerb=0.5)
                assert mgr.poll_once() is not None
                shm_data[r"Local\acevo_pmf_physics"] = None
                closed_f = mgr.poll_once()
                assert closed_f is not None and closed_f.is_race_on is False
                assert mgr.poll_once() is None  # Does not repeat pause once reset to 0
            finally:
                await mgr.stop()
                await engine.stop()

        asyncio.run(_run())

    def test_f1_ignored_packet_never_double_dispatches_forza_frame(self) -> None:
        async def _run() -> None:
            dispatched: list[str] = []
            mgr = TelemetryManager(
                on_frame=lambda f, _c: dispatched.append(f.source),
                forza_port=0,
                f1_port=0,
                beamng_port=0,
                shm_reader=lambda _n, _s: None,
            )
            await mgr.start(poll_hz=60.0)
            try:
                if mgr._task is not None:
                    mgr._task.cancel()
                f1_ignored = bytearray(60)
                struct.pack_into("<H", f1_ignored, 0, 2025)
                f1_ignored[6] = 0  # Packet 0 Motion (ignored)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.sendto(_make_forza_packet(324), ("127.0.0.1", mgr.bound_ports["forza"]))
                    sender.sendto(bytes(f1_ignored), ("127.0.0.1", mgr.bound_ports["f1"]))
                await asyncio.sleep(0.02)
                mgr.poll_once()
                assert dispatched == ["forza"]
            finally:
                await mgr.stop()

        asyncio.run(_run())


@pytest.mark.unit
class TestTelemetryTortureSuite:
    """Exhaustive boundary, fuzz, NaN/Inf, SHM, UDP, and resilience tests for telemetry/."""

    def test_models_sanitization_and_all_mapping_regimes(self) -> None:
        # finite_float & clamp_unit boundaries
        assert finite_float(3.5) == 3.5
        assert finite_float(math.nan, 7.0) == 7.0
        assert finite_float(math.inf, -1.0) == -1.0
        assert finite_float(-math.inf, 2.0) == 2.0
        assert clamp_unit(-0.1) == 0.0 and clamp_unit(0.4) == 0.4 and clamp_unit(1.5) == 1.0
        assert clamp_unit(math.nan) == 0.0 and clamp_unit(math.inf) == 0.0

        # Lightbar regimes: handbrake cyan, emerald, amber, red shift, max_rpm<=100 fallback
        f_hb = TelemetryFrame(source="forza", handbrake=True, shift_light=True, rpm=7900)
        assert f_hb.to_dict()["handbrake"] is True
        assert map_telemetry_to_output(f_hb).lightbar_rgb == (56, 189, 248)

        # Low RPM emerald + resting brake (<=0.03) + low speed throttle feedback + 0 rumble
        cmd_idle = map_telemetry_to_output(
            TelemetryFrame(source="forza", rpm=2000, max_rpm=8000, speed_kmh=20, brake=0.01)
        )
        assert cmd_idle.lightbar_rgb == (16, 185, 129)
        assert cmd_idle.left_trigger is not None and cmd_idle.left_trigger.mode == "feedback"
        assert cmd_idle.left_trigger.position == 2 and cmd_idle.left_trigger.strength == 2
        assert cmd_idle.right_trigger is not None and cmd_idle.right_trigger.mode == "feedback"
        assert cmd_idle.enable_rumble is False
        assert cmd_idle.motor_left == 0 and cmd_idle.motor_right == 0

        # Progressive hydraulic brake ramp (0.03 < brake <= 1.0, no ABS) + amber RPM + kerb throttle
        cmd_prog = map_telemetry_to_output(
            TelemetryFrame(
                source="ac_acc",
                rpm=6000,
                max_rpm=8000,
                brake=0.6,
                brake_pressure=0.8,
                kerb_vibration=0.5,
                impact_g=2.0,
            )
        )
        assert cmd_prog.lightbar_rgb == (245, 158, 11)
        assert cmd_prog.left_trigger is not None and cmd_prog.left_trigger.mode == "feedback"
        assert cmd_prog.left_trigger.zones is not None and len(cmd_prog.left_trigger.zones) == 10
        assert cmd_prog.left_trigger.zones[-1] > cmd_prog.left_trigger.zones[0]
        assert cmd_prog.right_trigger is not None and cmd_prog.right_trigger.mode == "vibration"
        assert cmd_prog.enable_rumble is True
        assert cmd_prog.motor_left > 0 and cmd_prog.motor_right > 0

        # Brake lockup via slip (without abs_active flag) + abs_vibration alone + max_rpm=0 fallback
        cmd_lock = map_telemetry_to_output(
            TelemetryFrame(
                source="forza",
                rpm=7200,
                max_rpm=0.0,
                brake=0.5,
                wheel_slip_front=0.8,
                throttle=0.5,
                wheel_slip_rear=0.8,
            )
        )
        assert cmd_lock.lightbar_rgb == (239, 68, 68)  # 7200/8000 = 0.90 >= 0.88
        assert cmd_lock.left_trigger is not None and cmd_lock.left_trigger.mode == "vibration"
        assert cmd_lock.right_trigger is not None and cmd_lock.right_trigger.mode == "vibration"

        cmd_absvib = map_telemetry_to_output(
            TelemetryFrame(source="ac_acc", abs_vibration=0.4, shift_light=True, rpm=1000)
        )
        assert cmd_absvib.lightbar_rgb == (239, 68, 68)
        assert cmd_absvib.left_trigger is not None and cmd_absvib.left_trigger.mode == "vibration"

        # NaN/Inf TelemetryFrame torture: no OverflowError and no false-triggered ABS/TC
        cmd_inf = map_telemetry_to_output(
            TelemetryFrame(
                source="forza",
                rpm=math.nan,
                max_rpm=math.nan,
                speed_kmh=math.inf,
                brake=math.inf,
                brake_pressure=math.nan,
                throttle=math.inf,
                wheel_slip_front=0.9,
                wheel_slip_rear=math.inf,
                kerb_vibration=math.nan,
                abs_vibration=math.inf,
                impact_g=math.inf,
            )
        )
        assert 0 <= cmd_inf.motor_left <= 255 and 0 <= cmd_inf.motor_right <= 255
        # brake=Inf sanitizes to 0.0 -> must NOT trigger brake lockup vibration
        assert cmd_inf.left_trigger is not None and cmd_inf.left_trigger.mode == "feedback"
        assert cmd_inf.right_trigger is not None and cmd_inf.right_trigger.mode == "feedback"

    def test_forza_f1_ac_beamng_parsers_boundary_and_fuzz(self) -> None:
        # Forza invalid lengths & extreme values
        for bad_len in (0, 1, 231, 233, 310, 312, 323, 325, 330, 332, 512):
            assert parse_forza_packet(bytes(bad_len)) is None

        # Forza handbrake threshold (20=False, 21=True), negative speed/rpm, low max_rpm, Inf impact
        p_hb20 = _make_forza_packet(
            324, handbrake=20, speed_ms=-10.0, rpm=-500.0, max_rpm=50.0, gear=255
        )
        f_hb20 = parse_forza_packet(p_hb20)
        assert f_hb20 is not None and f_hb20.handbrake is False and f_hb20.speed_kmh == 0.0
        assert f_hb20.rpm == 0.0 and f_hb20.max_rpm == 1000.0 and f_hb20.gear == 255

        p_hb21 = bytearray(_make_forza_packet(331, handbrake=21, accel=255, brake=0, slip_r=0.9))
        struct.pack_into("<3f", p_hb21, 20, math.nan, math.inf, -math.inf)
        f_hb21 = parse_forza_packet(bytes(p_hb21))
        assert f_hb21 is not None and f_hb21.handbrake is True and f_hb21.tc_active is True
        assert f_hb21.impact_g == 0.0

        # Deterministic fuzzing of Forza packets across all 4 valid sizes (200 packets)
        rng = random.Random(20260401)  # noqa: S311
        for length in (232, 311, 324, 331):
            for _ in range(50):
                raw = rng.randbytes(length)
                frame = parse_forza_packet(raw)
                assert frame is not None
                assert math.isfinite(frame.speed_kmh) and math.isfinite(frame.rpm)
                assert math.isfinite(frame.impact_g)
                cmd = map_telemetry_to_output(frame)
                assert 0 <= cmd.motor_left <= 255 and 0 <= cmd.motor_right <= 255

        # F1 header boundaries: short, format < 2023, player_idx out of range (2025 vs 2026)
        assert parse_f1_header(b"\x00" * 28) is None
        bad_fmt = bytearray(F1_HEADER_LEN)
        struct.pack_into("<H", bad_fmt, 0, 2022)
        assert parse_f1_header(bytes(bad_fmt)) is None

        hdr25_oor = bytearray(F1_HEADER_LEN)
        struct.pack_into("<H", hdr25_oor, 0, 2025)
        hdr25_oor[27] = 22  # max is 21 pre-2026
        assert parse_f1_header(bytes(hdr25_oor)) is None
        hdr25_oor[27] = 21
        assert parse_f1_header(bytes(hdr25_oor)) is not None

        hdr26_oor = bytearray(F1_HEADER_LEN)
        struct.pack_into("<H", hdr26_oor, 0, 2026)
        hdr26_oor[27] = 24  # max is 23 in 2026+
        assert parse_f1_header(bytes(hdr26_oor)) is None
        hdr26_oor[27] = 23
        assert parse_f1_header(bytes(hdr26_oor)) is not None

        # F1 assembler edge cases: invalid header, short Packet 13, short Packet 6, NaN/Inf floats
        asm = F1TelemetryAssembler()
        assert asm.ingest(b"\x00" * 10) is None
        short_p13 = bytearray(F1_HEADER_LEN + 95)
        struct.pack_into("<H", short_p13, 0, 2025)
        short_p13[6] = F1_PACKET_MOTION_EX
        assert asm.ingest(bytes(short_p13)) is None

        short_p6 = bytearray(F1_HEADER_LEN + 19)
        struct.pack_into("<H", short_p6, 0, 2025)
        short_p6[6] = F1_PACKET_CAR_TELEMETRY
        assert asm.ingest(bytes(short_p6)) is None

        # Packet 13 with NaN/Inf in slip ratios & high slip angle (dominates slip ratio)
        p13_nan = bytearray(_make_f1_packet13(2026, slip_rear=0.0, slip_front=0.0))
        struct.pack_into(
            "<4f", p13_nan, F1_HEADER_LEN + 64, math.nan, math.inf, -math.inf, math.nan
        )
        struct.pack_into("<4f", p13_nan, F1_HEADER_LEN + 80, 0.2, 0.2, 0.9, 0.9)
        assert asm.ingest(bytes(p13_nan)) is None

        # Packet 6 with Inf brake/throttle must sanitize cleanly AND NOT false-trigger abs_active!
        p6_inf = bytearray(_make_f1_packet6(2026, player_idx=0, drs=1, rev_pct=87))
        struct.pack_into("<3f", p6_inf, F1_HEADER_LEN + 2, math.inf, math.nan, math.inf)
        struct.pack_into("<b", p6_inf, F1_HEADER_LEN + 15, -1)  # reverse gear
        f_inf = asm.ingest(bytes(p6_inf))
        assert f_inf is not None
        assert f_inf.gear == -1 and f_inf.shift_light is False
        assert f_inf.throttle == 0.0 and f_inf.brake == 0.0
        assert f_inf.abs_active is False and f_inf.tc_active is False

        # AC/ACC progressive buffer lengths (256B, 656B, 732B, 800B), pkt_id=0, non-finite floats
        assert parse_ac_physics(bytes(255)) is None
        ac256 = bytearray(256)
        struct.pack_into("<i", ac256, 0, 0)  # paused
        struct.pack_into("<2f", ac256, 4, math.nan, math.inf)
        struct.pack_into("<2i", ac256, 16, 0, -200)  # R gear, negative RPM
        struct.pack_into("<f", ac256, 28, -50.0)
        f_256 = parse_ac_physics(bytes(ac256))
        assert f_256 is not None and f_256.is_race_on is False
        assert f_256.gear == -1 and f_256.rpm == 0.0 and f_256.speed_kmh == 0.0

        ac656 = bytearray(656)
        struct.pack_into("<i", ac656, 0, 5)
        struct.pack_into("<4f", ac656, 640, 0.85, 0.85, 0.4, 0.4)
        f_656 = parse_ac_physics(bytes(ac656))
        assert f_656 is not None and f_656.wheel_slip_front == pytest.approx(0.85, abs=0.01)

        ac732 = bytearray(732)
        struct.pack_into("<i", ac732, 0, 6)
        struct.pack_into("<4f", ac732, 716, math.nan, 0.77, 0.2, 0.3)
        f_732 = parse_ac_physics(bytes(ac732))
        assert f_732 is not None and f_732.brake_pressure == pytest.approx(0.77, abs=0.01)

        # BeamNG OutGauge: 91B rejected, NaN/Inf sanitized, individual show_lights flags
        assert parse_beamng_outgauge(bytes(91)) is None
        b_nan = _make_beamng_outgauge(speed_ms=math.nan, rpm=-100.0, show_lights=0x8000)
        f_bn = parse_beamng_outgauge(b_nan)
        assert f_bn is not None and f_bn.speed_kmh == 0.0 and f_bn.rpm == 0.0
        assert not (f_bn.abs_active or f_bn.tc_active or f_bn.handbrake or f_bn.shift_light)

        for flag, attr in (
            (BEAMNG_LIGHT_ABS, "abs_active"),
            (BEAMNG_LIGHT_TC, "tc_active"),
            (BEAMNG_LIGHT_HANDBRAKE, "handbrake"),
            (BEAMNG_LIGHT_SHIFT, "shift_light"),
        ):
            fb = parse_beamng_outgauge(_make_beamng_outgauge(show_lights=flag))
            assert fb is not None and getattr(fb, attr) is True

    def test_win32_shm_reader_and_drain_udp_error_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Real Windows non-existent SHM name returns None (strictly read-only!)
        if sys.platform == "win32":
            assert _get_kernel32_shm() is not None
            assert read_win32_shared_memory(r"Local\dualsense_nonexistent_shm_test_999", 64) is None

        # Mocked kernel32 covering OpenFileMappingW=0, MapViewOfFile=0, and valid mapped read
        backing = ctypes.create_string_buffer(b"AC_PHYSICS_TEST_DATA" + b"\x00" * 44, 64)
        calls: list[str] = []

        class _FakeK32Shm:
            def __init__(self, *, open_h: int, view_ptr: int) -> None:
                self.open_h = open_h
                self.view_ptr = view_ptr

            def OpenFileMappingW(self, _access: int, _inherit: bool, _name: str) -> int:  # noqa: N802
                calls.append("open")
                return self.open_h

            def MapViewOfFile(self, _h: int, _a: int, _hi: int, _lo: int, _sz: int) -> int:  # noqa: N802
                calls.append("map")
                return self.view_ptr

            def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
                calls.append("unmap")
                return True

            def CloseHandle(self, _h: int) -> bool:  # noqa: N802
                calls.append("close")
                return True

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm",
            lambda: _FakeK32Shm(open_h=0, view_ptr=0),
        )
        assert read_win32_shared_memory("Local\\test", 64) is None
        assert calls == ["open"]

        calls.clear()
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm",
            lambda: _FakeK32Shm(open_h=123, view_ptr=0),
        )
        assert read_win32_shared_memory("Local\\test", 64) is None
        assert calls == ["open", "map", "close"]

        calls.clear()
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm",
            lambda: _FakeK32Shm(open_h=123, view_ptr=ctypes.addressof(backing)),
        )
        data = read_win32_shared_memory("Local\\test", 20)
        assert data == b"AC_PHYSICS_TEST_DATA"
        assert calls == ["open", "map", "unmap", "close"]

        monkeypatch.setattr(sys, "platform", "linux")
        assert read_win32_shared_memory("Local\\test", 20) is None

        # drain_udp_socket handles OSError gracefully
        class _ErrSock:
            def __init__(self) -> None:
                self.n = 0

            def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
                self.n += 1
                if self.n == 1:
                    return b"pkt1", ("127.0.0.1", 1234)
                raise OSError("socket reset")

        assert drain_udp_socket(_ErrSock(), max_packets=5) == [b"pkt1"]  # type: ignore[arg-type]

    def test_telemetry_manager_lifecycle_bind_fail_resilience_and_simulate(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        async def _run() -> None:
            # 1. Start/stop/restart idempotency, negative port skip, UDP bind failure warning
            blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            blocker.bind(("127.0.0.1", 0))
            busy_port = int(blocker.getsockname()[1])
            try:
                mgr = TelemetryManager(
                    forza_port=busy_port,
                    f1_port=0,
                    beamng_port=-1,  # explicitly disabled
                    shm_reader=lambda _n, _s: None,
                )
                assert mgr.is_running is False
                await mgr.stop()  # stop before start is idempotent
                st1 = await mgr.start(poll_hz=60.0)
                assert mgr.is_running is True
                assert "f1" in mgr.bound_ports and "beamng" not in mgr.bound_ports
                assert any("forza" in w for w in st1["warnings"])

                # Double start returns current status without rebinding
                f1_port_before = mgr.bound_ports["f1"]
                st2 = await mgr.start(poll_hz=60.0)
                assert mgr.bound_ports["f1"] == f1_port_before
                assert st2["running"] is True

                await mgr.stop()
                assert mgr.is_running is False
                await mgr.stop()  # double stop is idempotent

                # Restart cleanly and exercise dispatch with on_frame=None
                await mgr.start(poll_hz=60.0)
                assert mgr.is_running is True
                mgr.simulate_frame("forza")
                await mgr.stop()
            finally:
                blocker.close()

            # 2. Live UDP F1 + BeamNG + malformed datagrams + SHM edge cases + callback exception!
            shm_data: dict[str, bytes | None] = {
                r"Local\acpmf_physics": None,
                r"Local\acevo_pmf_physics": None,
            }
            seen: list[str] = []
            fail_next = [True]

            def _flaky_callback(frame: TelemetryFrame, _cmd: Any) -> None:
                if fail_next[0]:
                    fail_next[0] = False
                    raise RuntimeError("downstream boom")
                seen.append(frame.source)

            mgr2 = TelemetryManager(
                on_frame=_flaky_callback,
                forza_port=0,
                f1_port=0,
                beamng_port=0,
                shm_reader=lambda n, _s: shm_data.get(n),
            )
            await mgr2.start(poll_hz=120.0)
            try:
                # Callback exception during ingest_raw_udp MUST NOT crash manager or _poll_loop!
                with caplog.at_level("WARNING"):
                    f_f1 = mgr2.ingest_raw_udp("f1", _make_f1_packet6(2025))
                assert f_f1 is not None
                assert any("on_frame callback failed" in r.message for r in caplog.records)
                assert mgr2.is_running is True
                assert mgr2._task is not None and not mgr2._task.done()

                # Direct ingest_raw_udp for beamng (valid + malformed) and forza (malformed)
                assert mgr2.ingest_raw_udp("beamng", b"\x00" * 10) is None
                assert mgr2.ingest_raw_udp("forza", b"\x00" * 10) is None
                assert mgr2.ingest_raw_udp("beamng", _make_beamng_outgauge()) is not None

                # Live loopback UDP F1 valid + BeamNG valid + malformed datagrams
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(b"garbage", ("127.0.0.1", mgr2.bound_ports["forza"]))
                    s.sendto(
                        _make_f1_packet6(2026, player_idx=1),
                        ("127.0.0.1", mgr2.bound_ports["f1"]),
                    )
                    s.sendto(
                        _make_beamng_outgauge(show_lights=BEAMNG_LIGHT_ABS),
                        ("127.0.0.1", mgr2.bound_ports["beamng"]),
                    )
                    s.sendto(b"short", ("127.0.0.1", mgr2.bound_ports["beamng"]))
                await asyncio.sleep(0.05)
                assert mgr2._task is not None and not mgr2._task.done()
                st_live = mgr2.get_status()
                assert st_live["packets_by_source"]["f1"] >= 2

                # SHM edge cases: corrupt short SHM (4..255B with pkt_id > 0) MUST NOT poison pkt_id
                shm_data[r"Local\acpmf_physics"] = struct.pack("<i", 10) + bytes(20)
                assert mgr2.poll_once() is None
                # Now valid 800B arrives with same pkt_id=10 -> MUST be parsed & dispatched!
                shm_data[r"Local\acpmf_physics"] = _make_ac_800b(pkt_id=10)
                f_ac10 = mgr2.poll_once()
                assert f_ac10 is not None and f_ac10.source == "ac_acc"
                # Same pkt_id=10 repeated -> deduplicated (returns None)
                assert mgr2.poll_once() is None
                # Short < 4B SHM while active -> emits pause frame
                shm_data[r"Local\acpmf_physics"] = b"\x00"
                f_pause = mgr2.poll_once()
                assert f_pause is not None and f_pause.source == "ac_acc"
                assert f_pause.is_race_on is False
                # pkt_id == 0 while already inactive -> ignored
                shm_data[r"Local\acpmf_physics"] = _make_ac_800b(pkt_id=0)
                assert mgr2.poll_once() is None

                # simulate_frame across EVERY supported TelemetrySource
                sources: tuple[TelemetrySource, ...] = ("forza", "f1", "ac_acc", "ac_evo", "beamng")
                for src in sources:
                    sim_f, sim_cmd = mgr2.simulate_frame(
                        src,
                        is_race_on=True,
                        rpm=7500.0,
                        max_rpm=8000.0,
                        abs_active=True,
                        tc_active=True,
                        kerb_vibration=0.3,
                    )
                    assert sim_f.source == src and sim_f.format_tag == f"{src}_simulated"
                    assert sim_f.shift_light is True
                    assert sim_cmd.left_trigger is not None
                # simulate_frame with max_rpm=0 and is_race_on=False
                sim_off, cmd_off = mgr2.simulate_frame("forza", is_race_on=False, max_rpm=0.0)
                assert sim_off.shift_light is False and sim_off.is_race_on is False
                assert cmd_off.left_trigger is not None and cmd_off.left_trigger.mode == "off"
            finally:
                await mgr2.stop()

        asyncio.run(_run())

    def test_persistent_shm_view_cache_reopen_close_and_absent_throttle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.telemetry.receivers import _PersistentWin32ShmView

        backing = ctypes.create_string_buffer(_make_ac_800b(pkt_id=1), AC_PHYSICS_FULL_LEN)
        counts = {"open": 0, "map": 0, "unmap": 0, "close": 0}
        avail = {"open_h": 0x100, "view_ptr": ctypes.addressof(backing)}

        class _FakeK32Persistent:
            def OpenFileMappingW(self, _a: int, _inh: bool, _name: str) -> int:  # noqa: N802
                counts["open"] += 1
                return avail["open_h"]

            def MapViewOfFile(self, _h: int, _a: int, _hi: int, _lo: int, _sz: int) -> int:  # noqa: N802
                counts["map"] += 1
                return avail["view_ptr"]

            def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
                counts["unmap"] += 1
                return True

            def CloseHandle(self, _h: int) -> bool:  # noqa: N802
                counts["close"] += 1
                return True

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm",
            lambda: _FakeK32Persistent(),
        )

        # 1. Persistent view maps ONCE across 5 consecutive active reads
        view = _PersistentWin32ShmView(r"Local\acpmf_physics", AC_PHYSICS_FULL_LEN)
        for _ in range(5):
            raw = view.read(now=10.0)
            assert raw is not None and len(raw) == AC_PHYSICS_FULL_LEN
        assert view.is_mapped is True
        assert counts == {"open": 1, "map": 1, "unmap": 0, "close": 0}

        # 2. Read error resets cached view cleanly and reopens on next read
        orig_string_at = ctypes.string_at
        monkeypatch.setattr(
            ctypes,
            "string_at",
            lambda *_a: (_ for _ in ()).throw(OSError("page fault")),
        )
        assert view.read(now=10.1) is None
        assert view.is_mapped is False
        assert counts["unmap"] == 1 and counts["close"] == 1
        monkeypatch.setattr(ctypes, "string_at", orig_string_at)
        assert view.read(now=10.2) is not None
        assert counts["open"] == 2 and counts["map"] == 2
        view.close()
        assert view.is_mapped is False and counts["unmap"] == 2 and counts["close"] == 2

        # 3. Absent-SHM probe throttle (~2 Hz = 0.5s interval) prevents 120/s OpenFileMappingW
        counts.update(open=0, map=0, unmap=0, close=0)
        avail["open_h"] = 0
        view2 = _PersistentWin32ShmView(
            r"Local\acpmf_physics", AC_PHYSICS_FULL_LEN, absent_probe_interval_s=0.5
        )
        assert view2.read(now=100.0) is None
        assert view2.read(now=100.1) is None  # Throttled!
        assert view2.read(now=100.49) is None  # Still throttled!
        assert counts["open"] == 1
        assert view2.read(now=100.51) is None  # Probe window elapsed -> probes again
        assert counts["open"] == 2

        # 3b. MapViewOfFile returning 0 closes handle cleanly; non-win32 returns None
        avail["open_h"] = 0x150
        avail["view_ptr"] = 0
        assert view2.read(now=102.0) is None
        assert counts["close"] >= 1
        monkeypatch.setattr(sys, "platform", "linux")
        assert view2.read(now=103.0) is None
        monkeypatch.setattr(sys, "platform", "win32")

        # 4. TelemetryManager default persistent SHM releases handle on pkt_id=0 and stop()
        avail["open_h"] = 0x200
        avail["view_ptr"] = ctypes.addressof(backing)
        counts.update(open=0, map=0, unmap=0, close=0)
        mgr = TelemetryManager(forza_port=-1, f1_port=-1, beamng_port=-1)
        f1 = mgr.poll_once()
        assert f1 is not None and f1.source == "ac_acc"
        assert counts["open"] >= 1 and mgr._shm_views["ac_acc"].is_mapped is True
        # Second poll with updated pkt_id=2 reuses cached view (no second open!)
        prev_opens = counts["open"]
        struct.pack_into("<i", backing, 0, 2)
        f2 = mgr.poll_once()
        assert f2 is not None and counts["open"] == prev_opens
        # pkt_id=0 releases view cleanly
        struct.pack_into("<i", backing, 0, 0)
        f_pause = mgr.poll_once()
        assert f_pause is not None and f_pause.is_race_on is False
        assert mgr._shm_views["ac_acc"].is_mapped is False
        asyncio.run(mgr.stop())

    def test_scoped_winmm_timer_period_and_deadline_paced_poll_loop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.telemetry.receivers import _scoped_winmm_timer_period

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

        # Non-win32 and winmm OSError yield False cleanly
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_winmm_timer",
            lambda: (_ for _ in ()).throw(OSError("no winmm")),
        )
        with _scoped_winmm_timer_period(1) as active_err:
            assert active_err is False
        monkeypatch.setattr(sys, "platform", "linux")
        with _scoped_winmm_timer_period(1) as active_linux:
            assert active_linux is False
        monkeypatch.undo()

        # Real deadline-paced 60 Hz poll loop achieves >45 Hz on Windows 10 (vs old 32 Hz!)
        async def _run_paced() -> int:
            ticks = 0
            mgr = TelemetryManager(
                forza_port=-1,
                f1_port=-1,
                beamng_port=-1,
                shm_reader=lambda _n, _s: None,
            )
            orig_poll = mgr.poll_once

            def _count_poll() -> TelemetryFrame | None:
                nonlocal ticks
                ticks += 1
                return orig_poll()

            monkeypatch.setattr(mgr, "poll_once", _count_poll)
            await mgr.start(poll_hz=60.0)
            try:
                await asyncio.sleep(0.20)
            finally:
                await mgr.stop()
            return ticks

        tick_count = asyncio.run(_run_paced())
        assert tick_count >= 8
