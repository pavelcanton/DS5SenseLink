"""Unit & integration tests for Racing Telemetry (Forza, F1 24/25/26, AC/ACC/EVO, BeamNG)."""

from __future__ import annotations

import asyncio
import math
import pathlib
import socket
import struct

import pytest

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.protocol.constants import TriggerOpcode
from dualsense_bridge.telemetry.models import TelemetryFrame, map_telemetry_to_output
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
    parse_forza_packet,
)
from dualsense_bridge.telemetry.receivers import TelemetryManager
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
