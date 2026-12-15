"""Stage 2 R2 adversarial hard-oracle tests for Wave A Track 3 (telemetry/ & DSU)."""

from __future__ import annotations

import array
import asyncio
import ctypes
import gc
import ipaddress
import json
import math
import socket
import struct
import sys
import threading
import time
import zlib
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock

import dualsense_bridge.telemetry as telemetry_pkg
from dualsense_bridge.protocol.calibration import ImuCalibration
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    OFFICIAL_TRIGGER_OPCODES,
    TriggerOpcode,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    TouchPoint,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.telemetry.dsu_server import (
    DSU_FORBIDDEN_PORT,
    DSU_MAX_CLIENT_TTL_S,
    DSU_MAX_CLIENTS_CAP,
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PAD_DATA_PACKET_SIZE,
    DSU_PROTOCOL_VERSION,
    DSU_VIRTUAL_SLOT_MAC,
    DsuClientPacket,
    DsuMotionServer,
    _close_and_wait_transport,
    _close_transport_safely,
    _DsuDatagramProtocol,
    _is_loopback_peer,
    _is_self_peer,
    _is_valid_peer_addr,
    _resolve_bind_target,
    _safe_f32,
    _wait_foreign_close,
    build_dsu_packet,
    parse_dsu_client_packet,
)
from dualsense_bridge.telemetry.models import (
    FORBIDDEN_TELEMETRY_PORT,
    TelemetryFrame,
    map_telemetry_to_output,
)
from dualsense_bridge.telemetry.parsers import (
    F1TelemetryAssembler,
    parse_ac_evo_physics,
    parse_ac_physics,
    parse_beamng_outgauge,
    parse_codemasters_udp,
    parse_f1_header,
    parse_forza_packet,
    parse_scs_telemetry,
)
from dualsense_bridge.telemetry.receivers import (
    AC_GRAPHICS_SHM_NAME,
    AC_SHM_NAME,
    SCS_SHM_NAME,
    TelemetryManager,
    _PersistentWin32ShmView,
)

# ---------------------------------------------------------------------------
# Compact self-contained synthetic encoders & DSU wire oracles (zero PII)
# ---------------------------------------------------------------------------

_FORZA_SIZES: dict[str, int] = {"sled": 232, "fm7": 311, "fh4": 324, "fm2023": 331}
_BLOCKED_OPCODES: frozenset[int] = DANGEROUS_TRIGGER_OPCODES | DEPRECATED_TRIGGER_OPCODES


def _enc_forza(
    variant: str = "fh4", *, is_race_on: int = 1, max_rpm: float = 8000.0, cur_rpm: float = 4000.0,
    speed_ms: float = 40.0, brake: int = 0, slip_f: float = 0.0,
) -> bytes:
    sz = _FORZA_SIZES[variant]
    buf = bytearray(sz)
    struct.pack_into("<i", buf, 0, is_race_on)
    struct.pack_into("<3f", buf, 8, max_rpm, 800.0, cur_rpm)
    struct.pack_into("<4f", buf, 84, slip_f, slip_f, 0.0, 0.0)
    if sz >= 311:
        base = 244 if sz == 324 else 232
        struct.pack_into("<f", buf, base + 12, speed_ms)
        struct.pack_into("<5B", buf, base + 71, 100, brake, 0, 0, 3)
    return bytes(buf)


def _enc_f1_hdr(
    *, fmt: int = 2024, pkt_id: int = 6, car_idx: int = 0, uid: int = 0x1234, fid: int = 100
) -> bytes:
    buf = bytearray(29)
    struct.pack_into(
        "<H4BBQfIIBB", buf, 0, fmt, 24, 1, 0, 1, pkt_id, uid, 1.0, fid, fid, car_idx, 255
    )
    return bytes(buf)


def _enc_f1_p6(
    *, fmt: int = 2024, car_idx: int = 0, uid: int = 0x1234, fid: int = 100,
    throttle: float = 0.0, brake: float = 0.0, rpm: int = 9000,
) -> bytes:
    stride, count = (59, 24) if fmt >= 2026 else (60, 22)
    buf = bytearray(29 + stride * count + 3)
    buf[0:29] = _enc_f1_hdr(fmt=fmt, pkt_id=6, car_idx=car_idx, uid=uid, fid=fid)
    off = 29 + car_idx * stride
    struct.pack_into("<H3fBbH", buf, off, 210, throttle, 0.0, brake, 0, 4, rpm)
    return bytes(buf)


def _enc_f1_p7(
    *, fmt: int = 2024, car_idx: int = 0, uid: int = 0x1234, fid: int = 100,
    max_rpm: int = 8750, paused: int = 0,
) -> bytes:
    count = 24 if fmt >= 2026 else 22
    buf = bytearray(29 + count * 55)
    buf[0:29] = _enc_f1_hdr(fmt=fmt, pkt_id=7, car_idx=car_idx, uid=uid, fid=fid)
    off = 29 + car_idx * 55
    struct.pack_into("<H", buf, off + 17, max_rpm)
    buf[off + 54] = paused
    return bytes(buf)


def _enc_f1_p13(
    *, fmt: int = 2024, car_idx: int = 0, uid: int = 0x1234, fid: int = 100,
    slip_f: float = 0.0, slip_r: float = 0.0,
) -> bytes:
    buf = bytearray(237)
    buf[0:29] = _enc_f1_hdr(fmt=fmt, pkt_id=13, car_idx=car_idx, uid=uid, fid=fid)
    struct.pack_into("<4f", buf, 29 + 64, slip_r, slip_r, slip_f, slip_f)
    return bytes(buf)


def _enc_ac(
    *, size: int = 800, pkt_id: int = 10, brake: float = 0.0,
    bp: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<i", buf, 0, pkt_id)
    if size >= 12:
        struct.pack_into("<2f", buf, 4, 0.5, brake)
    if size >= 32:
        struct.pack_into("<2i", buf, 16, 4, 5500)
        struct.pack_into("<f", buf, 28, 160.0)
    if size >= 732:
        struct.pack_into("<4f", buf, 716, *bp)
    return bytes(buf)


def _enc_ac_gfx(*, pkt_id: int = 10, status: int = 2) -> bytes:
    return struct.pack("<2i", pkt_id, status) + bytes(16)


def _enc_scs(*, size: int = 2000, active: int = 1, paused: int = 0, scs_time: int = 100) -> bytes:
    buf = bytearray(size)
    buf[0], buf[4] = active, paused
    struct.pack_into("<Q", buf, 8, scs_time)
    struct.pack_into("<I", buf, 52, 1)
    if size >= 968:
        struct.pack_into("<2f", buf, 948, 22.0, 1400.0)
    return bytes(buf)


def _enc_dsuc(
    msg_type: int, payload: bytes, *, magic: bytes = b"DSUC", version: int = DSU_PROTOCOL_VERSION,
    client_id: int = 0x11223344, declared_len: int | None = None, trailing: bytes = b"",
) -> bytes:
    body_len = (4 + len(payload)) if declared_len is None else declared_len
    buf = bytearray(20 + len(payload) + len(trailing))
    struct.pack_into("<4sHHIII", buf, 0, magic, version, body_len, 0, client_id, msg_type)
    buf[20 : 20 + len(payload)] = payload
    if trailing:
        buf[20 + len(payload) :] = trailing
    struct.pack_into("<I", buf, 8, zlib.crc32(buf) & 0xFFFFFFFF)
    return bytes(buf)


def _verify_dsus(pkt: bytes) -> tuple[int, int, int, bytes]:
    assert len(pkt) >= 20
    magic, ver, body_len, crc, srv_id, msg_type = struct.unpack_from("<4sHHIII", pkt, 0)
    assert magic == b"DSUS" and ver == DSU_PROTOCOL_VERSION and 16 + body_len == len(pkt)
    chk = bytearray(pkt)
    chk[8:12] = b"\x00\x00\x00\x00"
    assert (zlib.crc32(chk) & 0xFFFFFFFF) == crc
    return ver, srv_id, msg_type, pkt[20:]


def _assert_strict_json_and_opcodes(frame: TelemetryFrame) -> None:
    payload = frame.to_dict()
    json.dumps(payload, allow_nan=False)
    for k, v in payload.items():
        if isinstance(v, float):
            assert math.isfinite(v), f"non-finite {k}={v!r}"
            assert v >= 0.0, f"negative float {k}={v!r}"
            assert not (v == 0.0 and math.copysign(1.0, v) < 0.0), f"-0.0 in {k}"
    cmd = map_telemetry_to_output(frame)
    usb, bt = build_usb_output_report(cmd), build_bt_output_report(cmd)
    assert len(usb) == 48 and len(bt) == 78
    for op in (usb[11], usb[22], bt[13], bt[24]):
        assert op in OFFICIAL_TRIGGER_OPCODES and op not in _BLOCKED_OPCODES


def _pick_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ===========================================================================
# 1. Port 3240 Firewall & Ephemeral Bind Guard (receivers.py P0-1)
# ===========================================================================


@allow_mock("WAIVER-050")
@pytest.mark.unit
def test_r2_telemetry_manager_port_3240_firewall_and_ephemeral_bind_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert FORBIDDEN_TELEMETRY_PORT == 3240
    for kw in ("forza_port", "f1_port", "beamng_port", "codemasters_port"):
        with pytest.raises(ValueError, match="3240"):
            TelemetryManager(**{kw: 3240})  # type: ignore[arg-type]
    for bad_neg in (-2, -3240, -99999):
        with pytest.raises(ValueError):
            TelemetryManager(forza_port=bad_neg)

    orig_sock = socket.socket
    opened: list[socket.socket] = []

    class _HijackedEphemeralSock(socket.socket):
        def getsockname(self) -> tuple[str, int]:
            return ("127.0.0.1", 3240)

    def _factory(*a: Any, **kw: Any) -> socket.socket:
        s = _HijackedEphemeralSock(*a, **kw) if len(opened) == 1 else orig_sock(*a, **kw)
        opened.append(s)
        return s

    @allow_mock("WAIVER-050")
    async def _run() -> None:
        mgr = TelemetryManager(
            forza_port=0, f1_port=0, beamng_port=-1, codemasters_port=-1,
            shm_reader=lambda _n, _s: None,
        )
        monkeypatch.setattr(socket, "socket", _factory)
        try:
            with pytest.raises(ValueError, match="3240"):
                await mgr.start(poll_hz=60.0)
        finally:
            monkeypatch.setattr(socket, "socket", orig_sock)
        assert mgr.is_running is False
        assert mgr.bound_ports == {} and mgr._sockets == {}
        assert len(opened) == 2 and all(s.fileno() == -1 for s in opened)

    asyncio.run(_run())


# ===========================================================================
# 2. TelemetryFrame Strict Validation, Clamping & JSON Invariants (models.py)
# ===========================================================================


@pytest.mark.unit
def test_r2_telemetry_frame_strict_validation_clamping_and_strict_json_invariants() -> None:
    for bad_src in ("evil", "", 123, None):
        with pytest.raises(ValueError):
            TelemetryFrame(source=cast(Any, bad_src))
    for bad_gear in (True, False, 1.5, math.nan, "3"):
        with pytest.raises(TypeError):
            TelemetryFrame(source="forza", gear=cast(Any, bad_gear))
    for flag_kw in (
        {"is_race_on": "false"}, {"abs_active": 1}, {"tc_active": math.nan},
        {"handbrake": "yes"}, {"shift_light": None},
    ):
        with pytest.raises(TypeError):
            TelemetryFrame(source="forza", **cast(Any, flag_kw))
    for bad_tag in (None, math.nan, 42):
        with pytest.raises(TypeError):
            TelemetryFrame(source="forza", format_tag=cast(Any, bad_tag))
    bad_frames: tuple[object, ...] = (None, {}, "frame")
    for bad_frame in bad_frames:
        with pytest.raises(TypeError):
            map_telemetry_to_output(cast(Any, bad_frame))

    frame = TelemetryFrame(
        source="forza", gear=-5, speed_kmh=-100.0, rpm=-5e-324, max_rpm=-8000.0, impact_g=-5.0,
        throttle=50.0, brake=-3.0, brake_pressure=cast(Any, True), wheel_slip_front=99.0,
        wheel_slip_rear=-0.0, kerb_vibration=5e-324, abs_vibration=-5e-324,
    )
    assert frame.speed_kmh == 0.0 and frame.rpm == 0.0 and frame.max_rpm == 0.0
    assert frame.impact_g == 0.0 and frame.throttle == 1.0 and frame.brake == 0.0
    assert frame.brake_pressure == 0.0 and frame.wheel_slip_front == 1.0
    assert frame.gear == -5 and TelemetryFrame(source="forza", max_rpm=0.0).max_rpm == 0.0
    _assert_strict_json_and_opcodes(frame)

    for sym_name, sym_obj in (
        ("DsuClientPacket", DsuClientPacket),
        ("DsuMotionServer", DsuMotionServer),
        ("build_dsu_packet", build_dsu_packet),
        ("parse_dsu_client_packet", parse_dsu_client_packet),
    ):
        assert sym_name in telemetry_pkg.__all__ and getattr(telemetry_pkg, sym_name) is sym_obj


# ===========================================================================
# 3. F1 Assembler Pause Slip Bleed, Zombie P6 & Car/Format Switch (parsers.py)
# ===========================================================================


@pytest.mark.unit
def test_r2_f1_assembler_pause_slip_bleed_zombie_p6_and_car_index_format_switch() -> None:
    # (i) Pre-pause & during-pause P13 slip must NOT bleed across network_paused
    for with_mid_p13 in (False, True):
        asm = F1TelemetryAssembler()
        assert asm.ingest(_enc_f1_p13(uid=0xAA, fid=100, slip_f=0.95, slip_r=0.90)) is None
        p_off = asm.ingest(_enc_f1_p7(uid=0xAA, fid=101, paused=1))
        assert p_off is not None and p_off.is_race_on is False
        if with_mid_p13:
            assert asm.ingest(_enc_f1_p13(uid=0xAA, fid=102, slip_f=0.95, slip_r=0.90)) is None
        assert asm.ingest(_enc_f1_p7(uid=0xAA, fid=103, paused=0)) is None
        resumed = asm.ingest(_enc_f1_p6(uid=0xAA, fid=103, throttle=0.8, brake=0.8))
        assert resumed is not None and resumed.is_race_on is True
        assert resumed.wheel_slip_front == 0.0 and resumed.wheel_slip_rear == 0.0
        assert resumed.abs_active is False and resumed.tc_active is False

    # (ii) Zombie P6 expiry: P13 accepted up to gap==5, returns None at gap==6 and gap==500
    asm_z = F1TelemetryAssembler()
    assert asm_z.ingest(_enc_f1_p6(uid=0xBB, fid=200, brake=0.9)) is not None
    ok_p13 = asm_z.ingest(_enc_f1_p13(uid=0xBB, fid=205, slip_f=0.85))
    assert ok_p13 is not None and ok_p13.abs_active is True
    assert asm_z.ingest(_enc_f1_p13(uid=0xBB, fid=206, slip_f=0.85)) is None
    assert asm_z.ingest(_enc_f1_p13(uid=0xBB, fid=700, slip_f=0.85)) is None

    # (iii) Same-session player_car_index (0->5, 5->0) & packet_format (2024->2026) switch
    asm_sw = F1TelemetryAssembler()
    assert asm_sw.ingest(_enc_f1_p7(fmt=2024, car_idx=0, uid=0xCC, fid=300, max_rpm=8750)) is None
    f0 = asm_sw.ingest(_enc_f1_p6(fmt=2024, car_idx=0, uid=0xCC, fid=300, brake=0.8))
    assert f0 is not None and f0.max_rpm == 8750.0
    assert asm_sw.ingest(_enc_f1_p13(fmt=2024, car_idx=5, uid=0xCC, fid=301, slip_f=0.9)) is None
    f5 = asm_sw.ingest(_enc_f1_p6(fmt=2024, car_idx=5, uid=0xCC, fid=301, brake=0.8))
    assert f5 is not None and f5.max_rpm == 13_500.0
    assert asm_sw.ingest(_enc_f1_p7(fmt=2024, car_idx=5, uid=0xCC, fid=302, max_rpm=9100)) is None
    f0_back = asm_sw.ingest(_enc_f1_p6(fmt=2024, car_idx=0, uid=0xCC, fid=303))
    assert f0_back is not None and f0_back.max_rpm == 13_500.0
    assert asm_sw.ingest(_enc_f1_p7(fmt=2024, car_idx=0, uid=0xCC, fid=304, max_rpm=8900)) is None
    f_2026 = asm_sw.ingest(_enc_f1_p6(fmt=2026, car_idx=0, uid=0xCC, fid=305))
    assert f_2026 is not None and f_2026.max_rpm == 13_500.0


# ===========================================================================
# 4. All 6 Parsers: IEEE-754 Subnormals/sNaN, Boundaries, Memoryview & Firewall
# ===========================================================================


@pytest.mark.unit
def test_r2_all_six_sim_parsers_ieee754_subnormals_snan_boundaries_typed_memoryview_and_opcode_firewall() -> None:  # noqa: E501
    # (i) Byte-exact boundary length matrix
    for n in (231, 233, 310, 312, 323, 325, 330, 332):
        assert parse_forza_packet(bytes(n)) is None
    for n in (232, 311, 324, 331):
        assert parse_forza_packet(bytes(n)) is not None
    assert parse_f1_header(bytes(28)) is None
    for n in (91, 93, 95, 97):
        assert parse_beamng_outgauge(bytes(n)) is None
    assert parse_beamng_outgauge(bytes(92)) is not None
    assert parse_beamng_outgauge(bytes(96)) is not None
    assert parse_codemasters_udp(bytes(263)) is None and parse_codemasters_udp(bytes(1025)) is None
    assert parse_codemasters_udp(bytes(264)) is not None
    assert parse_codemasters_udp(bytes(1024)) is not None
    assert parse_ac_physics(bytes(255)) is None
    for n in (256, 591, 592, 655, 656, 679, 680, 731, 732, 799, 800):
        assert parse_ac_physics(_enc_ac(size=n)) is not None
    assert parse_scs_telemetry(bytes(1639)) is None
    for n in (1640, 1903, 1904):
        assert parse_scs_telemetry(_enc_scs(size=n)) is not None

    # (ii) 20 IEEE-754 float32 corner bit patterns across all 6 parsers + USB/BT opcode firewall
    f32_corners = (
        0x00000000, 0x80000000, 0x00000001, 0x80000001, 0x007FFFFF, 0x807FFFFF,
        0x00800000, 0x80800000, 0x7F7FFFFF, 0xFF7FFFFF, 0x7F800000, 0xFF800000,
        0x7F800001, 0xFF800001, 0x7FC00000, 0xFFC00000,
        struct.unpack("<I", struct.pack("<f", -0.001))[0],
        struct.unpack("<I", struct.pack("<f", -0.0001))[0],
        struct.unpack("<I", struct.pack("<f", 1e-38))[0],
        struct.unpack("<I", struct.pack("<f", -1e-38))[0],
    )
    asm = F1TelemetryAssembler()
    for bits in f32_corners:
        val = struct.unpack("<f", struct.pack("<I", bits))[0]
        fz = bytearray(_enc_forza("fm2023"))
        for off in (8, 16, 20, 24, 28, 84, 88, 148, 180, 244):
            struct.pack_into("<I", fz, off, bits)
        ac = bytearray(_enc_ac(size=800))
        for off in (4, 8, 28, 56, 204, 252, 640, 716, 784, 788, 792, 796):
            struct.pack_into("<I", ac, off, bits)
        bng = bytearray(96)
        for off in (12, 16, 48, 52):
            struct.pack_into("<I", bng, off, bits)
        cm = bytearray(264)
        for idx in (7, 21, 25, 27, 29, 31, 33, 34, 35, 37, 63):
            struct.pack_into("<I", cm, idx * 4, bits)
        scs = bytearray(_enc_scs(size=2000))
        for off in (740, 948, 952, 960, 964, 976, 980, 1892, 1896, 1900):
            struct.pack_into("<I", scs, off, bits)
        asm.ingest(_enc_f1_p13(slip_f=val, slip_r=val))
        frames = (
            parse_forza_packet(fz), parse_ac_physics(ac), parse_ac_evo_physics(ac),
            parse_beamng_outgauge(bng), parse_codemasters_udp(cm), parse_scs_telemetry(scs),
            asm.ingest(_enc_f1_p6(throttle=val, brake=val)),
        )
        for fr in frames:
            assert fr is not None
            _assert_strict_json_and_opcodes(fr)

    # (iii) Multi-byte typed memoryview (nbytes vs len) + non-contiguous + TypeError guards
    mv_big = memoryview(array.array("I", [0] * 500))  # len==500, nbytes==2000 > 1024
    assert parse_codemasters_udp(mv_big) is None
    f1_arr = array.array("I")
    f1_raw = _enc_f1_p6(fmt=2024, car_idx=2, fid=777, brake=0.5)
    f1_arr.frombytes(f1_raw)
    hdr_mv = parse_f1_header(memoryview(f1_arr))
    assert hdr_mv is not None and hdr_mv.packet_id == 6 and hdr_mv.player_car_index == 2
    scs_arr = array.array("I")
    scs_arr.frombytes(_enc_scs(size=2000, active=1, paused=0))
    scs_mv_f = parse_scs_telemetry(memoryview(scs_arr))
    assert scs_mv_f is not None and scs_mv_f.is_race_on is True
    # Non-contiguous byte memoryview (every 2nd byte of doubled buffer)
    bng_raw = bytes(92)
    doubled = bytearray(184)
    doubled[::2] = bng_raw
    assert parse_beamng_outgauge(memoryview(doubled)[::2]) is not None
    for parser_fn in (
        parse_forza_packet, parse_f1_header, asm.ingest, parse_ac_physics,
        parse_ac_evo_physics, parse_beamng_outgauge, parse_codemasters_udp, parse_scs_telemetry,
    ):
        for bad_in in ("not-bytes", None, 12345):
            with pytest.raises(TypeError):
                parser_fn(cast(Any, bad_in))


# ===========================================================================
# 5. Forza max_rpm==0 Idle Shift Light & AC1 Zero-Padded brake_pressure
# ===========================================================================


@pytest.mark.unit
def test_r2_forza_zero_max_rpm_idle_shift_light_and_ac1_zero_padded_brake_pressure() -> None:
    for variant in ("sled", "fm7", "fh4", "fm2023"):
        for low_max in (0.0, 50.0, 100.0, -500.0):
            f = parse_forza_packet(_enc_forza(variant, max_rpm=low_max, cur_rpm=950.0))
            assert f is not None and f.max_rpm == 8000.0 and f.shift_light is False
            assert map_telemetry_to_output(f).lightbar_rgb == (16, 185, 129)
        f_ok = parse_forza_packet(_enc_forza(variant, max_rpm=100.1, cur_rpm=95.0))
        assert f_ok is not None and f_ok.max_rpm == pytest.approx(100.1, abs=1e-3)

    f_ac1 = parse_ac_physics(_enc_ac(size=800, brake=0.85, bp=(0.0, 0.0, 0.0, 0.0)))
    assert f_ac1 is not None and f_ac1.brake_pressure == pytest.approx(0.85, abs=1e-4)
    f_acc = parse_ac_physics(_enc_ac(size=800, brake=0.85, bp=(0.40, 0.35, 0.20, 0.20)))
    assert f_acc is not None and f_acc.brake_pressure == pytest.approx(0.40, abs=1e-4)


# ===========================================================================
# 6. DSU Peer Firewall, Port 3240, Self-Reflection, Multicast & Framing
# ===========================================================================


@pytest.mark.unit
def test_r2_dsu_peer_firewall_port_3240_self_reflection_multicast_trailing_garbage_and_ipv6_zone() -> None:  # noqa: E501
    assert _is_loopback_peer("::1%lo0") is True
    assert _is_loopback_peer("::1%lo0\n") is False
    assert _is_loopback_peer("::1%lo0\r\n") is False

    for bad_kw in (
        {"client_ttl_s": 10**400}, {"client_ttl_s": DSU_MAX_CLIENT_TTL_S + 0.1},
        {"max_clients": DSU_MAX_CLIENTS_CAP + 1}, {"max_clients": 10**9},
        {"host": "224.0.0.1", "allow_non_loopback": True},
        {"host": "ff02::1", "allow_non_loopback": True},
        {"host": "255.255.255.255", "allow_non_loopback": True},
        {"host": "::ffff:255.255.255.255", "allow_non_loopback": True},
    ):
        with pytest.raises(ValueError):
            DsuMotionServer(**cast(Any, bad_kw))
    assert (
        DsuMotionServer(host="0.0.0.0", allow_non_loopback=True).get_status()["host"] == "0.0.0.0"
    )
    assert DsuMotionServer(host="::", allow_non_loopback=True).get_status()["host"] == "::"

    srv = DsuMotionServer(port=26761)
    srv._bound_host, srv._bound_port = "127.0.0.1", 26761
    sub_pkt = _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6))
    ver_pkt = _enc_dsuc(DSU_MSG_VERSION, b"")
    for bad_peer in (
        ("127.0.0.1", DSU_FORBIDDEN_PORT), ("127.0.0.1", 0), ("127.0.0.1", 65536),
        ("127.0.0.1", 26761), ("::1", 26761), ("::ffff:127.0.0.1", 26761), ("::1%lo0\n", 41000),
    ):
        assert srv._handle_datagram(ver_pkt, bad_peer) == []
        assert srv._handle_datagram(sub_pkt, bad_peer) == []
    assert srv.get_status()["packets_received"] == 0 and srv.get_status()["active_clients"] == 0

    srv_lan = DsuMotionServer(host="0.0.0.0", port=26762, allow_non_loopback=True)
    srv_lan._bound_host, srv_lan._bound_port = "0.0.0.0", 26762
    for bad_lan in (
        ("224.0.0.1", 40000), ("ff02::1", 40000), ("255.255.255.255", 40000),
        ("::ffff:255.255.255.255", 40000), ("0.0.0.0", 40000), ("::", 40000),
        ("198.51.100.10", 26762), ("198.51.100.10", DSU_FORBIDDEN_PORT),
    ):
        assert srv_lan._handle_datagram(sub_pkt, bad_lan) == []
    assert srv_lan.get_status()["packets_received"] == 0
    assert len(srv_lan._handle_datagram(ver_pkt, ("198.51.100.10", 45000))) == 1

    # Strict framing + oversized memoryview rejection + duplicate-slot dedup
    with pytest.raises(ValueError, match="bounds"):
        parse_dsu_client_packet(memoryview(array.array("I", [0] * 500)))
    bad_frames = (
        _enc_dsuc(DSU_MSG_VERSION, b"", magic=b"DSUS"),
        _enc_dsuc(DSU_MSG_VERSION, b"", declared_len=0),
        _enc_dsuc(DSU_MSG_VERSION, b"", declared_len=3),
        _enc_dsuc(DSU_MSG_VERSION, b"", trailing=b"\xAA\xBB"),
        _enc_dsuc(DSU_MSG_VERSION, b"\x00"),
        _enc_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i4B", 4, 0, 1, 2, 3) + b"\x00"),
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6) + b"\x99"),
    )
    for raw_bad in bad_frames:
        assert srv._handle_datagram(raw_bad, ("127.0.0.1", 41234)) == []
    assert srv.get_status()["malformed_dropped"] == len(bad_frames)
    assert srv.get_status()["bad_crc_dropped"] == 0
    dup_replies = srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i4B", 4, 0, 0, 0, 0)), ("127.0.0.1", 41234)
    )
    assert len(dup_replies) == 1


# ===========================================================================
# 7. DSU Client Flood, TTL Eviction, MAC/Slot Spoofing & uint32 Counter Wrap
# ===========================================================================


@allow_mock("WAIVER-050")
@pytest.mark.unit
def test_r2_dsu_client_flood_ttl_eviction_mac_slot_spoofing_and_counter_u32_wrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [100.0]
    monkeypatch.setattr("dualsense_bridge.telemetry.dsu_server.time.monotonic", lambda: clock[0])
    srv = DsuMotionServer(max_clients=16, client_ttl_s=5.0)

    class _CapTx:
        def __init__(self) -> None:
            self.sent: list[tuple[bytes, Any]] = []

        def is_closing(self) -> bool:
            return False

        def sendto(self, data: bytes, addr: Any) -> None:
            self.sent.append((data, addr))

    tx = _CapTx()
    srv._transport = cast(Any, tx)
    legit_addr = ("127.0.0.1", 40000)
    assert srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6)), legit_addr
    ) == []

    spoof_mac = b"\xAA\xBB\xCC\xDD\xEE\xFF"
    payloads = (
        struct.pack("<BB6s", 0x01, 3, b"\x00" * 6),
        struct.pack("<BB6s", 0x02, 0, spoof_mac),
        struct.pack("<BB6s", 0x03, 2, spoof_mac),
        struct.pack("<BB6s", 0x02, 3, DSU_VIRTUAL_SLOT_MAC),
        struct.pack("<BB6s", 0x00, 0, b"\x00" * 6),
    )
    for i in range(200):
        req = _enc_dsuc(DSU_MSG_PAD_DATA, payloads[i % len(payloads)])
        srv._handle_datagram(req, ("127.0.0.1", 41000 + i))

    st = srv.get_status()
    assert st["active_clients"] == 16 and st["clients_rejected"] == 145
    assert legit_addr in srv._clients

    srv._packet_counter = 0xFFFFFFFE
    counters: list[int] = []
    for step in range(4):
        tx.sent.clear()
        srv.push_input_state(InputState(sensor_timestamp=1000 + step * 300), connected=True)
        addrs = {addr for _, addr in tx.sent}
        assert legit_addr in addrs
        assert ("127.0.0.1", 41000) not in addrs and ("127.0.0.1", 41001) not in addrs
        for pkt, _ in tx.sent:
            _, _, msg_t, body = _verify_dsus(pkt)
            assert msg_t == DSU_MSG_PAD_DATA and len(pkt) == DSU_PAD_DATA_PACKET_SIZE
            assert body[4:10] == DSU_VIRTUAL_SLOT_MAC
        _, _, _, body0 = _verify_dsus(tx.sent[0][0])
        counters.append(struct.unpack_from("<I", body0, 12)[0])
    assert counters == [0xFFFFFFFE, 0xFFFFFFFF, 0, 1]

    clock[0] += 5.5
    assert srv.get_status()["active_clients"] == 0
    fresh_req = _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x00, 0, b"\x00" * 6))
    srv._handle_datagram(fresh_req, ("127.0.0.1", 49999))
    assert srv.get_status()["active_clients"] == 1


# ===========================================================================
# 8. DSU Disconnect Neutral Pad, Monotonic Timestamp & Float32 Subnormals
# ===========================================================================


@pytest.mark.unit
def test_r2_dsu_disconnect_neutral_pad_timestamp_monotonicity_and_f32_subnormals() -> None:
    srv = DsuMotionServer()
    sent: list[bytes] = []

    class _Tx:
        def is_closing(self) -> bool:
            return False

        def sendto(self, data: bytes, _addr: Any) -> None:
            sent.append(data)

    srv._transport = cast(Any, _Tx())
    srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6)), ("127.0.0.1", 52000)
    )
    cal = ImuCalibration(
        gyro_bias=(10.0, -20.0, 30.0),
        gyro_scale=(0.0625, 0.0625, 0.0625),
        accel_bias=(0.0, 0.0, 0.0),
        accel_scale=(1.0 / 8192.0, 1.0 / 8192.0, 1.0 / 8192.0),
        is_valid=True,
        speed_2x=540,
    )
    active = InputState(
        lx=255, ly=10, rx=5, ry=250, buttons_0=0xF0, buttons_1=0xFF, buttons_2=0x03,
        gyro=(1000, -500, 250), accel=(4000, -2000, 1000), sensor_timestamp=50_000_000,
        touch_0=TouchPoint(active=True, contact_id=5, x=900, y=400),
    )
    assert srv.push_input_state(active, calibration=cal, connected=True) == 1
    assert srv.push_input_state(
        InputState(lx=250, buttons_0=0xFF, gyro=(999, 999, 999), sensor_timestamp=0),
        calibration=cal, connected=False,
    ) == 1
    assert srv.push_input_state(InputState(sensor_timestamp=1_000), calibration=cal) == 1
    assert srv.push_input_state(InputState(sensor_timestamp=500), calibration=cal) == 1
    assert srv.push_input_state(InputState(sensor_timestamp=1_300), calibration=cal) == 1
    assert srv.push_input_state(InputState(sensor_timestamp=0xFFFFFD00), connected=False) == 1
    assert srv.push_input_state(InputState(sensor_timestamp=0xFFFFFD00), connected=True) == 1
    assert srv.push_input_state(InputState(sensor_timestamp=0x00000300), connected=True) == 1

    bodies = [_verify_dsus(p)[3] for p in sent]
    disc = bodies[1]
    assert disc[0:4] == bytes([0, 0, 0, 0]) and disc[4:10] == b"\x00" * 6
    assert disc[10] == 0 and disc[11] == 0 and disc[16:20] == bytes(4)
    assert disc[20:24] == bytes([128, 128, 128, 128]) and disc[24:48] == bytes(24)
    assert struct.unpack_from("<6f", disc, 56) == (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    assert bodies[2][4:10] == DSU_VIRTUAL_SLOT_MAC

    ts_list = [struct.unpack_from("<Q", b, 48)[0] for b in bodies]
    assert all(ts_list[i] <= ts_list[i + 1] for i in range(len(ts_list) - 1))
    assert ts_list[1] == ts_list[0] and ts_list[2] == ts_list[0] and ts_list[3] == ts_list[0]
    assert ts_list[4] == ts_list[3] + 100 and ts_list[7] == ts_list[6] + 512

    # Adversarial float32 subnormal / -0.0 / NaN / Inf / 1e300 calibration values
    for bad_f in (math.nan, math.inf, -math.inf, 1e300, -1e300, -1e-46, -1e-40, -0.0):
        packed = struct.pack("<f", _safe_f32(bad_f))
        assert packed != b"\x00\x00\x00\x80" and math.isfinite(struct.unpack("<f", packed)[0])
    adv_cal = ImuCalibration(
        gyro_bias=(math.nan, math.inf, -math.inf),
        gyro_scale=(1e300, -1e-46, -0.0),
        accel_bias=(-1e-46, 0.0, 0.0),
        accel_scale=(1e300, -1e-46, math.nan),
        is_valid=True,
        speed_2x=540,
    )
    sent.clear()
    srv.push_input_state(
        InputState(gyro=(1, 1, 1), accel=(1, 1, 1)), calibration=adv_cal, connected=True
    )
    raw_imu = _verify_dsus(sent[0])[3][56:80]
    for off in range(0, 24, 4):
        chunk = raw_imu[off : off + 4]
        assert chunk != b"\x00\x00\x00\x80" and math.isfinite(struct.unpack("<f", chunk)[0])


# ===========================================================================
# 9. DSU Cross-Thread Push Counter Monotonicity & stop() Race
# ===========================================================================


@pytest.mark.integration
def test_r2_dsu_cross_thread_push_counter_monotonicity_and_stop_race() -> None:
    async def _run() -> None:
        port = _pick_free_udp_port()
        srv = DsuMotionServer(port=port, max_clients=16, client_ttl_s=10.0)
        await srv.start()
        received: list[bytes] = []

        class _Rx(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, _addr: Any) -> None:
                received.append(data)

        loop = asyncio.get_running_loop()
        tx, _ = await loop.create_datagram_endpoint(_Rx, local_addr=("127.0.0.1", 0))
        sub_pkt = _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6))
        tx.sendto(sub_pkt, ("127.0.0.1", port))
        await asyncio.sleep(0.02)

        errors: list[BaseException] = []
        stop_flag = threading.Event()

        def _worker(tid: int) -> None:
            try:
                for idx in range(50):
                    st = InputState(lx=(tid * 50 + idx) & 0xFF, sensor_timestamp=1000 + idx * 300)
                    srv.push_input_state(st)
                    if stop_flag.is_set() and idx > 25:
                        break
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for _ in range(5):
            tx.sendto(sub_pkt, ("127.0.0.1", port))
            await asyncio.sleep(0.005)
        stop_flag.set()
        await srv.stop()
        for t in threads:
            t.join(timeout=3.0)
            assert not t.is_alive()
        tx.close()

        assert errors == []
        assert srv.get_status()["running"] is False and srv.get_status()["active_clients"] == 0
        assert srv.push_input_state(InputState()) == 0
        assert len(received) >= 10
        wire_cnts = [struct.unpack_from("<I", _verify_dsus(p)[3], 12)[0] for p in received]
        assert all(wire_cnts[i] < wire_cnts[i + 1] for i in range(len(wire_cnts) - 1))

    asyncio.run(_run())


# ===========================================================================
# 10. TelemetryManager Lifecycle Cancel, Orphan Task & Socket Leak Oracle
# ===========================================================================


@allow_mock("WAIVER-050")
@pytest.mark.integration
def test_r2_telemetry_manager_lifecycle_cancel_orphan_task_and_socket_leak_oracle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    winmm_calls: list[str] = []

    class _FakeWinmm:
        def timeBeginPeriod(self, _p: int) -> int:  # noqa: N802
            winmm_calls.append("begin")
            return 0

        def timeEndPeriod(self, _p: int) -> int:  # noqa: N802
            winmm_calls.append("end")
            return 0

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        "dualsense_bridge.telemetry.receivers._get_winmm_timer", lambda: _FakeWinmm()
    )

    def _mk_mgr(*, forza_port: int = 0) -> TelemetryManager:
        return TelemetryManager(
            forza_port=forza_port, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_reader=lambda _n, _s: None,
        )

    @allow_mock("WAIVER-050")
    async def _part1() -> None:
        # (i) Cancelling in-progress stop() propagates CancelledError & still closes sockets
        mgr = _mk_mgr()
        await mgr.start(poll_hz=60.0)
        opened_socks = list(mgr._sockets.values())
        assert mgr._task is not None
        mgr._task.cancel()
        await asyncio.gather(mgr._task, return_exceptions=True)

        gate, entered = asyncio.Event(), asyncio.Event()

        async def _stubborn() -> None:
            entered.set()
            try:
                await gate.wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0.2)
                raise

        stubborn_task = asyncio.create_task(_stubborn())
        mgr._task = stubborn_task
        await entered.wait()
        stop_task = asyncio.create_task(mgr.stop())
        await asyncio.sleep(0.01)
        stop_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stop_task
        assert all(s.fileno() == -1 for s in opened_socks) and mgr._sockets == {}
        gate.set()
        await asyncio.gather(stubborn_task, return_exceptions=True)

        # (ii) start() after _running=False with pending _task MUST NOT spawn double poll loop
        winmm_calls.clear()
        mgr2 = _mk_mgr()
        base_tasks = len(asyncio.all_tasks())
        await mgr2.start(poll_hz=60.0)
        await asyncio.sleep(0)
        first_task = mgr2._task
        mgr2._running = False
        await mgr2.start(poll_hz=60.0)
        await asyncio.sleep(0)
        assert first_task is not None and first_task.done()
        assert len(asyncio.all_tasks()) == base_tasks + 1
        await mgr2.stop()
        assert winmm_calls.count("begin") == winmm_calls.count("end") and len(winmm_calls) >= 4

        # (iv) All UDP binds failing -> get_status()["ports"] == {} (not configured ports)
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("127.0.0.1", 0))
        busy = int(blocker.getsockname()[1])
        try:
            mgr_fail = _mk_mgr(forza_port=busy)
            st = await mgr_fail.start(poll_hz=60.0)
            assert st["running"] is True and st["ports"] == {} and len(st["warnings"]) == 1
            await mgr_fail.stop()
            assert mgr_fail._sockets == {}
        finally:
            blocker.close()

        # Verify _poll_loop finally suppresses RuntimeError from asyncio.current_task()
        mgr_rt = _mk_mgr(forza_port=-1)
        orig_curr = asyncio.current_task
        monkeypatch.setattr(
            asyncio, "current_task", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("gone"))
        )
        try:
            await mgr_rt._poll_loop(0.01)
        finally:
            monkeypatch.setattr(asyncio, "current_task", orig_curr)

    asyncio.run(_part1())

    # (iii) 5 rapid start/stop cycles across TWO separate asyncio.run() loops + teardown guard
    shared_mgr = _mk_mgr()
    for _ in range(2):
        async def _cycles() -> None:
            base = len(asyncio.all_tasks())
            for _ in range(5):
                await shared_mgr.start(poll_hz=60.0)
                socks = list(shared_mgr._sockets.values())
                await shared_mgr.stop()
                assert all(s.fileno() == -1 for s in socks)
            assert len(asyncio.all_tasks()) == base

        asyncio.run(_cycles())


# ===========================================================================
# 11. Persistent SHM Concurrent Read/Close Race, Torn Read & AC Truncation
# ===========================================================================


@allow_mock("WAIVER-050")
@pytest.mark.integration
def test_r2_persistent_shm_concurrent_read_close_race_torn_read_and_ac_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    backing = ctypes.create_string_buffer(_enc_ac(pkt_id=7), 800)
    base_ptr = ctypes.addressof(backing)
    state_lock = threading.Lock()
    active_views: set[int] = set()
    counts = {"open": 0, "close": 0, "map": 0, "unmap": 0}
    orig_string_at = ctypes.string_at

    allowed_names: set[str] = {AC_SHM_NAME}

    class _RaceK32:
        def OpenFileMappingW(self, _a: Any, _i: Any, name: str) -> int:  # noqa: N802
            if name not in allowed_names:
                return 0
            with state_lock:
                counts["open"] += 1
                return 0x100 + counts["open"]

        def MapViewOfFile(self, *_a: Any) -> int:  # noqa: N802
            with state_lock:
                counts["map"] += 1
                active_views.add(base_ptr)
                return base_ptr

        def UnmapViewOfFile(self, v: int) -> bool:  # noqa: N802
            with state_lock:
                counts["unmap"] += 1
                active_views.discard(v)
                return True

        def CloseHandle(self, _h: int) -> bool:  # noqa: N802
            with state_lock:
                counts["close"] += 1
                return True

    def _checked_string_at(ptr: int, size: int = -1) -> bytes:
        with state_lock:
            if ptr not in active_views:
                raise AssertionError("use-after-unmap detected!")
        return orig_string_at(ptr, size)

    monkeypatch.setattr(
        "dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _RaceK32()
    )
    monkeypatch.setattr(ctypes, "string_at", _checked_string_at)

    # (i) Concurrent 2 readers vs 1 closer race -> zero use-after-unmap & balanced handles
    view = _PersistentWin32ShmView(
        AC_SHM_NAME, 800, absent_probe_interval_s=0.0, seqlock_slice=(0, 4)
    )
    race_errors: list[BaseException] = []

    def _reader() -> None:
        try:
            for _ in range(300):
                res = view.read()
                if res is not None:
                    assert len(res) == 800
        except BaseException as exc:
            race_errors.append(exc)

    def _closer() -> None:
        try:
            for _ in range(300):
                view.close()
        except BaseException as exc:
            race_errors.append(exc)

    ts = [
        threading.Thread(target=_reader),
        threading.Thread(target=_reader),
        threading.Thread(target=_closer),
    ]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=5.0)
        assert not t.is_alive()
    view.close()
    assert race_errors == []
    assert counts["open"] == counts["close"] and counts["map"] == counts["unmap"]

    # (ii) Seqlock torn read: retry succeeds on attempt 2; persistent tear returns None cleanly
    monkeypatch.setattr(ctypes, "string_at", orig_string_at)
    ac_v1, ac_v2 = _enc_ac(pkt_id=10, brake=0.2), _enc_ac(pkt_id=11, brake=0.9)
    seq_calls = [0]

    def _torn_once_then_clean(ptr: int, size: int = -1) -> bytes:
        seq_calls[0] += 1
        if seq_calls[0] == 1:
            return ac_v1[:size]  # head=10
        if seq_calls[0] == 2:
            return ac_v1[:size]  # body=10
        if seq_calls[0] == 3:
            return ac_v2[:size]  # tail=11 -> TORN attempt 1!
        return ac_v2[:size]  # attempt 2 clean (head=body=tail=11)

    monkeypatch.setattr(ctypes, "string_at", _torn_once_then_clean)
    assert view.read() == ac_v2

    always_torn_idx = [0]

    def _always_torn(ptr: int, size: int = -1) -> bytes:
        always_torn_idx[0] += 1
        return (ac_v1 if always_torn_idx[0] % 2 else ac_v2)[:size]

    monkeypatch.setattr(ctypes, "string_at", _always_torn)
    assert view.read() is None and view.is_mapped is True and view.consume_torn_flag() is True
    view.close()

    # TelemetryManager.poll_once() skips torn SHM tick without false pause or unmapping
    monkeypatch.setattr(ctypes, "string_at", orig_string_at)
    mgr_torn = TelemetryManager(forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1)
    try:
        assert mgr_torn.poll_once() is not None
        assert mgr_torn._shm_views["ac_acc"].is_mapped is True
        monkeypatch.setattr(ctypes, "string_at", _always_torn)
        assert mgr_torn.poll_once() is None
        assert mgr_torn._shm_views["ac_acc"].is_mapped is True
        assert mgr_torn._last_ac_pkt_id["ac_acc"] == 7
    finally:
        asyncio.run(mgr_torn.stop())

    # SCS seqlock torn read (offset 8..16)
    allowed_names.add(SCS_SHM_NAME)
    scs_v1, scs_v2 = _enc_scs(scs_time=500), _enc_scs(scs_time=501)
    scs_idx = [0]

    def _scs_torn(ptr: int, size: int = -1) -> bytes:
        scs_idx[0] += 1
        return (scs_v1 if scs_idx[0] % 2 else scs_v2)[:size]

    monkeypatch.setattr(ctypes, "string_at", _scs_torn)
    scs_view = _PersistentWin32ShmView(SCS_SHM_NAME, 2000, seqlock_slice=(8, 16))
    try:
        assert scs_view.read() is None and scs_view.is_mapped is True
    finally:
        scs_view.close()

    # (iii) Active AC/EVO truncated 100B buffer (4 <= len < 256) emits immediate pause & closes SHM
    monkeypatch.setattr(ctypes, "string_at", orig_string_at)
    for src_key, shm_key in (("ac_acc", AC_SHM_NAME), ("ac_evo", r"Local\acevo_pmf_physics")):
        store: dict[str, bytes | None] = {shm_key: _enc_ac(pkt_id=10, brake=0.8)}
        cmds: list[OutputCommand] = []

        def _capture_cmd(
            _f: TelemetryFrame, c: OutputCommand, out: list[OutputCommand] = cmds
        ) -> None:
            out.append(c)

        def _read_store(
            n: str, _s: int, backing_store: dict[str, bytes | None] = store
        ) -> bytes | None:
            return backing_store.get(n)

        mgr = TelemetryManager(
            on_frame=_capture_cmd,
            forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_reader=_read_store,
        )
        f_live = mgr.poll_once()
        assert f_live is not None and f_live.source == src_key and f_live.is_race_on is True
        store[shm_key] = struct.pack("<i", 10) + bytes(96)  # 100B truncated!
        f_pause = mgr.poll_once()
        assert f_pause is not None and f_pause.source == src_key and f_pause.is_race_on is False
        assert cmds[-1].left_trigger is not None and cmds[-1].left_trigger.mode == "off"


# ===========================================================================
# 12. Multi-Source Flapping, Precedence, Callback Survival & Stale SHM Timeout
# ===========================================================================


@allow_mock("WAIVER-050")
@pytest.mark.integration
def test_r2_multi_source_is_race_on_flapping_precedence_callback_survival_and_stale_shm_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # (i) Rapid IsRaceOn flapping (1->0->1->0) across Forza/F1/AC/SCS -> exact OFF USB/BT reset
    for src in ("forza", "f1", "ac_acc", "scs"):
        for is_on in (True, False, True, False):
            tf = TelemetryFrame(
                source=cast(Any, src), is_race_on=is_on, brake=0.9, kerb_vibration=0.8
            )
            cmd = map_telemetry_to_output(tf)
            usb, bt = build_usb_output_report(cmd), build_bt_output_report(cmd)
            if not is_on:
                assert cmd.motor_left == 0 and cmd.motor_right == 0
                assert cmd.lightbar_rgb == (0, 112, 243)
                assert usb[11] == TriggerOpcode.OFF and usb[12:22] == bytes(10)
                assert usb[22] == TriggerOpcode.OFF and usb[23:33] == bytes(10)
                assert (usb[1] & 0x03) == 0x02 and (usb[39] & 0x04) == 0x04
                assert usb[3] == 0 and usb[4] == 0
                assert bt[13] == TriggerOpcode.OFF and bt[24] == TriggerOpcode.OFF

    # (ii) & (iii) Same-tick live Forza + idle CM + paused F1/AC, & 60Hz paused Forza + live AC
    async def _precedence() -> None:
        shm_store: dict[str, bytes | None] = {AC_SHM_NAME: _enc_ac(pkt_id=10, brake=0.7)}
        events: list[tuple[str, bool, str]] = []

        def _record(f: TelemetryFrame, c: OutputCommand) -> None:
            events.append((f.source, f.is_race_on, c.left_trigger.mode if c.left_trigger else ""))

        mgr = TelemetryManager(
            on_frame=_record, forza_port=0, f1_port=0, beamng_port=-1, codemasters_port=0,
            shm_reader=lambda n, _s: shm_store.get(n),
        )
        object.__setattr__(mgr, "_safe_poll_once", lambda: None)
        await mgr.start(poll_hz=60.0)
        try:
            assert mgr._task is not None
            assert mgr.poll_once() is not None  # activate ac_acc
            events.clear()

            shm_store[AC_SHM_NAME] = _enc_ac(pkt_id=0)  # paused AC SHM
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                fz_live = _enc_forza("fh4", is_race_on=1, brake=220, slip_f=0.9)
                tx.sendto(fz_live, ("127.0.0.1", mgr.bound_ports["forza"]))
                tx.sendto(bytes(264), ("127.0.0.1", mgr.bound_ports["codemasters"]))
                tx.sendto(_enc_f1_p7(paused=1), ("127.0.0.1", mgr.bound_ports["f1"]))
            await asyncio.sleep(0.02)
            res = mgr.poll_once()
            assert res is not None and res.source == "forza" and res.is_race_on is True
            assert events == [("forza", True, "vibration")]

            # 60Hz paused Forza while live AC ticks (incl. deduplicated ticks) must NOT flap OFF
            events.clear()
            shm_store[AC_SHM_NAME] = _enc_ac(pkt_id=20, brake=0.8)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                tx.sendto(_enc_forza("fh4", is_race_on=0), ("127.0.0.1", mgr.bound_ports["forza"]))
            await asyncio.sleep(0.02)
            assert mgr.poll_once() is not None
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                tx.sendto(_enc_forza("fh4", is_race_on=0), ("127.0.0.1", mgr.bound_ports["forza"]))
            await asyncio.sleep(0.02)
            assert mgr.poll_once() is None  # AC deduplicated, paused Forza suppressed!
            assert all(is_on for _, is_on, _ in events) and len(events) == 1
        finally:
            await mgr.stop()

        # (iv) Multi-exception on_frame survival during live _poll_loop flapping
        exc_cycle = (RuntimeError("r"), ValueError("v"), ZeroDivisionError("z"))
        cb_calls = [0]

        def _flaky_cb(_f: TelemetryFrame, _c: OutputCommand) -> None:
            idx = cb_calls[0]
            cb_calls[0] += 1
            raise exc_cycle[idx % 3]

        mgr_cb = TelemetryManager(
            on_frame=_flaky_cb, forza_port=0, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_reader=lambda _n, _s: None,
        )
        await mgr_cb.start(poll_hz=120.0)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                for i in range(20):
                    pkt = _enc_forza("fh4", is_race_on=1 if i % 2 == 0 else 0, brake=200)
                    tx.sendto(pkt, ("127.0.0.1", mgr_cb.bound_ports["forza"]))
                    await asyncio.sleep(0.006)
            await asyncio.sleep(0.03)
            assert mgr_cb.is_running is True and mgr_cb._task is not None
            assert not mgr_cb._task.done()
            assert cb_calls[0] >= 3
            assert mgr_cb.get_status()["packets_by_source"]["forza"] == cb_calls[0]
            final_f = mgr_cb._last_frame
            assert final_f is not None and final_f.is_race_on is False
            final_cmd = map_telemetry_to_output(final_f)
            assert final_cmd.left_trigger is not None and final_cmd.left_trigger.mode == "off"
            assert final_cmd.motor_left == 0 and final_cmd.motor_right == 0
        finally:
            await mgr_cb.stop()

    asyncio.run(_precedence())

    # (v) Stale frozen SHM timeout across ac_acc, ac_evo, and scs (no zombie oscillation!)
    for bad_t in (0.0, -1.0, math.nan, math.inf, True):
        with pytest.raises(ValueError):
            TelemetryManager(shm_stale_timeout_s=cast(Any, bad_t))
    clock = [500.0]
    monkeypatch.setattr("dualsense_bridge.telemetry.receivers.time.monotonic", lambda: clock[0])
    shm_stale: dict[str, bytes | None] = {
        AC_SHM_NAME: None,
        AC_GRAPHICS_SHM_NAME: _enc_ac_gfx(pkt_id=30, status=2),
        r"Local\acevo_pmf_physics": None,
        SCS_SHM_NAME: None,
    }
    mgr_s = TelemetryManager(
        forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
        shm_reader=lambda n, _s: shm_stale.get(n), shm_stale_timeout_s=0.5,
    )

    scenarios: tuple[tuple[str, str, bytes, bytes, bytes | None], ...] = (
        ("ac_acc", AC_SHM_NAME, _enc_ac(pkt_id=30, brake=0.7), _enc_ac(pkt_id=31, brake=0.7), _enc_ac(pkt_id=0)),  # noqa: E501
        ("ac_evo", r"Local\acevo_pmf_physics", _enc_ac(pkt_id=40), _enc_ac(pkt_id=41), None),
        ("scs", SCS_SHM_NAME, _enc_scs(scs_time=999), _enc_scs(scs_time=1000), _enc_scs(paused=1, scs_time=1000)),  # noqa: E501
    )
    for src, key, buf_a, buf_b, disc_buf in scenarios:
        # 1. Active -> deduplicated before timeout -> stale pause at >= 0.5s
        shm_stale[key] = buf_a
        f_live = mgr_s.poll_once()
        assert f_live is not None and f_live.source == src and f_live.is_race_on is True
        assert mgr_s._has_active_shm() is True
        clock[0] += 0.4
        assert mgr_s.poll_once() is None
        clock[0] += 0.2
        f_stale = mgr_s.poll_once()
        assert f_stale is not None and f_stale.source == src and f_stale.is_race_on is False
        assert mgr_s._has_active_shm() is False

        # 2. Repeated polls while counter stays frozen MUST return None (no zombie live frame)
        for _ in range(3):
            clock[0] += 0.2
            assert mgr_s.poll_once() is None
            assert mgr_s._has_active_shm() is False

        # 3. Advancing counter by +1 immediately resumes is_race_on=True
        shm_stale[key] = buf_b
        f_resumed = mgr_s.poll_once()
        assert f_resumed is not None and f_resumed.source == src and f_resumed.is_race_on is True
        assert mgr_s._has_active_shm() is True

        # 4. Stale -> explicit disconnect emits NO duplicate pause; restarting same counter resumes
        clock[0] += 0.6
        f_stale2 = mgr_s.poll_once()
        assert f_stale2 is not None and f_stale2.source == src and f_stale2.is_race_on is False
        shm_stale[key] = disc_buf
        assert mgr_s.poll_once() is None
        shm_stale[key] = buf_b
        f_restart = mgr_s.poll_once()
        assert f_restart is not None and f_restart.source == src and f_restart.is_race_on is True
        shm_stale[key] = None
        f_end = mgr_s.poll_once()
        assert f_end is not None and f_end.source == src and f_end.is_race_on is False
        assert mgr_s._has_active_shm() is False

    # (vi) Real persistent Win32 SHM (_use_persistent_shm=True) backoff + stale + vanish oracle
    monkeypatch.setattr(sys, "platform", "win32")
    ac_buf = ctypes.create_string_buffer(_enc_ac(pkt_id=30, brake=0.7), 800)
    gfx_buf = ctypes.create_string_buffer(_enc_ac_gfx(pkt_id=30, status=2), 24)
    scs_buf = ctypes.create_string_buffer(_enc_scs(scs_time=999), 2000)
    buf_ptrs = {
        AC_SHM_NAME: ctypes.addressof(ac_buf),
        AC_GRAPHICS_SHM_NAME: ctypes.addressof(gfx_buf),
        SCS_SHM_NAME: ctypes.addressof(scs_buf),
    }
    present: dict[str, bool] = {}
    open_calls: dict[str, int] = {}

    class _PersistentStaleK32:
        def OpenFileMappingW(self, _a: Any, _i: Any, name: str) -> int:  # noqa: N802
            open_calls[name] = open_calls.get(name, 0) + 1
            if not present.get(name, False):
                return 0
            return {AC_SHM_NAME: 0xC1, AC_GRAPHICS_SHM_NAME: 0xC2, SCS_SHM_NAME: 0xC3}[name]

        def MapViewOfFile(self, h: int, *_a: Any) -> int:  # noqa: N802
            return {0xC1: buf_ptrs[AC_SHM_NAME], 0xC2: buf_ptrs[AC_GRAPHICS_SHM_NAME], 0xC3: buf_ptrs[SCS_SHM_NAME]}[h]  # noqa: E501

        def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
            return True

        def CloseHandle(self, _h: int) -> bool:  # noqa: N802
            return True

    monkeypatch.setattr(
        "dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _PersistentStaleK32()
    )
    win32_cases: tuple[tuple[str, str, Any, bytes, bytes], ...] = (
        ("ac_acc", AC_SHM_NAME, ac_buf, _enc_ac(pkt_id=30, brake=0.7), _enc_ac(pkt_id=31, brake=0.7)),  # noqa: E501
        ("scs", SCS_SHM_NAME, scs_buf, _enc_scs(scs_time=999), _enc_scs(scs_time=1000)),
    )
    for src, shm_name, cbuf, v1, v2 in win32_cases:
        present.clear()
        open_calls.clear()
        present[shm_name] = True
        if src == "ac_acc":
            present[AC_GRAPHICS_SHM_NAME] = True
        ctypes.memmove(cbuf, v1, len(v1))
        clock[0] = 100.0
        mgr_p = TelemetryManager(
            forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_stale_timeout_s=0.5,
        )
        try:
            assert mgr_p._use_persistent_shm is True
            f1 = mgr_p.poll_once()
            assert f1 is not None and f1.source == src and f1.is_race_on is True
            assert mgr_p._shm_views[src].is_mapped is True and mgr_p._has_active_shm() is True

            # Stale timeout at t=100.6 closes view and preserves frozen counter
            clock[0] = 100.6
            f_st = mgr_p.poll_once()
            assert f_st is not None and f_st.source == src and f_st.is_race_on is False
            assert mgr_p._has_active_shm() is False and mgr_p._shm_views[src].is_mapped is False

            # 20 rapid 60 Hz ticks during 0.5s backoff: 0 probes, None, counter NOT wiped!
            opens_before = open_calls.get(shm_name, 0)
            for k in range(20):
                clock[0] = 100.6 + (k + 1) / 60.0
                assert mgr_p.poll_once() is None
            assert open_calls.get(shm_name, 0) == opens_before
            if src == "ac_acc":
                assert mgr_p._last_ac_pkt_id["ac_acc"] == 30
            else:
                assert mgr_p._last_scs_time == 999

            # Post-backoff at t=101.2 while STILL frozen: 1 probe, None, unmapped, NO resurrection
            clock[0] = 101.2
            assert mgr_p.poll_once() is None
            assert open_calls.get(shm_name, 0) == opens_before + 1
            assert mgr_p._shm_views[src].is_mapped is False and mgr_p._has_active_shm() is False

            # Advancing counter by +1 at t=101.8 immediately resumes is_race_on=True
            ctypes.memmove(cbuf, v2, len(v2))
            clock[0] = 101.8
            f_res = mgr_p.poll_once()
            assert f_res is not None and f_res.source == src and f_res.is_race_on is True
            assert mgr_p._shm_views[src].is_mapped is True

            # Stale -> genuine vanish (OpenFileMappingW==0) resets counter without dup pause
            clock[0] = 102.4
            f_st2 = mgr_p.poll_once()
            assert f_st2 is not None and f_st2.is_race_on is False
            present[shm_name] = False
            clock[0] = 103.0
            assert mgr_p.poll_once() is None
            if src == "ac_acc":
                assert mgr_p._last_ac_pkt_id["ac_acc"] == 0
            else:
                assert mgr_p._last_scs_time == -1

            # New mapping starting at exact same counter v2 resumes immediately
            present[shm_name] = True
            clock[0] = 103.6
            f_reborn = mgr_p.poll_once()
            assert f_reborn is not None and f_reborn.source == src and f_reborn.is_race_on is True
        finally:
            asyncio.run(mgr_p.stop())


# ===========================================================================
# 13. Wave 2 Audit Regressions: FIX-01..FIX-04 (DSU Server)
# ===========================================================================


@allow_mock("WAIVER-050")
@pytest.mark.unit
def test_w2_fix01_dsu_multi_slot_subscription_and_independent_ttl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [100.0]
    monkeypatch.setattr("dualsense_bridge.telemetry.dsu_server.time.monotonic", lambda: clock[0])
    srv = DsuMotionServer(max_clients=8, client_ttl_s=5.0)
    sent: list[tuple[bytes, Any]] = []

    class _Tx:
        def is_closing(self) -> bool:
            return False

        def sendto(self, data: bytes, addr: Any) -> None:
            sent.append((data, addr))

    srv._transport = cast(Any, _Tx())
    srv.push_input_state(InputState(lx=200, sensor_timestamp=3000), connected=True)
    peer = ("127.0.0.1", 45123)

    # Cemu/Dolphin/Yuzu/Ryujinx pattern: register slots 0, 1, 2, 3 from one UDP endpoint
    r0 = srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6)), peer
    )
    assert len(r0) == 1
    for slot in (1, 2, 3):
        rx = srv._handle_datagram(
            _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, slot, b"\x00" * 6)), peer
        )
        assert rx == []  # No duplicate immediate pad push for non-slot-0 registrations

    # Slot-0 subscription survived slots 1..3
    sent.clear()
    assert srv.push_input_state(InputState(lx=180, sensor_timestamp=6000), connected=True) == 1
    assert len(sent) == 1 and sent[0][1] == peer

    # Refresh ONLY slot 1 past client_ttl_s: peer remains tracked, slot0 expires independently
    clock[0] = 104.0
    assert srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 1, b"\x00" * 6)), peer
    ) == []
    clock[0] = 106.0
    assert srv.get_status()["active_clients"] == 1
    assert srv.push_input_state(InputState(lx=170, sensor_timestamp=9000), connected=True) == 0

    # MAC-based subscription survives slot 2, then expires independently
    r_mac = srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x02, 3, DSU_VIRTUAL_SLOT_MAC)), peer
    )
    assert len(r_mac) == 1
    assert srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 2, b"\x00" * 6)), peer
    ) == []
    assert srv.push_input_state(InputState(sensor_timestamp=12000), connected=True) == 1
    clock[0] = 110.0
    srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 2, b"\x00" * 6)), peer
    )
    clock[0] = 112.0
    assert srv.push_input_state(InputState(sensor_timestamp=15000), connected=True) == 0

    # flags==0 (all) & flags==0x03 (both slot0 & mac0) survive slot 3 and expire independently
    r_all = srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x00, 0, b"\x00" * 6)), peer
    )
    assert len(r_all) == 1
    assert srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 3, b"\x00" * 6)), peer
    ) == []
    assert srv.push_input_state(InputState(sensor_timestamp=18000), connected=True) == 1
    clock[0] = 116.0
    srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 3, b"\x00" * 6)), peer
    )
    clock[0] = 118.0
    assert srv.push_input_state(InputState(sensor_timestamp=21000), connected=True) == 0

    r_both = srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x03, 0, DSU_VIRTUAL_SLOT_MAC)), peer
    )
    assert len(r_both) == 1
    assert srv._clients[peer].slot0_seen == 118.0 and srv._clients[peer].mac0_seen == 118.0


@pytest.mark.unit
def test_w2_fix02_dsu_monotonic_state_seq_no_ghost_resurrection_or_ts_regression() -> None:
    sent: list[bytes] = []

    class _Tx:
        def __init__(self, closing: bool = False) -> None:
            self.closing = closing

        def is_closing(self) -> bool:
            return self.closing

        def sendto(self, data: bytes, _addr: Any) -> None:
            sent.append(data)

    queued: list[tuple[Any, tuple[Any, ...]]] = []

    class _FakeLoop:
        def __init__(self, *, raise_rt: bool = False) -> None:
            self.raise_rt = raise_rt

        def is_closed(self) -> bool:
            return False

        def call_soon_threadsafe(self, fn: Any, *args: Any) -> None:
            if self.raise_rt:
                raise RuntimeError("loop closing")
            queued.append((fn, args))

    srv = DsuMotionServer(client_ttl_s=30.0)
    tx = _Tx()
    srv._transport = cast(Any, tx)
    srv._loop = cast(Any, _FakeLoop())
    peer = ("127.0.0.1", 46000)
    srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6)), peer
    )

    # 1. Worker thread pushes active frame (seq=1, queued); keepalive or disconnect overtakes it
    assert srv.push_input_state(InputState(lx=250, sensor_timestamp=3000), connected=True) == 1
    assert srv.push_input_state(InputState(lx=220, sensor_timestamp=9000), connected=True) == 1
    assert len(queued) == 2

    # Keepalive arrives before queued worker callbacks drain -> emits seq=2 (ts=3000us)
    keepalive = srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6)), peer
    )
    assert len(keepalive) == 1
    ts_keepalive = struct.unpack_from("<Q", _verify_dsus(keepalive[0])[3], 48)[0]

    # Drain queued seq=1 (ts=1000us < keepalive): MUST be dropped (no backward ts regression!)
    fn1, args1 = queued.pop(0)
    assert fn1(*args1) == 0
    assert sent == []
    # Drain queued seq=2 (ts=3000us == keepalive): allowed without backward regression
    fn2, args2 = queued.pop(0)
    assert fn2(*args2) == 1
    assert struct.unpack_from("<Q", _verify_dsus(sent[-1])[3], 48)[0] >= ts_keepalive

    # 2. Ghost active-pad resurrection race: worker queues active (seq=3), on-loop sends disconnect
    sent.clear()
    assert srv.push_input_state(InputState(lx=240, sensor_timestamp=12000), connected=True) == 1
    assert len(queued) == 1
    # Simulate on-loop disconnect push overtaking queued worker snapshot
    srv._loop = None
    assert srv.push_input_state(InputState(sensor_timestamp=12000), connected=False) == 1
    assert len(sent) == 1 and _verify_dsus(sent[0])[3][11] == 0  # disconnected neutral pad
    fn3, args3 = queued.pop(0)
    assert fn3(*args3) == 0  # Stale active snapshot MUST NOT resurrect pad!
    assert len(sent) == 1

    # 3. Defensive guards in _send_pad_snapshot_on_loop & call_soon_threadsafe RuntimeError
    assert srv._send_pad_snapshot_on_loop(
        cast(Any, _Tx(closing=True)), [peer], InputState(), None, "usb", True, 0, 99
    ) == 0
    assert srv._send_pad_snapshot_on_loop(
        cast(Any, _Tx()), [peer], InputState(), None, "usb", True, 0, 99
    ) == 0
    srv._loop = cast(Any, _FakeLoop(raise_rt=True))
    assert srv.push_input_state(InputState(sensor_timestamp=15000), connected=True) == 0


@allow_mock("WAIVER-050")
@pytest.mark.integration
def test_w2_fix03_dsu_localhost_ipv4_bind_and_pre_ready_datagram_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _resolve_bind_target("localhost") == ("127.0.0.1", socket.AF_INET)
    assert _resolve_bind_target("LOCALHOST") == ("127.0.0.1", socket.AF_INET)
    assert _resolve_bind_target("127.0.0.1") == ("127.0.0.1", socket.AF_INET)
    assert _resolve_bind_target("::1") == ("::1", socket.AF_INET6)
    assert _resolve_bind_target("::1%lo0") == ("::1%lo0", socket.AF_INET6)
    assert _resolve_bind_target("custom-host.local") == ("custom-host.local", None)

    @allow_mock("WAIVER-050")
    async def _run() -> None:
        port = _pick_free_udp_port()
        srv = DsuMotionServer(host="localhost", port=port)
        bound_port = await srv.start()
        try:
            assert bound_port == port
            assert srv.get_status()["host"] == "localhost"
            assert srv._bound_host == "127.0.0.1"
            assert srv._transport is not None
            raw_sock = srv._transport.get_extra_info("socket")
            assert raw_sock is not None and raw_sock.family == socket.AF_INET

            # Real IPv4 loopback client handshake succeeds deterministically
            got: asyncio.Queue[bytes] = asyncio.Queue(maxsize=64)

            class _Rx(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, _addr: Any) -> None:
                    got.put_nowait(data)

            loop = asyncio.get_running_loop()
            c_tx, _ = await loop.create_datagram_endpoint(_Rx, local_addr=("127.0.0.1", 0))
            try:
                c_tx.sendto(_enc_dsuc(DSU_MSG_VERSION, b""), ("127.0.0.1", port))
                resp = await asyncio.wait_for(got.get(), timeout=1.0)
                _, _, msg_t, _ = _verify_dsus(resp)
                assert msg_t == DSU_MSG_VERSION
            finally:
                c_tx.close()
        finally:
            await srv.stop()

        # Pre-ready gate & hostname family omission when allow_non_loopback=True
        loop = asyncio.get_running_loop()
        captured_kwargs: dict[str, Any] = {}
        early_replies: list[bytes] = []

        class _MockTx:
            def __init__(self) -> None:
                self.closed = False

            def get_extra_info(self, name: str) -> Any:
                return ("198.51.100.5", port) if name == "sockname" else None

            def is_closing(self) -> bool:
                return self.closed

            def sendto(self, data: bytes, _addr: Any) -> None:
                early_replies.append(data)

            def close(self) -> None:
                self.closed = True

        mock_tx = _MockTx()
        created_proto: list[_DsuDatagramProtocol] = []

        async def _fake_ep(proto_factory: Any, **kw: Any) -> Any:
            captured_kwargs.update(kw)
            proto = proto_factory()
            created_proto.append(proto)
            proto.connection_made(mock_tx)
            # Deliver datagram BEFORE start() validates sockname & calls mark_ready()
            proto.datagram_received(_enc_dsuc(DSU_MSG_VERSION, b""), ("198.51.100.9", 41111))
            return mock_tx, proto

        monkeypatch.setattr(loop, "create_datagram_endpoint", _fake_ep)
        srv_host = DsuMotionServer(host="custom-host.local", port=port, allow_non_loopback=True)
        assert await srv_host.start() == port
        assert "family" not in captured_kwargs
        assert early_replies == [] and srv_host.get_status()["packets_received"] == 0
        # After start() calls mark_ready(), datagrams are served normally
        created_proto[0].datagram_received(
            _enc_dsuc(DSU_MSG_VERSION, b""), ("198.51.100.9", 41111)
        )
        assert len(early_replies) == 1 and srv_host.get_status()["packets_received"] == 1
        await srv_host.stop()

    asyncio.run(_run())


@pytest.mark.integration
def test_w2_fix04_dsu_closed_cross_loop_lifecycle_and_zero_socket_leak() -> None:
    # 1. Closed loop without stop(): running==False, push==0, restart & stop free OS UDP port
    port = _pick_free_udp_port()
    srv = DsuMotionServer(port=port)
    asyncio.run(srv.start())  # Deliberately leave server open as loop closes!
    assert srv.get_status()["running"] is False
    assert srv.push_input_state(InputState()) == 0

    async def _restart_and_stop() -> None:
        assert await srv.start() == port
        assert srv.get_status()["running"] is True
        await srv.stop()
        assert srv.get_status()["running"] is False

    asyncio.run(_restart_and_stop())

    # Closed loop followed by stop() on a fresh loop frees port immediately
    asyncio.run(srv.start())
    assert srv._transport is not None
    leaked_sock = getattr(srv._transport, "_sock", None)
    assert leaked_sock is not None and leaked_sock.fileno() != -1
    asyncio.run(srv.stop())
    assert leaked_sock.fileno() == -1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", port))

    # 2. Paused foreign loop: start() on fresh loop tears down foreign transport & rebinds port
    foreign_loop = asyncio.new_event_loop()
    try:
        foreign_loop.run_until_complete(srv.start())
        asyncio.run(_restart_and_stop())
        foreign_loop.run_until_complete(asyncio.sleep(0))
    finally:
        foreign_loop.close()

    # 3. Running foreign loop in another thread: stop() schedules close via call_soon_threadsafe
    bg_loop = asyncio.new_event_loop()
    bg_ready = threading.Event()

    def _run_bg() -> None:
        asyncio.set_event_loop(bg_loop)
        bg_ready.set()
        bg_loop.run_forever()

    bg_thread = threading.Thread(target=_run_bg, daemon=True)
    bg_thread.start()
    assert bg_ready.wait(timeout=2.0)
    try:
        fut = asyncio.run_coroutine_threadsafe(srv.start(), bg_loop)
        assert fut.result(timeout=2.0) == port
        asyncio.run(srv.stop())
        assert srv.get_status()["running"] is False
        # Drain scheduled close on bg_loop before stopping it
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0.02), bg_loop).result(timeout=2.0)
    finally:
        bg_loop.call_soon_threadsafe(bg_loop.stop)
        bg_thread.join(timeout=2.0)
        bg_loop.close()

    # 4. Same-loop closing transport in start(), stop() with closed_evt=None & RuntimeError guard
    async def _same_loop_stale_and_fallbacks() -> None:
        srv_stale = DsuMotionServer(port=port)
        evt = asyncio.Event()
        evt.set()
        closed_flag = [False]

        class _ClosingTx:
            def is_closing(self) -> bool:
                return True

            def close(self) -> None:
                closed_flag[0] = True

        srv_stale._transport = cast(Any, _ClosingTx())
        srv_stale._loop = asyncio.get_running_loop()
        srv_stale._closed_event = evt
        assert await srv_stale.start() == port
        assert closed_flag[0] is True
        await srv_stale.stop()

        # stop() when closed_event is None (injected transport)
        closed_no_evt = [False]

        class _NoEvtTx:
            def close(self) -> None:
                closed_no_evt[0] = True

        srv_stale._transport = cast(Any, _NoEvtTx())
        srv_stale._closed_event = None
        await srv_stale.stop()
        assert closed_no_evt[0] is True

    asyncio.run(_same_loop_stale_and_fallbacks())

    raw_closed = [False]

    class _DummySock:
        def close(self) -> None:
            raw_closed[0] = True

    class _BoomCloseTx:
        def get_extra_info(self, name: str) -> Any:
            return _DummySock() if name == "socket" else None

        def close(self) -> None:
            raise RuntimeError("boom")

    _close_transport_safely(cast(Any, _BoomCloseTx()), None)
    assert raw_closed[0] is True

    # 5. GC (__del__) frees raw OS UDP socket when started instance is dropped after loop closes
    port_gc = _pick_free_udp_port()
    srv_gc = DsuMotionServer(port=port_gc)
    asyncio.run(srv_gc.start())
    assert srv_gc._transport is not None
    gc_sock = getattr(srv_gc._transport, "_sock", None)
    assert gc_sock is not None and gc_sock.fileno() != -1
    del srv_gc
    gc.collect()
    assert gc_sock.fileno() == -1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", port_gc))


# ===========================================================================
# 14. Wave 2 Audit Regressions: FIX-05..FIX-09 (Receivers, Parsers, Models)
# ===========================================================================


@pytest.mark.integration
def test_w2_fix05_telemetry_manager_closed_cross_loop_lifecycle_and_gc() -> None:
    port = _pick_free_udp_port()

    def _mk(p: int) -> TelemetryManager:
        return TelemetryManager(
            forza_port=p, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_reader=lambda _n, _s: None,
        )

    # 1. Closed loop without stop(): BUG-063 auto-closes sockets on task cancel, restart succeeds
    mgr = _mk(port)
    captured_socks: list[socket.socket] = []

    async def _start_and_capture() -> None:
        await mgr.start(poll_hz=60.0)
        captured_socks.append(mgr._sockets["forza"])

    asyncio.run(_start_and_capture())  # Deliberately exit loop without stop()!
    assert mgr.is_running is False
    st = mgr.get_status()
    assert st["running"] is False and st["ports"]["forza"] == port
    assert len(captured_socks) == 1 and captured_socks[0].fileno() == -1
    assert mgr._sockets == {}
    asyncio.run(mgr.stop())
    assert mgr._sockets == {}

    # Closed loop followed directly by start() on a fresh loop rebinds exact same port
    asyncio.run(mgr.start(poll_hz=60.0))

    async def _restart_and_stop() -> None:
        st2 = await mgr.start(poll_hz=60.0)
        assert mgr.is_running is True and st2["running"] is True
        assert st2["ports"]["forza"] == port
        await mgr.stop()
        assert mgr.is_running is False

    asyncio.run(_restart_and_stop())

    # 1b. Manually closed loop with non-done task: _is_task_live returns False, stop() cleans up
    raw_loop = asyncio.new_event_loop()
    raw_loop.run_until_complete(mgr.start(poll_hz=60.0))
    raw_loop.close()
    assert mgr._task is not None and not mgr._task.done()
    assert mgr.is_running is False
    asyncio.run(mgr.stop())
    assert mgr._sockets == {}

    # 2. Cross-loop (running foreign loop in thread): stop() and start() cancel via threadsafe
    bg_loop = asyncio.new_event_loop()
    bg_ready = threading.Event()

    def _run_bg() -> None:
        asyncio.set_event_loop(bg_loop)
        bg_ready.set()
        bg_loop.run_forever()

    bg_thread = threading.Thread(target=_run_bg, daemon=True)
    bg_thread.start()
    assert bg_ready.wait(timeout=2.0)
    try:
        asyncio.run_coroutine_threadsafe(mgr.start(poll_hz=60.0), bg_loop).result(timeout=2.0)
        bg_task = mgr._task
        assert bg_task is not None
        asyncio.run(_restart_and_stop())
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0.02), bg_loop).result(timeout=2.0)
        assert bg_task.done()
    finally:
        bg_loop.call_soon_threadsafe(bg_loop.stop)
        bg_thread.join(timeout=2.0)
        bg_loop.close()

    # 3. GC (__del__) closes unclosed sockets and frees OS UDP port when dropped after loop close
    port_gc = _pick_free_udp_port()
    mgr_gc = _mk(port_gc)
    raw_loop_gc = asyncio.new_event_loop()
    raw_loop_gc.run_until_complete(mgr_gc.start(poll_hz=60.0))
    raw_loop_gc.close()
    gc_sock = mgr_gc._sockets["forza"]
    assert gc_sock.fileno() != -1
    del mgr_gc
    gc.collect()
    assert gc_sock.fileno() == -1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", port_gc))


@allow_mock("WAIVER-050")
@pytest.mark.unit
def test_w2_fix06_sustained_shm_seqlock_torn_reads_honor_stale_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    clock = [100.0]
    monkeypatch.setattr("dualsense_bridge.telemetry.receivers.time.monotonic", lambda: clock[0])

    ac_v1, ac_v2 = _enc_ac(pkt_id=7, brake=0.8), _enc_ac(pkt_id=8, brake=0.8)
    scs_v1, scs_v2 = _enc_scs(scs_time=500), _enc_scs(scs_time=501)
    ac_buf = ctypes.create_string_buffer(ac_v1, 800)
    scs_buf = ctypes.create_string_buffer(scs_v1, 2000)
    allowed: set[str] = set()

    class _K32:
        def OpenFileMappingW(self, _a: Any, _i: Any, name: str) -> int:  # noqa: N802
            if name not in allowed:
                return 0
            return 0xA1 if name == AC_SHM_NAME else 0xB1

        def MapViewOfFile(self, h: int, *_a: Any) -> int:  # noqa: N802
            return ctypes.addressof(ac_buf) if h == 0xA1 else ctypes.addressof(scs_buf)

        def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
            return True

        def CloseHandle(self, _h: int) -> bool:  # noqa: N802
            return True

    monkeypatch.setattr("dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _K32())
    orig_string_at = ctypes.string_at

    for src, shm_name, v1, v2 in (
        ("ac_acc", AC_SHM_NAME, ac_v1, ac_v2),
        ("scs", SCS_SHM_NAME, scs_v1, scs_v2),
    ):
        allowed.clear()
        allowed.add(shm_name)
        clock[0] = 100.0
        monkeypatch.setattr(ctypes, "string_at", orig_string_at)
        cmds: list[OutputCommand] = []
        mgr = TelemetryManager(
            on_frame=lambda _f, c, out=cmds: out.append(c),  # type: ignore[misc]
            forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_stale_timeout_s=0.5,
        )
        try:
            f_live = mgr.poll_once()
            assert f_live is not None and f_live.source == src and f_live.is_race_on is True
            assert mgr._shm_views[src].is_mapped is True

            # Continuous torn seqlock reads
            tear_idx = [0]

            def _torn(
                _ptr: int, size: int = -1, a: bytes = v1, b: bytes = v2, idx: list[int] = tear_idx
            ) -> bytes:
                idx[0] += 1
                return (a if idx[0] % 2 else b)[:size]

            monkeypatch.setattr(ctypes, "string_at", _torn)

            # Before stale timeout: transient skip, view stays mapped, no false pause
            clock[0] = 100.2
            assert mgr.poll_once() is None
            assert mgr._shm_views[src].is_mapped is True

            # Past stale timeout: MUST close persistent SHM & emit OFF pause frame!
            clock[0] = 100.6
            f_pause = mgr.poll_once()
            assert f_pause is not None and f_pause.source == src and f_pause.is_race_on is False
            assert mgr._shm_views[src].is_mapped is False
            assert cmds[-1].left_trigger is not None and cmds[-1].left_trigger.mode == "off"
            assert cmds[-1].allow_unofficial_triggers is False
            if src == "ac_acc":
                assert mgr._last_ac_pkt_id["ac_acc"] == 7
            else:
                assert mgr._last_scs_time == 500 and mgr._scs_active is False

            # During probe backoff: no duplicate pause
            clock[0] = 100.7
            assert mgr.poll_once() is None
        finally:
            monkeypatch.setattr(ctypes, "string_at", orig_string_at)
            asyncio.run(mgr.stop())


@pytest.mark.unit
def test_w2_fix07_shm_pause_suppressed_while_another_shm_sim_is_live() -> None:
    shm_store: dict[str, bytes | None] = {
        AC_SHM_NAME: _enc_ac(pkt_id=10, brake=0.8),
        r"Local\acevo_pmf_physics": None,
        SCS_SHM_NAME: _enc_scs(scs_time=500),
    }
    dispatched: list[tuple[str, bool]] = []
    mgr = TelemetryManager(
        on_frame=lambda f, _c: dispatched.append((f.source, f.is_race_on)),
        forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
        shm_reader=lambda n, _s: shm_store.get(n),
    )
    # Activate both ac_acc and scs
    f1 = mgr.poll_once()
    assert f1 is not None and f1.source == "ac_acc" and f1.is_race_on is True
    assert mgr._scs_active is True and "ac_acc" in mgr._last_shm_advance_ts
    dispatched.clear()

    # ac_acc stays live at same pkt_id (deduplicated -> None) while scs pauses -> MUST suppress!
    shm_store[SCS_SHM_NAME] = _enc_scs(paused=1, scs_time=500)
    assert mgr.poll_once() is None
    assert dispatched == []
    assert mgr._scs_active is False and mgr._has_active_shm() is True

    # Symmetric: reactivate scs, then pause ac_acc while scs stays deduplicated -> MUST suppress!
    shm_store[SCS_SHM_NAME] = _enc_scs(scs_time=501)
    f_scs = mgr.poll_once()
    assert f_scs is not None and f_scs.source == "scs" and f_scs.is_race_on is True
    dispatched.clear()
    shm_store[AC_SHM_NAME] = _enc_ac(pkt_id=0)
    assert mgr.poll_once() is None
    assert dispatched == []
    assert mgr._scs_active is True and mgr._has_active_shm() is True

    # When the last live SHM sim (scs) ALSO pauses -> pause IS dispatched cleanly
    shm_store[SCS_SHM_NAME] = None
    f_final = mgr.poll_once()
    assert f_final is not None and f_final.source == "scs" and f_final.is_race_on is False
    assert dispatched == [("scs", False)]
    assert mgr._has_active_shm() is False


@pytest.mark.unit
def test_w2_fix08_fix09_allow_unofficial_false_and_defensive_branch_coverage() -> None:
    # FIX-09: explicit allow_unofficial_triggers=False on both paused & live OutputCommand
    cmd_off = map_telemetry_to_output(TelemetryFrame(source="forza", is_race_on=False))
    cmd_on = map_telemetry_to_output(TelemetryFrame(source="forza", is_race_on=True, brake=0.5))
    assert cmd_off.allow_unofficial_triggers is False and cmd_on.allow_unofficial_triggers is False

    # FIX-08: Car 0 MotionEx vs Car 5 isolation + Car 0 normal pairing
    asm = F1TelemetryAssembler()
    assert asm.ingest(_enc_f1_p13(car_idx=0, uid=0x55, fid=10, slip_f=0.95)) is None
    f5 = asm.ingest(_enc_f1_p6(car_idx=5, uid=0x55, fid=10, brake=0.9))
    assert f5 is not None and f5.wheel_slip_front == 0.0 and f5.abs_active is False
    assert asm.ingest(_enc_f1_p13(car_idx=0, uid=0x55, fid=11, slip_f=0.95)) is None
    f0 = asm.ingest(_enc_f1_p6(car_idx=0, uid=0x55, fid=11, brake=0.9))
    assert f0 is not None and f0.wheel_slip_front == pytest.approx(0.95) and f0.abs_active is True

    # parsers.py:552,558,560 — SCS ATS format tag & retarder ratio (steps > 0 and steps == 0)
    ats_buf = bytearray(_enc_scs(size=2000, active=1, paused=0, scs_time=77))
    struct.pack_into("<I", ats_buf, 52, 2)  # SCS_GAME_ATS
    struct.pack_into("<I", ats_buf, 76, 4)  # retarder_steps = 4
    struct.pack_into("<I", ats_buf, 108, 2)  # retarder_brake = 2 -> 0.5
    f_ats = parse_scs_telemetry(ats_buf)
    assert f_ats is not None and f_ats.format_tag == "scs_ats_shm"
    assert f_ats.brake_pressure == pytest.approx(0.375, abs=1e-4)

    struct.pack_into("<I", ats_buf, 76, 0)  # retarder_steps = 0 fallback (/ 5.0)
    struct.pack_into("<I", ats_buf, 108, 3)  # 3/5 = 0.6 -> 0.6 * 0.75 = 0.45
    f_ats_fb = parse_scs_telemetry(ats_buf)
    assert f_ats_fb is not None and f_ats_fb.brake_pressure == pytest.approx(0.45, abs=1e-4)

    # dsu_server.py defensive lines: 93, 106, 109, 164, 307-308
    assert _is_self_peer(ipaddress.IPv4Address("127.0.0.1"), None) is True
    assert _is_self_peer(ipaddress.IPv4Address("127.0.0.1"), "not-an-ip") is True
    assert _is_valid_peer_addr(cast(Any, "not-a-tuple"), "127.0.0.1", 26760, False) is False
    assert _is_valid_peer_addr(cast(Any, ("127.0.0.1",)), "127.0.0.1", 26760, False) is False
    assert _is_valid_peer_addr(cast(Any, ("127.0.0.1", True)), "127.0.0.1", 26760, False) is False
    assert _is_valid_peer_addr(cast(Any, ("127.0.0.1", "40000")), "127.0.0.1", 26760, False) is False  # noqa: E501
    for bad_ttl in (True, "5.0", None):
        with pytest.raises(ValueError, match="client_ttl_s"):
            DsuMotionServer(client_ttl_s=cast(Any, bad_ttl))

    valid_dsuc = _enc_dsuc(DSU_MSG_VERSION, b"")  # 20 bytes (multiple of 4)
    arr_u32 = array.array("I")
    arr_u32.frombytes(valid_dsuc)
    assert parse_dsu_client_packet(memoryview(arr_u32)).msg_type == DSU_MSG_VERSION
    doubled = bytearray(len(valid_dsuc) * 2)
    doubled[::2] = valid_dsuc
    assert parse_dsu_client_packet(memoryview(doubled)[::2]).msg_type == DSU_MSG_VERSION

    # receivers.py defensive lines: 243, 626, 630, 752
    for bad_slice in ((4, 2), (True, 4), (0, 900), (0,)):
        with pytest.raises(ValueError, match="seqlock_slice"):
            _PersistentWin32ShmView(AC_SHM_NAME, 800, seqlock_slice=cast(Any, bad_slice))

    dispatched: list[TelemetryFrame] = []
    mgr = TelemetryManager(
        on_frame=lambda f, _c: dispatched.append(f),
        forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
        shm_reader=lambda _n, _s: None,
    )
    assert mgr._ingest_udp_batch("forza", [b"bad"]) is None
    ok_batch = mgr._ingest_udp_batch("forza", [_enc_forza("fh4", is_race_on=1)])
    assert ok_batch is not None and len(dispatched) == 1
    ats_paused = bytearray(_enc_scs(size=2000, active=1, paused=1, scs_time=77))
    struct.pack_into("<I", ats_paused, 52, 2)
    p_scs = mgr._clear_scs_active(bytes(ats_paused))
    assert p_scs.is_race_on is False and p_scs.format_tag == "scs_ats_shm"


# ===========================================================================
# 15. Wave 2 Round 2 Blocker Regressions: R2-B1..R2-B3
# ===========================================================================


@pytest.mark.integration
def test_w2_r2_b1_foreign_loop_sync_close_wait_and_immediate_rebind() -> None:
    port = _pick_free_udp_port()
    srv = DsuMotionServer(port=port)
    bg_loop = asyncio.new_event_loop()
    bg_ready = threading.Event()

    def _run_bg() -> None:
        asyncio.set_event_loop(bg_loop)
        bg_ready.set()
        bg_loop.run_forever()

    bg_thread = threading.Thread(target=_run_bg, daemon=True)
    bg_thread.start()
    assert bg_ready.wait(timeout=2.0)

    def _hold_bg_busy(delay_s: float = 0.025) -> None:
        entered = threading.Event()

        @allow_mock("WAIVER-049")
        def _stall() -> None:
            entered.set()
            time.sleep(delay_s)

        bg_loop.call_soon_threadsafe(_stall)
        assert entered.wait(timeout=2.0)

    try:
        # (a) Immediate start() same-port takeover while bg_loop is 25ms-busy (ZERO manual sleep!)
        assert asyncio.run_coroutine_threadsafe(srv.start(), bg_loop).result(timeout=2.0) == port
        _hold_bg_busy(0.025)

        async def _takeover_and_verify_udp() -> None:
            assert await srv.start() == port
            assert srv.get_status()["running"] is True
            got: asyncio.Queue[bytes] = asyncio.Queue(maxsize=64)

            class _Rx(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, _addr: Any) -> None:
                    got.put_nowait(data)

            loop = asyncio.get_running_loop()
            c_tx, _ = await loop.create_datagram_endpoint(_Rx, local_addr=("127.0.0.1", 0))
            try:
                c_tx.sendto(_enc_dsuc(DSU_MSG_VERSION, b""), ("127.0.0.1", port))
                resp = await asyncio.wait_for(got.get(), timeout=1.0)
                _, _, msg_t, _ = _verify_dsus(resp)
                assert msg_t == DSU_MSG_VERSION
            finally:
                c_tx.close()
                await srv.stop()

        asyncio.run(_takeover_and_verify_udp())

        # (b) Immediate stop() on busy foreign loop followed immediately by bind/re-start on port
        assert asyncio.run_coroutine_threadsafe(srv.start(), bg_loop).result(timeout=2.0) == port
        _hold_bg_busy(0.025)

        async def _stop_then_rebind_immediately() -> None:
            await srv.stop()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(("127.0.0.1", port))
            assert await srv.start() == port
            await srv.stop()

        asyncio.run(_stop_then_rebind_immediately())

        # (c) Foreign loop stops before connection_lost OR timeout -> raw socket fallback cleanly
        raw_closed = [0]

        class _MockSock:
            def close(self) -> None:
                raw_closed[0] += 1

        class _MockTx:
            def __init__(self) -> None:
                self._sock = _MockSock()

            def get_extra_info(self, _name: str) -> Any:
                return None

            def close(self) -> None:
                pass

        class _StoppedLoop:
            def is_running(self) -> bool:
                return False

        _wait_foreign_close(
            cast(Any, _MockTx()), cast(Any, _StoppedLoop()), threading.Event(), 1.0
        )
        assert raw_closed[0] == 1

        class _HungRunningLoop:
            def is_running(self) -> bool:
                return True

            def is_closed(self) -> bool:
                return False

            def call_soon_threadsafe(self, _fn: Any) -> None:
                pass

        _wait_foreign_close(
            cast(Any, _MockTx()), cast(Any, _HungRunningLoop()), threading.Event(), 0.015
        )
        assert raw_closed[0] == 2

        # _close_and_wait_transport with scheduled_foreign=True and closed_sync_evt=None fallback
        async def _check_no_sync_evt_fallback() -> None:
            await _close_and_wait_transport(
                cast(Any, _MockTx()),
                cast(Any, _HungRunningLoop()),
                asyncio.get_running_loop(),
                None,
                None,
            )

        asyncio.run(_check_no_sync_evt_fallback())
        assert raw_closed[0] == 3
    finally:
        bg_loop.call_soon_threadsafe(bg_loop.stop)
        bg_thread.join(timeout=2.0)
        bg_loop.close()


@allow_mock("WAIVER-050")
@pytest.mark.unit
def test_w2_r2_b2_push_early_return_advances_last_emitted_seq(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [100.0]
    monkeypatch.setattr("dualsense_bridge.telemetry.dsu_server.time.monotonic", lambda: clock[0])
    sent: list[bytes] = []
    queued: list[tuple[Any, tuple[Any, ...]]] = []

    class _Tx:
        def is_closing(self) -> bool:
            return False

        def sendto(self, data: bytes, _addr: Any) -> None:
            sent.append(data)

    class _Loop:
        def __init__(self, *, raise_rt: bool = False) -> None:
            self.raise_rt = raise_rt

        def is_closed(self) -> bool:
            return False

        def call_soon_threadsafe(self, fn: Any, *args: Any) -> None:
            if self.raise_rt:
                raise RuntimeError("loop shutting down")
            queued.append((fn, args))

    srv = DsuMotionServer(client_ttl_s=5.0)
    srv._transport = cast(Any, _Tx())
    srv._loop = cast(Any, _Loop())
    peer = ("127.0.0.1", 46111)
    srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6)), peer
    )

    # 1. TTL-boundary race: worker queues active connected=True (seq=1) before TTL expiry
    assert srv.push_input_state(InputState(lx=250, sensor_timestamp=3000), connected=True) == 1
    assert len(queued) == 1

    # TTL expires -> disconnect push (seq=2) hits empty-targets early return, MUST advance seq!
    clock[0] = 106.0
    assert srv.push_input_state(InputState(sensor_timestamp=3000), connected=False) == 0
    assert srv._last_emitted_seq == srv._state_seq == 2

    # Peer re-subscribes while disconnected (no immediate active reply)
    assert srv._handle_datagram(
        _enc_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 0, b"\x00" * 6)), peer
    ) == []

    # Now drain the stale queued worker callback (seq=1): MUST be dropped (ZERO ghost pad!)
    fn_stale, args_stale = queued.pop(0)
    assert fn_stale(*args_stale) == 0
    assert sent == []

    # 2. call_soon_threadsafe RuntimeError path also advances _last_emitted_seq
    assert srv.push_input_state(InputState(lx=240, sensor_timestamp=6000), connected=True) == 1
    assert len(queued) == 1
    srv._loop = cast(Any, _Loop(raise_rt=True))
    assert srv.push_input_state(InputState(sensor_timestamp=6000), connected=False) == 0
    assert srv._last_emitted_seq == srv._state_seq == 4
    fn_stale2, args_stale2 = queued.pop(0)
    assert fn_stale2(*args_stale2) == 0
    assert sent == []
