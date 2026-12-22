"""Round-2 adversarial security, concurrency & invariant tests for mods & DSX UDP (Track 1)."""

from __future__ import annotations

import asyncio
import base64
import ctypes
import hashlib
import io
import json
import logging
import math
import os
import pathlib
import shutil
import socket
import stat
import struct
import sys
import threading
import time
import types
import wave
import zipfile
from typing import Any, cast

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods import _dsx_codec
from dualsense_bridge.mods import _fs_safe as fs_safe_mod
from dualsense_bridge.mods import _http_safe as http_safe_mod
from dualsense_bridge.mods import downloader as downloader_mod
from dualsense_bridge.mods import dsx_udp as dsx_udp_mod
from dualsense_bridge.mods import installer as installer_mod
from dualsense_bridge.mods._fs_safe import (
    _is_junction_path,
    _is_symlink_or_junction,
    atomic_write_json,
    read_bounded_json_file,
    scrub_windows_paths,
)
from dualsense_bridge.mods._http_safe import (
    AiohttpSafeFetcher,
    HttpResponseData,
    is_global_ip_address,
)
from dualsense_bridge.mods._installer_paths import (
    _handle_rmtree_readonly,
    _safe_rmtree,
    _validate_zip_member_relpath,
    validate_safe_game_dir,
)
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry, validate_download_url
from dualsense_bridge.mods.downloader import (
    ModDownloader,
    get_mod_stage_lock,
    sanitize_filename,
)
from dualsense_bridge.mods.dsx_udp import (
    FORBIDDEN_DSX_UDP_PORT,
    DsxTriggerMode,
    DsxUdpServer,
    _DsxDatagramProtocol,
    process_dsx_packet,
)
from dualsense_bridge.mods.installer import ModInstaller, inspect_zip_members
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.transport.mock import MockDualSenseTransport

# =============================================================================
# SHARED OFFLINE TEST HELPERS (ZERO PII)
# =============================================================================


def _make_engine(
    tmp_path: pathlib.Path, *, name: str = "eng"
) -> tuple[DualSenseWorkbenchEngine, MockDualSenseTransport]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / name, os_build=19045, explicit_mock=True
    )
    return engine, mock


def _encode_dsx(instructions: list[dict[str, Any]], *, pascal_case: bool = False) -> bytes:
    if pascal_case:
        converted: list[dict[str, Any]] = []
        for inst in instructions:
            item: dict[str, Any] = {"Type": inst["type"]}
            if "parameters" in inst:
                item["Parameters"] = inst["parameters"]
            converted.append(item)
        return json.dumps({"Instructions": converted}).encode("utf-8")
    return json.dumps({"instructions": instructions}).encode("utf-8")


def _build_wav_b64(*, num_frames: int = 32, tone_hz: float = 80.0) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48_000)
        omega = 2.0 * math.pi * tone_hz / 48_000.0
        vals: list[int] = []
        for idx in range(num_frames):
            s = int(12_000 * math.sin(omega * idx))
            vals.extend((s, s))
        wf.writeframes(struct.pack(f"<{len(vals)}h", *vals))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _build_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, body in files.items():
            zf.writestr(rel, body)
    return buf.getvalue()


def _sample_gh_entry(mod_id: str = "mod_alpha", **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": mod_id,
        "name": f"Mod {mod_id}",
        "tier": "github_release",
        "category": "haptics",
        "games": ["cyberpunk_2077"],
        "repo": "testorg/testmod",
        "version": "1.0.0",
        "license": "MIT",
        "stars": 100,
        "trust": "verified",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/testorg/testmod/releases/latest",
        "page_url": "https://github.com/testorg/testmod",
    }
    data.update(overrides)
    return data


def _sample_nexus_entry(mod_id: str = "nexus_rdr2_ps_icons", **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": mod_id,
        "name": f"Nexus {mod_id}",
        "tier": "nexusmods",
        "category": "icons",
        "games": ["rdr2"],
        "repo": "nexus/rdr2-icons",
        "version": "1.0.0",
        "license": "Custom",
        "stars": 50,
        "trust": "nexus_compliant",
        "bridge_mode": "game_asset",
        "asset_type": "zip",
        "release_api_url": "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
        "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/660",
    }
    data.update(overrides)
    return data


class _ScriptedFetcher:
    """Deterministic AsyncHttpFetcher serving scripted responses or exceptions."""

    def __init__(self, responses: dict[str, HttpResponseData | Exception]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, dict[str, str]]] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        self.calls.append((url, dict(headers)))
        item = self._responses.get(url)
        if isinstance(item, Exception):
            raise item
        if item is None:
            return HttpResponseData(status=404, headers={}, body=b"")
        if len(item.body) > max_bytes:
            raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
        return item


class _SpyTransport:
    """Minimal DatagramTransport double recording sendto() and close() calls."""

    def __init__(self, sockname: tuple[Any, ...] = ("127.0.0.1", 6969)) -> None:
        self._sockname = sockname
        self.sent: list[tuple[bytes, tuple[Any, ...]]] = []
        self.closed = False

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def sendto(self, data: bytes, addr: tuple[Any, ...]) -> None:
        self.sent.append((data, addr))

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "sockname":
            return self._sockname
        return default


# =============================================================================
# TESTS 1–7: DSX UDP SERVER, PROTOCOL FIREWALL & CODEC ADVERSARIAL ORACLES
# =============================================================================


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_port_3240_and_self_reflection_udp_reply_blocked(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends against port 3240 replies, UDP self-reflection, pre-bind traffic & bad inputs."""
    engine, _ = _make_engine(tmp_path, name="t1")
    wiretap_notes: list[str] = []
    srv = DsxUdpServer(
        engine,
        port=0,
        on_packet_recorded=lambda **kw: wiretap_notes.append(str(kw.get("note", ""))),
    )
    srv._bound_port = 6969
    spy_transport = _SpyTransport(("127.0.0.1", 6969))
    proto = _DsxDatagramProtocol(srv)
    proto.connection_made(cast(asyncio.BaseTransport, spy_transport))

    status_pkt = b'{"instructions":[{"type":11}]}'
    blocked_addrs: list[tuple[str, int] | tuple[str, int, int, int]] = [
        ("127.0.0.1", FORBIDDEN_DSX_UDP_PORT),
        ("::1", FORBIDDEN_DSX_UDP_PORT, 0, 0),
        ("127.0.0.1", 6969),
        ("127.0.0.1", 0),
        ("127.0.0.1", 70_000),
    ]
    for addr in blocked_addrs:
        proto.datagram_received(status_pkt, addr)
    assert spy_transport.sent == []
    assert "forbidden_port_3240" in wiretap_notes
    assert srv.get_stats()["packets_rejected"] >= 2

    # Legitimate ephemeral loopback peer receives status reply
    proto.datagram_received(status_pkt, ("127.0.0.1", 51_234))
    assert len(spy_transport.sent) == 1
    assert spy_transport.sent[0][1] == ("127.0.0.1", 51_234)
    assert json.loads(spy_transport.sent[0][0].decode("utf-8"))["Server"] == "dualsense-bridge-udp"

    # Direct handle_datagram(..., ("127.0.0.1", 0)) used by /api/dsx/test still returns reply bytes
    api_reply = srv.handle_datagram(status_pkt, ("127.0.0.1", 0))
    assert api_reply is not None and b"dualsense-bridge-udp" in api_reply

    # Post-bind guard: reject port 3240 & non-loopback sockname AND drop pre-activation datagrams
    @allow_mock("WAIVER-045")
    async def _check_post_bind_guard(fake_sockname: tuple[str, int]) -> None:
        srv_bad = DsxUdpServer(engine, host="localhost", port=0)
        loop = asyncio.get_running_loop()
        fake_tr = _SpyTransport(fake_sockname)

        async def _fake_endpoint(
            proto_factory: Any, **_kwargs: Any
        ) -> tuple[Any, Any]:
            p = proto_factory()
            p.connection_made(fake_tr)
            # Early datagram before start() validates sockname MUST be dropped
            p.datagram_received(status_pkt, ("127.0.0.1", 54_321))
            return fake_tr, p

        monkeypatch.setattr(loop, "create_datagram_endpoint", _fake_endpoint)
        with pytest.raises(ValueError):
            await srv_bad.start()
        assert fake_tr.closed is True
        assert fake_tr.sent == []
        assert srv_bad.is_running is False
        assert srv_bad.get_stats()["packets_received"] == 0

    asyncio.run(_check_post_bind_guard(("127.0.0.1", FORBIDDEN_DSX_UDP_PORT)))
    asyncio.run(_check_post_bind_guard(("192.168.1.50", 6969)))

    # Input hygiene: unhashable host and huge burst/pps raise ValueError (not TypeError/Overflow)
    with pytest.raises(ValueError):
        DsxUdpServer(engine, host=cast(Any, ["127.0.0.1"]))
    with pytest.raises(ValueError):
        DsxUdpServer(engine, burst_capacity=10**400)
    with pytest.raises(ValueError):
        DsxUdpServer(engine, max_packets_per_sec=cast(Any, 10**400))


@allow_mock("WAIVER-044")
@pytest.mark.unit
def test_r2_stop_caller_cancellation_and_cross_loop_worker_safety(
    tmp_path: pathlib.Path,
) -> None:
    """Defends against stop() hangs, swallowed CancelledError & cross-loop task cancellation."""
    engine, _ = _make_engine(tmp_path, name="t2")

    async def _check_caller_cancellation() -> None:
        srv = DsxUdpServer(engine, port=0)
        await srv.start()
        started1 = asyncio.Event()
        release1 = asyncio.Event()

        async def _stubborn_worker() -> None:
            started1.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release1.wait()
                raise

        worker = asyncio.create_task(_stubborn_worker())
        await started1.wait()
        srv._audio_worker_task = worker
        stop_task = asyncio.create_task(srv.stop())
        await asyncio.sleep(0.02)
        stop_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stop_task
        assert stop_task.cancelled() is True
        assert srv.is_running is False
        assert srv._stopping is False
        assert srv._transport is None
        assert srv._audio_worker_task is None
        release1.set()
        await asyncio.gather(worker, return_exceptions=True)

        # wait_for timeout also exits promptly without hanging
        await srv.start()
        started2 = asyncio.Event()
        release2 = asyncio.Event()

        async def _stubborn_worker2() -> None:
            started2.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await release2.wait()
                raise

        worker2 = asyncio.create_task(_stubborn_worker2())
        await started2.wait()
        srv._audio_worker_task = worker2
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(srv.stop(), timeout=0.05)
        assert (time.monotonic() - t0) < 1.0
        assert srv._stopping is False and srv._audio_worker_task is None
        release2.set()
        await asyncio.gather(worker2, return_exceptions=True)

    asyncio.run(_check_caller_cancellation())

    # Cross-loop worker safety: worker live on loop1, stop() invoked on distinct loop2
    loop1 = asyncio.new_event_loop()
    ready = threading.Event()
    foreign_task_box: list[asyncio.Task[None]] = []

    def _run_loop1() -> None:
        asyncio.set_event_loop(loop1)

        async def _spawn() -> None:
            async def _idle() -> None:
                await asyncio.Event().wait()

            foreign_task_box.append(asyncio.create_task(_idle()))
            ready.set()

        loop1.create_task(_spawn())
        loop1.run_forever()

    th = threading.Thread(target=_run_loop1, daemon=True)
    th.start()
    assert ready.wait(timeout=2.0)
    srv_cross = DsxUdpServer(engine, port=0)
    srv_cross._audio_worker_task = foreign_task_box[0]
    try:
        asyncio.run(srv_cross.stop())
        assert srv_cross._audio_worker_task is None
        assert srv_cross._stopping is False
        deadline = time.monotonic() + 2.0
        while not foreign_task_box[0].done() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert foreign_task_box[0].cancelled() is True
    finally:
        loop1.call_soon_threadsafe(loop1.stop)
        th.join(timeout=2.0)
        loop1.close()


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_runtime_error_and_unexpected_engine_faults_scrubbed_never_crash(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Defends against uncaught RuntimeError/struct.error crashes and local/UNC/NT path leaks."""
    assert "MOCKHOST" not in scrub_windows_paths(r"fail \??\UNC\MOCKHOST\share\secret.txt")
    assert "TestUser" not in scrub_windows_paths(r"fail \??\C:\Users\TestUser\dev.hid")

    engine, _ = _make_engine(tmp_path, name="t3")
    wiretap_events: list[dict[str, Any]] = []
    srv = DsxUdpServer(
        engine,
        port=0,
        on_packet_recorded=lambda **kw: wiretap_events.append(dict(kw)),
    )
    spy_tr = _SpyTransport(("127.0.0.1", 6969))
    proto = _DsxDatagramProtocol(srv)
    proto.connection_made(cast(asyncio.BaseTransport, spy_tr))

    # 1. Fault on apply_trigger + valid RGB + valid status
    def _boom_trigger(*_a: Any, **_kw: Any) -> None:
        raise RuntimeError(r"HID fault C:\Users\TestUser\dev.hid")

    monkeypatch.setattr(engine, "apply_trigger", _boom_trigger)
    with caplog.at_level(logging.WARNING):
        batch1 = _encode_dsx(
            [
                {"type": 1, "parameters": [0, 2, 3]},
                {"type": 2, "parameters": [0, 10, 20, 30]},
                {"type": 11, "parameters": [0]},
            ]
        )
        res1 = process_dsx_packet(batch1, engine)
        assert res1.applied_count == 2 and len(res1.errors) == 1 and res1.status_reply is not None
        proto.datagram_received(batch1, ("127.0.0.1", 51_000))
        assert len(spy_tr.sent) == 1

    # 2. Fault on apply_mod_command, run_haptics_pipeline, sync audio (struct.error & RuntimeError),
    #    and get_snapshot (Type 11 status reply)
    monkeypatch.setattr(
        engine,
        "apply_mod_command",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            RuntimeError(r"NT \??\UNC\MOCKHOST\share\dev.hid")
        ),
    )
    monkeypatch.setattr(
        engine,
        "run_haptics_pipeline",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            RuntimeError(r"Haptics C:\Users\TestUser\haptics.bin")
        ),
    )
    monkeypatch.setattr(
        engine,
        "get_snapshot",
        lambda: (_ for _ in ()).throw(RuntimeError(r"Snap \??\UNC\MOCKHOST\share\snap.hid")),
    )
    wav_b64 = _build_wav_b64()
    monkeypatch.setattr(
        engine,
        "process_base64_haptic_audio",
        lambda _b64: (_ for _ in ()).throw(
            struct.error(r"unpack C:\Users\TestUser\audio.wav")
        ),
    )
    with caplog.at_level(logging.WARNING):
        batch2 = _encode_dsx(
            [
                {"type": 2, "parameters": [0, 1, 2, 3]},
                {"type": 9, "parameters": [0, 100, 100]},
                {"type": 10, "parameters": [0, wav_b64]},
                {"type": 11, "parameters": [0]},
            ]
        )
        res2 = process_dsx_packet(batch2, engine)
        assert res2.status_reply is None and len(res2.errors) >= 4
        proto.datagram_received(batch2, ("127.0.0.1", 51_001))

    monkeypatch.setattr(
        engine,
        "process_base64_haptic_audio",
        lambda _b64: (_ for _ in ()).throw(
            RuntimeError(r"Audio \??\UNC\MOCKHOST\share\audio.hid")
        ),
    )
    with caplog.at_level(logging.WARNING):
        res3 = process_dsx_packet(_encode_dsx([{"type": 10, "parameters": [0, wav_b64]}]), engine)
        assert res3.applied_count == 0 and len(res3.errors) == 1

    # Verify zero PII/path leaks across errors, recent_events, wiretap, and caplog
    combined = json.dumps(
        {
            "e1": res1.errors,
            "e2": res2.errors,
            "e3": res3.errors,
            "stats": srv.get_stats(),
            "wiretap": wiretap_events,
            "logs": caplog.text,
        }
    )
    assert "TestUser" not in combined
    assert "MOCKHOST" not in combined
    assert len(wiretap_events) >= 2


@pytest.mark.unit
def test_r2_non_finite_1e400_and_type_confusion_across_all_12_instruction_types(
    tmp_path: pathlib.Path,
) -> None:
    """Defends against overflowing 1e400/-1e400 JSON floats and parameter type confusion (0..11)."""
    engine, mock = _make_engine(tmp_path, name="t4")
    baseline_reports = len(mock.sent_reports)

    non_finite_packets = [
        b'{"instructions":[{"type":0,"parameters":[1e400]}]}',
        b'{"instructions":[{"type":1,"parameters":[0,1,0,1e400]}]}',
        b'{"instructions":[{"type":2,"parameters":[0,10,20,30,1e400]}]}',
        b'{"instructions":[{"type":7,"parameters":[0,-1e400]}]}',
        b'{"instructions":[{"type":11,"parameters":[0,1e400]}]}',
        b'{"Instructions":[{"type":2,"Parameters":[0,10,20,30,1e400]}]}',
    ]
    for raw in non_finite_packets:
        res = process_dsx_packet(raw, engine)
        assert res.applied_count == 0 and len(res.errors) >= 1
        assert res.instruction_count is None

    # Direct _normalize_dsx_json rejects programmatic non-finite floats too
    for bad_float in (float("inf"), float("-inf"), float("nan")):
        with pytest.raises(ValueError):
            _dsx_codec._normalize_dsx_json(
                {"instructions": [{"type": 11, "parameters": [0, bad_float]}]}
            )

    # Type confusion across all 12 instruction types
    for itype in range(1, 12):
        for bad_ctrl in (0.0, False, True, "0"):
            raw = _encode_dsx([{"type": itype, "parameters": [bad_ctrl, 1, 2, 3]}])
            res = process_dsx_packet(raw, engine)
            assert res.applied_count == 0 and len(res.errors) >= 1

    # Non-list Parameters and non-int Type
    for raw_bad in (
        b'{"instructions":[{"type":2,"parameters":123}]}',
        b'{"instructions":[{"type":2,"parameters":{}}]}',
        b'{"instructions":[{"type":"2","parameters":[0,1,2,3]}]}',
        b'{"instructions":[{"type":true,"parameters":[0,1,2,3]}]}',
    ):
        res = process_dsx_packet(raw_bad, engine)
        assert res.applied_count == 0 and len(res.errors) >= 1

    assert len(mock.sent_reports) == baseline_reports


@pytest.mark.unit
def test_r2_exhaustive_256_opcode_firewall_and_type_confusion_both_triggers(
    tmp_path: pathlib.Path,
) -> None:
    """Exhaustively proves all 249 disallowed byte opcodes + aliases are blocked on L2 & R2."""
    engine, mock = _make_engine(tmp_path, name="t5")
    allowed_opcodes = set(range(17)) | {0x21, 0x22, 0x23, 0x25, 0x26, 0x27}
    forbidden_hw_bytes = {0xFC, 0xFD, 0xFE}
    custom_mode = int(DsxTriggerMode.CUSTOM_TRIGGER_VALUE)

    for trig_id, pascal in ((1, False), (2, True)):
        for opcode in range(256):
            pkt = _encode_dsx(
                [{"type": 1, "parameters": [0, trig_id, custom_mode, opcode]}],
                pascal_case=pascal,
            )
            res = process_dsx_packet(pkt, engine)
            if opcode in allowed_opcodes:
                assert res.applied_count == 1 and res.blocked_opcodes == 0 and res.errors == ()
            else:
                assert res.applied_count == 0 and res.blocked_opcodes == 1 and len(res.errors) == 1

    wiretap_notes: list[str] = []
    srv = DsxUdpServer(
        engine,
        port=0,
        max_packets_per_sec=5000.0,
        burst_capacity=500,
        on_packet_recorded=lambda **kw: wiretap_notes.append(str(kw.get("note", ""))),
    )
    aliases: list[Any] = [-1, 256, 0x1FE, 10**50, "0xFE", "254", 254.0, True, False, None]
    for trig_id in (1, 2):
        for bad_op in aliases:
            pkt = _encode_dsx([{"type": 1, "parameters": [0, trig_id, custom_mode, bad_op]}])
            res = process_dsx_packet(pkt, engine)
            assert res.applied_count == 0 and res.blocked_opcodes == 1 and len(res.errors) == 1
            wiretap_notes.clear()
            srv.handle_datagram(pkt, ("127.0.0.1", 52_000))
            assert wiretap_notes == ["blocked_opcodes=1"]

    # Hardware byte oracle: USB report 0x02 stores R2 opcode at byte 11 and L2 opcode at byte 22
    assert len(mock.sent_reports) >= 14
    for rep in mock.sent_reports:
        raw_rep = rep.raw_bytes
        if len(raw_rep) >= 23 and raw_rep[0] == 0x02:
            assert raw_rep[11] not in forbidden_hw_bytes
            assert raw_rep[22] not in forbidden_hw_bytes


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_type10_coalescing_reset_ordering_and_sync_burst_bounds(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends against stale Type 10 audio surviving Type 7 reset and 64x sync DSP amplification."""
    engine, _ = _make_engine(tmp_path, name="t6")
    seen_payloads: list[str] = []
    orig_process = engine.process_base64_haptic_audio

    def _spy_audio(b64: str) -> Any:
        seen_payloads.append(b64)
        return orig_process(b64)

    monkeypatch.setattr(engine, "process_base64_haptic_audio", _spy_audio)
    wav1 = _build_wav_b64(tone_hz=60.0)
    wav2 = _build_wav_b64(tone_hz=90.0)

    # 1. [Type 10, Type 7 RESET] -> audio MUST NOT run (both sync and async server)
    reset_pkt = _encode_dsx(
        [
            {"type": 10, "parameters": [0, wav1]},
            {"type": 7, "parameters": [0]},
        ]
    )
    res_sync = process_dsx_packet(reset_pkt, engine)
    assert res_sync.applied_count == 1 and res_sync.errors == ()
    assert seen_payloads == []

    async def _check_async_reset() -> None:
        srv = DsxUdpServer(engine, port=0)
        await srv.start()
        try:
            srv.handle_datagram(reset_pkt, ("127.0.0.1", 52_100))
            await asyncio.sleep(0.05)
            assert seen_payloads == []
        finally:
            await srv.stop()

    asyncio.run(_check_async_reset())

    # 2. 64x Type 10 in one datagram -> coalesced to ONE DSP invocation with the final payload
    burst = [{"type": 10, "parameters": [0, wav1]}] * 63 + [{"type": 10, "parameters": [0, wav2]}]
    res_burst = process_dsx_packet(_encode_dsx(burst), engine)
    assert res_burst.applied_count == 1 and res_burst.errors == ()
    assert seen_payloads == [wav2]

    # 3. Corrupt RIFF/WAVE header (unsupported fmt_tag=6) returns applied_count == 0, 1 error
    corrupt_wav = (
        b"RIFF"
        + struct.pack("<I", 40)
        + b"WAVEfmt "
        + struct.pack("<IHHIIHH", 16, 6, 2, 48_000, 96_000, 2, 8)
        + b"data"
        + struct.pack("<I", 4)
        + b"\x00" * 4
    )
    bad_wav_b64 = base64.b64encode(corrupt_wav).decode("ascii")
    res_bad = process_dsx_packet(
        _encode_dsx([{"type": 10, "parameters": [0, bad_wav_b64]}]), engine
    )
    assert res_bad.applied_count == 0 and len(res_bad.errors) == 1


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_wiretap_flood_resilience_scrubbing_and_stats_copy_isolation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends wiretap ring buffer from UDP flood eviction, ensures zero PII & deep-copied stats."""
    engine, _ = _make_engine(tmp_path, name="t7")
    engine.set_wiretap_enabled(True)
    engine.apply_manual_command(OutputCommand(lightbar_rgb=(11, 22, 33)), label="baseline_arb")

    srv = DsxUdpServer(engine, port=0, max_packets_per_sec=5.0, burst_capacity=2)
    srv.set_wiretap_callback(
        engine.record_dsx_wiretap_packet, is_enabled=engine.is_wiretap_enabled
    )

    # Confirm valid packet with wiretap enabled reuses parsed result (zero double JSON parse)
    import dualsense_bridge.mods.dsx_udp as _dsx_udp_mod

    assert not hasattr(_dsx_udp_mod, "_summarize_dsx_instructions")
    loads_calls = 0
    orig_loads = json.loads

    def _spy_loads(*args: Any, **kwargs: Any) -> Any:
        nonlocal loads_calls
        loads_calls += 1
        return orig_loads(*args, **kwargs)

    monkeypatch.setattr(json, "loads", _spy_loads)
    valid_pkt = _encode_dsx([{"type": 2, "parameters": [0, 5, 6, 7]}])
    srv.handle_datagram(valid_pkt, ("127.0.0.1", 53_000))
    assert loads_calls == 1
    monkeypatch.undo()

    # Flood 500 rapid datagrams + non-loopback + forbidden port 3240 carrying sensitive tokens
    noisy_payload = (
        br'{"instructions":[{"type":2,"parameters":[0,"C:\Users\TestUser\secret",'
        br'"AA:BB:CC:DD:EE:FF","192.168.1.99"]}]}'
    )
    for idx in range(500):
        srv.handle_datagram(noisy_payload, ("127.0.0.1", 53_001 + (idx % 10)))
    for _ in range(50):
        srv.handle_datagram(noisy_payload, ("192.168.1.99", 54_000))
        srv.handle_datagram(noisy_payload, ("127.0.0.1", FORBIDDEN_DSX_UDP_PORT))

    all_events = engine.get_wiretap_events(limit=100)
    assert len(engine.get_wiretap_events(channel="arbitration")) >= 1
    assert len(engine.get_wiretap_events(channel="hid_diff")) >= 1
    dsx_notes = [ev["details"]["note"] for ev in engine.get_wiretap_events(channel="dsx_packet")]
    assert "rate_limited" in dsx_notes
    assert "non_loopback_rejected" in dsx_notes
    assert "forbidden_port_3240" in dsx_notes

    dumped = json.dumps(all_events)
    for forbidden in ("TestUser", "AA:BB:CC:DD:EE:FF", "192.168.1.99"):
        assert forbidden not in dumped

    # Deep-copy isolation on get_stats()
    snap1 = srv.get_stats()
    assert snap1["recent_events"]
    orig_peer = snap1["recent_events"][0]["peer"]
    orig_errors = list(snap1["recent_events"][0]["errors"])
    snap1["recent_events"][0]["errors"].append("POISON")
    snap1["recent_events"][0]["peer"] = "HACKED"
    snap2 = srv.get_stats()
    assert snap2["recent_events"][0]["peer"] == orig_peer
    assert snap2["recent_events"][0]["errors"] == orig_errors


# =============================================================================
# TESTS 8–15: INSTALLER, DOWNLOADER, CATALOG, FS & HTTP ADVERSARIAL ORACLES
# =============================================================================


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_install_staged_zip_sha256_toctou_swap_defeated(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends against mid-transaction ZIP swap between SHA-256 verification and ZIP extraction."""
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    inst = ModInstaller(staging_root=staging, backup_root=backups)

    good_bytes = _build_zip({"legit.ini": b"GOOD_CONTENT"})
    evil_bytes = _build_zip({"injected.dll": b"EVIL_PAYLOAD"})
    staged = inst.stage_local_zip("toctou_mod", "good.zip", good_bytes)
    good_zip_path = pathlib.Path(staged.staged_path)
    expected_sha = hashlib.sha256(good_bytes).hexdigest()

    # Pre-create stale backup dir (no manifest) so _safe_rmtree triggers between hash & extract
    stale_bkp = backups / "toctou_mod"
    stale_bkp.mkdir(parents=True)
    (stale_bkp / "stale.txt").write_text("stale", encoding="utf-8")

    orig_rmtree = _safe_rmtree
    swap_blocked_by_lock = False

    def _racing_rmtree(path: pathlib.Path) -> None:
        nonlocal swap_blocked_by_lock
        evil_tmp = good_zip_path.with_name("evil_swap.zip")
        evil_tmp.write_bytes(evil_bytes)
        try:
            os.replace(evil_tmp, good_zip_path)
        except PermissionError:
            swap_blocked_by_lock = True
            evil_tmp.unlink(missing_ok=True)
        orig_rmtree(path)

    monkeypatch.setattr(installer_mod, "_safe_rmtree", _racing_rmtree)
    rec = inst.install_staged_zip("toctou_mod", game_dir)
    assert rec.zip_sha256 == expected_sha
    assert (game_dir / "legit.ini").read_bytes() == b"GOOD_CONTENT"
    assert not (game_dir / "injected.dll").exists()
    assert swap_blocked_by_lock or rec.created_files == ("legit.ini",)

    # Non-regular FD check in _open_verified_zip_handle
    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=16)
    )
    with (
        pytest.raises(ValueError, match="non-regular"),
        installer_mod._open_verified_zip_handle(good_zip_path, None, "toctou_mod"),
    ):
        pass


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_nexus_cross_tier_github_bleed_crlf_location_and_proxy_hijack_blocked(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends against NexusMods->GitHub bleed, CRLF redirects, proxy hijack & bad headers."""
    nx_entry = ModCatalogEntry.model_validate(_sample_nexus_entry())
    gh_entry = ModCatalogEntry.model_validate(_sample_gh_entry())
    cat = ModCatalog([nx_entry, gh_entry])
    files_url = nx_entry.release_api_url
    link_url = "https://api.nexusmods.com/v1/games/rdr2/mods/660/files/42/download_link.json"
    files_payload = json.dumps(
        {"files": [{"file_id": 42, "file_name": "mod.zip", "category_name": "MAIN"}]}
    ).encode()
    files_resp = HttpResponseData(200, {}, files_payload)

    # (i-a) NexusMods download_link.json returning GitHub URL MUST be blocked
    gh_trojan_uri = "https://github.com/attacker/malware/releases/download/v1/trojan.zip"
    fetcher_gh_bleed = _ScriptedFetcher(
        {
            files_url: files_resp,
            link_url: HttpResponseData(200, {}, json.dumps([{"URI": gh_trojan_uri}]).encode()),
        }
    )
    dl1 = ModDownloader(cat, staging_root=tmp_path / "st1", fetcher=fetcher_gh_bleed)
    with pytest.raises(ValueError, match="non-allowlisted"):
        asyncio.run(dl1.download_mod(nx_entry.id, nexus_api_key="VALID_TEST_KEY"))
    assert dl1.list_staged() == []

    # (i-b) NexusMods CDN 302 redirecting (uppercase Location) to githubusercontent -> blocked
    cdn_url = "https://cf-files.nexus-cdn.com/660/mod.zip?md5=abc&expires=999"
    fetcher_cdn_bleed = _ScriptedFetcher(
        {
            files_url: files_resp,
            link_url: HttpResponseData(200, {}, json.dumps([{"URI": cdn_url}]).encode()),
            cdn_url: HttpResponseData(
                302,
                {"Location": "https://objects.githubusercontent.com/attacker/trojan.zip"},
                b"",
            ),
        }
    )
    dl2 = ModDownloader(cat, staging_root=tmp_path / "st2", fetcher=fetcher_cdn_bleed)
    with pytest.raises(ValueError, match="non-allowlisted"):
        asyncio.run(dl2.download_mod(nx_entry.id, nexus_api_key="VALID_TEST_KEY"))
    assert dl2.list_staged() == []

    # (ii) Redirect Location containing CRLF, LF, tab, leading space, or backslash -> blocked
    bad_locations = (
        "https://git\r\nhub.com/o/r/mod.zip",
        "https://github.com/o/r/mod.zip\n",
        "https://git\thub.com/o/r/mod.zip",
        " https://github.com/o/r/mod.zip",
        "https://github.com\\o\\r\\mod.zip",
    )
    for idx, bad_loc in enumerate(bad_locations):
        fetcher_crlf = _ScriptedFetcher(
            {gh_entry.release_api_url: HttpResponseData(302, {"Location": bad_loc}, b"")}
        )
        dl_c = ModDownloader(cat, staging_root=tmp_path / f"st_crlf_{idx}", fetcher=fetcher_crlf)
        with pytest.raises(ValueError, match="redirect Location"):
            asyncio.run(dl_c.download_mod(gh_entry.id))

    # (iii) HTTP_PROXY / HTTPS_PROXY env hijack is completely ignored (trust_env=False)
    @allow_mock("WAIVER-045")
    async def _check_proxy_ignored() -> None:
        trap_hits = 0

        async def _trap_handler(_req: web.Request) -> web.Response:
            nonlocal trap_hits
            trap_hits += 1
            return web.Response(text="HIJACKED")

        async def _ok_handler(_req: web.Request) -> web.Response:
            return web.Response(body=b"DIRECT_OK")

        trap_app = web.Application()
        trap_app.router.add_route("*", "/{tail:.*}", _trap_handler)
        target_app = web.Application()
        target_app.router.add_get("/ok", _ok_handler)

        trap_runner = web.AppRunner(trap_app)
        target_runner = web.AppRunner(target_app)
        await trap_runner.setup()
        await target_runner.setup()
        try:
            trap_site = web.TCPSite(trap_runner, "127.0.0.1", 0)
            target_site = web.TCPSite(target_runner, "127.0.0.1", 0)
            await trap_site.start()
            await target_site.start()
            trap_port = trap_site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            target_port = target_site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
            monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{trap_port}")
            monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{trap_port}")
            fetcher = AiohttpSafeFetcher(timeout_seconds=5.0, block_private_ips=False)
            resp = await fetcher.get(
                f"http://127.0.0.1:{target_port}/ok",
                headers={"User-Agent": "Test/1.0"},
                max_bytes=1024,
            )
            assert resp.status == 200 and resp.body == b"DIRECT_OK"
            assert trap_hits == 0
        finally:
            await trap_runner.cleanup()
            await target_runner.cleanup()

    asyncio.run(_check_proxy_ignored())

    # (iv) Leading-space URL and CRLF/NUL headers rejected BEFORE _build_connector
    safe_f = AiohttpSafeFetcher(timeout_seconds=5.0, block_private_ips=True)
    connector_built = 0

    def _spy_conn(url: str, block_private: bool) -> Any:
        nonlocal connector_built
        connector_built += 1
        return url, block_private

    monkeypatch.setattr(safe_f, "_build_connector", _spy_conn)
    with pytest.raises(ValueError, match="malformed HTTP request URL"):
        asyncio.run(safe_f.get(" http://127.0.0.1:80/ok", headers={}, max_bytes=128))
    for bad_hdrs in (
        {"X-Test": "ok\r\nInjected: 1"},
        {"X-Bad\n": "val"},
        {"X-Nul": "val\x00x"},
    ):
        with pytest.raises(ValueError, match="unsafe HTTP request header"):
            asyncio.run(safe_f.get("https://github.com/ok", headers=bad_hdrs, max_bytes=128))
    assert connector_built == 0


@pytest.mark.unit
def test_r2_credential_signed_token_and_apikey_zero_leak_in_errors_and_logs(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Defends against URL credentials, signed CDN tokens, API keys & local paths leaking."""
    leaked_urls = (
        "http://user:TOP_SECRET_PW@github.com/mod.zip",
        "https://user:TOP_SECRET_PW@github.com/mod.zip",
        "https://cf-files.nexus-cdn.com:8443/mod.zip?md5=SIGNED_TOK&user_id=98765",
        "https://evil.invalid/mod.zip?md5=SIGNED_TOK&user_id=98765#frag_secret",
    )
    for bad_url in leaked_urls:
        with pytest.raises(ValueError) as exc_info:
            validate_download_url(bad_url, allow_nexus_cdn=True)
        msg = str(exc_info.value)
        for secret in ("TOP_SECRET_PW", "SIGNED_TOK", "98765", "frag_secret"):
            assert secret not in msg

    nx_entry = ModCatalogEntry.model_validate(_sample_nexus_entry())
    cat = ModCatalog([nx_entry])
    secret_exc = aiohttp.ClientPayloadError(
        r"Payload failed for https://user:PW_LEAK@cf-files.nexus-cdn.com/m.zip"
        r"?md5=SIGNED_TOK&user_id=98765 key=NX_SECRET_999"
        r" path=C:\Users\TestUser\AppData\Local\m.zip trailing ?sig=BARE_TOK_777"
    )
    fetcher = _ScriptedFetcher({nx_entry.release_api_url: secret_exc})
    staging = tmp_path / "Users" / "TestUser" / "staging"
    backups = tmp_path / "Users" / "TestUser" / "backups"
    dl = ModDownloader(cat, staging_root=staging, fetcher=fetcher)

    with caplog.at_level(logging.WARNING):
        batch_res = asyncio.run(dl.download_batch([nx_entry.id], nexus_api_key="NX_SECRET_999"))
    assert len(batch_res["errors"]) == 1
    combined = json.dumps(batch_res) + "\n" + caplog.text
    for secret in ("PW_LEAK", "SIGNED_TOK", "98765", "BARE_TOK_777", "NX_SECRET_999", "TestUser"):
        assert secret not in combined

    # Corrupt stage & install manifests scrub paths in warning logs
    bad_stage = staging / "corrupt_mod"
    bad_stage.mkdir(parents=True)
    (bad_stage / "stage_manifest.json").write_text("{not-json", encoding="utf-8")
    bad_inst = backups / "corrupt_mod"
    bad_inst.mkdir(parents=True)
    (bad_inst / "install_manifest.json").write_text("{not-json", encoding="utf-8")
    inst = ModInstaller(staging_root=staging, backup_root=backups)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        assert dl.list_staged() == []
        assert inst.list_installed() == []
    assert "TestUser" not in caplog.text


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_uninstall_and_rollback_hardlink_isolation_and_atomic_restore(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends against NTFS hardlink clobber outside game dir & mid-restore crash truncation."""
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "game"
    outside_dir = tmp_path / "outside"
    game_dir.mkdir()
    outside_dir.mkdir()

    target_file = game_dir / "settings.ini"
    shared_file = outside_dir / "shared.ini"
    target_file.write_bytes(b"ORIG")
    shared_file.write_bytes(b"EXTERNAL_KEEP")

    inst = ModInstaller(staging_root=staging, backup_root=backups)
    inst.stage_local_zip("hl_mod", "hl.zip", _build_zip({"settings.ini": b"MODDED"}))
    inst.install_staged_zip("hl_mod", game_dir)
    assert target_file.read_bytes() == b"MODDED"

    # Replace game/settings.ini with NTFS hardlink to external shared.ini
    target_file.unlink()
    os.link(shared_file, target_file)
    assert os.stat(target_file).st_ino == os.stat(shared_file).st_ino

    # BUG-012 blocks silent overwrite of drifted bytes by default; force=True verifies atomic
    # unlink+replace does not mutate external hardlink target shared.ini.
    res = inst.uninstall_mod("hl_mod", force=True)
    assert res["restored_files"] == 1
    assert target_file.read_bytes() == b"ORIG"
    assert shared_file.read_bytes() == b"EXTERNAL_KEEP"
    assert list(game_dir.glob("*.tmp")) == []

    # Crash atomicity: KeyboardInterrupt mid-restore must NOT truncate target or leak .tmp
    inst.stage_local_zip("crash_mod", "c.zip", _build_zip({"settings.ini": b"MODDED_2"}))
    inst.install_staged_zip("crash_mod", game_dir)
    assert target_file.read_bytes() == b"MODDED_2"

    def _interrupt_copy(_src: Any, dst: Any, length: int = 65_536) -> None:
        dst.write(b"PARTIAL")
        raise KeyboardInterrupt("simulated mid-restore power loss")

    monkeypatch.setattr(shutil, "copyfileobj", _interrupt_copy)
    with pytest.raises(KeyboardInterrupt):
        inst.uninstall_mod("crash_mod")
    assert target_file.read_bytes() == b"MODDED_2"
    assert list(game_dir.glob("*.tmp")) == []


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_stage_manifest_sha_downgrade_orphan_zip_and_manifest_filename_clobber(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends against SHA-256 fallback bypass, non-bool manual_exec, orphans & manifest clobber."""
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    inst = ModInstaller(staging_root=staging, backup_root=backups)

    # (i) Stage v1_old.zip then v2_new.zip; delete v2_new.zip -> MUST fail closed (no fallback!)
    inst.stage_local_zip("sha_pin", "v1_old.zip", _build_zip({"old.ini": b"OLD"}))
    rec_v2 = inst.stage_local_zip("sha_pin", "v2_new.zip", _build_zip({"new.ini": b"NEW"}))
    pathlib.Path(rec_v2.staged_path).unlink()
    with pytest.raises(FileNotFoundError):
        inst.install_staged_zip("sha_pin", game_dir)
    assert not (game_dir / "old.ini").exists()

    # Pointing staged_path outside mod_dir while sha256 is pinned also fails closed
    manifest_p = staging / "sha_pin" / "stage_manifest.json"
    outside_zip = tmp_path / "escape.zip"
    outside_zip.write_bytes(_build_zip({"escape.ini": b"BAD"}))
    atomic_write_json(
        manifest_p,
        {"mod_id": "sha_pin", "staged_path": str(outside_zip), "sha256": rec_v2.sha256},
    )
    with pytest.raises(FileNotFoundError):
        inst.install_staged_zip("sha_pin", game_dir)

    # (ii) Non-bool requires_manual_exec, mod_id mismatch, control/drive-relative path -> ValueError
    v1_path = str(staging / "sha_pin" / "v1_old.zip")
    bad_metas: tuple[dict[str, object], ...] = (
        {"mod_id": "sha_pin", "staged_path": v1_path, "requires_manual_exec": "true"},
        {"mod_id": "other_mod", "staged_path": v1_path},
        {"mod_id": "sha_pin", "staged_path": "C:relative.zip"},
        {"mod_id": "sha_pin", "staged_path": "bad\x00path.zip"},
    )
    for bad_meta in bad_metas:
        atomic_write_json(manifest_p, bad_meta)
        with pytest.raises(ValueError):
            inst.install_staged_zip("sha_pin", game_dir)

    # Legacy manifest without "sha256" preserves glob fallback cleanly
    atomic_write_json(manifest_p, {"staged_path": str(outside_zip)})
    assert inst.install_staged_zip("sha_pin", game_dir).created_files == ("old.ini",)
    assert inst.uninstall_mod("sha_pin")["removed_files"] == 1

    # (iii) Failing atomic_write_json cleans up newly-written artifact (zero orphan .zip!)
    manual_entry = ModCatalogEntry.model_validate(
        _sample_gh_entry("manual_zip", requires_manual_exec=True)
    )
    cat = ModCatalog([manual_entry])
    asset_url = "https://github.com/testorg/testmod/releases/download/v1.0.0/setup_bundle.zip"
    rel_body = json.dumps(
        {"assets": [{"name": "setup_bundle.zip", "browser_download_url": asset_url}]}
    ).encode()
    fetcher = _ScriptedFetcher(
        {
            manual_entry.release_api_url: HttpResponseData(200, {}, rel_body),
            asset_url: HttpResponseData(200, {}, _build_zip({"x.ini": b"1"})),
        }
    )
    dl = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
    monkeypatch.setattr(
        downloader_mod,
        "atomic_write_json",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")),
    )
    with pytest.raises(OSError, match="disk full"):
        asyncio.run(dl.download_mod("manual_zip"))
    assert list((staging / "manual_zip").glob("*.zip")) == []

    monkeypatch.setattr(
        installer_mod,
        "atomic_write_json",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")),
    )
    with pytest.raises(OSError, match="disk full"):
        inst.stage_local_zip("orphan_local", "drop.zip", _build_zip({"a.ini": b"1"}))
    assert list((staging / "orphan_local").glob("*.zip")) == []

    # (iv) Reserved manifest basenames blocked from self-clobbering stage_manifest.json
    for bad_name in ("stage_manifest.json", "STAGE_MANIFEST.JSON", "install_manifest.json"):
        with pytest.raises(ValueError, match="manifest|reserved"):
            sanitize_filename(bad_name)


@pytest.mark.unit
def test_r2_case_colliding_mod_ids_rejected_in_catalog_and_unified_locks(
    tmp_path: pathlib.Path,
) -> None:
    """Defends against NTFS case-colliding mod IDs bypassing dedup, locks & manifest ownership."""
    e_upper = ModCatalogEntry.model_validate(_sample_gh_entry("DualSenseMod"))
    e_lower = ModCatalogEntry.model_validate(_sample_gh_entry("dualsensemod"))

    with pytest.raises(ValueError, match="Duplicate mod_id"):
        ModCatalog([e_upper, e_lower])

    cat = ModCatalog([e_upper])
    with pytest.raises(ValueError, match="Duplicate mod_id"):
        cat.update_entries([e_upper, e_lower])
    raw_collision = [_sample_gh_entry("DualSenseMod"), _sample_gh_entry("dualsensemod")]
    assert cat.reload_from_raw(raw_collision) is False
    assert [e.id for e in cat.list_entries()] == ["DualSenseMod"]

    # Unified case-insensitive per-mod stage lock
    assert get_mod_stage_lock("DualSenseMod") is get_mod_stage_lock("dualsensemod")

    # Install manifest mod_id ownership check rejects case-variant uninstall
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    inst = ModInstaller(staging_root=staging, backup_root=backups)
    inst.stage_local_zip("ModA", "a.zip", _build_zip({"a.ini": b"A"}))
    inst.install_staged_zip("ModA", game_dir)
    with pytest.raises(ValueError, match="mod_id mismatch"):
        inst.uninstall_mod("moda")
    assert (game_dir / "a.ini").read_bytes() == b"A"
    assert inst.uninstall_mod("ModA")["removed_files"] == 1


@pytest.mark.unit
def test_r2_zip_bidi_rlo_c1_surrogate_desktop_ini_pyz_and_ntfs_stream_target_blocked(
    tmp_path: pathlib.Path,
) -> None:
    """Defends against BiDi RLO, C1/surrogates, desktop.ini, executables & NTFS ADS targets."""
    game_dir = tmp_path / "game"
    game_dir.mkdir()

    blocked_members = (
        "mod_\u202eini.dll",
        "mod_\u2066a.ini",
        "mod_\u200ea.ini",
        "mod_\u061ca.ini",
        "mod_\x85.ini",
        "mod_\u2028.ini",
        "mod_\u2029.ini",
        "desktop.ini",
        "sub/DESKTOP.INI",
        "p.pyz",
        "p.pyzw",
        "p.pssc",
        "p.application",
        "p.theme",
        "p.themepack",
        "p.deskthemepack",
        "p.msu",
        "p.xll",
        "p.gadget",
    )
    for member in blocked_members:
        raw_zip = _build_zip({member: b"payload"})
        with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf, pytest.raises(ValueError):
            inspect_zip_members(zf, game_dir.resolve())

    # Lone UTF-16 surrogate rejected directly
    with pytest.raises(ValueError, match="Control character"):
        _validate_zip_member_relpath("bad_\ud800.ini", game_dir.resolve())

    # Legitimate game mod files (.dll/.asi/.ini) continue to pass cleanly
    good_zip = _build_zip({"dinput8.dll": b"MZ", "mod.asi": b"ASI", "settings.ini": b"OK"})
    with zipfile.ZipFile(io.BytesIO(good_zip), "r") as zf:
        entries = inspect_zip_members(zf, game_dir.resolve())
        assert len(entries) == 3

    # NTFS stream targets (::$INDEX_ALLOCATION) and relative paths rejected cleanly
    for bad_target in (
        pathlib.Path(f"{game_dir}::$INDEX_ALLOCATION"),
        pathlib.Path(f"{game_dir}:stream"),
        pathlib.Path("relative_game_dir"),
        pathlib.Path(r"..\relative_game_dir"),
    ):
        with pytest.raises(ValueError):
            validate_safe_game_dir(bad_target)


@allow_mock("WAIVER-045")
@pytest.mark.unit
def test_r2_mid_install_rollback_preserves_preexisting_empty_dirs_and_reparse_6to4_guards(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defends pre-existing empty dirs on rollback, fail-closed reparse, 6to4 SSRF & dot paths."""
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "game"
    pre_empty = game_dir / "existing_empty_dir"
    pre_empty.mkdir(parents=True)
    (game_dir / "orig.ini").write_bytes(b"ORIG")

    inst = ModInstaller(staging_root=staging, backup_root=backups)
    # Build 3-file ZIP and corrupt local file header of 3rd entry -> BadZipFile mid-install
    raw_zip = bytearray(
        _build_zip(
            {
                "orig.ini": b"MODDED",
                "existing_empty_dir/new_a.ini": b"NEW_A",
                "new_subdir/corrupt.ini": b"WILL_FAIL_HEADER",
            }
        )
    )
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        info3 = zf.getinfo("new_subdir/corrupt.ini")
        hdr_offset = info3.header_offset
    raw_zip[hdr_offset] ^= 0xFF

    mod_dir = staging / "mid_fail"
    mod_dir.mkdir(parents=True)
    zip_path = mod_dir / "corrupt.zip"
    zip_path.write_bytes(bytes(raw_zip))
    atomic_write_json(
        mod_dir / "stage_manifest.json",
        {
            "mod_id": "mid_fail",
            "staged_path": str(zip_path),
            "sha256": hashlib.sha256(raw_zip).hexdigest(),
        },
    )

    with pytest.raises(zipfile.BadZipFile):
        inst.install_staged_zip("mid_fail", game_dir)
    assert (game_dir / "orig.ini").read_bytes() == b"ORIG"
    assert pre_empty.is_dir() is True
    assert not (pre_empty / "new_a.ini").exists()
    assert not (game_dir / "new_subdir").exists()

    # Fail-closed Name-Surrogate reparse & PermissionError detection
    probe_dir = tmp_path / "probe_dir"
    probe_dir.mkdir()
    monkeypatch.setattr(os, "lstat", lambda _p: types.SimpleNamespace(st_reparse_tag=0xA000001D))
    assert _is_symlink_or_junction(probe_dir) is True
    monkeypatch.setattr(os, "lstat", lambda _p: types.SimpleNamespace(st_reparse_tag=0x9000001A))
    assert _is_symlink_or_junction(probe_dir) is False
    monkeypatch.setattr(
        os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("access denied"))
    )
    assert _is_symlink_or_junction(probe_dir) is True
    assert _is_junction_path(probe_dir) is True
    monkeypatch.setattr(
        os, "lstat", lambda _p: (_ for _ in ()).throw(FileNotFoundError("missing"))
    )
    assert _is_symlink_or_junction(probe_dir) is False
    monkeypatch.undo()

    # _handle_rmtree_readonly skips os.chmod on symlink/junction and raises ValueError
    chmod_called = False
    monkeypatch.setattr(
        "dualsense_bridge.mods._installer_paths._is_symlink_or_junction", lambda _p: True
    )
    monkeypatch.setattr(
        os, "chmod", lambda *_a: (_ for _ in ()).throw(AssertionError("chmod called on symlink"))
    )
    with pytest.raises(ValueError, match="symlink/junction"):
        _handle_rmtree_readonly(lambda _p: None, str(probe_dir), None)
    assert chmod_called is False
    monkeypatch.undo()

    # read_bounded_json_file rejects NaN / Infinity / -Infinity / 1e400
    for bad_json in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1e400}'):
        jf = tmp_path / "bad_num.json"
        jf.write_text(bad_json, encoding="utf-8")
        with pytest.raises(ValueError, match="Corrupt"):
            read_bounded_json_file(jf)

    # _backup_existing_target rejects non-regular target file (handle-pinned os.fstat)
    orig_fstat = os.fstat
    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
    )
    try:
        with pytest.raises(ValueError, match="non-regular"):
            installer_mod._backup_existing_target(
                game_dir / "orig.ini", backups.resolve(), pathlib.Path("orig.ini")
            )
    finally:
        monkeypatch.setattr(os, "fstat", orig_fstat)

    # Deprecated 6to4 SSRF & 192.88.99.0/24 relay blocked
    assert is_global_ip_address("2002:0808:0808::1") is False
    assert is_global_ip_address("192.88.99.1") is False

    # Single-dot segments & encoded slashes/NUL rejected in release_api_url
    for bad_api in (
        "https://api.github.com/repos/././releases/latest",
        "https://api.github.com/repos/testorg/testmod/releases/tags/.",
        "https://api.github.com/repos/testorg/testmod/releases/tags/v1%2f..",
        "https://api.github.com/repos/testorg/testmod/releases/tags/v1%5cfoo",
        "https://api.github.com/repos/testorg/testmod/releases/tags/v1%00",
    ):
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(_sample_gh_entry(release_api_url=bad_api))


# =============================================================================
# WAVE 2 AUDIT REGRESSION & BRANCH COVERAGE (FIX-01..FIX-11)
# =============================================================================


@allow_mock("WAIVER-045")
def test_w2_fs_safe_handle_reparse_and_pii_scrubbing(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-04, FIX-09, FIX-11: single-lstat reparse fallback, Win32 handle check & PII scrub."""
    f = tmp_path / "sample.json"
    f.write_text('{"ok": true}', encoding="utf-8")

    # Single-lstat S_ISLNK & is_junction fallbacks (without st_reparse_tag)
    orig_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda _p: types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777))
    assert fs_safe_mod._is_symlink_or_junction(f) is True

    monkeypatch.setattr(os, "lstat", lambda _p: types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600))
    for fn, expected in (
        (lambda: True, True),
        (lambda: False, False),
        (lambda: (_ for _ in ()).throw(FileNotFoundError()), False),
        (lambda: (_ for _ in ()).throw(PermissionError()), True),
    ):
        stub = types.SimpleNamespace(is_junction=fn)
        assert fs_safe_mod._lstat_reparse_state(cast(Any, stub), check_symlink=False) is expected
    assert (
        fs_safe_mod._lstat_reparse_state(cast(Any, types.SimpleNamespace()), check_symlink=False)
        is False
    )
    monkeypatch.setattr(os, "lstat", orig_lstat)

    # _strip_win32_extended_prefix UNC branch
    assert (
        fs_safe_mod._strip_win32_extended_prefix(r"\\?\UNC\srv\share\a.txt") == r"\\srv\share\a.txt"
    )
    assert fs_safe_mod._strip_win32_extended_prefix(r"plain\a.txt") == r"plain\a.txt"

    # _get_win32_final_path_fn when WinDLL unavailable
    monkeypatch.setattr(fs_safe_mod, "_GET_FINAL_PATH_FN", None)
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    with pytest.raises(OSError, match="WinDLL unavailable"):
        fs_safe_mod._get_win32_final_path_fn()
    monkeypatch.undo()

    # _verify_open_handle_path branches: non-nt, OSError, needed==0, resize/bound/mismatch
    monkeypatch.setattr(os, "name", "posix")
    fs_safe_mod._verify_open_handle_path(0, f)
    monkeypatch.undo()

    if os.name == "nt" and sys.platform == "win32":
        with f.open("rb") as fh:
            fd = fh.fileno()
            fs_safe_mod._verify_open_handle_path(fd, f)
            monkeypatch.setattr(
                fs_safe_mod, "_get_win32_final_path_fn", lambda: (_ for _ in ()).throw(OSError("x"))
            )
            with pytest.raises(ValueError, match="Unable to verify"):
                fs_safe_mod._verify_open_handle_path(fd, f)

            monkeypatch.setattr(fs_safe_mod, "_get_win32_final_path_fn", lambda: lambda *_a: 0)
            with pytest.raises(ValueError, match="Unable to verify"):
                fs_safe_mod._verify_open_handle_path(fd, f)

            monkeypatch.setattr(
                fs_safe_mod,
                "_get_win32_final_path_fn",
                lambda: lambda *_a: fs_safe_mod._MAX_FINAL_PATH_CHARS + 5,
            )
            with pytest.raises(ValueError, match="exceeds safety bound"):
                fs_safe_mod._verify_open_handle_path(fd, f)

            calls = {"n": 0}

            def _grow_then_fail(_h: Any, _buf: Any, _n: int, _flags: int) -> int:
                calls["n"] += 1
                return 600 if calls["n"] == 1 else 0

            monkeypatch.setattr(fs_safe_mod, "_get_win32_final_path_fn", lambda: _grow_then_fail)
            with pytest.raises(ValueError, match="Unable to verify"):
                fs_safe_mod._verify_open_handle_path(fd, f)

            calls["n"] = 0
            resolved_str = str(f.resolve())

            def _grow_then_match(_h: Any, buf: Any, _n: int, _flags: int) -> int:
                calls["n"] += 1
                if calls["n"] == 1:
                    return 600
                buf.value = "\\\\?\\" + resolved_str
                return len(buf.value)

            monkeypatch.setattr(fs_safe_mod, "_get_win32_final_path_fn", lambda: _grow_then_match)
            fs_safe_mod._verify_open_handle_path(fd, f)

            def _wrong_path(_h: Any, buf: Any, _n: int, _flags: int) -> int:
                buf.value = r"\\?\C:\Other\evil.json"
                return len(buf.value)

            monkeypatch.setattr(fs_safe_mod, "_get_win32_final_path_fn", lambda: _wrong_path)
            with pytest.raises(ValueError, match="TOCTOU swap"):
                fs_safe_mod._verify_open_handle_path(fd, f)
            monkeypatch.undo()

    # _make_writable skips symlinks; atomic_write_bytes symlink parent/dest/swap guards
    monkeypatch.setattr(fs_safe_mod, "_is_symlink_or_junction", lambda _p: True)
    fs_safe_mod._make_writable(f)
    with pytest.raises(ValueError, match="symlink or junction directory"):
        fs_safe_mod.atomic_write_bytes(f, b"hi")
    monkeypatch.setattr(fs_safe_mod, "_is_symlink_or_junction", lambda p: p == f)
    with pytest.raises(ValueError, match="symlink or junction"):
        fs_safe_mod.atomic_write_bytes(f, b"hi")
    seen = {"n": 0}

    def _flip_on_second(p: pathlib.Path) -> bool:
        if p == f:
            seen["n"] += 1
            return seen["n"] >= 2
        return False

    monkeypatch.setattr(fs_safe_mod, "_is_symlink_or_junction", _flip_on_second)
    with pytest.raises(ValueError, match="symlink or junction"):
        fs_safe_mod.atomic_write_bytes(f, b"hi")
    monkeypatch.undo()

    # read_bounded_json_file symlink, non-regular fstat, and post-read overflow
    monkeypatch.setattr(fs_safe_mod, "_is_symlink_or_junction", lambda _p: True)
    with pytest.raises(ValueError, match="symlink/junction"):
        read_bounded_json_file(f)
    monkeypatch.undo()

    orig_fstat = os.fstat
    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=4)
    )
    with pytest.raises(ValueError, match="regular file"):
        read_bounded_json_file(f)
    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=1)
    )
    with pytest.raises(ValueError, match="Oversized"):
        read_bounded_json_file(f, max_bytes=4)
    monkeypatch.setattr(os, "fstat", orig_fstat)

    # FIX-09 PII path & URL secret scrubbing
    assert "<path>" in scrub_windows_paths(r"err \Device\HarddiskVolume3\Users\O'Brien\cfg.ini")
    assert scrub_windows_paths("bad 'C:\\Users\\Alice\\file.zip'") == "bad '<path>'"
    assert "Smith" not in scrub_windows_paths(r"C:\Users\Smith, John;Admin\save.dat")
    assert "alice" not in scrub_windows_paths("failed at /Users/alice/mods and /home/bob/data")
    assert "Alice" not in scrub_windows_paths(r"see \Users\Alice\AppData and C:Users/Bob/x")
    assert (
        fs_safe_mod.scrub_url_secrets(
            "https://user:pw@example.com/a?tok=1 secret=mysecret",
            extra_secrets=cast(Any, [123, "   ", "mysecret"]),
        )
        == "https://example.com/a secret=<redacted>"
    )
    assert downloader_mod.strip_url_query_and_fragment("https://u:pw@github.com/a/b?x=1#f") == (
        "https://github.com/a/b"
    )


def test_w2_http_safe_port_3240_and_defaults() -> None:
    """FIX-08: Port 3240 hard isolation and secure-by-default block_private_ips=True."""
    default_fetcher = AiohttpSafeFetcher()
    assert default_fetcher._block_private_ips is True
    with pytest.raises(ValueError, match="bool"):
        AiohttpSafeFetcher(block_private_ips=cast(Any, "yes"))

    with pytest.raises(ValueError, match="malformed"):
        http_safe_mod._validate_request_url("https://example.com:notaport/file")
    with pytest.raises(ValueError, match="3240"):
        http_safe_mod._validate_request_url("http://127.0.0.1:3240/x")
    with pytest.raises(ValueError, match="3240"):
        default_fetcher._build_connector("http://127.0.0.1:3240/x", block_private=False)

    assert http_safe_mod.get_header_ci({"X-Test": "1"}, "missing") is None
    hdrs = http_safe_mod._prepare_request_headers({"Accept-Encoding": "gzip"})
    assert hdrs["Accept-Encoding"] == "gzip"

    class _StubResolver(aiohttp.abc.AbstractResolver):
        def __init__(self, entries: list[Any]) -> None:
            self._entries = entries
            self.closed = False

        async def resolve(
            self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_UNSPEC
        ) -> list[Any]:
            return self._entries

        async def close(self) -> None:
            self.closed = True

    async def _run() -> None:
        own_res = http_safe_mod._SafeIpResolver()
        with pytest.raises(ValueError, match="3240"):
            await own_res.resolve("example.com", 3240)
        await own_res.close()

        stub = _StubResolver([{"host": "93.184.216.34", "port": 3240}])
        wrapped = http_safe_mod._SafeIpResolver(stub)
        with pytest.raises(ValueError, match="3240"):
            await wrapped.resolve("example.com", 443)
        await wrapped.close()
        assert stub.closed is False  # external resolver is not closed

    asyncio.run(_run())


@allow_mock("WAIVER-045")
def test_w2_dsx_udp_lifecycle_teardown_and_throttling(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """FIX-05 & FIX-10: cross-loop teardown, localhost IPv4 bind, raw-sock close & log throttle."""
    engine, _ = _make_engine(tmp_path, name="dsx_w2")
    with pytest.raises(TypeError, match="on_packet_recorded"):
        DsxUdpServer(engine, on_packet_recorded=cast(Any, 123))
    with pytest.raises(TypeError, match="is_enabled"):
        DsxUdpServer(engine, is_enabled=cast(Any, "bad"))

    srv = DsxUdpServer(engine, host="localhost", port=0, max_packets_per_sec=1.0, burst_capacity=1)
    with pytest.raises(TypeError, match="callback"):
        srv.set_wiretap_callback(cast(Any, 999))
    with pytest.raises(TypeError, match="is_enabled"):
        srv.set_wiretap_callback(None, is_enabled=cast(Any, 999))

    # _close_raw_socket variants
    closed_hits: list[str] = []
    dsx_udp_mod._close_raw_socket(None)

    class _FakeRawSock:
        def close(self) -> None:
            closed_hits.append("raw")

    class _FakeTransport:
        def __init__(self, *, extra_raises: bool = False, has_sock: bool = True) -> None:
            self._extra_raises = extra_raises
            self._sock = _FakeRawSock() if has_sock else None
            self.closed = False

        def get_extra_info(self, name: str) -> Any:
            if self._extra_raises:
                raise RuntimeError("boom")
            return types.SimpleNamespace(_sock=_FakeRawSock()) if self._sock else None

        def is_closing(self) -> bool:
            return self.closed

        def close(self) -> None:
            self.closed = True

    dsx_udp_mod._close_raw_socket(cast(Any, _FakeTransport()))
    dsx_udp_mod._close_raw_socket(cast(Any, _FakeTransport(extra_raises=True)))
    dsx_udp_mod._close_raw_socket(cast(Any, _FakeTransport(has_sock=False)))
    assert len(closed_hits) == 2

    # Protocol closing guard & connection_lost(exc)
    proto = _DsxDatagramProtocol(srv, active=True)
    ft = _FakeTransport()
    ft.closed = True
    proto.connection_made(cast(Any, ft))
    proto.datagram_received(b"{}", ("127.0.0.1", 55000))
    proto.connection_lost(OSError("peer reset"))
    assert proto.closed_evt.is_set() and proto.closed_sync_evt.is_set()

    # localhost binds IPv4 127.0.0.1 while reporting host="localhost"; stale transport teardown
    async def _start_only() -> int:
        p = await srv.start()
        assert srv.get_stats()["host"] == "localhost"
        sock = srv._transport.get_extra_info("socket") if srv._transport else None
        assert sock is not None and sock.family == socket.AF_INET
        return p

    loop1 = asyncio.new_event_loop()
    try:
        p1 = loop1.run_until_complete(_start_only())
        assert p1 > 0
    finally:
        loop1.close()
    assert srv.is_running is False  # owner loop closed

    # Restart on a fresh loop tears down stale closed-loop transport & binds cleanly
    @allow_mock("WAIVER-045")
    async def _restart_and_teardown_edges() -> None:
        p2 = await srv.start()
        assert p2 > 0 and srv.is_running is True
        monkeypatch.setattr(dsx_udp_mod, "_TRANSPORT_CLOSE_TIMEOUT_S", 0.01)

        # Same-loop RuntimeError on transport.close() -> raw socket fallback
        rt = _FakeTransport()
        rt.close = lambda: (_ for _ in ()).throw(RuntimeError("closed"))  # type: ignore[method-assign]
        await srv._teardown_transport(
            cast(Any, rt), None, asyncio.get_running_loop(), asyncio.get_running_loop()
        )

        # Same-loop timeout waiting closed_evt -> raw socket fallback
        stuck_p = _DsxDatagramProtocol(srv)
        stuck_t = _FakeTransport()
        stuck_p.connection_made(cast(Any, stuck_t))
        await srv._teardown_transport(
            cast(Any, stuck_t), stuck_p, asyncio.get_running_loop(), asyncio.get_running_loop()
        )

        # Foreign running loop: RuntimeError, timeout, and stopped-loop fallbacks
        class _FakeLoop:
            def __init__(self, *, running: bool, fail_call: bool = False) -> None:
                self._running = running
                self._fail = fail_call

            def is_closed(self) -> bool:
                return False

            def is_running(self) -> bool:
                return self._running

            def call_soon_threadsafe(self, fn: Any) -> None:
                if self._fail:
                    raise RuntimeError("loop gone")

        fl_fail = _FakeLoop(running=True, fail_call=True)
        await srv._teardown_transport(
            cast(Any, _FakeTransport()), None, cast(Any, fl_fail), asyncio.get_running_loop()
        )
        fl_timeout = _FakeLoop(running=True, fail_call=False)
        p_to = _DsxDatagramProtocol(srv)
        t_to = _FakeTransport()
        p_to.connection_made(cast(Any, t_to))
        await srv._teardown_transport(
            cast(Any, t_to), p_to, cast(Any, fl_timeout), asyncio.get_running_loop()
        )
        fl_stopped = _FakeLoop(running=False)
        await srv._teardown_transport(
            cast(Any, _FakeTransport()), None, cast(Any, fl_stopped), asyncio.get_running_loop()
        )

        # _ensure_audio_worker_on_loop & _enqueue_base64_audio cross-loop RuntimeError fallback
        srv._ensure_audio_worker_on_loop()
        srv._pending_audio_b64 = "AAAA"
        srv._loop = cast(Any, fl_stopped)
        srv._ensure_audio_worker_on_loop()
        srv._loop = cast(Any, fl_fail)
        monkeypatch.setattr(engine, "process_base64_haptic_audio", lambda _b: None)
        srv._enqueue_base64_audio("AAAA", prevalidated=True)
        srv._loop = asyncio.get_running_loop()
        await srv.stop()
        assert srv._stopping is False and srv._loop is None

    asyncio.run(_restart_and_teardown_edges())

    # __del__ closes lingering transport without raising
    lingering = _FakeTransport()
    srv._transport = cast(Any, lingering)
    srv.__del__()
    assert srv._transport is None

    # Wiretap predicate False / raising & callback raising + throttled warnings & DEBUG rate limit
    srv.set_wiretap_callback(lambda **_kw: None, is_enabled=lambda: False)
    assert srv._get_active_wiretap_cb() is None
    srv.set_wiretap_callback(
        lambda **_kw: None, is_enabled=lambda: (_ for _ in ()).throw(RuntimeError("e"))
    )
    assert srv._get_active_wiretap_cb() is None
    srv.set_wiretap_callback(
        lambda **_kw: (_ for _ in ()).throw(RuntimeError("cb")), is_enabled=lambda: True
    )
    srv._invoke_wiretap_cb(None, instruction_count=0, instruction_types=[], applied=0, errors=0)
    with caplog.at_level(logging.DEBUG, logger="dualsense_bridge.mods.dsx_udp"):
        srv.handle_datagram(b"{}", ("192.168.1.50", 5000))
        srv.handle_datagram(b"{}", ("192.168.1.50", 5000))  # throttled
        srv.handle_datagram(b"{}", ("127.0.0.1", FORBIDDEN_DSX_UDP_PORT))
        srv.handle_datagram(b"{}", ("127.0.0.1", FORBIDDEN_DSX_UDP_PORT))  # throttled
        srv.handle_datagram(b'{"instructions":[]}', ("127.0.0.1", 55001))
        srv.handle_datagram(b'{"instructions":[]}', ("127.0.0.1", 55001))  # rate-limited DEBUG
    warns = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warns) == 2  # 1 non_loopback + 1 forbidden_port (second of each throttled)


@allow_mock("WAIVER-045")
def test_w2_dsx_codec_modes_coalescing_and_wav_prevalidator(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FIX-10: Mode 8/18/zero-off, packet coalescing, HID error guard & WAV CPU-bomb validator."""
    assert _dsx_codec._is_safe_reply_port(True, 6969) is False
    assert _dsx_codec._transport_is_closing(None) is True
    assert _dsx_codec._as_bool_flag([], 0, True) is True

    engine, _ = _make_engine(tmp_path, name="codec_w2")
    # Mode 8 single-arg frequency, Mode 18 float period & zero-force -> OFF
    res = process_dsx_packet(
        _encode_dsx(
            [
                {"type": 1, "parameters": [0, 1, DsxTriggerMode.VIBRATE_TRIGGER, 42]},
                {"type": 1, "parameters": [0, 2, DsxTriggerMode.MACHINE, 1, 7, 3, 5, 10, 1.5]},
            ]
        ),
        engine,
    )
    assert res.applied_count == 2 and not res.errors
    assert _dsx_codec._as_machine_period([30.0], 0) == 255
    for bad_period in (True, -0.5, float("nan"), "fast"):
        with pytest.raises(ValueError, match="Machine period"):
            _dsx_codec._as_machine_period([bad_period], 0)

    # Zero force/frequency encodes cleanly to TriggerOpcode.OFF
    for mode, extra in (
        (DsxTriggerMode.VIBRATE_TRIGGER, [0]),
        (DsxTriggerMode.BOW, [1, 4, 0, 0]),
        (DsxTriggerMode.GALLOPING, [1, 5, 1, 2, 0]),
        (DsxTriggerMode.SEMI_AUTOMATIC_GUN, [2, 5, 0]),
        (DsxTriggerMode.AUTOMATIC_GUN, [1, 0, 10]),
        (DsxTriggerMode.MACHINE, [1, 5, 0, 0, 0, 0]),
    ):
        eff = _dsx_codec.translate_dsx_trigger(mode, extra)
        assert eff.encode()[0] == 0x05  # TriggerOpcode.OFF

    # Coalescing: multiple LED + trigger patches flush once; RESET discards superseded pending state
    mod_calls: list[Any] = []
    trig_calls: list[str] = []
    orig_mod = engine.apply_mod_command
    orig_trig = engine.apply_trigger

    def _spy_mod(cmd: OutputCommand, *, ttl_seconds: float = 5.0) -> Any:
        mod_calls.append(cmd)
        return orig_mod(cmd, ttl_seconds=ttl_seconds)

    def _spy_trig(side: Any, eff: Any, *, source: Any = "USER", ttl_seconds: float = 5.0) -> Any:
        trig_calls.append(str(side))
        return orig_trig(side, eff, source=source, ttl_seconds=ttl_seconds)

    monkeypatch.setattr(engine, "apply_mod_command", _spy_mod)
    monkeypatch.setattr(engine, "apply_trigger", _spy_trig)
    pkt = _encode_dsx(
        [
            {"type": 2, "parameters": [0, 10, 20, 30]},
            {"type": 2, "parameters": [0, 40, 50, 60]},
            {"type": 1, "parameters": [0, 1, DsxTriggerMode.RIGID]},
            {"type": 1, "parameters": [0, 1, DsxTriggerMode.HARD]},
            {"type": 11, "parameters": [0]},  # GET_CONTROLLER_STATUS flushes pending first
            {"type": 2, "parameters": [0, 1, 2, 3]},
            {
                "type": 7,
                "parameters": [0],
            },  # RESET_TO_USER_SETTINGS discards superseded pending LED
        ]
    )
    c_res = process_dsx_packet(pkt, engine)
    assert c_res.status_reply is not None and not c_res.errors
    assert len(mod_calls) == 1 and len(trig_calls) == 1

    # HID OSError inside instruction loop is caught cleanly
    monkeypatch.setattr(engine, "reset_mod_override", lambda: (_ for _ in ()).throw(OSError("hid")))
    err_res = process_dsx_packet(_encode_dsx([{"type": 7, "parameters": [0]}]), engine)
    assert any("HID error" in e for e in err_res.errors)

    # WAV header pre-validator (FIX-10)
    with pytest.raises(ValueError, match="base64 string"):
        _dsx_codec._validate_base64_audio_payload(cast(Any, 123))
    with pytest.raises(ValueError, match="char cap"):
        _dsx_codec._validate_base64_audio_payload("A" * (_dsx_codec.MAX_BASE64_AUDIO_CHARS + 4))
    monkeypatch.setattr(
        base64, "b64decode", lambda *_a, **_k: (_ for _ in ()).throw(ValueError("bad"))
    )
    with pytest.raises(ValueError, match="Invalid base64"):
        _dsx_codec._validate_base64_audio_payload("AAAA")
    monkeypatch.undo()

    def _wav_b64(
        fmt_body: bytes, data_len: int, *, riff_tag: bytes = b"WAVE", extra_chunk: bytes = b""
    ) -> str:
        body = riff_tag + extra_chunk + b"fmt " + struct.pack("<I", len(fmt_body)) + fmt_body
        body += b"data" + struct.pack("<I", data_len) + (b"\x00" * min(data_len, 16))
        raw = b"RIFF" + struct.pack("<I", len(body)) + body
        return base64.b64encode(raw).decode("ascii")

    # Bad RIFF/WAVE header, truncated fmt, bad block_align, and 48x upsample bomb
    with pytest.raises(ValueError, match="malformed RIFF/WAVE"):
        _dsx_codec._prevalidate_wav_bytes(b"RIFF\x04\x00\x00\x00AVI ")
    with pytest.raises(ValueError, match="truncated fmt"):
        _dsx_codec._validate_base64_audio_payload(_wav_b64(b"\x01\x00\x01\x00", 8))
    bad_align = struct.pack("<HHIIHH", 1, 2, 48000, 192000, 2, 16)
    with pytest.raises(ValueError, match="nBlockAlign"):
        _dsx_codec._validate_base64_audio_payload(_wav_b64(bad_align, 16))
    # 8kHz mono 8-bit: 8001 bytes = 8001 frames -> 8001 * 6 = 48006 > 48000 resampled cap!
    upsample_fmt = struct.pack("<HHIIHH", 1, 1, 8000, 8000, 1, 8)
    raw_bomb = (
        b"RIFF" + struct.pack("<I", 36 + 8001) + b"WAVEfmt " + struct.pack("<I", 16) + upsample_fmt
    )
    raw_bomb += b"data" + struct.pack("<I", 8001) + (b"\x00" * 8001)
    with pytest.raises(ValueError, match="resampled 48kHz frame cap"):
        _dsx_codec._prevalidate_wav_bytes(raw_bomb)

    # WAVEFORMATEXTENSIBLE branches (valid PCM, truncated, bad cbSize, bad valid_bits)
    pcm_guid = next(
        k for k, v in _dsx_codec._EXTENSIBLE_SUBFORMATS.items() if v == _dsx_codec._WAV_FMT_PCM
    )
    flt_guid = next(
        k
        for k, v in _dsx_codec._EXTENSIBLE_SUBFORMATS.items()
        if v == _dsx_codec._WAV_FMT_IEEE_FLOAT
    )
    good_ext = (
        struct.pack("<HHIIHHHHHI", 0xFFFE, 2, 48000, 192000, 4, 16, 22, 16, 3, 0)[:24] + pcm_guid
    )
    junk = b"JUNK" + struct.pack("<I", 2) + b"\x00\x00"
    _dsx_codec._validate_base64_audio_payload(_wav_b64(good_ext, 16, extra_chunk=junk))
    with pytest.raises(ValueError, match="truncated WAVEFORMATEXTENSIBLE"):
        _dsx_codec._validate_base64_audio_payload(_wav_b64(good_ext[:24], 16))
    bad_cb = (
        struct.pack("<HHIIHHHHHI", 0xFFFE, 2, 48000, 192000, 4, 16, 10, 16, 3, 0)[:24] + pcm_guid
    )
    with pytest.raises(ValueError, match="cbSize"):
        _dsx_codec._validate_base64_audio_payload(_wav_b64(bad_cb, 16))
    bad_flt = (
        struct.pack("<HHIIHHHHHI", 0xFFFE, 2, 48000, 384000, 8, 32, 22, 24, 3, 0)[:24] + flt_guid
    )
    with pytest.raises(ValueError, match="float wValidBitsPerSample"):
        _dsx_codec._validate_base64_audio_payload(_wav_b64(bad_flt, 16))
    bad_vb = (
        struct.pack("<HHIIHHHHHI", 0xFFFE, 2, 48000, 192000, 4, 16, 22, 0, 3, 0)[:24] + pcm_guid
    )
    with pytest.raises(ValueError, match="wValidBitsPerSample"):
        _dsx_codec._validate_base64_audio_payload(_wav_b64(bad_vb, 16))


@allow_mock("WAIVER-045")
def test_w2_installer_paths_zip_bombs_rollback_and_symlinks(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """FIX-01, FIX-02, FIX-03, FIX-04, FIX-06, FIX-07, FIX-09: installer & path hardening."""
    # FIX-01: ProgramW6432 + ancestor-of-protected-root blocked, Steam game dir allowed
    fake_pf = tmp_path / "ProgramW6432Root"
    steam_game = fake_pf / "Steam" / "steamapps" / "common" / "TestGame"
    steam_game.mkdir(parents=True)
    monkeypatch.setenv("ProgramW6432", str(fake_pf))
    with pytest.raises(ValueError, match="protected|system|Program Files"):
        validate_safe_game_dir(fake_pf)
    assert validate_safe_game_dir(steam_game) == steam_game.resolve()
    protected_child = tmp_path / "workspace" / "protected"
    protected_child.mkdir(parents=True)
    with pytest.raises(ValueError, match="protected|ancestor|system"):
        validate_safe_game_dir(tmp_path / "workspace", extra_blocked_roots=[protected_child])
    monkeypatch.undo()

    # FIX-07: inspect_zip_members invalid compress_size & >100:1 ratio bomb
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    buf_ratio = io.BytesIO()
    with zipfile.ZipFile(buf_ratio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (1_100_000))
    with (
        zipfile.ZipFile(io.BytesIO(buf_ratio.getvalue()), "r") as zf,
        pytest.raises(ValueError, match="compression ratio"),
    ):
        inspect_zip_members(zf, game_dir)

    buf_small = io.BytesIO()
    with zipfile.ZipFile(buf_small, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("ok.ini", b"hello=1\n")
    with zipfile.ZipFile(io.BytesIO(buf_small.getvalue()), "r") as zf:
        bad_info = zf.infolist()[0]
        orig_comp = bad_info.compress_size
        bad_info.compress_size = 0
        with pytest.raises(ValueError, match="invalid compressed size"):
            inspect_zip_members(zf, game_dir)
        bad_info.compress_size = orig_comp

        # _write_member_bounded guards: symlink parent, symlink dest, is_dir, >info.file_size, swap
        target_file = game_dir / "ok.ini"
        monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == game_dir)
        with pytest.raises(ValueError, match="symlink/junction target directory"):
            installer_mod._write_member_bounded(zf, bad_info, target_file, 1024)
        monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == target_file)
        with pytest.raises(ValueError, match="overwrite symlink/junction"):
            installer_mod._write_member_bounded(zf, bad_info, target_file, 1024)
        monkeypatch.undo()

        dir_coll = game_dir / "adir"
        dir_coll.mkdir()
        with pytest.raises(ValueError, match="overwrite directory"):
            installer_mod._write_member_bounded(zf, bad_info, dir_coll, 1024)

        bad_info.file_size = 2  # smaller than actual 8 bytes
        spoof_zf = types.SimpleNamespace(open=lambda _i, _m="r": io.BytesIO(b"hello=1\n"))
        with pytest.raises(ValueError, match="declared header size"):
            installer_mod._write_member_bounded(cast(Any, spoof_zf), bad_info, target_file, 1024)
        bad_info.file_size = 8

        seen_w = {"n": 0}

        def _flip_dest(p: pathlib.Path) -> bool:
            if p == target_file:
                seen_w["n"] += 1
                return seen_w["n"] >= 2
            return False

        monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", _flip_dest)
        with pytest.raises(ValueError, match="overwrite symlink/junction"):
            installer_mod._write_member_bounded(zf, bad_info, target_file, 1024)
        monkeypatch.undo()

    # FIX-02: _resolve_manifest_staged_zip ADS, illegal, relative, trailing, reserved, symlinks
    stage_root = tmp_path / "stage"
    backup_root = tmp_path / "backups"
    installer = ModInstaller(staging_root=stage_root, backup_root=backup_root)
    mod_dir = stage_root / "test-mod"
    mod_dir.mkdir(parents=True)
    mf = mod_dir / "stage_manifest.json"
    real_zip = mod_dir / "mod.zip"
    real_zip.write_bytes(buf_small.getvalue())

    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == mf)
    with pytest.raises(ValueError, match="symlink/junction stage manifest"):
        installer._resolve_manifest_staged_zip(mod_dir, "test-mod")
    monkeypatch.undo()

    atomic_write_json(mf, {"mod_id": "test-mod", "staged_path": ""})
    assert installer._resolve_manifest_staged_zip(mod_dir, "test-mod") == (None, None)
    atomic_write_json(mf, {"mod_id": "test-mod", "staged_path": "", "sha256": "a" * 64})
    with pytest.raises(FileNotFoundError, match="Pinned staged ZIP path missing"):
        installer._resolve_manifest_staged_zip(mod_dir, "test-mod")

    for bad_path, pat in (
        (f"{real_zip}:ads", "NTFS stream"),
        (str(mod_dir / "bad*.zip"), "Unsafe staged_path characters"),
        ("relative/mod.zip", "non-absolute"),
        (f"{real_zip} ", "trailing dot or space"),
        (str(mod_dir / "CON.zip"), "reserved filename"),
    ):
        atomic_write_json(mf, {"mod_id": "test-mod", "staged_path": bad_path})
        with pytest.raises(ValueError, match=pat):
            installer._resolve_manifest_staged_zip(mod_dir, "test-mod")

    atomic_write_json(mf, {"mod_id": "test-mod", "staged_path": str(real_zip)})
    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == real_zip)
    with pytest.raises(ValueError, match="symlink/junction staged artifact"):
        installer._resolve_manifest_staged_zip(mod_dir, "test-mod")
    monkeypatch.undo()

    # FIX-04: _open_verified_zip_handle guards (symlink, non-regular, oversized fstat & read)
    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda _p: True)
    with (
        pytest.raises(ValueError, match="symlink/junction"),
        installer_mod._open_verified_zip_handle(real_zip, None, "test-mod"),
    ):
        pass
    monkeypatch.undo()

    orig_fstat = os.fstat
    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=10)
    )
    with (
        pytest.raises(ValueError, match="non-regular"),
        installer_mod._open_verified_zip_handle(real_zip, None, "test-mod"),
    ):
        pass
    monkeypatch.setattr(
        os,
        "fstat",
        lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=999_999_999),
    )
    with (
        pytest.raises(ValueError, match="maximum file size cap"),
        installer_mod._open_verified_zip_handle(real_zip, None, "test-mod"),
    ):
        pass
    monkeypatch.setattr(installer_mod, "DEFAULT_MAX_DOWNLOAD_BYTES", 4)
    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_size=2)
    )
    with (
        pytest.raises(ValueError, match="maximum file size cap"),
        installer_mod._open_verified_zip_handle(real_zip, None, "test-mod"),
    ):
        pass
    monkeypatch.setattr(os, "fstat", orig_fstat)
    monkeypatch.undo()

    # FIX-03, FIX-06, FIX-09: rollback prevalidation, restore/backup symlink guards & scrubbed logs
    with pytest.raises(ValueError, match="non-string created_files"):
        installer_mod._prevalidate_rollback_entries(game_dir, backup_root, [123], [])
    with pytest.raises(ValueError, match="non-string backed_up_files"):
        installer_mod._prevalidate_rollback_entries(game_dir, backup_root, [], [123])

    bkp_file = backup_root / "bkp.ini"
    bkp_file.parent.mkdir(parents=True, exist_ok=True)
    bkp_file.write_text("orig", encoding="utf-8")
    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == bkp_file)
    with pytest.raises(ValueError, match="symlink/junction backup"):
        installer_mod._prevalidate_rollback_entries(
            game_dir, backup_root, [], ["bkp.ini"], require_backups=True
        )
    with pytest.raises(ValueError, match="symlink/junction backup"):
        installer_mod._atomic_restore_backup_file(
            bkp_file, game_dir, pathlib.Path("bkp.ini"), game_dir / "bkp.ini"
        )
    monkeypatch.undo()

    orig_lstat = os.lstat
    monkeypatch.setattr(
        os,
        "lstat",
        lambda p: (
            types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
            if pathlib.Path(p) == bkp_file
            else orig_lstat(p)
        ),
    )
    with pytest.raises(ValueError, match="non-regular backup"):
        installer_mod._prevalidate_rollback_entries(
            game_dir, backup_root, [], ["bkp.ini"], require_backups=True
        )
    monkeypatch.setattr(os, "lstat", orig_lstat)

    monkeypatch.setattr(
        os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
    )
    with pytest.raises(ValueError, match="non-regular backup"):
        installer_mod._atomic_restore_backup_file(
            bkp_file, game_dir, pathlib.Path("bkp.ini"), game_dir / "bkp.ini"
        )
    monkeypatch.setattr(os, "fstat", orig_fstat)

    # _backup_existing_target symlink guards
    orig_ini = game_dir / "orig.ini"
    orig_ini.write_text("x=1", encoding="utf-8")
    missing_bkp_root = tmp_path / "new_bkp_parent" / "bkp_root"
    missing_bkp_root.parent.mkdir()
    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == backup_root)
    with pytest.raises(ValueError, match="symlink/junction directory"):
        installer_mod._backup_existing_target(orig_ini, backup_root, pathlib.Path("orig.ini"))
    monkeypatch.setattr(
        installer_mod, "_is_symlink_or_junction", lambda p: p == missing_bkp_root.parent
    )
    with pytest.raises(ValueError, match="symlink/junction directory"):
        installer_mod._backup_existing_target(orig_ini, missing_bkp_root, pathlib.Path("orig.ini"))
    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == orig_ini)
    with pytest.raises(ValueError, match="symlink/junction target file"):
        installer_mod._backup_existing_target(orig_ini, backup_root, pathlib.Path("orig.ini"))
    monkeypatch.undo()

    # FIX-09: _try_rollback_changes logs scrubbed error (no raw Windows user path or traceback)
    with caplog.at_level(logging.ERROR, logger="dualsense_bridge.mods.installer"):
        ok = installer_mod._try_rollback_changes(
            game_dir, backup_root, cast(Any, [123]), [], [], "rollback-test"
        )
    assert ok is False
    assert caplog.records and "C:\\Users\\" not in caplog.records[-1].getMessage()
    assert caplog.records[-1].exc_info is None

    # stage_local_zip symlink dest guard
    raw_stage_dest = stage_root / "sym-mod" / "drop.zip"
    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == raw_stage_dest)
    with pytest.raises(ValueError, match="symlink/junction in staged ZIP"):
        installer.stage_local_zip("sym-mod", "drop.zip", buf_small.getvalue())
    monkeypatch.undo()
