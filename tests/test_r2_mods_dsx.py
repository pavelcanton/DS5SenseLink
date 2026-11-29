"""Round-2 adversarial security, concurrency & invariant tests for mods & DSX UDP (Track 1)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import math
import os
import pathlib
import shutil
import stat
import struct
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

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods import _dsx_codec
from dualsense_bridge.mods import downloader as downloader_mod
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
    _summarize_dsx_instructions,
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
        assert _summarize_dsx_instructions(raw) == (0, [])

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
    allowed_opcodes = {0x05, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27}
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
    sum_calls = 0

    def _spy_sum(data: bytes) -> tuple[int, list[int]]:
        nonlocal sum_calls
        sum_calls += 1
        return _summarize_dsx_instructions(data)

    monkeypatch.setattr("dualsense_bridge.mods.dsx_udp._summarize_dsx_instructions", _spy_sum)
    valid_pkt = _encode_dsx([{"type": 2, "parameters": [0, 5, 6, 7]}])
    srv.handle_datagram(valid_pkt, ("127.0.0.1", 53_000))
    assert sum_calls == 0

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

    res = inst.uninstall_mod("hl_mod")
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

    # _handle_rmtree_readonly skips os.chmod on symlink/junction
    chmod_called = False
    monkeypatch.setattr(
        "dualsense_bridge.mods._installer_paths._is_symlink_or_junction", lambda _p: True
    )
    monkeypatch.setattr(
        os, "chmod", lambda *_a: (_ for _ in ()).throw(AssertionError("chmod called on symlink"))
    )
    _handle_rmtree_readonly(lambda _p: None, str(probe_dir), None)
    assert chmod_called is False
    monkeypatch.undo()

    # read_bounded_json_file rejects NaN / Infinity / -Infinity / 1e400
    for bad_json in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1e400}'):
        jf = tmp_path / "bad_num.json"
        jf.write_text(bad_json, encoding="utf-8")
        with pytest.raises(ValueError, match="Corrupt"):
            read_bounded_json_file(jf)

    # _backup_existing_target rejects non-regular target file
    orig_lstat = os.lstat
    monkeypatch.setattr(
        os, "lstat", lambda _p: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
    )
    with pytest.raises(ValueError, match="non-regular"):
        installer_mod._backup_existing_target(
            game_dir / "orig.ini", backups.resolve(), pathlib.Path("orig.ini")
        )
    monkeypatch.setattr(os, "lstat", orig_lstat)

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
