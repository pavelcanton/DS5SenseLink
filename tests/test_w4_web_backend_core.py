"""Wave 4.2B TDD test suite for lane42f1_web_backend_core (18 Spec IDs)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import http.client
import importlib.util
import io
import json
import math
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import aiohttp
import pytest
from aiohttp import web
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__, _cli_runtime, cli, paths
from dualsense_bridge.audio import (
    _com_primitives,
    _win32_timer,
    dsp,
    haptics,
    live_stream,
    playback,
    resampler,
    wasapi_com,
)
from dualsense_bridge.core import (
    _scan_policy,
    catalog_sync,
    game_scanner,
    multi_pad,
    trigger_detents,
)
from dualsense_bridge.core._runtime import _easy_prefs, _easy_preset
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods import _dsx_codec, _fs_safe, _installer_paths, dsx_udp
from dualsense_bridge.mods import catalog as mod_catalog_mod
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import BtHapticsTransport
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import client as web_client
from dualsense_bridge.web import http_utils
from dualsense_bridge.web import server as web_server

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "dualsense_bridge"


def _load_script_module(name: str, rel_path: str) -> Any:
    script_path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class _FakeSsrfResolver(AbstractResolver):
    def __init__(self, ip: str) -> None:
        self._ip = ip
        self.closed = False

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_UNSPEC
    ) -> list[ResolveResult]:
        return [
            ResolveResult(
                hostname=host,
                host=self._ip,
                port=port or 443,
                family=socket.AF_INET,
                proto=socket.IPPROTO_TCP,
                flags=0,
            )
        ]

    async def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# 1. BUG-009: Graceful shutdown (SIGBREAK / WM_CLOSE / POST /api/shutdown / ctl stop|shutdown)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_bug009_graceful_shutdown_endpoint_ctl_and_serve_exit(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) ctl stop & ctl shutdown subcommands exist and route to POST /api/shutdown
    parser = cli.build_parser()
    args_stop = parser.parse_args(["ctl", "stop"])
    args_shutdown = parser.parse_args(["ctl", "shutdown"])
    assert args_stop.ctl_group == "stop"
    assert args_shutdown.ctl_group == "shutdown"

    # (b) POST /api/shutdown requires CSRF (403 without) and invokes shutdown callback with CSRF
    async def _exercise_http() -> None:
        tx = MockDualSenseTransport()
        eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
        shutdown_called = asyncio.Event()
        app = web_server.create_web_app(eng, on_shutdown_request=shutdown_called.set)
        async with TestClient(TestServer(app)) as tc:
            origin = f"http://127.0.0.1:{tc.port}"
            resp_no_csrf = await tc.post("/api/shutdown", json={}, headers={"Origin": origin})
            assert resp_no_csrf.status == 403
            assert not shutdown_called.is_set()

            state_resp = await tc.get("/api/state", headers={"Origin": origin})
            token = (await state_resp.json())["data"]["csrf_token"]
            resp_ok = await tc.post(
                "/api/shutdown",
                json={},
                headers={"Origin": origin, "X-CSRF-Token": token},
            )
            assert resp_ok.status == 200
            body = await resp_ok.json()
            assert body["ok"] is True
            assert body["data"]["shutting_down"] is True
            await asyncio.wait_for(shutdown_called.wait(), timeout=1.0)
        tx.close()

    asyncio.run(_exercise_http())

    # (c) Live _run_serve exits <=5s via ctl shutdown, deletes runtime.json & frees port
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", 0))
        port = probe_sock.getsockname()[1]

    async def _run_and_stop() -> None:
        t0 = time.monotonic()
        serve_task = asyncio.create_task(
            cli._run_serve(
                host="127.0.0.1",
                port=port,
                udp_port=0,
                prefer_mock=True,
                wire_mode="usb",
                open_browser=False,
                enable_tray=False,
            )
        )
        rt_file = tmp_path / "runtime.json"
        for _ in range(100):
            if rt_file.exists():
                break
            await asyncio.sleep(0.05)
        assert rt_file.exists(), "runtime.json should be written while serve is active"

        res = await asyncio.to_thread(
            lambda: web_client.BridgeLocalClient(host="127.0.0.1", port=port).shutdown()
        )
        assert res.get("ok") is True
        await asyncio.wait_for(serve_task, timeout=5.0)
        assert time.monotonic() - t0 <= 5.0
        assert not rt_file.exists(), "runtime.json must be deleted on graceful shutdown"

    asyncio.run(_run_and_stop())
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as rebind_sock:
        rebind_sock.bind(("127.0.0.1", port))


# ---------------------------------------------------------------------------
# 2. BUG-011: UTF-8 CLI streams, ctl --json errors, stderr attach, DUALSENSE_MOCK trigger-test
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_bug011_utf8_streams_ctl_json_errors_console_attach_and_mock_env(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # (a) UTF-8 reconfiguration on redirected CP1251 stream preserves Cyrillic + emoji without crash
    raw_out = io.BytesIO()
    raw_err = io.BytesIO()
    cp_out = io.TextIOWrapper(raw_out, encoding="cp1251", errors="strict", newline="\n")
    cp_err = io.TextIOWrapper(raw_err, encoding="cp1251", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stdout", cp_out)
    monkeypatch.setattr(sys, "stderr", cp_err)
    configure_fn = getattr(_cli_runtime, "configure_cli_utf8_streams", None)
    assert callable(configure_fn), "Missing _cli_runtime.configure_cli_utf8_streams"
    configure_fn()
    assert cp_out.encoding.lower().replace("_", "-") == "utf-8"
    assert cp_err.encoding.lower().replace("_", "-") == "utf-8"
    cp_out.write("Привет DualSense 🎮\n")
    cp_out.flush()
    assert raw_out.getvalue().decode("utf-8") == "Привет DualSense 🎮\n"
    cp_out.close()
    cp_err.close()
    # Closed stream must not crash
    configure_fn()

    # Restore capsys streams
    monkeypatch.undo()

    # (b) ctl --json error paths emit structured JSON {"ok": false, "error": ...} with exit 2 / 3
    parser = cli.build_parser()
    rc_val = web_client.run_ctl_command(
        parser.parse_args(["ctl", "--json", "--port", "3240", "status"])
    )
    assert rc_val == 2
    out_val = capsys.readouterr()
    doc_val = json.loads(out_val.out)
    assert doc_val["ok"] is False and "3240" in doc_val["error"]

    monkeypatch.setattr(
        web_client.BridgeLocalClient,
        "get_status",
        lambda _self: (_ for _ in ()).throw(web_client.ClientTransportError("offline")),
    )
    rc_tx = web_client.run_ctl_command(
        parser.parse_args(["ctl", "--json", "--port", "59992", "status"])
    )
    assert rc_tx == 3
    out_tx = capsys.readouterr()
    doc_tx = json.loads(out_tx.out)
    assert doc_tx["ok"] is False and "offline" in doc_tx["error"]

    # (c) attach_parent_console_if_cli attaches CONOUT$ to stderr when stdout is piped & stderr=None
    opened: list[str] = []
    pipe_stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", pipe_stdout)
    monkeypatch.setattr(sys, "stderr", None)
    fake_k32 = SimpleNamespace(AttachConsole=lambda _pid: 1)

    def _fake_open(path: str, *_a: Any, **_kw: Any) -> io.StringIO:
        opened.append(path)
        return io.StringIO()

    attached = _cli_runtime.attach_parent_console_if_cli(
        ["doctor"],
        double_clicked=False,
        _frozen=True,
        _platform="win32",
        _kernel32=fake_k32,
        _opener=_fake_open,
    )
    assert attached is True
    assert opened == ["CONOUT$"]
    assert sys.stdout is pipe_stdout
    assert sys.stderr is not None

    # (d) trigger-test honors DUALSENSE_MOCK=1
    seen_mock: list[bool] = []
    monkeypatch.setenv("DUALSENSE_MOCK", "1")
    monkeypatch.setattr(cli, "is_frozen", lambda: False)

    def _fake_trigger_test(_p: str, _s: str, *, prefer_mock: bool) -> int:
        seen_mock.append(prefer_mock)
        return 0

    monkeypatch.setattr(cli, "_cmd_trigger_test", _fake_trigger_test)
    assert cli.main(["trigger-test", "--preset", "heavy_rifle"]) == 0
    assert seen_mock == [True]


# ---------------------------------------------------------------------------
# 3. BUG-043: CatalogManager symmetric 512 KiB write cap & Cyrillic slug disambiguation
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug043_catalog_size_cap_and_cyrillic_slug_disambiguation(
    tmp_path: pathlib.Path,
) -> None:
    mgr = catalog_sync.CatalogManager(catalogs_dir=tmp_path)

    # Distinct Cyrillic games without explicit id must never overwrite each other
    g1 = mgr.upsert_user_game({"title": "Ведьмак", "exe_names": ["witcher3_custom.exe"]})
    g2 = mgr.upsert_user_game({"title": "Сталкер", "exe_names": ["stalker2_custom.exe"]})
    g3 = mgr.upsert_user_game({"title": "Метро", "exe_names": ["metro_custom.exe"]})
    ids = {str(g1["id"]), str(g2["id"]), str(g3["id"])}
    assert len(ids) == 3, f"Expected 3 unique game IDs, got {ids}"

    # Distinct Cyrillic mods without explicit id must never overwrite each other
    base_mod: dict[str, Any] = {
        "tier": "github_release",
        "category": "triggers",
        "games": ["cyberpunk2077"],
        "repo": "example/modrepo",
        "version": "1.0.0",
        "license": "MIT",
        "stars": 10,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/example/modrepo/releases/latest",
        "page_url": "https://github.com/example/modrepo",
    }
    m1 = mgr.upsert_user_mod({**base_mod, "name": "Ведьмак Мод"})
    m2 = mgr.upsert_user_mod({**base_mod, "name": "Сталкер Мод"})
    m3 = mgr.upsert_user_mod({**base_mod, "name": "Метро Мод"})
    m_ids = {str(m1["id"]), str(m2["id"]), str(m3["id"])}
    assert len(m_ids) == 3, f"Expected 3 unique mod IDs, got {m_ids}"

    # Explicit id still performs in-place update
    m1_upd = mgr.upsert_user_mod({**base_mod, "id": m1["id"], "name": "Ведьмак Мод v2"})
    assert m1_upd["id"] == m1["id"]
    assert mgr.get_status()["mods_user"] == 3

    # Reload from disk preserves all 3 games & 3 mods cleanly
    mgr2 = catalog_sync.CatalogManager(catalogs_dir=tmp_path)
    assert mgr2.get_status()["games_user"] == 3
    assert mgr2.get_status()["mods_user"] == 3
    assert mgr2._user_mods_corrupt is False

    # Pre-write UTF-8 size cap prevents writing unreadable >512 KiB file
    huge_payload = [{"x": "Я" * 1000} for _ in range(300)]
    target = tmp_path / "bounded_test.json"
    with pytest.raises(ValueError, match="cap"):
        catalog_sync._atomic_write_json(target, huge_payload)
    assert not target.exists()


# ---------------------------------------------------------------------------
# 4. SEC-007: DNS-to-IP SSRF pinning in catalog_sync & check_catalog_updates
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec007_catalog_sync_and_updater_ssrf_pinning() -> None:
    updater = _load_script_module(
        "test_check_catalog_updates_sec007", "scripts/check_catalog_updates.py"
    )
    headers = updater._build_github_headers()
    assert __version__ in headers["User-Agent"]
    assert headers.get("Accept-Encoding") == "identity"

    sync_url = f"{catalog_sync.DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json"
    gh_url = "https://api.github.com/repos/example/repo/releases/latest"

    async def _run_ssrf_checks() -> None:
        for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254"):
            r1 = _FakeSsrfResolver(bad_ip)
            with pytest.raises(ValueError, match="non-global"):
                await catalog_sync._default_https_fetcher(sync_url, 65_536, resolver=r1)
            r2 = _FakeSsrfResolver(bad_ip)
            with pytest.raises(ValueError, match="non-global"):
                await updater._fetch_releases_batch_async([gh_url], resolver=r2)

    asyncio.run(_run_ssrf_checks())


# ---------------------------------------------------------------------------
# 5. SEC-005: probe deadline & RecursionError, top-down reparse checks, per-user temp fallback
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_sec005_probe_deadline_nested_json_topdown_reparse_and_scoped_temp(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) Port 3240 rejected before creating HTTPConnection
    def _no_connect(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("HTTPConnection must not be called for port 3240")

    monkeypatch.setattr(http.client, "HTTPConnection", _no_connect)
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 3240) is False
    monkeypatch.undo()

    # (b) Deeply nested JSON (RecursionError) -> False; slow-trickle server -> False within deadline
    class _EvilHandler(BaseHTTPRequestHandler):
        mode = "nested"

        @allow_mock("WAIVER-110")
        def do_GET(self) -> None:
            if self.mode == "nested":
                body = (b"[" * 2500) + (b"]" * 2500)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            with contextlib.suppress(OSError):
                for _ in range(30):
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.06)

        def log_message(self, *_a: Any) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _EvilHandler)
    port = srv.server_port
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        _EvilHandler.mode = "nested"
        assert (
            _cli_runtime.probe_existing_bridge_instance("127.0.0.1", port, timeout_s=1.0)
            is False
        )

        _EvilHandler.mode = "trickle"
        t0 = time.monotonic()
        res = _cli_runtime.probe_existing_bridge_instance("127.0.0.1", port, timeout_s=0.3)
        elapsed = time.monotonic() - t0
        assert res is False
        assert elapsed < 1.0, f"Slow trickle exceeded wall-clock deadline ({elapsed:.2f}s)"
    finally:
        srv.shutdown()
        srv.server_close()

    # (c) Top-down junction walk in paths._has_symlink_or_junction_component (0 child calls)
    checked: list[pathlib.Path] = []
    junc_dir = tmp_path / "junc"
    deep_file = junc_dir / "nested" / "secret.json"

    def _spy_reparse(p: pathlib.Path) -> bool:
        checked.append(p)
        return p == junc_dir

    monkeypatch.setattr(paths, "_is_symlink_or_reparse_point", _spy_reparse)
    assert paths._has_symlink_or_junction_component(deep_file) is True
    assert deep_file not in checked
    assert (junc_dir / "nested") not in checked
    monkeypatch.undo()

    # (d) read_runtime_state / remove_runtime_state check reparse BEFORE exists()
    order: list[str] = []
    from dualsense_bridge.core._runtime import _fs_guard

    def _spy_has_reparse(_p: pathlib.Path) -> bool:
        order.append("reparse")
        return True

    orig_exists = pathlib.Path.exists

    def _spy_exists(self: pathlib.Path) -> bool:
        order.append("exists")
        return orig_exists(self)

    monkeypatch.setattr(_fs_guard, "has_symlink_or_mount_ancestor", _spy_has_reparse)
    monkeypatch.setattr(pathlib.Path, "exists", _spy_exists)
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) is None
    assert order == ["reparse"]
    order.clear()
    _cli_runtime.remove_runtime_state(data_dir=tmp_path)
    assert order == ["reparse"]
    monkeypatch.undo()

    # (e) Frozen tempfile fallback dir is per-user scoped (not bare <temp>/DualSenseBridge)
    cands = paths._frozen_data_dir_candidates()
    temp_cand = cands[-1]
    assert temp_cand.name.startswith(f"{paths.APP_DATA_DIR_NAME}_")
    assert len(temp_cand.name) > len(paths.APP_DATA_DIR_NAME) + 8


# ---------------------------------------------------------------------------
# 6. BUG-006: scripts/build_exe.py isolated TEMP, graceful teardown & busy 8765 skip
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_bug006_build_exe_isolated_temp_graceful_teardown_and_port8765(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    be = _load_script_module("test_build_exe_bug006", "scripts/build_exe.py")

    # (a) _isolated_smoke_env isolates TEMP & TMP inside data_dir
    env = be._isolated_smoke_env(tmp_path)
    assert pathlib.Path(env["TEMP"]).is_relative_to(tmp_path)
    assert pathlib.Path(env["TMP"]).is_relative_to(tmp_path)
    assert pathlib.Path(env["TEMP"]).is_dir()

    # (b) _terminate_process tries graceful shutdown before hard kill
    events: list[str] = []

    class _FakeProc:
        pid = 99999
        stdout = None
        stderr = None

        def __init__(self) -> None:
            self._exited = False

        def poll(self) -> int | None:
            return 0 if self._exited else None

        def send_signal(self, sig: int) -> None:
            events.append(f"sig:{sig}")
            self._exited = True

        def wait(self, timeout: float | None = None) -> int:
            if not self._exited:
                raise subprocess.TimeoutExpired("exe", timeout or 1.0)
            return 0

        def terminate(self) -> None:
            events.append("terminate")
            self._exited = True

        def kill(self) -> None:
            events.append("kill")
            self._exited = True

    monkeypatch.setattr(
        be, "_kill_process_tree_win32", lambda _p: events.append("hard_kill")
    )
    be._terminate_process(_FakeProc())
    assert "hard_kill" not in events

    # (c) When port 8765 is already bound externally (we_bound_8765=False), skip port-busy assertion
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as holder:
        try:
            holder.bind(("127.0.0.1", 8765))
            holder.listen(1)
            bound_by_test = True
        except OSError:
            bound_by_test = False

        cli_called: list[bool] = []

        def _fake_cli_cmd(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
            cli_called.append(True)
            return subprocess.CompletedProcess([], 0, "", "")

        monkeypatch.setattr(be, "_run_cli_cmd", _fake_cli_cmd)
        # Port 8765 is busy (either held by holder or external process), so we_bound_8765 is False
        be._verify_zero_arg_frozen_launch(tmp_path / "DualSenseBridge.exe", env)
        if bound_by_test:
            assert cli_called == []


# ---------------------------------------------------------------------------
# 7. BUG-055: DsxUdpServer lifecycle races, stale audio loop, stop/self-port & error counts
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-110", "WAIVER-111")
@pytest.mark.unit
def test_bug055_dsx_udp_races_audio_loop_stop_self_port_and_error_counts() -> None:
    tx = MockDualSenseTransport()
    eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
    srv = dsx_udp.DsxUdpServer(eng, host="127.0.0.1", port=0)

    # (a) Cross-loop start() + stop() serialization & loop1->loop2 Type 10 audio delivery
    audio_calls: list[str] = []
    eng_any: Any = eng
    orig_audio = eng_any.process_base64_haptic_audio

    def _record_audio(payload: str) -> Any:
        audio_calls.append(payload)
        return orig_audio(payload)

    eng_any.process_base64_haptic_audio = _record_audio

    loop1 = asyncio.new_event_loop()
    port1 = loop1.run_until_complete(srv.start())
    assert port1 > 0
    # Schedule audio on loop1 and close loop1 WITHOUT stop() so task is bound to closed loop1
    import base64
    import wave

    wav_buf = io.BytesIO()
    with wave.open(wav_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(48000)
        wf.writeframes(b"\x00\x00" * 64)
    b64_wav = base64.b64encode(wav_buf.getvalue()).decode("ascii")

    # Create a pending task on loop1 and close loop1 without running it
    async def _stage_loop1() -> None:
        srv._enqueue_base64_audio(b64_wav)

    loop1.run_until_complete(_stage_loop1())
    loop1.close()

    # Now start on loop2 and ensure Type 10 audio is delivered cleanly on loop2
    audio_calls.clear()

    async def _verify_loop2() -> None:
        port2 = await srv.start()
        assert port2 > 0
        srv._enqueue_base64_audio(b64_wav)
        for _ in range(100):
            if audio_calls:
                break
            await asyncio.sleep(0.02)
        assert len(audio_calls) >= 1, "Type 10 audio must not be blackholed after loop switch"

        # (b) Self-port datagram rejected on admission
        proto = srv._protocol
        assert proto is not None
        assert getattr(proto, "_bound_port", None) == port2
        before_rej = srv.get_stats()["packets_rejected"]
        pkt = json.dumps({"instructions": [{"type": 11, "parameters": [0]}]}).encode("utf-8")
        assert srv.handle_datagram(pkt, ("127.0.0.1", port2)) is None
        assert srv.get_stats()["packets_rejected"] == before_rej + 1

        # (c) stop() deactivates protocol immediately and _stopping rejects datagrams
        srv._stopping = True
        before_stop_rej = srv.get_stats()["packets_rejected"]
        assert srv.handle_datagram(pkt, ("127.0.0.1", port2 + 1)) is None
        assert srv.get_stats()["packets_rejected"] == before_stop_rej + 1
        srv._stopping = False

        await srv.stop()
        assert proto._active is False
        assert not srv.is_running

    asyncio.run(_verify_loop2())

    # (d) Cross-loop concurrent start() + stop() never activates zombie socket
    loop_a = asyncio.new_event_loop()
    loop_b = asyncio.new_event_loop()
    srv2 = dsx_udp.DsxUdpServer(eng, host="127.0.0.1", port=0)
    bind_entered = threading.Event()
    release_bind = threading.Event()
    dsx_udp_mod: Any = dsx_udp
    orig_bind: Any = dsx_udp_mod.bind_loopback_datagram

    async def _slow_bind(*a: Any, **kw: Any) -> Any:
        bind_entered.set()
        await asyncio.to_thread(release_bind.wait, 2.0)
        return await orig_bind(*a, **kw)

    dsx_udp_mod.bind_loopback_datagram = _slow_bind
    try:
        t_start = threading.Thread(target=lambda: loop_a.run_until_complete(srv2.start()))
        t_start.start()
        assert bind_entered.wait(timeout=2.0)
        stop_done = threading.Event()

        def _do_stop() -> None:
            loop_b.run_until_complete(srv2.stop())
            stop_done.set()

        t_stop = threading.Thread(target=_do_stop)
        t_stop.start()
        time.sleep(0.05)
        release_bind.set()
        t_start.join(timeout=3.0)
        t_stop.join(timeout=3.0)
        assert stop_done.is_set()
        assert not srv2.is_running
    finally:
        dsx_udp_mod.bind_loopback_datagram = orig_bind
        loop_a.close()
        loop_b.close()

    # (e) Failed Type 9 & Type 11 leave applied_count==0 and increment packets_rejected
    bad_eng = MagicMock()
    bad_eng.run_haptics_pipeline.side_effect = OSError("hid fail")
    bad_eng.get_snapshot.side_effect = RuntimeError("status fail")
    srv3 = dsx_udp.DsxUdpServer(bad_eng, host="127.0.0.1", port=0)
    p_t9 = json.dumps({"instructions": [{"type": 9, "parameters": [0, 100, 100]}]}).encode()
    p_t11 = json.dumps({"instructions": [{"type": 11, "parameters": [0]}]}).encode()
    r9 = _dsx_codec.process_dsx_packet(p_t9, bad_eng)
    r11 = _dsx_codec.process_dsx_packet(p_t11, bad_eng)
    assert r9.applied_count == 0 and r9.errors
    assert r11.applied_count == 0 and r11.errors
    srv3.handle_datagram(p_t9, ("127.0.0.1", 51234))
    srv3.handle_datagram(p_t11, ("127.0.0.1", 51235))
    assert srv3.get_stats()["packets_rejected"] == 2
    tx.close()


# ---------------------------------------------------------------------------
# 8. BUG-059: Serialize outbound ws.send_str() (broadcast + pong) per WS connection
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug059_ws_broadcaster_serializes_broadcast_and_pong() -> None:
    async def _run() -> None:
        tx = MockDualSenseTransport()
        eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
        broadcaster = web_server._WsBroadcaster(eng, None)

        in_flight = 0
        overlap_detected = False
        sent: list[str] = []
        send_started = asyncio.Event()
        release_first = asyncio.Event()

        class _FakeWs:
            closed = False
            prepared = True

            def __init__(self) -> None:
                self._msgs = [SimpleNamespace(type=aiohttp.WSMsgType.TEXT, data="ping")]

            def __aiter__(self) -> Any:
                return self

            async def __anext__(self) -> Any:
                if not self._msgs:
                    await asyncio.sleep(0.05)
                    raise StopAsyncIteration
                await send_started.wait()
                return self._msgs.pop(0)

            async def send_str(self, data: str) -> None:
                nonlocal in_flight, overlap_detected
                in_flight += 1
                if in_flight > 1:
                    overlap_detected = True
                try:
                    sent.append(data)
                    if len(sent) == 2:  # First broadcast after initial frame
                        send_started.set()
                        await asyncio.wait_for(release_first.wait(), timeout=0.5)
                finally:
                    in_flight -= 1

            async def close(self, **_kw: Any) -> None:
                self.closed = True

        fake_ws: Any = _FakeWs()
        session_task = asyncio.create_task(
            web_server._ws_session_body(fake_ws, eng, None, broadcaster)
        )
        # Wait for registration
        for _ in range(100):
            if fake_ws in broadcaster._slots:
                break
            await asyncio.sleep(0.01)
        assert fake_ws in broadcaster._slots
        broadcaster._broadcast_snapshot(eng.get_snapshot())
        await asyncio.wait_for(send_started.wait(), timeout=1.0)
        await asyncio.sleep(0.03)
        release_first.set()
        await asyncio.wait_for(session_task, timeout=2.0)
        await broadcaster.stop()
        tx.close()

        assert overlap_detected is False, "Concurrent ws.send_str() overlap detected!"
        assert "pong" in sent

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 9. BUG-012: localhost:0 uniform port & frozen user_data_dir fallback
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_bug012_localhost_ephemeral_uniform_port_and_frozen_fallback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) _verify_bound_sockets rejects mismatched dual-stack ephemeral ports
    fake_site: Any = SimpleNamespace(
        _server=SimpleNamespace(
            sockets=[
                SimpleNamespace(getsockname=lambda: ("127.0.0.1", 50001)),
                SimpleNamespace(getsockname=lambda: ("::1", 50002, 0, 0)),
            ]
        )
    )
    with pytest.raises(cli._PortValidationError):
        cli._verify_bound_sockets(fake_site, 0)

    # (b) Live _bind_serve_site with host='localhost', port=0 binds uniform port(s)
    async def _run_localhost_ephemeral() -> None:
        tx = MockDualSenseTransport()
        eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
        runner = web.AppRunner(web_server.create_web_app(eng))
        await runner.setup()
        evt = asyncio.Event()
        try:
            await cli._bind_serve_site(
                runner, tx, eng, host="localhost", port=0, open_browser=False,
                enable_tray=False, shutdown_event=evt, tray_backend=None,
            )
            ports: set[int] = set()
            for site in runner.sites:
                for sock in getattr(getattr(site, "_server", None), "sockets", None) or ():
                    ports.add(int(sock.getsockname()[1]))
            assert len(ports) == 1
            bound = next(iter(ports))
            assert bound > 0 and bound != 3240
        finally:
            await runner.cleanup()
            tx.close()

    asyncio.run(_run_localhost_ephemeral())

    # (c) Frozen user_data_dir(create=True) falls back cleanly on file-blocked / PermissionError
    blocker_file = tmp_path / "blocked_local"
    blocker_file.write_text("file-not-dir", encoding="utf-8")
    good_appdata = tmp_path / "GoodAppData"
    monkeypatch.delenv(paths.ENV_DATA_DIR, raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(blocker_file))
    monkeypatch.setenv("APPDATA", str(good_appdata))
    # Force Path.home() candidate to fail with PermissionError on mkdir
    unwritable_home = tmp_path / "UnwritableHome"
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda _cls: unwritable_home))
    orig_mkdir = pathlib.Path.mkdir

    def _fail_home_mkdir(self: pathlib.Path, *a: Any, **kw: Any) -> None:
        if self == (unwritable_home / ".dualsense_bridge").resolve():
            raise PermissionError("access denied")
        orig_mkdir(self, *a, **kw)

    monkeypatch.setattr(pathlib.Path, "mkdir", _fail_home_mkdir)
    resolved = paths.user_data_dir(create=True)
    assert resolved == (good_appdata / paths.APP_DATA_DIR_NAME).resolve()
    assert resolved.is_dir()


# ---------------------------------------------------------------------------
# 10. ARCH-001: wasapi_com timer facade, audio matcher, USB COM skip & BtHaptics unify
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_arch001_wasapi_timer_facade_audio_matcher_usb_skip_and_bthaptics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_win32_timer, "_TIMER_REFCOUNT", 0)
    monkeypatch.setattr(_win32_timer, "_TIMER_WINMM_DLL", None)
    monkeypatch.setattr(_win32_timer, "_TIMER_K32_DLL", None)
    monkeypatch.setattr(_win32_timer, "_TIMER_POWER_OPTED_OUT", False)
    if hasattr(_win32_timer, "_SYNC_TIMER_HELD"):
        monkeypatch.setattr(_win32_timer, "_SYNC_TIMER_HELD", False)

    calls: list[tuple[str, int]] = []

    class _FakeWinmm:
        class _Fn:
            def __init__(self, tag: str) -> None:
                self.tag = tag
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, p: int) -> int:
                calls.append((self.tag, p))
                return 0

        def __init__(self) -> None:
            self.timeBeginPeriod = self._Fn("begin")
            self.timeEndPeriod = self._Fn("end")

    fake_winmm = _FakeWinmm()
    loader_hits: list[str] = []

    def _fake_loader(name: str) -> Any:
        loader_hits.append(name)
        if name == "winmm":
            return fake_winmm
        raise OSError("no k32")

    monkeypatch.setattr(wasapi_com, "_load_system_dll", _fake_loader)

    # (a) Dynamic refcount view & high_res_timer_scope forwards _load_system_dll
    with wasapi_com.high_res_timer_scope(1) as active:
        assert active is True
        assert wasapi_com._TIMER_REFCOUNT == 1
        assert "winmm" in loader_hits
    assert wasapi_com._TIMER_REFCOUNT == 0

    # (b) Invalid period_ms rejected
    for bad_period in (0, -1, True):
        with pytest.raises(ValueError), _win32_timer._high_res_timer_scope(bad_period):
            pass

    # (c) 1-arg sync_high_res_timer_1ms is idempotent without leaking refcount
    assert wasapi_com.sync_high_res_timer_1ms(True) is True
    assert wasapi_com.sync_high_res_timer_1ms(True) is True
    assert wasapi_com._TIMER_REFCOUNT == 1
    assert wasapi_com.sync_high_res_timer_1ms(False) is False
    assert wasapi_com._TIMER_REFCOUNT == 0

    # (d) Single re-exported com_release
    assert wasapi_com.com_release is _com_primitives.com_release

    # (e) Unified DualSense audio identification (DS4 false positive vs truncated Russian WinMM)
    assert playback._is_dualsense_audio_name("DualShock 4 Wireless Controller") is False
    assert playback._is_dualsense_audio_name("Headset Earphone (Wireless Controller)") is False
    assert playback._is_dualsense_audio_name("Динамики (DualSense Wireless Co") is True
    assert playback._is_dualsense_audio_name("Динамики (Беспроводной контролл") is True

    # (f) Skip dead-outcome COM enumeration when connection_mode == 'usb'
    com_calls: list[bool] = []

    def _fake_enum_endpoints() -> list[Any]:
        com_calls.append(True)
        return []

    monkeypatch.setattr(live_stream, "enumerate_wasapi_render_endpoints", _fake_enum_endpoints)
    worker = live_stream.LiveAudioHapticsWorker()
    assert worker._resolve_sink_mode("auto", "usb", None) == "usb_4ch"
    assert com_calls == []

    # (g) Unified BtHapticsTransport / BtHapticsSink
    assert BtHapticsTransport is live_stream.BtHapticsSink


# ---------------------------------------------------------------------------
# 11. BUG-032: EasyPresetController playground TTL, BT feel fallback & eco round-trip
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug032_easy_playground_bt_rumble_and_eco_roundtrip(tmp_path: pathlib.Path) -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
    now_box = [10.0]
    prefs = _easy_prefs.EasyPrefsStore(tmp_path / "easy_prefs.json")
    ctrl = _easy_preset.EasyPresetController(
        eng, clock=lambda: now_box[0], feel_test_cooldown_s=0.0, prefs_store=prefs
    )

    # (a) Playground in 'auto' preset while R2 held -> released at t+1s keeps remaining TTL
    eng._latest_input = InputState(r2=120)
    res_pg = ctrl.run_feel_playground("weapon", now=10.0)
    assert res_pg["active"] is True and res_pg["r2_deferred"] is True
    eng._latest_input = InputState(r2=0)
    now_box[0] = 11.0
    assert ctrl.poll_pending_release(now=11.0) is True
    resolved_pg = eng._arbiter.resolve(now=11.0)
    assert resolved_pg.label == "easy:playground:weapon"
    assert resolved_pg.command.right_trigger is not None
    assert resolved_pg.command.right_trigger.mode == "weapon"
    # Auto-expires after 6s (at t=17.0)
    assert eng._arbiter.resolve(now=17.0).label != "easy:playground:weapon"

    # (b) R2 held past 6s expiry -> release at t+10s must NOT install permanent MANUAL_LAB
    eng._latest_input = InputState(r2=120)
    ctrl.run_feel_playground("weapon", now=20.0)
    eng._latest_input = InputState(r2=0)
    now_box[0] = 30.0
    ctrl.poll_pending_release(now=30.0)
    resolved_after = eng._arbiter.resolve(now=30.0)
    assert resolved_after.active_source != "MANUAL_LAB"

    # (c) BT feel test preserves 'fps' triggers & LED at t+0.20s
    ctrl.apply_preset("fps", now=40.0)
    fps_before = eng._arbiter.resolve(now=40.0).command
    assert fps_before.right_trigger is not None and fps_before.right_trigger.mode == "weapon"
    assert fps_before.lightbar_rgb == (230, 57, 70)
    assert ctrl._fire_hid_rumble_fallback(0.5, now=40.0) is True
    during = eng._arbiter.resolve(now=40.05).command
    assert during.motor_left > 0 and during.lightbar_rgb == (230, 57, 70)
    after = eng._arbiter.resolve(now=40.25).command
    assert after.right_trigger is not None and after.right_trigger.mode == "weapon"
    assert after.lightbar_rgb == (230, 57, 70)
    assert after.motor_left == 0

    # (d) Eco round-trip snapshots & restores both enabled=False and auto_eco_throttle_enabled
    eng.update_power_guardian_config({"enabled": False, "auto_eco_throttle_enabled": False})
    tray_before = cli._build_tray_state(eng)
    assert tray_before.auto_eco_enabled is False
    ctrl.apply_preset("eco", now=50.0)
    pg_eco = eng.get_power_guardian_status()["config"]
    assert pg_eco["enabled"] is True and pg_eco["auto_eco_throttle_enabled"] is True
    ctrl.apply_preset("fps", now=51.0)
    pg_restored = eng.get_power_guardian_status()["config"]
    assert pg_restored["enabled"] is False
    assert pg_restored["auto_eco_throttle_enabled"] is False
    # Tray auto_eco_enabled == enabled and auto_eco_throttle_enabled
    eng.update_power_guardian_config({"enabled": False, "auto_eco_throttle_enabled": True})
    assert cli._build_tray_state(eng).auto_eco_enabled is False
    tx.close()


# ---------------------------------------------------------------------------
# 12. BUG-044: CatalogManager deprecated fallback, case merge, orphan meta & cancel notify
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_bug044_catalog_deprecated_fallback_case_merge_orphan_meta_and_cancel_notify(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr_base = catalog_sync.CatalogManager(catalogs_dir=tmp_path / "base")
    bundled_games = [g.model_dump() for g in mgr_base._bundled_games]
    bundled_mods = [m.model_dump() for m in mgr_base._bundled_mods]
    bundled_guide = dict(mgr_base._bundled_guide)
    bundled_guide["catalog_revision"] = catalog_sync.BUNDLED_CATALOG_REVISION + 5

    # Pick a bundled game that has non-empty recommended_mods
    target_game = next(g for g in bundled_games if g.get("recommended_mods"))
    orig_recs = tuple(target_game["recommended_mods"])
    target_gid = target_game["id"]

    # Build synced games with deprecated-only mod & uppercase mod ID
    synced_games = [dict(g) for g in bundled_games]
    for g in synced_games:
        if g["id"] == target_gid:
            g["recommended_mods"] = ["nexus_cp2077_11463"]
    synced_mods = [dict(m) for m in bundled_mods]
    first_mod_id = synced_mods[0]["id"]
    synced_mods[0]["id"] = first_mod_id.upper()
    synced_mods[0]["requires"] = ["nexus_cp2077_11463"]
    synced_mods[0]["pair_with"] = ["nexus_cp2077_11463"]

    rev = catalog_sync.BUNDLED_CATALOG_REVISION + 5

    async def _fake_fetch(url: str, _max: int) -> bytes:
        if url.endswith("games_catalog.json"):
            return json.dumps({"catalog_revision": rev, "games": synced_games}).encode("utf-8")
        if url.endswith("mods_catalog.json"):
            return json.dumps({"catalog_revision": rev, "mods": synced_mods}).encode("utf-8")
        return json.dumps(bundled_guide).encode("utf-8")

    sync_dir = tmp_path / "sync1"
    mgr = catalog_sync.CatalogManager(catalogs_dir=sync_dir, fetcher=_fake_fetch)
    asyncio.run(mgr.sync_from_github())

    # Live check: bundled fallback preserved for deprecated-only synced game
    live_game = next(g for g in mgr.games if g.game_id == target_gid)
    assert len(live_game.recommended_mods) == len(orig_recs)
    # Deprecated IDs scrubbed from requires/pair_with
    up_mod = next(m for m in mgr.mods if m.id.casefold() == first_mod_id.casefold())
    assert "nexus_cp2077_11463" not in up_mod.requires
    assert "nexus_cp2077_11463" not in up_mod.pair_with

    # Restart check: bundled fallback STILL preserved after reload from disk
    mgr_reloaded = catalog_sync.CatalogManager(catalogs_dir=sync_dir)
    reloaded_game = next(g for g in mgr_reloaded.games if g.game_id == target_gid)
    assert len(reloaded_game.recommended_mods) == len(orig_recs)

    # Case-changed mod ID still matched by game recommended_mods
    game_using_first = next(
        (g for g in mgr_base._bundled_games if first_mod_id in g.recommended_mods), None
    )
    if game_using_first is not None:
        merged_g = next(g for g in mgr.games if g.game_id == game_using_first.id)
        assert any(m.casefold() == first_mod_id.casefold() for m in merged_g.recommended_mods)

    # ModCatalog.reload_from_raw supports revisioned dict payload
    mc = mod_catalog_mod.ModCatalog(entries=mgr_base._bundled_mods)
    assert mc.reload_from_raw({"catalog_revision": 700, "mods": bundled_mods}) is True

    # Orphan sync_meta.json with zero overlay files clears _synced_revision & _last_sync_ts
    orphan_dir = tmp_path / "orphan"
    orphan_dir.mkdir()
    (orphan_dir / "sync_meta.json").write_text(
        json.dumps({"catalog_revision": 99999, "last_sync_ts": 123456.0}), encoding="utf-8"
    )
    mgr_orphan = catalog_sync.CatalogManager(catalogs_dir=orphan_dir)
    assert mgr_orphan._synced_revision is None
    assert mgr_orphan._last_sync_ts is None

    # Task cancellation mid-persist still invokes listener inside worker thread
    notified = threading.Event()
    persist_entered = threading.Event()
    release_persist = threading.Event()
    cancel_dir = tmp_path / "cancel_notify"
    mgr_c = catalog_sync.CatalogManager(
        catalogs_dir=cancel_dir,
        fetcher=_fake_fetch,
        on_games_changed=lambda _g: notified.set(),
    )
    orig_persist = mgr_c._persist_synced_locked

    def _slow_persist(*a: Any, **kw: Any) -> Any:
        persist_entered.set()
        release_persist.wait(timeout=2.0)
        return orig_persist(*a, **kw)

    monkeypatch.setattr(mgr_c, "_persist_synced_locked", _slow_persist)

    async def _run_cancel() -> None:
        task = asyncio.create_task(mgr_c.sync_from_github())
        await asyncio.to_thread(persist_entered.wait, 2.0)
        task.cancel()
        release_persist.set()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await asyncio.to_thread(notified.wait, 2.0)

    asyncio.run(_run_cancel())
    assert notified.is_set(), "Listeners must be notified even if caller coroutine was cancelled"


# ---------------------------------------------------------------------------
# 13. SEC-008: Engine junction guard, PROGRA~1 & trailing-space offline blocks, M9/M11 parity
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_sec008_scanner_engine_junction_offline_bypass_and_pf_allowlist_parity(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) _resolve_custom_install_root guards Engine junction & OSError
    scan_root = tmp_path / "Games"
    leaf = scan_root / "MyUEGame" / "Binaries" / "Win64"
    engine_dir = scan_root / "Engine"
    leaf.mkdir(parents=True)
    engine_dir.mkdir(parents=True)

    monkeypatch.setattr(game_scanner, "is_symlink_or_reparse", lambda p: p == engine_dir)
    # When Engine is a junction, it must NOT treat scan_root as UE root (keeps MyUEGame)
    assert game_scanner._resolve_custom_install_root(scan_root, leaf) == scan_root / "MyUEGame"

    orig_is_dir = pathlib.Path.is_dir

    def _boom_engine(self: pathlib.Path) -> bool:
        if self == engine_dir:
            raise PermissionError("unreadable")
        return orig_is_dir(self)

    monkeypatch.setattr(game_scanner, "is_symlink_or_reparse", lambda _p: False)
    monkeypatch.setattr(pathlib.Path, "is_dir", _boom_engine)
    assert game_scanner._resolve_custom_install_root(scan_root, leaf) == scan_root / "MyUEGame"
    monkeypatch.undo()

    # (b) validate_scan_dir_policy blocks trailing-space/dot & 8.3 PROGRA~1 offline bypasses
    for bad in (r"C:\Windows \Sub", r"C:\Windows.\Sub", r"C:\PROGRA~1\OfflineGame"):
        with pytest.raises(ValueError):
            _scan_policy.validate_scan_dir_policy(bad)

    # (c) M9 & M11 Program Files allowlist parity
    for rel in (
        r"C:\Program Files (x86)\Steam\steamapps\common\TestGame",
        r"C:\Program Files\Epic Games\TestGame",
        r"C:\Program Files\Origin Games\TestGame",
        r"C:\Program Files (x86)\Battle.net\TestGame",
        r"C:\Program Files (x86)\Call of Duty\TestGame",
        r"C:\Program Files\ModifiableWindowsApps\TestGame",
    ):
        assert _scan_policy.validate_scan_dir_policy(rel) is not None
        pf_norm = _installer_paths._normalize_for_compare(
            pathlib.Path(rel).parents[len(pathlib.Path(rel).parts) - 3]
        )
        cand_norm = os.path.normcase(os.path.normpath(rel)).rstrip("\\/")
        assert _installer_paths._is_allowed_pf_game_subdir(cand_norm, pf_norm) is True

    # Protected Program Files roots & RuDesktop remain strictly blocked
    for blocked in (
        r"C:\Program Files",
        r"C:\Program Files\RuDesktop",
        r"C:\Program Files\Windows Defender",
    ):
        with pytest.raises(ValueError):
            _scan_policy.validate_scan_dir_policy(blocked)


# ---------------------------------------------------------------------------
# 14. ARCH-002: M11<->M12 acyclic graph, scrub_slot_error OSC/U+200B, Toolhelp32 & public access
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_arch002_m11_m12_acyclic_scrub_osc_toolhelp_and_public_accessors() -> None:
    m11_mods = {
        "dualsense_bridge.mods.installer",
        "dualsense_bridge.mods._installer_archive",
        "dualsense_bridge.mods._installer_health",
        "dualsense_bridge.mods._installer_overlap",
        "dualsense_bridge.mods._installer_paths",
        "dualsense_bridge.mods._installer_update_tx",
        "dualsense_bridge.mods._fs_safe",
    }
    m12_files = (
        "catalog.py",
        "downloader.py",
        "dsx_udp.py",
        "_dsx_codec.py",
        "_dsx_transport.py",
        "_dsx_wav.py",
        "_http_safe.py",
    )
    for fname in m12_files:
        tree = ast.parse((SRC_ROOT / "mods" / fname).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in m11_mods:
                raise AssertionError(f"M12 module {fname} imports M11 module {node.module}")

    # (b) multi_pad.scrub_slot_error strips OSC tails and U+200B zero-width space
    raw = "Fail \x1b]0;EvilWindowTitle\x07ok\u200btext"
    scrubbed = multi_pad.scrub_slot_error(raw)
    assert "EvilWindowTitle" not in scrubbed
    assert "\u200b" not in scrubbed
    assert "ok" in scrubbed

    # (c) Public accessors replace private cross-module accesses
    hub = multi_pad.MultiControllerHub()
    assert callable(getattr(hub, "get_secondary_device_paths", None))
    ac_src = (SRC_ROOT / "core" / "_runtime" / "_auto_chains.py").read_text(encoding="utf-8")
    assert "mp._lock" not in ac_src and "mp._slots" not in ac_src
    rt_src = (SRC_ROOT / "_cli_runtime.py").read_text(encoding="utf-8")
    assert "engine._easy_ctrl" not in rt_src


# ---------------------------------------------------------------------------
# 15. HW-010: Zero-PII scrubbers in web/http_utils.py and mods/_fs_safe.py
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_hw010_zero_pii_scrubbers_http_utils_and_fs_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("COMPUTERNAME", "WORKSTATION-99X")
    monkeypatch.setenv("USERNAME", "SecretOperator42")
    monkeypatch.setenv("USERDOMAIN", "CORPDOMAIN77")

    probes = [
        r"Open failed on BTHENUM\DEV_AABBCCDDEEFF\8&123456&0",
        r"HID\VID_054C&PID_0CE6\7&11223344&0&0000",
        "Endpoint {0.0.0.00000000}.{12345678-9abc-def0-1234-56789abcdef0} lost",
        "Peer 192.168.10.55 and fe80::1234:abcd:ef01:2345 rejected",
        "Controller MAC AA:BB:CC:DD:EE:FF offline",
        r"Read error at ~/private/keys.txt and %USERPROFILE%\Documents\note.txt",
        "Host workstation-99x user secretoperator42 domain corpdomain77",
    ]
    forbidden = (
        "AABBCCDDEEFF",
        "11223344",
        "12345678-9abc",
        "192.168.10.55",
        "fe80::1234",
        "AA:BB:CC:DD:EE:FF",
        "private/keys.txt",
        "%USERPROFILE%",
        "workstation-99x",
        "secretoperator42",
        "corpdomain77",
    )
    for sample in probes:
        h_out = http_utils.sanitize_error_message(ValueError(sample))
        f_out = _fs_safe.scrub_windows_paths(sample)
        assert len(h_out) <= 280 and len(f_out) <= 280
        for leak in forbidden:
            assert leak.lower() not in h_out.lower(), f"http_utils leaked {leak!r} in {h_out!r}"
            assert leak.lower() not in f_out.lower(), f"_fs_safe leaked {leak!r} in {f_out!r}"


# ---------------------------------------------------------------------------
# 16. PROTO-006: Explicit canonical UTF-8 Content-Type in safe_static_file_response
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-111")
@pytest.mark.unit
def test_proto006_static_canonical_utf8_content_type(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = {
        "index.html": "text/html; charset=utf-8",
        "app.js": "text/javascript; charset=utf-8",
        "style.css": "text/css; charset=utf-8",
        "icon.svg": "image/svg+xml; charset=utf-8",
        "data.json": "application/json; charset=utf-8",
        "favicon.ico": "image/x-icon",
    }
    for fname in expected:
        (tmp_path / fname).write_bytes(b"ok")

    from aiohttp import web_fileresponse

    monkeypatch.setitem(web_fileresponse.CONTENT_TYPES.types_map[1], ".js", "text/plain")
    monkeypatch.setitem(web_fileresponse.CONTENT_TYPES.types_map[1], ".css", "text/plain")

    async def _check() -> None:
        async def _serve_static(req: web.Request) -> web.StreamResponse:
            return await asyncio.to_thread(
                http_utils.safe_static_file_response, tmp_path, req.match_info["name"]
            )

        app = web.Application(middlewares=[http_utils._security_middleware])
        app.router.add_get("/s/{name}", _serve_static)
        async with TestClient(TestServer(app)) as tc:
            for fname, exp_ct in expected.items():
                resp = await tc.get(f"/s/{fname}")
                assert resp.status == 200
                assert resp.headers["Content-Type"].lower() == exp_ct
                assert resp.headers["X-Content-Type-Options"] == "nosniff"

    asyncio.run(_check())


# ---------------------------------------------------------------------------
# 17. MATH-002: Oversized Python int (10**400) OverflowError safety across DSP & haptics
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_math002_oversized_int_overflow_safety() -> None:
    huge: Any = 10**400
    neg_huge: Any = -(10**400)

    # (a) _apply_vcm_post_mixer(trusted=False) rejects float-overflowing ints cleanly
    orig_vcm = [(0.25, -0.25)]
    res_post = haptics._apply_vcm_post_mixer(
        lambda _v: [(huge, neg_huge)], orig_vcm, trusted=False
    )
    assert res_post == orig_vcm
    res_planar = haptics._apply_vcm_planar_mixer(
        lambda _l, _r: ([huge], [neg_huge]), [0.25], [-0.25]
    )
    assert res_planar == ([0.25], [-0.25])

    # (b) trigger_detents._sanitize_planar_chan & mix_into_vcm_planar
    san, _ok = trigger_detents._sanitize_planar_chan([huge, neg_huge, 0.5], 3)
    assert all(math.isfinite(x) for x in san)
    synth = trigger_detents.TriggerVcmDetentSynthesizer(
        trigger_detents.TriggerDetentConfig(enabled=True)
    )
    synth.ingest_input(InputState(l2=200, r2=200), now=1.0)
    ml, mr = synth.mix_into_vcm_planar([huge, 0.1], [neg_huge, 0.1])
    assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for x in ml + mr)

    # (c) dsp: BiquadFilter, ClickProofMicDsp (enabled & disabled), soft_clip_boost
    bq = dsp.BiquadFilter.butterworth_lowpass(160.0, 48_000)
    assert math.isfinite(bq.process_sample(huge))
    assert math.isfinite(bq.process_sample(neg_huge))
    pair_out = dsp.BiquadFilter.filter_stereo_pair(bq, bq, [(huge, neg_huge)])
    assert all(math.isfinite(a) and math.isfinite(b) for a, b in pair_out)
    assert math.isfinite(dsp.soft_clip_boost(huge, 1.0))
    assert math.isfinite(dsp.soft_clip_boost(0.5, huge))

    mic_on = dsp.ClickProofMicDsp(dsp.MicDspConfig(enabled=True))
    out_on, _tel_on = mic_on.process([huge, neg_huge, 0.25])
    assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for x in out_on)
    mic_off = dsp.ClickProofMicDsp(dsp.MicDspConfig(enabled=False))
    out_off, _tel_off = mic_off.process([huge, neg_huge, 0.25])
    assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for x in out_off)

    # (d) haptics: pack_4ch_pcm16, encode_bt_haptics_tlv, _compute_rms_peak, resample_16_to_15
    pcm = haptics.pack_4ch_pcm16(
        [(huge, neg_huge)], [(neg_huge, huge)], speaker_passthrough_gain=1.0
    )
    assert len(pcm) == 8
    tlv = haptics.encode_bt_haptics_tlv([(huge, neg_huge)] * 512)
    assert len(tlv) == 64
    rms = haptics._compute_rms_peak([(huge, neg_huge)])
    assert all(math.isfinite(x) for x in rms)
    res15 = haptics.resample_16_to_15([(huge, neg_huge)] * 512)
    assert len(res15) == 480 and all(math.isfinite(a) and math.isfinite(b) for a, b in res15)

    # (e) resampler: resample_stereo_linear
    res_lin = resampler.resample_stereo_linear([(huge, neg_huge), (0.5, -0.5)], 48_000, 44_100)
    assert res_lin and all(math.isfinite(a) and math.isfinite(b) for a, b in res_lin)


# ---------------------------------------------------------------------------
# 18. PROTO-013: Strict RFC 8259 JSON (allow_nan=False) in REST response helpers
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto013_strict_rfc8259_json_responses() -> None:
    with pytest.raises(ValueError):
        http_utils.compat_ok_json(val=float("nan"))
    with pytest.raises(ValueError):
        http_utils.compat_ok_json(inf=float("inf"))

    strict_helper = getattr(http_utils, "strict_json_response", None)
    assert callable(strict_helper), "Missing shared http_utils.strict_json_response helper"
    with pytest.raises(ValueError):
        strict_helper({"ok": True, "data": {"x": float("-inf")}})

    # Valid finite envelopes unchanged
    ok_resp = http_utils.compat_ok_json(count=3, label="ok")
    assert ok_resp.status == 200
    ok_doc = json.loads(ok_resp.text or "")
    assert ok_doc == {"ok": True, "count": 3, "label": "ok", "data": {"count": 3, "label": "ok"}}

    err_resp = http_utils.error_json("bad input", status=400)
    assert err_resp.status == 400
    err_doc = json.loads(err_resp.text or "")
    assert err_doc["ok"] is False and err_doc["error"] == "bad input"
