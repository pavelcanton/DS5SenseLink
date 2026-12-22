"""Stage 2A Tier-1 regression tests for lane L3_CLI_DOCTOR_MODS_SCRIPTS (30 Spec IDs).

Zero mocks, zero time.sleep, zero skips/xfails, zero lint/type suppression markers.
Uses real disk paths, real Windows NTFS junctions/ADS/file locks, real loopback sockets,
real threads/events, real asyncio loops, and protocol-conforming injectable stubs.
"""

from __future__ import annotations

import _winapi
import ast
import asyncio
import base64
import contextlib
import ctypes
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import logging
import os
import pathlib
import shutil
import socket
import sys
import threading
import time
import wave
import zipfile
from collections.abc import Iterator
from ctypes import wintypes
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from aiohttp import web

from dualsense_bridge import _cli_runtime, cli, paths
from dualsense_bridge.audio.endpoint_volume import DualSenseEndpointVolumeInfo
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.audio.wasapi_com import AudioRoutingSnapshot
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.win32_tray import NullTrayBackend
from dualsense_bridge.doctor import (
    _diag_log,
    _win32_net,
    _win32_toolhelp,
    checks,
    conflicts,
    diag_logging,
    models,
    report_export,
)
from dualsense_bridge.mods import (
    _dsx_codec,
    _http_safe,
    _installer_archive,
    _installer_health,
    _installer_paths,
    catalog,
    downloader,
    dsx_udp,
    installer,
)
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, TriggerSide
from dualsense_bridge.transport._win32_enum import DongleProbeStatus
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.routes_ops import APP_TRAY_KEY
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_script_module(stem: str) -> ModuleType:
    mod_name = f"_cc7_l3_script_{stem}"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    script_path = SCRIPTS_DIR / f"{stem}.py"
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load script module {script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


@contextlib.contextmanager
def _temp_env(**updates: str | None) -> Iterator[None]:
    saved: dict[str, str | None] = {k: os.environ.get(k) for k in updates}
    try:
        for key, val in updates.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val
        yield
    finally:
        for key, old in saved.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old


@contextlib.contextmanager
def _temp_chdir(target: pathlib.Path) -> Iterator[None]:
    prev = pathlib.Path.cwd()
    os.chdir(target)
    try:
        yield
    finally:
        os.chdir(prev)


@contextlib.contextmanager
def _ntfs_junction(link_path: pathlib.Path, target_dir: pathlib.Path) -> Iterator[pathlib.Path]:
    _winapi.CreateJunction(str(target_dir), str(link_path))
    try:
        yield link_path
    finally:
        with contextlib.suppress(OSError):
            os.rmdir(link_path)


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_pcm_wav_b64(num_frames: int = 32) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48000)
        wf.writeframes(b"\x01\x00\xff\xff" * num_frames)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _sample_github_mod_dict(
    mod_id: str = "sample_mod",
    *,
    pinned_sha256: str | None = None,
    sha256_asset_pattern: str | None = None,
    requires_manual_exec: bool = False,
    version: str = "v1.0.0",
) -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": "Sample DualSense Mod",
        "tier": "github_release",
        "category": "adaptive_triggers",
        "games": ["rdr2"],
        "repo": "owner/sample-mod",
        "version": version,
        "license": "MIT",
        "stars": 100,
        "trust": "verified",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": f"https://api.github.com/repos/owner/sample-mod/releases/tags/{version}",
        "page_url": f"https://github.com/owner/sample-mod/releases/tag/{version}",
        "sha256_asset_pattern": sha256_asset_pattern,
        "pinned_sha256": pinned_sha256,
        "requires_manual_exec": requires_manual_exec,
    }


def _sample_nexus_mod_dict(mod_id: str = "nx_sample_mod") -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": "Sample Nexus Mod",
        "tier": "nexusmods",
        "category": "adaptive_triggers",
        "games": ["rdr2"],
        "repo": "nexusmods/rdr2/660",
        "version": "1.0.0",
        "license": "Custom",
        "stars": 50,
        "trust": "nexus_compliant",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files.json",
        "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/660",
        "sha256_asset_pattern": None,
        "pinned_sha256": None,
        "requires_manual_exec": False,
    }


class _ScriptedFetcher:
    """Protocol-conforming AsyncHttpFetcher returning scripted HttpResponseData per URL."""

    def __init__(self, responses: dict[str, _http_safe.HttpResponseData]) -> None:
        self._responses = responses

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> _http_safe.HttpResponseData:
        del headers, max_bytes
        if url not in self._responses:
            return _http_safe.HttpResponseData(status=404, headers={}, body=b"")
        return self._responses[url]


class _StubSysProbe:
    """Protocol-conforming SystemProbe for deterministic Doctor tests."""

    def __init__(
        self,
        *,
        busy_udp: set[int] | None = None,
        hid_devices: list[DeviceInfo] | None = None,
        audio_eps: list[AudioEndpointInfo] | None = None,
        installed_services: set[str] | None = None,
    ) -> None:
        self._busy_udp = busy_udp or set()
        self._hid = hid_devices or []
        self._audio = audio_eps or []
        self._services = installed_services or set()

    def get_os_build(self) -> int:
        return 22631

    def is_tcp_port_listening(self, port: int) -> bool:
        del port
        return False

    def is_udp_port_available(self, port: int) -> bool:
        return port not in self._busy_udp

    def query_service(self, name: str) -> models.ServiceRecord:
        return models.ServiceRecord(name=name, installed=(name in self._services))

    def has_active_bluetooth_radio(self) -> bool:
        return True

    def list_dualsense_hid(self) -> list[DeviceInfo]:
        return list(self._hid)

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]:
        return list(self._audio)


class _StrictBaseConflictProbe:
    """Strict 3-method BaseConflictProbe without optional ConflictProbe methods."""

    def __init__(
        self,
        *,
        exes: frozenset[str] = frozenset({"explorer.exe"}),
        steam_root: pathlib.Path | None = None,
        process_failed: bool = False,
    ) -> None:
        self._exes = exes
        self._steam_root = steam_root
        self._last_process_probe_failed = process_failed

    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        return AudioRoutingSnapshot(probe_available=True)

    def list_running_process_names(self) -> frozenset[str]:
        return self._exes

    def find_steam_root(self) -> pathlib.Path | None:
        return self._steam_root


class _FullConflictProbe:
    """Full 5-method ConflictProbe for cold-start USB-after-BT and allowlist tests."""

    def __init__(
        self,
        *,
        audio: AudioRoutingSnapshot,
        dongle: DongleProbeStatus,
        exes: frozenset[str] = frozenset(),
        mic: tuple[DualSenseEndpointVolumeInfo, ...] = (),
    ) -> None:
        self._audio = audio
        self._dongle = dongle
        self._exes = exes
        self._mic = mic

    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        return self._audio

    def list_running_process_names(self) -> frozenset[str]:
        return self._exes

    def find_steam_root(self) -> pathlib.Path | None:
        return None

    def probe_ds5_dongle(self) -> DongleProbeStatus:
        return self._dongle

    def inspect_dualsense_mic(self) -> tuple[DualSenseEndpointVolumeInfo, ...]:
        return self._mic


def _hold_file_lock_temporarily(
    target: pathlib.Path, *, hold_seconds: float = 0.035
) -> tuple[threading.Thread, threading.Event]:
    """Open a real Windows read handle on target to trigger WinError 5/32 during os.replace."""
    locked = threading.Event()

    def _holder() -> None:
        gate = threading.Event()
        with target.open("rb") as fh:
            _ = fh.read(1)
            locked.set()
            gate.wait(hold_seconds)

    th = threading.Thread(target=_holder, daemon=True)
    th.start()
    if not locked.wait(2.0):
        raise RuntimeError("Lock holder thread failed to open target file")
    return th, locked


# =============================================================================
# BUG-011: Stale by-value import of _ACTIVE_RING & write_support_bundle_file dir
# =============================================================================


@pytest.mark.unit
def test_bug_011_diag_logging_live_active_ring_and_bundle_dir(tmp_path: pathlib.Path) -> None:
    d_active = tmp_path / "active_dir"
    d_env = tmp_path / "env_dir"
    d_active.mkdir()
    d_env.mkdir()
    diag_logging.shutdown_diagnostic_logging()
    try:
        with _temp_env(DUALSENSE_DATA_DIR=str(d_env)):
            state = diag_logging.install_diagnostic_logging(data_dir=d_active, debug_log=True)
            assert state.installed is True
            pkg_logger = logging.getLogger("dualsense_bridge")
            logging.getLogger("dualsense_bridge.probe").debug("bug011-canary-entry")
            assert len(diag_logging.get_recent_log_entries()) == 1

            # ensure_diagnostic_logging(debug_log=False) MUST be a no-op returning None
            res_false = diag_logging.ensure_diagnostic_logging(debug_log=False)
            assert res_false is None
            assert pkg_logger.level == logging.DEBUG
            assert d_active == _diag_log._ACTIVE_DATA_DIR
            entries = diag_logging.get_recent_log_entries()
            assert len(entries) == 1 and "bug011-canary-entry" in entries[0]["message"]

            # ensure_diagnostic_logging(data_dir=d_active, debug_log=True) MUST also preserve ring
            res_true = diag_logging.ensure_diagnostic_logging(data_dir=d_active, debug_log=True)
            assert res_true is None
            assert len(diag_logging.get_recent_log_entries()) == 1

            # Nested diagnostic_logging_session must leave outer session active & intact on exit
            with diag_logging.diagnostic_logging_session(debug_log=False):
                assert _diag_log._ACTIVE_RING is not None
            assert _diag_log._ACTIVE_RING is not None
            assert len(diag_logging.get_recent_log_entries()) == 1

            # write_support_bundle_file(data_dir=None) MUST use _ACTIVE_DATA_DIR, not env fallback
            written = diag_logging.write_support_bundle_file({"ok": True})
            assert written == d_active / "logs" / "dualsense-support-bundle.json"
            assert not (d_env / "logs" / "dualsense-support-bundle.json").exists()
    finally:
        diag_logging.shutdown_diagnostic_logging()


# =============================================================================
# BUG-023: _verify_locked_runtime_versions empty/extras/PEP 508 markers/junction
# =============================================================================


@pytest.mark.unit
def test_bug_023_verify_locked_runtime_versions_fail_closed_extras_markers(
    tmp_path: pathlib.Path,
) -> None:
    build_exe = _load_script_module("build_exe")
    installed_aiohttp = importlib.metadata.version("aiohttp")

    # (a) Empty / comment-only lockfile MUST fail closed
    empty_lock = tmp_path / "empty.lock"
    empty_lock.write_text("# comments only\n\n# still no pins\n", encoding="utf-8")
    empty_res = build_exe._verify_locked_runtime_versions(empty_lock)
    assert len(empty_res) >= 1

    # (b) PEP 508 environment marker pin MUST parse cleanly without trailing ';'
    marker_lock = tmp_path / "marker.lock"
    marker_lock.write_text(
        f'aiohttp=={installed_aiohttp}; python_version >= "3.11"\n', encoding="utf-8"
    )
    assert build_exe._verify_locked_runtime_versions(marker_lock) == []

    # (c) Extras pin mismatch MUST be detected
    extras_lock = tmp_path / "extras.lock"
    extras_lock.write_text("aiohttp[speedups]==0.0.1\n", encoding="utf-8")
    extras_res = build_exe._verify_locked_runtime_versions(extras_lock)
    assert any("aiohttp" in msg for msg in extras_res)

    # (d) Junction ancestor lockfile MUST be rejected fail-closed
    real_dir = tmp_path / "real_locks"
    real_dir.mkdir()
    real_lock = real_dir / "req.lock"
    real_lock.write_text(f"aiohttp=={installed_aiohttp}\n", encoding="utf-8")
    junc_dir = tmp_path / "junc_locks"
    with _ntfs_junction(junc_dir, real_dir):
        junc_res = build_exe._verify_locked_runtime_versions(junc_dir / "req.lock")
        assert len(junc_res) >= 1


# =============================================================================
# BUG-024: check_catalog_updates skips asset-less & metadata-only releases
# =============================================================================


@pytest.mark.unit
def test_bug_024_check_catalog_updates_skips_assetless_and_metadata_only(
    tmp_path: pathlib.Path,
) -> None:
    ccu = _load_script_module("check_catalog_updates")
    orig_sha = "1e02cce13eca9c66b569c279174454ee726e8ff5fee1f9f3171f7d77b3cd14e1"
    mods_file = tmp_path / "mods_catalog.json"
    entry = _sample_github_mod_dict("oldkrab_test", pinned_sha256=orig_sha, version="v1.4.0")
    mods_file.write_text(json.dumps([entry], indent=2), encoding="utf-8")

    payloads = [
        {
            "tag_name": "v9.9.9",
            "html_url": "https://github.com/owner/sample-mod/releases/tag/v9.9.9",
            "assets": [],
        },
        {
            "tag_name": "v9.9.10",
            "html_url": "https://github.com/owner/sample-mod/releases/tag/v9.9.10",
            "assets": [
                {"name": "SHA256SUMS"},
                {"name": "mod.zip.sha256"},
                {"name": "mod.zip.sig"},
            ],
        },
    ]
    for payload in payloads:
        changes = ccu.check_mods_updates(mods_file, fetcher=lambda _u, p=payload: p, write=True)
        assert changes == []
        persisted = json.loads(mods_file.read_text(encoding="utf-8"))
        assert persisted[0]["version"] == "v1.4.0"
        assert persisted[0]["pinned_sha256"] == orig_sha


# =============================================================================
# BUG-025: HTTP handoff probe deadline on Connection: close & non-finite timeout
# =============================================================================


@pytest.mark.unit
def test_bug_025_probe_existing_bridge_deadline_close_and_nonfinite_timeout() -> None:
    stop_evt = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = int(srv.getsockname()[1])

    def _slow_drip_responder() -> None:
        srv.settimeout(2.0)
        with contextlib.suppress(OSError):
            conn, _addr = srv.accept()
            with conn:
                conn.settimeout(1.0)
                with contextlib.suppress(OSError):
                    conn.recv(4096)
                header = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Connection: close\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 40\r\n\r\n"
                )
                stop_evt.wait(0.18)
                with contextlib.suppress(OSError):
                    conn.sendall(header + b'{"ok":true')
                # Stall remaining body well past timeout_s=0.35
                stop_evt.wait(1.2)

    th = threading.Thread(target=_slow_drip_responder, daemon=True)
    th.start()
    try:
        t0 = time.monotonic()
        ok = _cli_runtime.probe_existing_bridge_instance("127.0.0.1", port, timeout_s=0.35)
        elapsed = time.monotonic() - t0
        assert ok is False
        assert elapsed < 0.55, f"Slow-drip Connection: close overshot deadline: {elapsed:.3f}s"
    finally:
        stop_evt.set()
        srv.close()
        th.join(timeout=2.0)

    # Non-finite and huge timeouts MUST NOT raise OverflowError or loop infinitely
    dead_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead_sock.bind(("127.0.0.1", 0))
    dead_port = int(dead_sock.getsockname()[1])
    dead_sock.close()

    for bad_t in (float("inf"), float("-inf"), float("nan"), 1e30):
        assert _cli_runtime.probe_existing_bridge_instance(
            "127.0.0.1", dead_port, timeout_s=bad_t
        ) is False

    t_ho = time.monotonic()
    assert _cli_runtime.handoff_to_running_instance(
        "127.0.0.1",
        dead_port,
        open_browser=False,
        open_url=lambda _u: None,
        retry_window_s=float("inf"),
    ) is False
    assert (time.monotonic() - t_ho) < 2.0


# =============================================================================
# BUG-031: _bind_serve_site cleans up tray controller & refresh task on failure
# =============================================================================


@pytest.mark.unit
def test_bug_031_bind_serve_site_cleans_up_tray_and_tasks_on_post_start_failure(
    tmp_path: pathlib.Path,
) -> None:
    class _ExplodingTraySlot(list[Any]):
        def __setitem__(self, index: Any, value: Any) -> None:
            raise RuntimeError("injected post-tray slot failure")

        def append(self, value: Any) -> None:
            raise RuntimeError("injected post-tray slot failure")

    async def _run() -> None:
        tx = MockDualSenseTransport()
        eng = DualSenseWorkbenchEngine(tx, explicit_mock=True, profile_dir=tmp_path / "p")
        await eng.start(poll_hz=20.0)
        app = create_web_app(eng)
        app[APP_TRAY_KEY] = _ExplodingTraySlot([None])
        runner = web.AppRunner(app)
        await runner.setup()
        backend = NullTrayBackend()
        shutdown_evt = asyncio.Event()
        try:
            with (
                _temp_env(DUALSENSE_DATA_DIR=str(tmp_path)),
                pytest.raises(RuntimeError, match="injected post-tray slot failure"),
            ):
                await cli._bind_serve_site(
                    runner,
                    tx,
                    eng,
                    host="127.0.0.1",
                    port=0,
                    open_browser=False,
                    enable_tray=True,
                    shutdown_event=shutdown_evt,
                    tray_backend=backend,
                )
            assert backend.cleaned_up is True
            assert eng.get_auto_chains()._tray_notifier is None
            leaked = [
                t
                for t in asyncio.all_tasks()
                if not t.done() and "tray_refresh_loop" in repr(t.get_coro())
            ]
            assert leaked == []
            assert not (tmp_path / "runtime.json").exists()
        finally:
            await runner.cleanup()
            await eng.stop()

    asyncio.run(_run())


# =============================================================================
# CONCURRENCY-026: _bind_serve_site handles empty APP_TRAY_KEY list safely
# =============================================================================


@pytest.mark.unit
def test_concurrency_026_bind_serve_site_handles_empty_tray_slot_list(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        tx = MockDualSenseTransport()
        eng = DualSenseWorkbenchEngine(tx, explicit_mock=True, profile_dir=tmp_path / "p")
        await eng.start(poll_hz=20.0)
        app = create_web_app(eng)
        app[APP_TRAY_KEY] = []
        runner = web.AppRunner(app)
        await runner.setup()
        backend = NullTrayBackend()
        shutdown_evt = asyncio.Event()
        tb: Any = (None, None, set())
        pw: Any = None
        try:
            with _temp_env(DUALSENSE_DATA_DIR=str(tmp_path)):
                _wrote, pw, tb = await cli._bind_serve_site(
                    runner,
                    tx,
                    eng,
                    host="127.0.0.1",
                    port=0,
                    open_browser=False,
                    enable_tray=True,
                    shutdown_event=shutdown_evt,
                    tray_backend=backend,
                )
            assert tb[0] is not None
            assert app[APP_TRAY_KEY] == [tb[0]]
        finally:
            shutdown_evt.set()
            _cli_runtime.remove_runtime_state(data_dir=tmp_path)
            await _cli_runtime.teardown_serve(
                runner, None, eng, tx, tray_task=tb[1], tray=tb[0], tray_bg_tasks=tb[2],
                power_watcher=pw,
            )

    asyncio.run(_run())


# =============================================================================
# BUG-056: _win32_net fail-closed on truncated buffers & UDP AttributeError
# =============================================================================


@pytest.mark.unit
def test_bug_056_win32_net_truncated_tables_and_udp_attribute_error() -> None:
    tcp_row_size = ctypes.sizeof(_win32_net._MibTcpRowOwnerPid)
    udp_row_size = ctypes.sizeof(_win32_net._MibUdpRowOwnerPid)

    def _fake_tcp_table(
        buf: Any, size_ptr: Any, _order: Any, _family: Any, _cls: Any, _res: Any
    ) -> int:
        need = 4 + tcp_row_size
        if buf is None:
            size_ptr._obj.value = need
            return _win32_net._ERROR_INSUFFICIENT_BUFFER
        wintypes.DWORD.from_buffer(buf, 0).value = 5  # Claims 5 rows in 1-row buffer!
        row = _win32_net._MibTcpRowOwnerPid.from_buffer(buf, 4)
        row.dwLocalPort = socket.htons(8080)
        size_ptr._obj.value = need
        return _win32_net._NO_ERROR

    def _fake_udp_table(
        buf: Any, size_ptr: Any, _order: Any, _family: Any, _cls: Any, _res: Any
    ) -> int:
        need = 4 + udp_row_size
        if buf is None:
            size_ptr._obj.value = need
            return _win32_net._ERROR_INSUFFICIENT_BUFFER
        wintypes.DWORD.from_buffer(buf, 0).value = 5  # Claims 5 rows in 1-row buffer!
        row = _win32_net._MibUdpRowOwnerPid.from_buffer(buf, 4)
        row.dwLocalAddr = _win32_net._IPV4_LOOPBACK_ADDR
        row.dwLocalPort = socket.htons(6968)
        size_ptr._obj.value = need
        return _win32_net._NO_ERROR

    fake_dll = SimpleNamespace(
        GetExtendedTcpTable=_fake_tcp_table,
        GetExtendedUdpTable=_fake_udp_table,
    )
    assert _win32_net._try_query_windows_tcp_listener_ports(
        _win32_net._AF_INET, iphlpapi=fake_dll
    ) is None
    assert _win32_net._query_windows_udp_loopback_bound_ports(iphlpapi=fake_dll) is None

    # Verify WindowsSystemProbe.is_udp_port_available catches AttributeError like TCP probe
    src_text = (REPO_ROOT / "src" / "dualsense_bridge" / "doctor" / "checks.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(src_text)
    win_probe_cls = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.ClassDef) and n.name == "WindowsSystemProbe"
    )
    udp_fn = next(
        n
        for n in win_probe_cls.body
        if isinstance(n, ast.FunctionDef) and n.name == "is_udp_port_available"
    )
    caught_names: set[str] = set()
    for node in ast.walk(udp_fn):
        if isinstance(node, ast.ExceptHandler) and node.type is not None:
            for sub in ast.walk(node.type):
                if isinstance(sub, ast.Name):
                    caught_names.add(sub.id)
    assert "AttributeError" in caught_names


# =============================================================================
# BUG-057: run_diagnostics own_dsx_port default & non-finite / huge int JSON
# =============================================================================


@pytest.mark.unit
def test_bug_057_run_diagnostics_own_dsx_port_and_nonfinite_json_safety() -> None:
    probe = _StubSysProbe(busy_udp={6969, 7000})

    # (a) Omitting dsx_udp_port with valid own_dsx_port=7000 checks 7000, not 6969
    rep_own = checks.run_diagnostics(probe, own_dsx_port=7000)
    dsx_item = next(i for i in rep_own.items if i.code == "DSX_UDP_PORT")
    assert dsx_item.level == "ok"
    assert dsx_item.details == {"udp_port": 7000, "available": False, "owned_by_self": True}

    # (b) Explicit dsx_udp_port=6969 still probes 6969 and warns when busy
    rep_explicit = checks.run_diagnostics(probe, dsx_udp_port=6969, own_dsx_port=7000)
    dsx_exp = next(i for i in rep_explicit.items if i.code == "DSX_UDP_PORT")
    assert dsx_exp.level == "warn"
    assert dsx_exp.details == {"udp_port": 6969, "available": False, "owned_by_self": False}

    # (c) Bool own_dsx_port=True is ignored (falls back to 6969)
    bad_bool: Any = True
    rep_bool = checks.run_diagnostics(probe, own_dsx_port=bad_bool)
    dsx_bool = next(i for i in rep_bool.items if i.code == "DSX_UDP_PORT")
    assert dsx_bool.details is not None and dsx_bool.details["udp_port"] == 6969

    # (d) Non-finite floats & huge ints produce level='error' and strict RFC 8259 JSON
    for bad_port in (float("nan"), float("inf"), -float("inf"), 10**4300):
        bad_arg: Any = bad_port
        rep_bad = checks.run_diagnostics(probe, dsx_udp_port=bad_arg)
        item = next(i for i in rep_bad.items if i.code == "DSX_UDP_PORT")
        assert item.level == "error"
        encoded_rep = json.dumps(rep_bad.to_dict(), allow_nan=False)
        assert encoded_rep
        bundle = report_export.build_doctor_export_bundle(
            rep_bad, app_version="0.8.1", os_build=22631
        )
        assert json.dumps(bundle, allow_nan=False)

    # (e) DiagnosticReport.to_dict preserves P41B PII scrubbing AND sanitizes NaN/Inf in details
    raw_rep = models.DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            models.DiagnosticItem(
                code="TEST_P41B",
                title=r"Path C:\Users\Alice\secret.txt",
                level="warn",
                summary=r"Found C:\Users\Alice\file.log",
                details={"bad_nan": float("nan"), "nested": [float("inf"), 1.5]},
            ),
        ),
    )
    d = raw_rep.to_dict()
    serialized = json.dumps(d, allow_nan=False)
    assert "Alice" not in serialized
    items_list: Any = d["items"]
    assert items_list[0]["details"]["bad_nan"] is None
    assert items_list[0]["details"]["nested"] == [None, 1.5]


# =============================================================================
# BUG-058: BaseConflictProbe contract, VDF digit cap, merge commutativity, fail-closed
# =============================================================================


@pytest.mark.unit
def test_bug_058_conflicts_base_probe_vdf_digits_merge_and_toolhelp_fail_closed(
    tmp_path: pathlib.Path,
) -> None:
    # (a) Strict 3-method BaseConflictProbe produces level='info' with probe_supported=False
    base_items = conflicts.run_conflict_checks(_StrictBaseConflictProbe())
    by_code = {i.code: i for i in base_items}
    assert by_code["DS5_DONGLE_READINESS"].level == "info"
    assert by_code["DS5_DONGLE_READINESS"].details == {"probe_supported": False}
    assert by_code["DUALSENSE_MIC_ZERO_VOLUME"].level == "info"
    assert by_code["DUALSENSE_MIC_ZERO_VOLUME"].details == {"probe_supported": False}

    # (b) 5000-digit key under "apps" does NOT crash int() and still detects valid app 1817070
    huge_key = "9" * 5000
    vdf_text = (
        '"UserLocalConfigStore"\n{\n\t"apps"\n\t{\n'
        f'\t\t"{huge_key}"\n\t\t{{\n\t\t\t"UseSteamControllerConfig" "0"\n\t\t}}\n'
        '\t\t"1817070"\n\t\t{\n\t\t\t"UseSteamControllerConfig" "2"\n\t\t}\n'
        "\t}\n}\n"
    )
    parsed = conflicts._parse_steam_localconfig_vdf(vdf_text, frozenset({1817070}))
    assert parsed == {1817070: "2"}

    # (c) _merge_override_state MUST be commutative over all pairs and preserve non-'0' over '0'
    vals = ("0", "1", "2", "3", "")
    for a in vals:
        for b in vals:
            assert conflicts._merge_override_state(a, b) == conflicts._merge_override_state(b, a)
    assert conflicts._merge_override_state("3", "0") == "3"
    assert conflicts._merge_override_state("0", "3") == "3"
    assert conflicts._merge_override_state("", "0") == ""

    # End-to-end userdata order invariance under SteamController_PSSupport="2"
    for order_idx, pair in enumerate((("0", "3"), ("3", "0"))):
        sroot = tmp_path / f"steam_{order_idx}"
        (sroot / "config").mkdir(parents=True)
        (sroot / "config" / "config.vdf").write_text(
            '"InstallConfigStore" { "SteamController_PSSupport" "2" }\n', encoding="utf-8"
        )
        for uid, ov in (("10001", pair[0]), ("10002", pair[1])):
            ud = sroot / "userdata" / uid / "config"
            ud.mkdir(parents=True)
            (ud / "localconfig.vdf").write_text(
                '"UserLocalConfigStore" { "apps" { "1817070" '
                f'{{ "UseSteamControllerConfig" "{ov}" }} }} }}\n',
                encoding="utf-8",
            )
        audit = conflicts.audit_steam_input_conflicts(sroot)
        assert audit.level == "warn"
        assert audit.details is not None
        conflict_rows: Any = audit.details["conflicts"]
        assert any(r["steam_app_id"] == 1817070 for r in conflict_rows)

    # (d) Toolhelp32 failure is tracked fail-closed without breaking frozenset() contract
    try_iter = getattr(_win32_toolhelp, "try_iter_toolhelp_processes", None)
    assert callable(try_iter)
    bad_k32 = SimpleNamespace(
        CreateToolhelp32Snapshot=lambda *_a: _win32_toolhelp.INVALID_HANDLE_VALUE,
        Process32FirstW=lambda *_a: 0,
        Process32NextW=lambda *_a: 0,
        CloseHandle=lambda *_a: 1,
    )
    assert try_iter(bad_k32) is None
    assert hasattr(conflicts.WindowsConflictProbe(), "_last_process_probe_failed")
    fail_pair = conflicts._run_process_conflict_pair(
        _StrictBaseConflictProbe(exes=frozenset(), process_failed=True)
    )
    assert all(item.level == "warn" for item in fail_pair)
    assert all(
        item.details is not None and item.details.get("process_probe_failed") is True
        for item in fail_pair
    )


# =============================================================================
# BUG-059: _installer_archive retries WinError 5/32 on extract, backup, restore
# =============================================================================


@pytest.mark.unit
def test_bug_059_installer_archive_retries_winerror_on_extract_backup_restore(
    tmp_path: pathlib.Path,
) -> None:
    game_dir = tmp_path / "game"
    bkp_dir = tmp_path / "backup_files"
    game_dir.mkdir()
    bkp_dir.mkdir()

    # 1. _write_member_bounded against transiently locked existing file
    extract_target = game_dir / "mod.ini"
    extract_target.write_bytes(b"vanilla=1\n")
    zbytes = _make_zip_bytes({"mod.ini": b"modded=2\n"})
    with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
        info = zf.getinfo("mod.ini")
        th, _ = _hold_file_lock_temporarily(extract_target, hold_seconds=0.04)
        try:
            written = _installer_archive._write_member_bounded(zf, info, extract_target, 1024)
        finally:
            th.join(timeout=2.0)
    assert written == len(b"modded=2\n")
    assert extract_target.read_bytes() == b"modded=2\n"
    assert list(game_dir.glob("*.tmp")) == []

    # 2. _backup_existing_target against transiently locked existing backup file
    rel = pathlib.Path("mod.ini")
    bkp_file = bkp_dir / "mod.ini"
    bkp_file.write_bytes(b"older_backup\n")
    th2, _ = _hold_file_lock_temporarily(bkp_file, hold_seconds=0.04)
    try:
        _installer_archive._backup_existing_target(extract_target, bkp_dir, rel)
    finally:
        th2.join(timeout=2.0)
    assert bkp_file.read_bytes() == b"modded=2\n"
    assert list(bkp_dir.glob("*.tmp")) == []

    # 3. _atomic_restore_backup_file against transiently locked target file
    bkp_file.write_bytes(b"restored_vanilla\n")
    th3, _ = _hold_file_lock_temporarily(extract_target, hold_seconds=0.04)
    try:
        _installer_archive._atomic_restore_backup_file(bkp_file, game_dir, rel, extract_target)
    finally:
        th3.join(timeout=2.0)
    assert extract_target.read_bytes() == b"restored_vanilla\n"
    assert list(game_dir.glob("*.tmp")) == []


# =============================================================================
# BUG-060: Multi-game direct_hid_yield checks explicit manifest game_id strictly
# =============================================================================


@pytest.mark.unit
def test_bug_060_multi_game_direct_hid_yield_strict_game_id() -> None:
    cat = catalog.ModCatalog()
    game, ready_sibling_only = _installer_health._resolve_health_readiness(
        "piereacy_fh_enhanced",
        "forza_horizon_6",
        cat,
        frozenset({"forza_horizon_5"}),
        False,
    )
    assert game == "forza_horizon_6"
    assert ready_sibling_only is False

    game_ok, ready_exact = _installer_health._resolve_health_readiness(
        "piereacy_fh_enhanced",
        "forza_horizon_6",
        cat,
        frozenset({"forza_horizon_6"}),
        False,
    )
    assert game_ok == "forza_horizon_6"
    assert ready_exact is True

    # Empty manifest game_id preserves fallback to entry.games
    _fb_game, ready_empty = _installer_health._resolve_health_readiness(
        "piereacy_fh_enhanced",
        "",
        cat,
        frozenset({"forza_horizon_5"}),
        False,
    )
    assert ready_empty is True


# =============================================================================
# BUG-061: Reject non-200 2xx (202/204/205/206) and 0-byte downloads
# =============================================================================


@pytest.mark.unit
def test_bug_061_downloader_and_http_safe_reject_non_200_2xx_and_empty_body(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        entry = catalog.ModCatalogEntry.model_validate(_sample_nexus_mod_dict("nx_mod"))
        cat = catalog.ModCatalog((entry,))
        files_url = entry.release_api_url
        link_url = "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files/42/download_link.json"
        v1_url = "https://cf-files.nexus-cdn.com/mods/v1.zip"
        v1_bytes = _make_zip_bytes({"ok.ini": b"v1=true\n"})

        files_body = json.dumps(
            {"files": [{"file_id": 42, "file_name": "mod_v1.zip", "category_name": "MAIN"}]}
        ).encode("utf-8")
        link_body = json.dumps([{"URI": v1_url}]).encode("utf-8")

        dl_ok = downloader.ModDownloader(
            cat,
            staging_root=tmp_path / "stage",
            fetcher=_ScriptedFetcher(
                {
                    files_url: _http_safe.HttpResponseData(200, {}, files_body),
                    link_url: _http_safe.HttpResponseData(200, {}, link_body),
                    v1_url: _http_safe.HttpResponseData(200, {}, v1_bytes),
                }
            ),
        )
        rec_v1 = await dl_ok.download_mod("nx_mod", nexus_api_key="test-key")
        v1_path = pathlib.Path(rec_v1.staged_path)
        assert await asyncio.to_thread(v1_path.read_bytes) == v1_bytes

        # Non-200 2xx and 0-byte 200 MUST fail and preserve v1.zip & stage_manifest.json
        bad_cases = (
            (202, b"ACCEPTED"),
            (204, b""),
            (205, b""),
            (206, b"PARTIAL"),
            (200, b""),
        )
        for idx, (status, body) in enumerate(bad_cases):
            bad_url = f"https://cf-files.nexus-cdn.com/mods/bad_{idx}.zip"
            bad_files = json.dumps(
                {
                    "files": [
                        {"file_id": 42, "file_name": f"bad_{idx}.zip", "category_name": "MAIN"}
                    ]
                }
            ).encode("utf-8")
            bad_link = json.dumps([{"URI": bad_url}]).encode("utf-8")
            dl_bad = downloader.ModDownloader(
                cat,
                staging_root=tmp_path / "stage",
                fetcher=_ScriptedFetcher(
                    {
                        files_url: _http_safe.HttpResponseData(200, {}, bad_files),
                        link_url: _http_safe.HttpResponseData(200, {}, bad_link),
                        bad_url: _http_safe.HttpResponseData(status, {}, body),
                    }
                ),
            )
            with pytest.raises((OSError, ValueError)):
                await dl_bad.download_mod("nx_mod", nexus_api_key="test-key")
            assert await asyncio.to_thread(v1_path.is_file)
            assert await asyncio.to_thread(v1_path.read_bytes) == v1_bytes

        # Live loopback check: AiohttpSafeFetcher.get MUST not return partial 206 body
        async def _handle_206(_req: web.Request) -> web.Response:
            return web.Response(status=206, body=b"PARTIAL")

        app = web.Application()
        app.router.add_get("/partial", _handle_206)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        sockets: tuple[Any, ...] = getattr(getattr(site, "_server", None), "sockets", None) or ()
        port = int(sockets[0].getsockname()[1])
        try:
            fetcher = _http_safe.AiohttpSafeFetcher(block_private_ips=False)
            resp = await fetcher.get(f"http://127.0.0.1:{port}/partial", headers={}, max_bytes=1024)
            assert resp.status == 206
            assert resp.body == b""
        finally:
            await runner.cleanup()

    asyncio.run(_run())


# =============================================================================
# CONCURRENCY-008: DsxUdpServer pre-gate stop() cancel & cross-loop audio worker
# =============================================================================


@pytest.mark.unit
def test_concurrency_008_dsx_udp_pre_gate_stop_cancel_and_cross_loop_audio_worker() -> None:
    async def _run_pre_gate_cancel() -> None:
        tx = MockDualSenseTransport()
        eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
        srv = dsx_udp.DsxUdpServer(eng, host="127.0.0.1", port=0)
        port = await srv.start()
        assert port > 0
        try:
            # Hold lifecycle gate so stop() suspends after setting _stopping & deactivating protocol
            async with srv._lifecycle.gate():
                t_stop = asyncio.create_task(srv.stop())
                await asyncio.sleep(0)
                t_stop.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await t_stop

            # Pre-gate cancelled stop() MUST roll back _stopping and reactivate protocol
            assert srv._stopping is False
            assert srv._protocol is not None and srv._protocol._active is True
            status_pkt = b'{"instructions":[{"type":11}]}'
            reply = srv.handle_datagram(status_pkt, ("127.0.0.1", 55001))
            assert reply is not None

            # Real loopback UDP datagram MUST be received (not blackholed)
            before = srv.get_stats()["packets_received"]

            def _udp_roundtrip() -> bytes:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli_sock:
                    cli_sock.settimeout(1.0)
                    cli_sock.sendto(status_pkt, ("127.0.0.1", port))
                    data, _ = cli_sock.recvfrom(4096)
                    return data

            reply_bytes = await asyncio.to_thread(_udp_roundtrip)
            assert b"Connected" in reply_bytes
            assert srv.get_stats()["packets_received"] >= before + 1
        finally:
            await srv.stop()
            tx.close()

    asyncio.run(_run_pre_gate_cancel())

    # Cross-loop start() MUST cancel stale foreign-loop _audio_worker_task
    entered = threading.Event()
    release = threading.Event()
    processed: list[str] = []

    class _BlockingAudioEngine(DualSenseWorkbenchEngine):
        def process_base64_haptic_audio(self, b64_payload: str, **_kw: Any) -> dict[str, Any]:
            processed.append(b64_payload)
            if len(processed) == 1:
                entered.set()
                release.wait(2.0)
            return {"ok": True}

    tx2 = MockDualSenseTransport()
    eng2 = _BlockingAudioEngine(tx2, explicit_mock=True)
    srv2 = dsx_udp.DsxUdpServer(eng2, host="127.0.0.1", port=0)
    wav1 = _make_pcm_wav_b64(16)
    wav2 = _make_pcm_wav_b64(24)

    loop1 = asyncio.new_event_loop()
    loop1_ready = threading.Event()

    def _run_loop1() -> None:
        asyncio.set_event_loop(loop1)
        loop1.call_soon(loop1_ready.set)
        loop1.run_forever()

    th1 = threading.Thread(target=_run_loop1, daemon=True)
    th1.start()
    assert loop1_ready.wait(2.0)
    try:
        fut_start = asyncio.run_coroutine_threadsafe(srv2.start(), loop1)
        assert fut_start.result(timeout=3.0) > 0
        pkt1 = json.dumps({"instructions": [{"type": 10, "parameters": [0, wav1]}]}).encode("utf-8")
        srv2.handle_datagram(pkt1, ("127.0.0.1", 55002))
        assert entered.wait(2.0)
        task1 = srv2._audio_worker_task
        assert task1 is not None and not task1.done()

        async def _migrate_loop2() -> None:
            port2 = await srv2.start()
            assert port2 > 0
            # Give loop1 a moment to execute scheduled call_soon_threadsafe(task1.cancel)
            fut_sync = asyncio.run_coroutine_threadsafe(asyncio.sleep(0), loop1)
            fut_sync.result(timeout=2.0)
            assert task1.cancelling() > 0 or task1.cancelled() or task1.done()
            # Enqueue wav2 on loop2 while task1 is still releasing; task1 must NOT steal wav2
            srv2._pending_audio_b64 = wav2
            release.set()
            fut_wait = asyncio.run_coroutine_threadsafe(asyncio.sleep(0.05), loop1)
            fut_wait.result(timeout=2.0)
            assert task1.done()
            assert wav2 not in processed
            await srv2.stop()

        asyncio.run(_migrate_loop2())
    finally:
        release.set()
        loop1.call_soon_threadsafe(loop1.stop)
        th1.join(timeout=3.0)
        loop1.close()
        tx2.close()


# =============================================================================
# CONCURRENCY-010: Cancelled download_mod fences orphaned worker thread
# =============================================================================


@pytest.mark.unit
def test_concurrency_010_cancelled_download_mod_fences_worker_thread(
    tmp_path: pathlib.Path,
) -> None:
    v1_bytes = _make_zip_bytes({"v1.ini": b"v1"})
    v2_bytes = _make_zip_bytes({"v2.ini": b"v2"})
    sha_v1 = hashlib.sha256(v1_bytes).hexdigest()
    sha_v2 = hashlib.sha256(v2_bytes).hexdigest()
    entry = catalog.ModCatalogEntry.model_validate(_sample_github_mod_dict("race_mod"))
    cat = catalog.ModCatalog((entry,))

    entered_v1 = threading.Event()
    release_v1 = threading.Event()
    finished_v1 = threading.Event()
    stage_root = tmp_path / "stage"

    class _TwoPhaseFetcher:
        def __init__(self) -> None:
            self.call_num = 0

        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> _http_safe.HttpResponseData:
            del headers, max_bytes
            if url == entry.release_api_url:
                self.call_num += 1
                if self.call_num == 1:
                    rel = {
                        "tag_name": "v1.0.0",
                        "assets": [
                            {
                                "name": "mod_v1.zip",
                                "browser_download_url": "https://github.com/owner/sample-mod/releases/download/v1.0.0/mod_v1.zip",
                                "digest": f"sha256:{sha_v1}",
                            }
                        ],
                    }
                else:
                    rel = {
                        "tag_name": "v2.0.0",
                        "assets": [
                            {
                                "name": "mod_v2.zip",
                                "browser_download_url": "https://github.com/owner/sample-mod/releases/download/v2.0.0/mod_v2.zip",
                                "digest": f"sha256:{sha_v2}",
                            }
                        ],
                    }
                return _http_safe.HttpResponseData(200, {}, json.dumps(rel).encode("utf-8"))
            if url.endswith("mod_v1.zip"):
                return _http_safe.HttpResponseData(200, {}, v1_bytes)
            return _http_safe.HttpResponseData(200, {}, v2_bytes)

    class _PausingDownloader(downloader.ModDownloader):
        def _verify_and_stage_artifact(
            self, *args: Any, **kwargs: Any
        ) -> downloader.StagedModRecord:
            if kwargs.get("filename") == "mod_v1.zip":
                entered_v1.set()
                release_v1.wait(3.0)
                try:
                    return super()._verify_and_stage_artifact(*args, **kwargs)
                finally:
                    finished_v1.set()
            return super()._verify_and_stage_artifact(*args, **kwargs)

    async def _run() -> None:
        dl = _PausingDownloader(cat, staging_root=stage_root, fetcher=_TwoPhaseFetcher())
        t1 = asyncio.create_task(dl.download_mod("race_mod"))
        assert await asyncio.to_thread(entered_v1.wait, 2.0)
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1

        rec_v2 = await dl.download_mod("race_mod")
        assert rec_v2.filename == "mod_v2.zip"
        release_v1.set()
        assert await asyncio.to_thread(finished_v1.wait, 3.0)

        staged = dl.list_staged()
        assert len(staged) == 1
        assert staged[0]["filename"] == "mod_v2.zip"
        assert staged[0]["version"] == "v2.0.0"
        assert (stage_root / "race_mod" / "mod_v2.zip").is_file()
        assert not (stage_root / "race_mod" / "mod_v1.zip").exists()

    asyncio.run(_run())


# =============================================================================
# CONCURRENCY-019: serve --port 0 writes runtime.json & enforces single-instance
# =============================================================================


@pytest.mark.unit
def test_concurrency_019_serve_port_zero_writes_runtime_json_and_enforces_mutex(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        with _temp_env(DUALSENSE_DATA_DIR=str(tmp_path)):
            task = asyncio.create_task(
                cli._run_serve(
                    host="127.0.0.1",
                    port=0,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=False,
                    dsu_port=0,
                    enable_tray=False,
                )
            )
            try:
                rt_info: dict[str, Any] | None = None
                for _ in range(80):
                    rt_info = _cli_runtime.read_runtime_state(data_dir=tmp_path)
                    if rt_info is not None:
                        break
                    await asyncio.sleep(0.025)
                assert rt_info is not None, "serve --port 0 did not write runtime.json"
                bound_port = int(rt_info["port"])
                assert bound_port > 0
                assert (
                    await asyncio.to_thread(
                        _cli_runtime.probe_existing_bridge_instance, "127.0.0.1", bound_port
                    )
                    is True
                )

                # Second instance with port=0 on same data_dir MUST hit mutex & hand off
                m2, handed_off = await asyncio.to_thread(
                    _cli_runtime.acquire_serve_mutex,
                    "127.0.0.1",
                    0,
                    open_browser=False,
                    open_url=lambda _u: None,
                    data_dir=tmp_path,
                )
                assert m2 is not None and m2.already_running is True
                assert handed_off is True
                assert _cli_runtime.read_runtime_state(data_dir=tmp_path) == rt_info
            finally:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            assert not (tmp_path / "runtime.json").exists()

    asyncio.run(_run())


# =============================================================================
# CONCURRENCY-022: scripts/build_exe.py bounded queue, discard mode & fast exit
# =============================================================================


@pytest.mark.unit
def test_concurrency_022_build_exe_wait_for_server_url_bounded_discard_and_fast_exit() -> None:
    build_exe = _load_script_module("build_exe")

    # 1. Verify scripts/build_exe.py has zero unbounded queue.Queue() calls
    tree = ast.parse((SCRIPTS_DIR / "build_exe.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "Queue"
        ):
            has_bound = bool(node.args) or any(kw.arg == "maxsize" for kw in node.keywords)
            assert has_bound, f"Unbounded Queue() at scripts/build_exe.py:{node.lineno}"

    # 2. Fast-exit race: poll()==0 while stdout yields bound URL after 0.30s
    class _SlowStdout:
        def __iter__(self) -> Iterator[str]:
            gate = threading.Event()
            gate.wait(0.30)
            yield "DS5SenseLink Workbench running at http://127.0.0.1:45678 (Mock)\n"

        def close(self) -> None:
            return None

    fake_proc: Any = SimpleNamespace(
        stdout=_SlowStdout(),
        stderr=None,
        poll=lambda: 0,
    )
    url, lines = build_exe._wait_for_server_url(fake_proc, timeout_s=2.5)
    assert url == "http://127.0.0.1:45678"
    assert any("45678" in ln for ln in lines)

    # 3. Live child emitting URL followed by 600 lines must not stall or leak
    child_code = (
        "import sys; "
        "print('DS5SenseLink Workbench running at http://127.0.0.1:45679 (Mock)', flush=True); "
        "[print(f'post-line-{i}', flush=True) for i in range(600)]"
    )
    proc = build_exe._spawn_server_process([sys.executable, "-c", child_code], dict(os.environ))
    try:
        live_url, _ = build_exe._wait_for_server_url(proc, timeout_s=5.0)
        assert live_url == "http://127.0.0.1:45679"
        assert proc.wait(timeout=5.0) == 0
    finally:
        build_exe._terminate_process(proc)


# =============================================================================
# CONCURRENCY-023: _run_serve CancelledError accounting & guarded runtime_state
# =============================================================================


@pytest.mark.unit
def test_concurrency_023_run_serve_cancel_teardown_and_runtime_state_resilience(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Zero SWALLOWED_CANCELLED_ERROR in cli.py and _cli_runtime.py
    for rel in ("cli.py", "_cli_runtime.py"):
        tree = ast.parse(
            (REPO_ROOT / "src" / "dualsense_bridge" / rel).read_text(encoding="utf-8")
        )
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.AsyncFunctionDef):
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.ExceptHandler) and node.type is not None:
                    names = [s.id for s in ast.walk(node.type) if isinstance(s, ast.Name)]
                    attrs = [s.attr for s in ast.walk(node.type) if isinstance(s, ast.Attribute)]
                    if "CancelledError" in names or "CancelledError" in attrs:
                        has_raise = any(isinstance(s, ast.Raise) for s in ast.walk(node))
                        assert has_raise, f"Swallowed CancelledError in {rel}:{node.lineno}"

    # 2. cancel_tasks_deferred inside a cancelled task's finally returns None when no 2nd cancel
    async def _check_cancel_tasks_deferred() -> None:
        observed: list[Any] = []

        async def _outer() -> None:
            child = asyncio.create_task(asyncio.sleep(10))
            try:
                await asyncio.sleep(10)
            finally:
                res = await _cli_runtime.cancel_tasks_deferred([child], None)
                observed.append((res, child.cancelled()))

        t_outer = asyncio.create_task(_outer())
        await asyncio.sleep(0.01)
        t_outer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_outer
        assert observed == [(None, True)]

    asyncio.run(_check_cancel_tasks_deferred())

    # 3. _run_serve removes original runtime.json & completes teardown even if env invalidated
    async def _check_serve_shutdown() -> None:
        with _temp_env(DUALSENSE_DATA_DIR=str(tmp_path)):
            task = asyncio.create_task(
                cli._run_serve(
                    host="127.0.0.1",
                    port=0,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=False,
                    dsu_port=0,
                    enable_tray=False,
                )
            )
            rt_info: dict[str, Any] | None = None
            for _ in range(80):
                rt_info = _cli_runtime.read_runtime_state(data_dir=tmp_path)
                if rt_info is not None:
                    break
                await asyncio.sleep(0.025)
            assert rt_info is not None
            bound_port = int(rt_info["port"])

            # Invalidate DUALSENSE_DATA_DIR to a protected system directory before cancellation
            os.environ["DUALSENSE_DATA_DIR"] = r"C:\Windows\System32"
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not (tmp_path / "runtime.json").exists()
            assert _cli_runtime.probe_existing_bridge_instance(
                "127.0.0.1", bound_port, timeout_s=0.2
            ) is False

    asyncio.run(_check_serve_shutdown())


# =============================================================================
# SEC-008: _ensure_parent_dirs checks ALL ancestors up to stop_root
# =============================================================================


@pytest.mark.unit
def test_sec_008_ensure_parent_dirs_blocks_junction_above_existing_subdir(
    tmp_path: pathlib.Path,
) -> None:
    outside = tmp_path / "outside"
    (outside / "existing_b").mkdir(parents=True)
    game_root = tmp_path / "game_root"
    game_root.mkdir()
    junc = game_root / "junc_a"
    with _ntfs_junction(junc, outside):
        created: list[pathlib.Path] = []
        with pytest.raises(ValueError, match="symlink|junction"):
            _installer_paths._ensure_parent_dirs(
                junc / "existing_b" / "escaped_c", game_root, created
            )
        assert not (outside / "existing_b" / "escaped_c").exists()
        assert created == []


# =============================================================================
# SEC-009: Mod ZIP installer rejects anti-cheat subdirectories and files
# =============================================================================


@pytest.mark.unit
def test_sec_009_zip_installer_blocks_anticheat_subdirectories(tmp_path: pathlib.Path) -> None:
    game_dir = tmp_path / "game"
    (game_dir / "EasyAntiCheat").mkdir(parents=True)
    eac_settings = game_dir / "EasyAntiCheat" / "Settings.json"
    eac_settings.write_bytes(b'{"productid":"original"}')

    ac_paths = (
        "EasyAntiCheat/Settings.json",
        "EasyAntiCheat/easyanticheat_eos.dll",
        "BattlEye/BEClient_x64.dll",
        "EAAntiCheat/EAAntiCheat.GameServiceLauncher.dll",
        "GameGuard/GameMon.des",
        "XIGNCODE/x3.xem",
        "nProtect/npgg.des",
        "Vanguard/vgk.dat",
        "SubDir/EasyAntiCheat_EOS/config.json",
    )
    for bad_member in ac_paths:
        zbytes = _make_zip_bytes({bad_member: b"TAMPERED"})
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf, pytest.raises(ValueError):
            _installer_archive.inspect_zip_members(zf, game_dir)

    inst = installer.ModInstaller(
        staging_root=tmp_path / "stage", backup_root=tmp_path / "backups"
    )
    evil_zip = _make_zip_bytes({"EasyAntiCheat/Settings.json": b'{"productid":"tampered"}'})
    with pytest.raises(ValueError):
        inst.stage_local_zip("ac_mod", "ac.zip", evil_zip)
    assert eac_settings.read_bytes() == b'{"productid":"original"}'


# =============================================================================
# SEC-010: Auto-installable GitHub ZIP fails closed without SHA-256 verification
# =============================================================================


@pytest.mark.unit
def test_sec_010_downloader_requires_sha256_for_auto_installable_github_zip(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        zip_bytes = _make_zip_bytes({"plugin.ini": b"ok=1\n"})
        zip_sha = hashlib.sha256(zip_bytes).hexdigest()
        entry = catalog.ModCatalogEntry.model_validate(
            _sample_github_mod_dict(
                "unverified_gh_zip",
                pinned_sha256=None,
                sha256_asset_pattern=None,
                requires_manual_exec=False,
            )
        )
        cat = catalog.ModCatalog((entry,))
        dl_url = "https://github.com/owner/sample-mod/releases/download/v1.0.0/mod.zip"

        # Release with NO digest -> MUST fail closed by default
        no_digest_rel = json.dumps(
            {"tag_name": "v1.0.0", "assets": [{"name": "mod.zip", "browser_download_url": dl_url}]}
        ).encode("utf-8")
        stage_fail = tmp_path / "stage_fail"
        dl_fail = downloader.ModDownloader(
            cat,
            staging_root=stage_fail,
            fetcher=_ScriptedFetcher(
                {
                    entry.release_api_url: _http_safe.HttpResponseData(200, {}, no_digest_rel),
                    dl_url: _http_safe.HttpResponseData(200, {}, zip_bytes),
                }
            ),
        )
        with pytest.raises(ValueError, match="SHA-256"):
            await dl_fail.download_mod("unverified_gh_zip")
        assert not (stage_fail / "unverified_gh_zip" / "mod.zip").exists()

        # Explicit opt-in allow_unverified=True succeeds with sha256_verified=None
        rec_opt = await dl_fail.download_mod("unverified_gh_zip", allow_unverified=True)
        assert rec_opt.sha256_verified is None

        # With valid GitHub native digest -> succeeds by default with sha256_verified=True
        digest_rel = json.dumps(
            {
                "tag_name": "v1.0.0",
                "assets": [
                    {
                        "name": "mod.zip",
                        "browser_download_url": dl_url,
                        "digest": f"sha256:{zip_sha}",
                    }
                ],
            }
        ).encode("utf-8")
        dl_ok = downloader.ModDownloader(
            cat,
            staging_root=tmp_path / "stage_ok",
            fetcher=_ScriptedFetcher(
                {
                    entry.release_api_url: _http_safe.HttpResponseData(200, {}, digest_rel),
                    dl_url: _http_safe.HttpResponseData(200, {}, zip_bytes),
                }
            ),
        )
        rec_ok = await dl_ok.download_mod("unverified_gh_zip")
        assert rec_ok.sha256_verified is True

    asyncio.run(_run())


# =============================================================================
# SEC-013: Frozen temp-dir owner check fails closed & runs for create=False
# =============================================================================


@pytest.mark.unit
def test_sec_013_paths_frozen_temp_dir_owner_fail_closed_and_create_false(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Real Win32 GetNamedSecurityInfoW rc!=0 (missing dir) MUST fail closed with ValueError
    with pytest.raises(ValueError):
        paths._verify_win32_dir_owner(tmp_path / "nonexistent_owner_dir", "S-1-5-21-1-2-3-1001")

    # 2. _frozen_default_data_dir(create=False) MUST invoke owner check when temp fallback exists
    with _temp_env(
        LOCALAPPDATA=r"C:\Windows",
        APPDATA=r"C:\Windows",
        USERPROFILE=r"C:\Windows",
        TEMP=str(tmp_path),
        TMP=str(tmp_path),
    ):
        temp_fallback = paths._frozen_temp_fallback_dir()
        temp_fallback.mkdir(parents=True, exist_ok=True)
        observed_calls: list[str] = []

        def _profiler(frame: Any, event: str, _arg: Any) -> None:
            if event == "call" and frame.f_code.co_name in (
                "_verify_or_secure_temp_dir",
                "_verify_win32_dir_owner",
            ):
                observed_calls.append(frame.f_code.co_name)

        sys.setprofile(_profiler)
        try:
            resolved = paths._frozen_default_data_dir(create=False)
        finally:
            sys.setprofile(None)

        assert resolved == temp_fallback.resolve()
        assert "_verify_or_secure_temp_dir" in observed_calls
        assert "_verify_win32_dir_owner" in observed_calls


# =============================================================================
# SEC-021: _resolve_taskkill_path rejects '..', ADS colons & junction ancestors
# =============================================================================


@pytest.mark.unit
def test_sec_021_build_exe_resolve_taskkill_rejects_dotdot_ads_and_junction_ancestor(
    tmp_path: pathlib.Path,
) -> None:
    build_exe = _load_script_module("build_exe")
    fake_win = tmp_path / "FakeWin"
    sys32 = fake_win / "System32"
    sys32.mkdir(parents=True)
    tk_exe = sys32 / "taskkill.exe"
    tk_exe.write_bytes(b"MZ")
    (tmp_path / "Sub").mkdir()

    # (a) Valid clean SYSTEMROOT works
    with _temp_env(SYSTEMROOT=str(fake_win)):
        assert build_exe._resolve_taskkill_path() == tk_exe

    # (b) '..' traversal rejected
    with _temp_env(SYSTEMROOT=f"{tmp_path}\\Sub\\..\\FakeWin"):
        assert build_exe._resolve_taskkill_path() is None

    # (c) NTFS ADS colon outside drive prefix rejected
    with _temp_env(SYSTEMROOT=f"{fake_win}:hidden"):
        assert build_exe._resolve_taskkill_path() is None

    # (d) Intermediate NTFS junction ancestor rejected
    real_parent = tmp_path / "real_parent"
    (real_parent / "FakeWin" / "System32").mkdir(parents=True)
    (real_parent / "FakeWin" / "System32" / "taskkill.exe").write_bytes(b"MZ")
    junc_parent = tmp_path / "junc_parent"
    with (
        _ntfs_junction(junc_parent, real_parent),
        _temp_env(SYSTEMROOT=str(junc_parent / "FakeWin")),
    ):
        assert build_exe._resolve_taskkill_path() is None


# =============================================================================
# SEC-022: check_catalog_updates write path guards (ADS/reserved/UNC/dotdot) & retry
# =============================================================================


@pytest.mark.unit
def test_sec_022_check_catalog_updates_write_guards_and_winerror_retry(
    tmp_path: pathlib.Path,
) -> None:
    ccu = _load_script_module("check_catalog_updates")

    # (a) _atomic_write_text upfront ValueError on ADS, reserved names, UNC, and '..'
    bad_targets = (
        tmp_path / "host.txt:hidden_stream",
        tmp_path / "NUL",
        tmp_path / "CON.txt",
        pathlib.Path(r"\\127.0.0.1\share\evil.json"),
        tmp_path / "sub" / ".." / "out.json",
    )
    for bad_path in bad_targets:
        with pytest.raises(ValueError):
            ccu._atomic_write_text(bad_path, "payload\n")

    # (b) _write_github_output upfront ValueError on ADS, reserved, UNC, '..'
    for bad_gh in (
        f"{tmp_path}\\gh_out.txt:ads",
        f"{tmp_path}\\NUL",
        r"\\127.0.0.1\share\gh_out.txt",
        f"{tmp_path}\\a\\..\\gh_out.txt",
    ):
        with _temp_env(GITHUB_OUTPUT=bad_gh), pytest.raises(ValueError):
            ccu._write_github_output(True, 1)

    # (c) _atomic_write_text retries transient WinError 5/32 file sharing lock cleanly
    target = tmp_path / "catalog.json"
    target.write_text('{"v": 1}\n', encoding="utf-8")
    th, _ = _hold_file_lock_temporarily(target, hold_seconds=0.04)
    try:
        ccu._atomic_write_text(target, '{"v": 2}\n')
    finally:
        th.join(timeout=2.0)
    assert target.read_text(encoding="utf-8") == '{"v": 2}\n'
    assert list(tmp_path.glob("*.tmp")) == []


# =============================================================================
# SEC-029: Doctor INF inspection rejects NTFS ADS, drive-relative & CWD-relative
# =============================================================================


@pytest.mark.unit
def test_sec_029_doctor_checks_inf_rejects_ads_drive_relative_and_cwd_relative(
    tmp_path: pathlib.Path,
) -> None:
    carrier = tmp_path / "carrier.txt"
    carrier.write_text("carrier", encoding="utf-8")
    ads_inf = pathlib.Path(f"{carrier}:evil.inf")
    ads_inf.write_text("[Version]\nDriverVer=01/01/2019,0.0.1.0\n", encoding="utf-8")
    ads_sys_str = f"{carrier}:evil.sys"

    assert checks._has_unsafe_inf_ancestor(ads_inf) is True
    assert checks._read_inf_text(ads_inf) is None
    assert checks._parse_driver_inf_version(ads_sys_str) == (None, None)

    # Drive-relative path rejected
    assert checks._parse_driver_inf_version("C:usbip2_ude.sys") == (None, None)

    # CWD-relative path rejected even when INF exists in CWD
    (tmp_path / "usbip2_ude.inf").write_text(
        "[Version]\nDriverVer=01/02/2020,0.1.0.0\n", encoding="utf-8"
    )
    with _temp_chdir(tmp_path):
        assert checks._parse_driver_inf_version("usbip2_ude.sys") == (None, None)


# =============================================================================
# SEC-030: VDF loader rejects rel_parts escape, relative SteamPath & uses handle check
# =============================================================================


@pytest.mark.unit
def test_sec_030_conflicts_vdf_loader_rejects_escape_relative_root_and_verifies_handle(
    tmp_path: pathlib.Path,
) -> None:
    steam_root = tmp_path / "steam"
    (steam_root / "config").mkdir(parents=True)
    valid_vdf = steam_root / "config" / "config.vdf"
    valid_vdf.write_text('"InstallConfigStore" { "SteamController_PSSupport" "1" }\n', "utf-8")
    outside_vdf = tmp_path / "outside.vdf"
    outside_vdf.write_text("OUTSIDE_VDF_CONTENT", encoding="utf-8")

    # (a) Absolute or traversing rel_parts rejected
    assert conflicts._safe_read_vdf_text(steam_root, (str(outside_vdf),)) is None
    assert conflicts._safe_read_vdf_text(steam_root, ("..", "outside.vdf")) is None
    assert conflicts._safe_read_vdf_text(steam_root, ("config/../../outside.vdf",)) is None

    # (b) Relative Steam directory path rejected (never resolved against CWD)
    (tmp_path / "steam_rel").mkdir()
    with _temp_chdir(tmp_path):
        assert conflicts._is_valid_local_steam_dir(pathlib.Path("steam_rel")) is False

    # (c) Valid VDF read invokes handle verification (_verify_open_handle_path) on Win32
    called_fns: list[str] = []

    def _profiler(frame: Any, event: str, _arg: Any) -> None:
        if event == "call" and frame.f_code.co_name in (
            "_verify_open_handle_path",
            "_open_and_read_verified_vdf",
        ):
            called_fns.append(frame.f_code.co_name)

    sys.setprofile(_profiler)
    try:
        text = conflicts._safe_read_vdf_text(steam_root, ("config", "config.vdf"))
    finally:
        sys.setprofile(None)
    assert text is not None and "SteamController_PSSupport" in text
    assert "_verify_open_handle_path" in called_fns


# =============================================================================
# MATH-006: Sub-ULP positive ttl_seconds rejected upfront & flush catches ValueError
# =============================================================================


@pytest.mark.unit
def test_math_006_dsx_codec_rejects_sub_ulp_ttl_and_catches_flush_value_error() -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
    try:
        for tiny_ttl in (1e-20, 1e-12, 1e-5):
            with pytest.raises(ValueError, match="ttl_seconds"):
                dsx_udp.DsxUdpServer(eng, host="127.0.0.1", port=0, ttl_seconds=tiny_ttl)
            with pytest.raises(ValueError, match="ttl_seconds"):
                _dsx_codec.process_dsx_packet(b'{"instructions":[]}', eng, ttl_seconds=tiny_ttl)

        class _FailingArbiterEngine(DualSenseWorkbenchEngine):
            def apply_trigger(
                self,
                side: TriggerSide,
                effect: TriggerEffect,
                *,
                source: Any = "MANUAL_LAB",
                ttl_seconds: float | None = None,
                now: float | None = None,
            ) -> bytes:
                del side, effect, source, ttl_seconds, now
                raise ValueError("arbiter trigger expiry precision failure")

            def apply_mod_command(
                self,
                command: OutputCommand,
                *,
                ttl_seconds: float = 5.0,
                label: str = "dsx_udp",
                explicit_led_brightness: bool | None = None,
                now: float | None = None,
            ) -> bytes:
                del command, ttl_seconds, label, explicit_led_brightness, now
                raise ValueError("arbiter mod expiry precision failure")

        fail_eng = _FailingArbiterEngine(tx, explicit_mock=True)
        pkt = json.dumps(
            {
                "instructions": [
                    {"type": 1, "parameters": [0, 1, 13, 2, 6]},
                    {"type": 2, "parameters": [0, 255, 0, 0]},
                ]
            }
        ).encode("utf-8")
        res = _dsx_codec.process_dsx_packet(pkt, fail_eng, ttl_seconds=5.0)
        assert res.applied_count == 0
        assert len(res.errors) == 2
        assert any("precision failure" in e for e in res.errors)
    finally:
        tx.close()


# =============================================================================
# PROTO-004: DSX TRIGGER_THRESHOLD (type 4) does not clobber adaptive triggers
# =============================================================================


@pytest.mark.unit
def test_proto_004_dsx_trigger_threshold_preserves_adaptive_trigger_effect() -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
    try:
        # Bow on Left followed by TriggerThreshold(0, Left, 0) in one packet
        pkt = json.dumps(
            {
                "instructions": [
                    {"type": 1, "parameters": [0, 1, 14, 1, 6, 7, 8]},
                    {"type": 4, "parameters": [0, 1, 0]},
                ]
            }
        ).encode("utf-8")
        res = _dsx_codec.process_dsx_packet(pkt, eng)
        # PROTO-002: Type 4 TriggerThreshold reports unsupported no-op without applied_count
        assert res.applied_count == 1
        assert len(res.errors) == 1 and "threshold" in res.errors[0].lower()
        left_trig = eng.get_snapshot()["output"]["left_trigger"]
        assert left_trig["mode"] == "bow"
        assert left_trig["position"] == 1
        assert left_trig["end_position"] == 6
        assert left_trig["strength"] == 7
        assert left_trig["snap_force"] == 8

        # Standalone TriggerThreshold=0 on Right MUST NOT apply constant resistance
        pkt2 = json.dumps({"instructions": [{"type": 4, "parameters": [0, 2, 0]}]}).encode("utf-8")
        res2 = _dsx_codec.process_dsx_packet(pkt2, eng)
        assert res2.applied_count == 0
        assert len(res2.errors) == 1 and "threshold" in res2.errors[0].lower()
        right_trig = eng.get_snapshot()["output"]["right_trigger"]
        assert right_trig["mode"] == "off"

        # Invalid trigger ID still rejected
        pkt3 = json.dumps({"instructions": [{"type": 4, "parameters": [0, 99, 0]}]}).encode("utf-8")
        res3 = _dsx_codec.process_dsx_packet(pkt3, eng)
        assert res3.applied_count == 0
        assert "Invalid DSX trigger id" in res3.errors[0]
    finally:
        tx.close()


# =============================================================================
# PROTO-007: Valve KeyValues conditional tags ([$WIN32]) preserve VDF parity
# =============================================================================


@pytest.mark.unit
def test_proto_007_vdf_parser_skips_valve_conditional_qualifiers() -> None:
    cfg_vdf = (
        '"InstallConfigStore"\n{\n'
        '\t"SomeFlag"\t"1" [$WIN32]\n'
        '\t"OtherFlag"\t"0" [!$OSX]\n'
        '\t"SteamController_PSSupport"\t"2" [$WINDOWS || $LINUX]\n'
        "}\n"
    )
    assert conflicts._parse_steam_config_vdf(cfg_vdf) == "2"

    lc_vdf_1 = (
        '"UserLocalConfigStore"\n{\n'
        '\t"Other"\t"1" [$WIN32]\n'
        '\t"apps"\n\t{\n'
        '\t\t"1817070"\n\t\t{\n\t\t\t"UseSteamControllerConfig"\t"2" [$WIN32]\n\t\t}\n'
        "\t}\n}\n"
    )
    assert conflicts._parse_steam_localconfig_vdf(lc_vdf_1, frozenset({1817070})) == {1817070: "2"}

    lc_vdf_2 = (
        '"UserLocalConfigStore"\n{\n'
        '\t"apps" [$WIN32]\n\t{\n'
        '\t\t"1817070" [!$OSX]\n\t\t{\n\t\t\t"UseSteamControllerConfig"\t"2"\n\t\t}\n'
        "\t}\n}\n"
    )
    assert conflicts._parse_steam_localconfig_vdf(lc_vdf_2, frozenset({1817070})) == {1817070: "2"}


# =============================================================================
# QWF-03: Configurable DSX UDP TTL (Sticky=0, runtime setter, CLI --udp-ttl)
# =============================================================================


@pytest.mark.unit
def test_qwf_03_configurable_dsx_udp_ttl_sticky_mode_cli_and_game_exit_clear(
    tmp_path: pathlib.Path,
) -> None:
    # (a) CLI --udp-ttl defaults to 5.0 and accepts 0 (sticky), 15, 60
    parser = cli.build_parser()
    ns_default = parser.parse_args(["serve"])
    assert getattr(ns_default, "udp_ttl", None) == 5.0
    ns_sticky = parser.parse_args(["serve", "--udp-ttl", "0"])
    assert ns_sticky.udp_ttl == 0.0
    ns_15 = parser.parse_args(["serve", "--udp-ttl", "15"])
    assert ns_15.udp_ttl == 15.0

    # (b) Sticky mode (ttl_seconds=0) creates non-expiring MOD_UDP layer
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, explicit_mock=True, profile_dir=tmp_path / "profiles")
    try:
        srv = dsx_udp.DsxUdpServer(eng, host="127.0.0.1", port=0, ttl_seconds=0)
        assert srv.ttl_seconds == 0.0
        stats = srv.get_stats()
        assert stats["ttl_seconds"] == 0.0
        assert stats["sticky_ttl"] is True

        pkt = json.dumps(
            {
                "instructions": [
                    {"type": 1, "parameters": [0, 2, 13, 2, 7]},
                    {"type": 2, "parameters": [0, 10, 200, 30]},
                ]
            }
        ).encode("utf-8")
        srv.handle_datagram(pkt, ("127.0.0.1", 55010))
        snap_now = eng.get_snapshot()
        assert snap_now["arbitration"]["active_source"] == "MOD_UDP"
        assert snap_now["output"]["lightbar_rgb"] == [10, 200, 30]
        # Verify arbiter MOD_UDP slot has no expiry (survives +10000s without expiring)
        future_res = eng._arbiter.resolve(now=time.monotonic() + 10_000.0)
        assert future_res.active_source == "MOD_UDP"
        assert future_res.command.lightbar_rgb == (10, 200, 30)

        # Active game exit auto-clears sticky MOD_UDP layer
        cleared = srv.on_active_game_changed("rdr2", None)
        assert cleared is True
        assert eng.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

        # Type 7 RESET_TO_USER_SETTINGS also clears sticky MOD_UDP layer
        srv.handle_datagram(pkt, ("127.0.0.1", 55010))
        assert eng.get_snapshot()["arbitration"]["active_source"] == "MOD_UDP"
        reset_pkt = json.dumps({"instructions": [{"type": 7, "parameters": [0]}]}).encode("utf-8")
        srv.handle_datagram(reset_pkt, ("127.0.0.1", 55010))
        assert eng.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

        # Thread-safe runtime setter switches to finite 15.0s TTL
        assert srv.set_ttl_seconds(15.0) == 15.0
        assert srv.ttl_seconds == 15.0
        assert srv.get_stats()["ttl_seconds"] == 15.0
        assert srv.get_stats()["sticky_ttl"] is False
        srv.handle_datagram(pkt, ("127.0.0.1", 55010))
        expired_res = eng._arbiter.resolve(now=time.monotonic() + 30.0)
        assert expired_res.active_source == "DEFAULT"

        # (c) Live create_web_app wires POST /api/dsx/config (persisted in settings.json)
        #     and active-game-exit listener auto-clears sticky MOD_UDP via YieldPolicy!
        from aiohttp.test_utils import TestClient, TestServer

        from dualsense_bridge.web.server import create_web_app

        async def _verify_web_and_listener() -> None:
            app = create_web_app(eng, srv)
            async with TestClient(TestServer(app)) as client:
                csrf_r = await client.get("/api/state")
                token = csrf_r.headers.get("X-CSRF-Token") or (await csrf_r.json())["data"].get(
                    "csrf_token", ""
                )
                hdrs = {"X-CSRF-Token": token} if token else {}
                r_set = await client.post("/api/dsx/config", json={"ttl_seconds": 0}, headers=hdrs)
                assert r_set.status == 200
                body = (await r_set.json())["data"]
                assert body["ttl_seconds"] == 0.0 and body["sticky_ttl"] is True
                assert srv.ttl_seconds == 0.0
                saved_doc = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
                assert saved_doc["dsx_udp"]["ttl_seconds"] == 0.0
                r_bad = await client.post("/api/dsx/config", json={"ttl_seconds": -5}, headers=hdrs)
                assert r_bad.status == 400
                r_str = await client.post(
                    "/api/dsx/config", json={"ttl_seconds": "15"}, headers=hdrs
                )
                assert r_str.status == 400
                # Trigger sticky MOD_UDP while active game is tracked, then exit game -> auto-clear!
                fake_game = next(g for g in eng.game_catalog if g.game_id == "rdr2")
                eng._policy.sync_foreground_game(
                    "rdr2.exe", fake_game, connection_mode="usb", now=100.0
                )
                srv.handle_datagram(pkt, ("127.0.0.1", 55010))
                assert eng.get_snapshot()["arbitration"]["active_source"] == "MOD_UDP"
                eng._policy.sync_foreground_game(
                    "explorer.exe", None, connection_mode="usb", now=120.0
                )
                assert eng.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

            # Verify GET /api/state exposes persisted ttl_seconds even when dsx_server=None
            app_no_dsx = create_web_app(eng, None)
            async with TestClient(TestServer(app_no_dsx)) as client_no_dsx:
                st = (await (await client_no_dsx.get("/api/state")).json())["data"]
                assert st["dsx_udp"]["ttl_seconds"] == 0.0
                assert st["dsx_udp"]["sticky_ttl"] is True

        asyncio.run(_verify_web_and_listener())

        # (d) Pro Tab 7 (#tab-dsx) exposes 5s/15s/60s/Sticky TTL selector wired to /api/dsx/config
        static_dir = pathlib.Path(__file__).resolve().parents[1] / "src/dualsense_bridge/web/static"
        html_txt = (static_dir / "index.html").read_text(encoding="utf-8")
        panels_txt = (static_dir / "panels.js").read_text(encoding="utf-8")
        assert 'id="dsx-ttl-select"' in html_txt
        for opt in ('value="5"', 'value="15"', 'value="60"', 'value="0"'):
            assert opt in html_txt
        assert "/api/dsx/config" in panels_txt and "dsx-ttl-select" in panels_txt
    finally:
        tx.close()


# =============================================================================
# QWF-04: Bridges, RGB, Voicemeeter/Sonar, Cold-Start USB-after-BT & HidHide
# =============================================================================


@pytest.mark.unit
def test_qwf_04_doctor_bridges_rgb_mixers_cold_start_usb_after_bt_and_hidhide(
    tmp_path: pathlib.Path,
) -> None:
    # (a) Modern DualSense bridges & mappers detected as warn in COMPETING_HID_APPS
    modern_bridges = {
        "opends.exe",
        "dualsenseclient.exe",
        "zerksense5.exe",
        "hidmaestro.exe",
        "dualpulse.exe",
        "handheldcompanion.exe",
        "padforge.exe",
        "dsadvance.exe",
        "joyshockmapper.exe",
    }
    assert modern_bridges.issubset(conflicts.COMPETING_HID_WARN_EXES)
    bridge_item = conflicts.audit_competing_hid_apps(frozenset({"OpenDS.exe", "DualPulse.exe"}))
    assert bridge_item.level == "warn"
    assert bridge_item.details is not None
    assert bridge_item.details["warn_apps"] == ["dualpulse.exe", "opends.exe"]

    # (b) RGB utilities detected as targeted non-alarming info advisory (no kitchen-sink lump)
    rgb_set: frozenset[str] = getattr(conflicts, "COMPETING_RGB_INFO_EXES", frozenset())
    assert {"signalrgb.exe", "openrgb.exe"}.issubset(rgb_set)
    rgb_item = conflicts.audit_competing_hid_apps(frozenset({"SignalRGB.exe"}))
    assert rgb_item.level == "info"
    assert rgb_item.details is not None and rgb_item.details.get("rgb_apps") == ["signalrgb.exe"]
    assert rgb_item.recommendation is not None and "SignalRGB" in rgb_item.recommendation
    assert "PlayStation Accessories" not in rgb_item.recommendation

    # (c) Voicemeeter & SteelSeries Sonar detected passively AND emitted by run_conflict_checks()
    #     even when co-occurring with warn-level HID remappers!
    mixer_set: frozenset[str] = getattr(conflicts, "VIRTUAL_AUDIO_MIXER_EXES", frozenset())
    assert {
        "voicemeeter.exe",
        "voicemeeterpro.exe",
        "voicemeeter8.exe",
        "voicemeeter8x64.exe",
        "steelseriessonar.exe",
    }.issubset(mixer_set)
    mixer_item = conflicts.audit_competing_hid_apps(frozenset({"voicemeeter8x64.exe"}))
    assert mixer_item.level == "info"
    assert mixer_item.details is not None
    assert mixer_item.details.get("virtual_audio_mixers") == ["voicemeeter8x64.exe"]
    co_probe = _FullConflictProbe(
        audio=AudioRoutingSnapshot(probe_available=True),
        dongle=DongleProbeStatus(connection_kind="none"),
        exes=frozenset({"DS4Windows.exe", "voicemeeter8x64.exe", "SignalRGB.exe"}),
    )
    co_map = {i.code: i for i in conflicts.run_conflict_checks(co_probe)}
    assert "VIRTUAL_AUDIO_MIXER" in co_map and co_map["VIRTUAL_AUDIO_MIXER"].level == "info"
    assert "voicemeeter8x64.exe" in co_map["COMPETING_HID_APPS"].summary
    assert "signalrgb.exe" in co_map["COMPETING_HID_APPS"].summary

    # (d) Cold-start USB-after-BT detected in run_conflict_checks (Simple Mode ready=False)
    usb_locked_probe = _FullConflictProbe(
        audio=AudioRoutingSnapshot(probe_available=True, dualsense_render_endpoints=()),
        dongle=DongleProbeStatus(connection_kind="usb_or_dongle", dualsense_usb_count=1),
    )
    conflict_items = conflicts.run_conflict_checks(usb_locked_probe)
    by_code = {i.code: i for i in conflict_items}
    assert "USB_AFTER_BT_AUDIO_LOCKED" in by_code
    usb_bt = by_code["USB_AFTER_BT_AUDIO_LOCKED"]
    assert usb_bt.level == "warn"
    assert usb_bt.recommendation is not None and "10" in usb_bt.recommendation

    # (e) HidHide waiting hint in doctor/checks.py AND run_conflict_checks() when hid_count == 0
    hidhide_probe = _StubSysProbe(hid_devices=[], installed_services={"HidHide"})
    rep_hh = checks.run_diagnostics(hidhide_probe)
    hw_item = next(i for i in rep_hh.items if i.code == "DUALSENSE_HARDWARE")
    assert hw_item.details is not None and hw_item.details.get("hidhide_installed") is True
    assert hw_item.recommendation is not None and "HidHide" in hw_item.recommendation

    # (f) Live transport.open_transport() -> AutoAutomationChains emits HID_OPEN_BLOCKED!
    import dualsense_bridge.transport as tx_pkg
    from dualsense_bridge.core._runtime._auto_chains import AutoAutomationChains
    from dualsense_bridge.transport.base import DeviceInfo

    class _BlockedHid:
        def __init__(self, _dev: DeviceInfo) -> None:
            pass

        def open(self) -> None:
            raise PermissionError("access denied by exclusive lock")

    fake_dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#mock", vid=0x054C, pid=0x0CE6,
        product_name="DualSense", connection_mode="usb",
    )
    tx_mod: Any = tx_pkg
    orig_enum, orig_cls = tx_mod.enumerate_dualsense_hid_devices, tx_mod.Win32HidTransport
    fallback_tx: Any = None
    try:
        tx_mod.enumerate_dualsense_hid_devices = lambda: [fake_dev]
        tx_mod.Win32HidTransport = _BlockedHid
        fallback_tx = tx_pkg.open_transport(prefer_mock=False)
        assert getattr(fallback_tx, "_hid_open_blocked", False) is True
        eng = DualSenseWorkbenchEngine(
            fallback_tx, explicit_mock=False, profile_dir=tmp_path / "profiles"
        )
        chains = AutoAutomationChains(
            eng, prefs_path=tmp_path / "easy_prefs.json", conflict_probe=usb_locked_probe
        )
        def _item_codes(payload: dict[str, object]) -> set[str]:
            raw = payload.get("items")
            assert isinstance(raw, list)
            return {str(it["code"]) for it in raw if isinstance(it, dict)}

        res = chains.evaluate_debounced_conflicts(now=50.0, force=True)
        codes = _item_codes(res)
        assert "HID_OPEN_BLOCKED" in codes and "USB_AFTER_BT_AUDIO_LOCKED" in codes

        # Demo Mode (_explicit_mock=True) clears HID_OPEN_BLOCKED live AND from cached conflicts
        eng.set_explicit_mock(True)
        assert eng.is_hid_open_blocked() is False
        cached_demo = chains.get_cached_conflicts()
        assert "HID_OPEN_BLOCKED" not in _item_codes(cached_demo)
        debounced_demo = chains.evaluate_debounced_conflicts(now=51.0, force=False)
        assert "HID_OPEN_BLOCKED" not in _item_codes(debounced_demo)
        eng.set_explicit_mock(False)
        assert eng.is_hid_open_blocked() is True

        # Unplugging DualSense (empty enumeration on hot-plug discovery) clears stale latch & cache
        from dualsense_bridge.core._runtime import _hid_async

        asyncio.run(
            _hid_async._discover_hotplug_candidate(
                eng,
                lambda: [],
                _BlockedHid,
                require_mode=None,
                exclude_paths=(),
                preferred_serial="",
                preferred_mac="",
            )
        )
        assert eng.is_hid_open_blocked() is False
        assert getattr(fallback_tx, "_hid_open_blocked", False) is False
        assert "HID_OPEN_BLOCKED" not in _item_codes(
            chains.evaluate_debounced_conflicts(now=52.0, force=False)
        )
        res_unplugged = chains.evaluate_debounced_conflicts(now=60.0, force=True)
        assert "HID_OPEN_BLOCKED" not in _item_codes(res_unplugged)
    finally:
        tx_mod.enumerate_dualsense_hid_devices = orig_enum
        tx_mod.Win32HidTransport = orig_cls
        if fallback_tx is not None:
            fallback_tx.close()

    # (g) ru_errors.js (10s PS hold RU + EN_EXACT, live EN translateConflict, ?lang=ru precedence)
    static_dir = pathlib.Path(__file__).resolve().parents[1] / "src/dualsense_bridge/web/static"
    ru_txt = (static_dir / "ru_errors.js").read_text(encoding="utf-8")
    easy_txt = (static_dir / "easy_ui.js").read_text(encoding="utf-8")
    assert "Удерживайте кнопку PS 10 секунд" in ru_txt
    assert "Hold the PS button for 10 seconds" in ru_txt
    assert "easy-waiting-alerts" in easy_txt and "easy-usb-bt-banner" in easy_txt
    assert "HID_OPEN_BLOCKED" in easy_txt and "HIDHIDE_ACTIVE_HINT" in easy_txt

    node_exe = shutil.which("node")
    if node_exe:
        probe_js = (
            "const fs=require('fs'),vm=require('vm');"
            "const run=(lang,search='')=>{"
            "const ctx={URLSearchParams,window:{location:{search},"
            "localStorage:{getItem:()=>lang,setItem:()=>{}},"
            "addEventListener:()=>{},dispatchEvent:()=>{}},document:{documentElement:{lang,"
            "setAttribute:()=>{}},readyState:'loading',addEventListener:()=>{}},"
            "CustomEvent:function(n,o){return{type:n,detail:o&&o.detail};}};"
            "ctx.globalThis=ctx;vm.createContext(ctx);"
            "vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),ctx);"
            "return {ru:ctx.window.DSB_RU,i18n:ctx.window.DSB_I18N};};"
            "const en=run('en'),ru=run('ru'),qru=run('en','?lang=ru');"
            "const stub=(c)=>({code:c,title:'t',summary:'s',recommendation:'r'});"
            "console.log(JSON.stringify({"
            "qruLang:qru.i18n.getLang(),"
            "en1:en.ru.translateConflict(stub('USB_AFTER_BT_AUDIO_LOCKED')),"
            "en2:en.ru.translateConflict(stub('HID_OPEN_BLOCKED')),"
            "en3:en.ru.translateConflict(stub('HIDHIDE_ACTIVE_HINT')),"
            "en4:en.ru.translateConflict(stub('COMPETING_HID_APPS')),"
            "ttlMsg:en.i18n.t('DSX UDP TTL обновлён: 15 с.'),"
            "cliOpt:en.i18n.t('42 с (CLI)'),"
            "pill:en.i18n.t('⚠ Внимание (2)'),"
            "ac:ru.ru.translateError('Protected anti-cheat directory or file blocked in ZIP: EAC')"
            "}));"
        )
        async def _run_node_probe() -> str:
            proc = await asyncio.create_subprocess_exec(
                node_exe,
                "-e",
                probe_js,
                str(static_dir / "ru_errors.js"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=10.0)
            except BaseException:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(OSError):
                    await proc.wait()
                raise
            assert proc.returncode == 0, stderr_b.decode("utf-8", errors="replace")
            return stdout_b.decode("utf-8")

        parsed = json.loads(asyncio.run(_run_node_probe()))
        assert parsed["qruLang"] == "ru"
        assert "10 seconds" in parsed["en1"]["recommendation"]
        assert "exclusive" in parsed["en2"]["summary"].lower()
        assert "HidHide" in parsed["en3"]["title"]
        assert "Competing" in parsed["en4"]["title"]
        assert parsed["ttlMsg"] == "DSX UDP TTL updated: 15 s."
        assert parsed["cliOpt"] == "42 s (CLI)"
        assert parsed["pill"] == "⚠ Attention (2)"
        assert "античит" in parsed["ac"].lower()
        assert "Program Files" not in parsed["ac"]
