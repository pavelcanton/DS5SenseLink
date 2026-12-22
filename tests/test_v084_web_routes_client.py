"""Regression & concurrency tests for DS5SenseLink v0.8.4 Batch F (16 defects, zero mocks).

Covers:
  BUG-004, BUG-005, BUG-014, BUG-016, CONCURRENCY-019, BUG-017, BUG-018,
  CONCURRENCY-003, CONCURRENCY-004, CONCURRENCY-005, CONCURRENCY-006,
  CONCURRENCY-008, CONCURRENCY-010, BUG-022, BUG-027, BUG-031, LEGAL-001.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import contextlib
import ctypes
import http.server
import io
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from dualsense_bridge.core._runtime._pro_settings import resolve_engine_settings_store
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModBridgeMode, ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import InstalledModRecord, ModInstaller
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _client_discovery as cdisc
from dualsense_bridge.web import routes_live
from dualsense_bridge.web.client import (
    BridgeLocalClient,
    ClientValidationError,
    build_overlay_url,
    register_ctl_subparser,
    run_ctl_command,
)
from dualsense_bridge.web.server import create_web_app

WORKTREE_ROOT = pathlib.Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def _exclusive_win32_lock(path: pathlib.Path) -> Iterator[None]:
    """Hold an exclusive Win32 CreateFileW(dwShareMode=0) handle to trigger real WinError 32."""
    if sys.platform != "win32":
        pytest.skip("Win32 exclusive file lock test requires Windows")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    handle = k32.CreateFileW(str(path), 0xC0000000, 0, None, 3, 0x80, None)
    invalid = ctypes.c_void_p(-1).value
    assert handle not in (None, 0, invalid), f"CreateFileW lock failed for {path}"
    try:
        yield
    finally:
        k32.CloseHandle(handle)


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            zf.writestr(rel, content)
    return buf.getvalue()


def _make_mod_entry(
    mod_id: str,
    *,
    games: tuple[str, ...],
    bridge_mode: ModBridgeMode = "direct_hid_yield",
) -> ModCatalogEntry:
    return ModCatalogEntry(
        id=mod_id,
        name=f"Mod {mod_id}",
        tier="github_release",
        category="Adaptive Triggers",
        repo=f"example/{mod_id}",
        version="1.0.0",
        license="MIT",
        trust="community",
        bridge_mode=bridge_mode,
        asset_type="zip",
        release_api_url=f"https://api.github.com/repos/example/{mod_id}/releases/latest",
        page_url=f"https://github.com/example/{mod_id}",
        stars=10,
        games=games,
        requires=(),
        requires_manual_exec=False,
    )


def _make_engine(
    data_dir: pathlib.Path,
    *,
    engine_cls: type[DualSenseWorkbenchEngine] = DualSenseWorkbenchEngine,
    os_build: int = 22631,
) -> DualSenseWorkbenchEngine:
    tx = MockDualSenseTransport()
    tx.open()
    return engine_cls(
        tx,
        profile_dir=data_dir / "profiles",
        explicit_mock=True,
        os_build=os_build,
    )


def _make_app(
    data_dir: pathlib.Path,
    *,
    engine: DualSenseWorkbenchEngine | None = None,
    catalog: ModCatalog | None = None,
    installer: ModInstaller | None = None,
    dsx_server: DsxUdpServer | None = None,
) -> tuple[web.Application, DualSenseWorkbenchEngine, ModDownloader, ModInstaller, CatalogManager]:
    eng = engine if engine is not None else _make_engine(data_dir)
    cat = catalog if catalog is not None else ModCatalog()
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(cat, staging_root=data_dir / "staging")
    inst = (
        installer
        if installer is not None
        else ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    )
    app = create_web_app(
        eng,
        dsx_server=dsx_server,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
        catalog_manager=mgr,
    )
    return app, eng, dl, inst, mgr


async def _csrf_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    token = str(body["data"]["csrf_token"])
    return {
        "Origin": f"http://{client.host}:{client.port}",
        "X-CSRF-Token": token,
        "Content-Type": "application/json",
    }


def _seed_settings_file(engine: DualSenseWorkbenchEngine) -> pathlib.Path:
    engine.persist_pro_feature_config("dsx_udp", {"ttl_seconds": engine.get_dsx_ttl_seconds()})
    st_path = resolve_engine_settings_store(engine).path
    assert st_path.is_file()
    return st_path


def _find_unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_ctl(argv: list[str]) -> tuple[int, str, str]:
    parser = argparse.ArgumentParser(prog="ds5-senselink")
    sub = parser.add_subparsers(dest="command", required=True)
    register_ctl_subparser(sub)
    ns = parser.parse_args(["ctl", *argv])
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = run_ctl_command(ns)
    return rc, out_buf.getvalue(), err_buf.getvalue()


# ---------------------------------------------------------------------------
# BUG-004: Mixed-case game_id normalization in /api/mods/health
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug004_mods_health_mixed_case_game_id_yield_ready(tmp_path: pathlib.Path) -> None:
    """BUG-004: /api/mods/health casefolds game_id and direct_hid_yield_games."""
    data_dir = tmp_path / "data"
    game_dir = tmp_path / "Cyberpunk2077"
    game_dir.mkdir(parents=True)
    entry = _make_mod_entry("cp_mixed_yield", games=("Cyberpunk_2077",))
    cat = ModCatalog(entries=(entry,))
    app, eng, _dl, inst, _mgr = _make_app(data_dir, catalog=cat)
    cat.update_entries([entry])
    inst.stage_local_zip("cp_mixed_yield", "mod.zip", _make_zip_bytes({"mods/cp_mixed.txt": b"ok"}))
    inst.install_staged_zip("cp_mixed_yield", game_dir, game_id="Cyberpunk_2077")

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            # Negative: yield not enabled -> yield_or_dsx_ready must be False
            r0 = await client.get("/api/mods/health?mod_id=cp_mixed_yield")
            assert r0.status == 200
            items0 = (await r0.json())["items"]
            assert len(items0) == 1
            assert items0[0]["yield_or_dsx_ready"] is False

            # Positive: yield enabled under differing case -> True
            eng.toggle_direct_hid_yield_game("CYBERPUNK_2077", True)
            r1 = await client.get("/api/mods/health?mod_id=cp_mixed_yield")
            assert r1.status == 200
            items1 = (await r1.json())["items"]
            assert len(items1) == 1
            assert items1[0]["yield_or_dsx_ready"] is True

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-005: Case-insensitive yield cleanup on /api/mods/rollback-game
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug005_rollback_game_casefold_clears_and_preserves_yield(tmp_path: pathlib.Path) -> None:
    """BUG-005: rollback-game clears mixed-case yield when last mod removed, preserves otherwise."""
    data_dir = tmp_path / "data"
    game_dir = tmp_path / "MixedGame"
    game_dir.mkdir(parents=True)
    mod_a = _make_mod_entry("mod_yield_a", games=("Cyberpunk_2077",))
    mod_b = _make_mod_entry("mod_yield_b", games=("CYBERPUNK_2077",))
    cat = ModCatalog(entries=(mod_a, mod_b))
    app, eng, _dl, inst, _mgr = _make_app(data_dir, catalog=cat)
    cat.update_entries([mod_a, mod_b])
    inst.stage_local_zip("mod_yield_a", "a.zip", _make_zip_bytes({"a.txt": b"mod-a"}))
    inst.stage_local_zip("mod_yield_b", "b.zip", _make_zip_bytes({"b.txt": b"mod-b"}))
    inst.install_staged_zip("mod_yield_a", game_dir, game_id="Cyberpunk_2077")
    inst.install_staged_zip("mod_yield_b", game_dir, game_id="CYBERPUNK_2077")
    eng.toggle_direct_hid_yield_game("cyberpunk_2077", True)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            # Negative case: mod_yield_b stays installed while mod_yield_a is rolled back ->
            # yield must NOT be cleared.
            if sys.platform == "win32":
                with _exclusive_win32_lock(game_dir / "b.txt"):
                    r_part = await client.post(
                        "/api/mods/rollback-game",
                        json={"game_id": "Cyberpunk_2077"},
                        headers=hdrs,
                    )
                    assert r_part.status == 200
                    body_part = await r_part.json()
                    assert body_part["yield_cleared"] is False
                rem_y = eng.get_snapshot()["arbitration"]["direct_hid_yield_games"]
                assert any(g.casefold() == "cyberpunk_2077" for g in rem_y)

            # Positive case: now all direct_hid_yield mods for mixed-case game can roll back ->
            # yield_cleared must be True and game removed from arbitration + prefs.
            r_all = await client.post(
                "/api/mods/rollback-game",
                json={"game_id": "Cyberpunk_2077"},
                headers=hdrs,
            )
            assert r_all.status == 200
            body_all = await r_all.json()
            assert body_all["yield_cleared"] is True
            after_y = eng.get_snapshot()["arbitration"]["direct_hid_yield_games"]
            assert not any(g.casefold() == "cyberpunk_2077" for g in after_y)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-014: Resilient startup seed on locked easy_prefs.json, 503 on explicit write
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug014_startup_seed_survives_locked_easy_prefs_while_writes_503(
    tmp_path: pathlib.Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BUG-014: register_mod_routes seed survives WinError 32; explicit POST still returns 503."""
    if sys.platform != "win32":
        pytest.skip("WinError 32 lock test requires Windows")
    data_dir = tmp_path / "data"
    eng = _make_engine(data_dir)
    ep_store = eng.get_easy_prefs_store()
    ep_store.save_direct_hid_yield_games(["cyberpunk_2077"])
    assert ep_store.path.is_file()

    # Subclass get_auto_chains to simulate a locked prefs read bubbling OSError on startup
    class _LockedSeedEngine(DualSenseWorkbenchEngine):
        def get_auto_chains(self) -> Any:
            raise PermissionError(13, "sharing violation", None, 32)

    eng_locked = _make_engine(data_dir, engine_cls=_LockedSeedEngine)
    with caplog.at_level("WARNING"), _exclusive_win32_lock(ep_store.path):
        app, _eng, _dl, _inst, _mgr = _make_app(data_dir, engine=eng_locked)
        assert app is not None

        async def _verify_write_503() -> None:
            async with TestClient(TestServer(app)) as client:
                hdrs = await _csrf_headers(client)
                resp = await client.post(
                    "/api/easy/games/cyberpunk_2077/yield",
                    json={"enabled": True},
                    headers=hdrs,
                )
                assert resp.status == 503

        asyncio.run(_verify_write_503())

    assert any(
        "Skipping persisted direct_hid_yield_games seed" in r.message for r in caplog.records
    )


# ---------------------------------------------------------------------------
# BUG-016 & CONCURRENCY-019: runtime.json retry, Toolhelp32 PID liveness, ctl wait-ready
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug016_concurrency019_discovery_pid_retry_and_wait_ready(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-016/CONCURRENCY-019: zero OpenProcess, dead-PID ignore, WinError 32 retry & wait."""
    # 1. Static invariant: zero OpenProcess in client discovery & client modules
    for rel in (
        "src/dualsense_bridge/web/_client_discovery.py",
        "src/dualsense_bridge/web/client.py",
    ):
        src = (WORKTREE_ROOT / rel).read_text(encoding="utf-8")
        assert "OpenProcess" not in src
        ast.parse(src)

    data_dir = tmp_path / "rt_data"
    data_dir.mkdir(parents=True)
    rt_path = data_dir / "runtime.json"

    # 2. Real dead PID -> discover_runtime_endpoint returns None
    dead_proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    dead_proc.wait(timeout=10)
    rt_path.write_text(
        json.dumps({"host": "127.0.0.1", "port": 18765, "pid": dead_proc.pid}),
        encoding="utf-8",
    )
    assert cdisc.discover_runtime_endpoint(data_dir=data_dir) is None

    # 3. Real live child PID -> discover_runtime_endpoint returns (host, port)
    live_proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(15)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        rt_path.write_text(
            json.dumps({"host": "127.0.0.1", "port": 18766, "pid": live_proc.pid}),
            encoding="utf-8",
        )
        assert cdisc.discover_runtime_endpoint(data_dir=data_dir) == ("127.0.0.1", 18766)

        # 4. Bounded WinError 32 retry when runtime.json is briefly exclusively locked
        if sys.platform == "win32":
            locked_ready = threading.Event()

            def _hold_brief_lock() -> None:
                with _exclusive_win32_lock(rt_path):
                    locked_ready.set()
                    time.sleep(0.05)

            t = threading.Thread(target=_hold_brief_lock, daemon=True)
            t.start()
            assert locked_ready.wait(timeout=2.0)
            try:
                assert cdisc.discover_runtime_endpoint(data_dir=data_dir) == ("127.0.0.1", 18766)
            finally:
                t.join(timeout=2.0)
    finally:
        live_proc.terminate()
        try:
            live_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            live_proc.kill()
            live_proc.wait(timeout=5)

    # 5. ctl wait-ready re-discovers fresh port when no explicit --host/--port supplied,
    #    and NEVER overrides explicit --port supplied by user.
    class _ReadyHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/state":
                body = json.dumps({"ok": True, "data": {"connected": True}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    srv = http.server.HTTPServer(("127.0.0.1", 0), _ReadyHandler)
    srv_port = int(srv.server_address[1])
    srv_thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05})
    srv_thread.daemon = True
    srv_thread.start()
    try:
        monkeypatch.setenv("DUALSENSE_DATA_DIR", str(data_dir))
        unused_port = _find_unused_loopback_port()
        # Start with stale dead-PID runtime.json pointing to unused_port
        rt_path.write_text(
            json.dumps({"host": "127.0.0.1", "port": unused_port, "pid": dead_proc.pid}),
            encoding="utf-8",
        )

        def _publish_fresh() -> None:
            time.sleep(0.25)
            rt_path.write_text(
                json.dumps({"host": "127.0.0.1", "port": srv_port, "pid": os.getpid()}),
                encoding="utf-8",
            )

        pub = threading.Thread(target=_publish_fresh, daemon=True)
        pub.start()
        try:
            rc, out_txt, err_txt = _run_ctl(
                ["wait-ready", "--wait-timeout", "3.0", "--json"]
            )
        finally:
            pub.join(timeout=2.0)
        assert rc == 0, f"wait-ready failed: {err_txt}"
        assert json.loads(out_txt)["connected"] is True

        # Negative: explicit --port must NEVER be overridden by runtime.json
        rc_neg, _out_neg, _err_neg = _run_ctl(
            [
                "--host", "127.0.0.1",
                "--port", str(unused_port),
                "wait-ready", "--wait-timeout", "0.35",
            ]
        )
        assert rc_neg != 0
    finally:
        srv.shutdown()
        srv.server_close()
        srv_thread.join(timeout=3.0)


# ---------------------------------------------------------------------------
# BUG-017: GET /api/doctor/export passes hid_open_blocked for JSON & Markdown
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug017_doctor_export_propagates_hid_open_blocked(tmp_path: pathlib.Path) -> None:
    """BUG-017: /api/doctor/export includes HID_OPEN_BLOCKED iff engine reports it blocked."""

    class _ToggleBlockedEngine(DualSenseWorkbenchEngine):
        blocked: bool = True

        def is_hid_open_blocked(self) -> bool:
            return self.blocked

    data_dir = tmp_path / "data"
    tx = MockDualSenseTransport()
    tx.open()
    eng = _ToggleBlockedEngine(tx, profile_dir=data_dir / "profiles", explicit_mock=True)
    app, _e, _dl, _inst, _mgr = _make_app(data_dir, engine=eng)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            eng.blocked = True
            r_json = await client.get("/api/doctor/export?format=json")
            assert r_json.status == 200
            body_json = await r_json.json()
            codes = {it["code"] for it in body_json["json"]["report"]["items"]}
            assert "HID_OPEN_BLOCKED" in codes
            assert "HID_OPEN_BLOCKED" in str(body_json["markdown"])

            r_md = await client.get("/api/doctor/export?format=markdown")
            assert r_md.status == 200
            assert "HID_OPEN_BLOCKED" in str((await r_md.json())["markdown"])

            # Negative: when unblocked, HID_OPEN_BLOCKED must be absent
            eng.blocked = False
            r_clear = await client.get("/api/doctor/export?format=json")
            assert r_clear.status == 200
            codes_clear = {
                it["code"] for it in (await r_clear.json())["json"]["report"]["items"]
            }
            assert "HID_OPEN_BLOCKED" not in codes_clear

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-018: POST /api/panic-reset disarms triggers, rumble & layers (+ fallback stub)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug018_panic_reset_endpoint_and_fallback_stub(tmp_path: pathlib.Path) -> None:
    """BUG-018: POST /api/panic-reset disarms engine, rejects non-empty body, handles stubs."""
    data_dir = tmp_path / "data"
    app, eng, _dl, _inst, _mgr = _make_app(data_dir)
    eng.apply_manual_command(
        OutputCommand(
            left_trigger=TriggerEffect(mode="feedback", position=2, strength=6),
            right_trigger=TriggerEffect(mode="weapon", position=2, end_position=6, strength=7),
            motor_left=200,
            motor_right=180,
            enable_rumble=True,
        ),
        label="pre_panic",
    )

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            # Negative: reject unexpected payload keys
            r_bad = await client.post("/api/panic-reset", json={"force": True}, headers=hdrs)
            assert r_bad.status == 400

            r_ok = await client.post("/api/panic-reset", json={}, headers=hdrs)
            assert r_ok.status == 200
            body = await r_ok.json()
            assert body["ok"] is True
            assert body["disarmed"] is True

            snap = eng.get_snapshot()
            out_cmd = snap["output"]
            assert out_cmd["left_trigger"]["mode"] == "off"
            assert out_cmd["right_trigger"]["mode"] == "off"
            assert out_cmd["motor_left"] == 0
            assert out_cmd["motor_right"] == 0

    asyncio.run(_run())

    # Fallback path: minimal duck-typed stub engine without panic_reset/async_panic_reset
    class _MinimalStubEngine:
        def __init__(self) -> None:
            self.stopped_live = False
            self.manual_cmds: list[OutputCommand] = []

        def stop_live_haptics(self) -> None:
            self.stopped_live = True

        def apply_manual_command(self, cmd: OutputCommand, *, label: str = "") -> bytes:
            _ = label
            self.manual_cmds.append(cmd)
            return b"\x05\x00"

    stub = _MinimalStubEngine()
    res = routes_live._fallback_panic_reset_sync(stub)
    assert res["disarmed"] is True
    assert stub.stopped_live is True
    assert len(stub.manual_cmds) == 1
    assert stub.manual_cmds[0].left_trigger is not None
    assert stub.manual_cmds[0].right_trigger is not None
    assert stub.manual_cmds[0].left_trigger.mode == "off"
    assert stub.manual_cmds[0].right_trigger.mode == "off"
    assert stub.manual_cmds[0].motor_left == 0
    assert stub.manual_cmds[0].motor_right == 0


# ---------------------------------------------------------------------------
# CONCURRENCY-003: FW2 power-guardian & led-effects atomic rollback & serialization
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency003_fw2_power_guardian_and_led_effects_rollback(
    tmp_path: pathlib.Path,
) -> None:
    """CONCURRENCY-003: FW2 config routes serialize under policy lock and roll back on 503."""
    data_dir = tmp_path / "data"
    app, eng, _dl, _inst, _mgr = _make_app(data_dir)
    st_path = _seed_settings_file(eng)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            # Establish baseline
            assert (
                await client.post(
                    "/api/power-guardian/config",
                    json={"idle_disarm_seconds": 90.0},
                    headers=hdrs,
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/led-effects/config",
                    json={"mode": "static", "brightness": 0.75},
                    headers=hdrs,
                )
            ).status == 200
            pg_before = dict(eng.get_power_guardian_status()["config"])
            led_before = dict(eng.get_led_effects_status()["config"])
            base_before = getattr(eng, "_led_mode_baseline", None)

            if sys.platform == "win32":
                with _exclusive_win32_lock(st_path):
                    r_pg = await client.post(
                        "/api/power-guardian/config",
                        json={"idle_disarm_seconds": 300.0},
                        headers=hdrs,
                    )
                    assert r_pg.status == 503
                    r_led = await client.post(
                        "/api/led-effects/config",
                        json={"mode": "battery", "brightness": 0.4},
                        headers=hdrs,
                    )
                    assert r_led.status == 503
                assert eng.get_power_guardian_status()["config"] == pg_before
                assert eng.get_led_effects_status()["config"] == led_before
                assert getattr(eng, "_led_mode_baseline", None) == base_before

            # Concurrent updates must leave memory == settings.json
            r1, r2 = await asyncio.gather(
                client.post(
                    "/api/power-guardian/config",
                    json={"idle_disarm_seconds": 120.0},
                    headers=hdrs,
                ),
                client.post(
                    "/api/power-guardian/config",
                    json={"idle_disarm_seconds": 240.0},
                    headers=hdrs,
                ),
            )
            assert r1.status == 200 and r2.status == 200
            disk_pg = resolve_engine_settings_store(eng).load().get("power_guardian", {})
            assert disk_pg.get("idle_disarm_seconds") == (
                eng.get_power_guardian_status()["config"]["idle_disarm_seconds"]
            )

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# CONCURRENCY-004: FW3 four routes atomic rollback & serialization
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency004_fw3_routes_atomic_rollback_and_serialization(
    tmp_path: pathlib.Path,
) -> None:
    """CONCURRENCY-004: FW3 detents, reactive, process-loopback & slot-profile roll back on 503."""
    data_dir = tmp_path / "data"
    app, eng, _dl, _inst, _mgr = _make_app(data_dir)
    st_path = _seed_settings_file(eng)
    profiles = eng.list_profiles()
    alt_profile = next(p.id for p in profiles if p.id != eng.default_profile_id)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            td_before = dict(eng.get_trigger_detents_status()["config"])
            rt_before = dict(eng.get_reactive_triggers_status()["config"])
            af_before = dict(eng.get_auto_follow_config())
            def_before = eng.default_profile_id

            if sys.platform == "win32":
                with _exclusive_win32_lock(st_path):
                    assert (
                        await client.post(
                            "/api/trigger-detents/config",
                            json={"enabled": True, "strength": 0.85},
                            headers=hdrs,
                        )
                    ).status == 503
                    assert (
                        await client.post(
                            "/api/triggers/reactive",
                            json={"enabled": True, "ads_l2_threshold": 150},
                            headers=hdrs,
                        )
                    ).status == 503
                    assert (
                        await client.post(
                            "/api/audio/process-loopback",
                            json={"auto_follow": True},
                            headers=hdrs,
                        )
                    ).status == 503
                    assert (
                        await client.post(
                            "/api/controllers/slot-profile",
                            json={"slot_id": 0, "profile_id": alt_profile},
                            headers=hdrs,
                        )
                    ).status == 503
                assert eng.get_trigger_detents_status()["config"] == td_before
                assert eng.get_reactive_triggers_status()["config"] == rt_before
                assert eng.get_auto_follow_config() == af_before
                assert eng.default_profile_id == def_before

            # Concurrent reactive updates serialize so memory == disk
            r_a, r_b = await asyncio.gather(
                client.post(
                    "/api/triggers/reactive",
                    json={"ads_l2_threshold": 110},
                    headers=hdrs,
                ),
                client.post(
                    "/api/triggers/reactive",
                    json={"ads_l2_threshold": 170},
                    headers=hdrs,
                ),
            )
            assert r_a.status == 200 and r_b.status == 200
            disk_rt = resolve_engine_settings_store(eng).load().get("reactive_triggers", {})
            assert disk_rt.get("ads_l2_threshold") == (
                eng.get_reactive_triggers_status()["config"]["ads_l2_threshold"]
            )

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# CONCURRENCY-005: /api/dsx/config and /api/settings/reset atomic rollback
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency005_dsx_config_and_settings_reset_atomic_rollback(
    tmp_path: pathlib.Path,
) -> None:
    """CONCURRENCY-005: DSX config and settings reset serialize and roll back all stores on 503."""
    data_dir = tmp_path / "data"
    eng = _make_engine(data_dir)
    dsx = DsxUdpServer(eng)
    app, _e, _dl, _inst, _mgr = _make_app(data_dir, engine=eng, dsx_server=dsx)
    st_path = _seed_settings_file(eng)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            assert (
                await client.post("/api/dsx/config", json={"ttl_seconds": 12.0}, headers=hdrs)
            ).status == 200
            assert dsx.ttl_seconds == 12.0
            assert eng.get_dsx_ttl_seconds() == 12.0

            if sys.platform == "win32":
                with _exclusive_win32_lock(st_path):
                    r_dsx_fail = await client.post(
                        "/api/dsx/config", json={"ttl_seconds": 45.0}, headers=hdrs
                    )
                    assert r_dsx_fail.status == 503
                assert dsx.ttl_seconds == 12.0
                assert eng.get_dsx_ttl_seconds() == 12.0

            # Seed easy_prefs chords + Pro setting, then lock easy_prefs during /api/settings/reset
            assert (
                await client.post(
                    "/api/hardware-deck/config", json={"chords_enabled": True}, headers=hdrs
                )
            ).status == 200
            ep_path = eng.get_easy_prefs_store().path
            assert ep_path.is_file()
            settings_before = st_path.read_bytes()
            ep_before = ep_path.read_bytes()

            if sys.platform == "win32":
                with _exclusive_win32_lock(ep_path):
                    r_rst_fail = await client.post(
                        "/api/settings/reset", json={}, headers=hdrs
                    )
                    assert r_rst_fail.status == 503
                assert eng.get_dsx_ttl_seconds() == 12.0
                assert st_path.read_bytes() == settings_before
                assert ep_path.read_bytes() == ep_before

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# CONCURRENCY-006: /api/audio/haptics, /api/audio/mic-dsp, /api/audio-trigger rollback
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency006_audio_haptics_mic_dsp_and_audio_trigger_rollback(
    tmp_path: pathlib.Path,
) -> None:
    """CONCURRENCY-006: Audio config routes roll back memory & disk on 503 persistence error."""
    data_dir = tmp_path / "data"
    app, eng, _dl, _inst, _mgr = _make_app(data_dir)
    st_path = _seed_settings_file(eng)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            assert (
                await client.post(
                    "/api/audio/haptics", json={"crossover_hz": 175.0}, headers=hdrs
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/audio/mic-dsp", json={"enabled": True, "boost_db": 6.0}, headers=hdrs
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/audio-trigger", json={"enabled": True, "strength": 5}, headers=hdrs
                )
            ).status == 200

            hap_before = eng.get_snapshot()["audio"]["haptics_config"]
            mic_before = eng.get_snapshot()["audio"]["mic_dsp_config"]
            a2t_before = dict(eng.get_audio_trigger_status()["config"])

            if sys.platform == "win32":
                with _exclusive_win32_lock(st_path):
                    assert (
                        await client.post(
                            "/api/audio/haptics", json={"crossover_hz": 310.0}, headers=hdrs
                        )
                    ).status == 503
                    assert (
                        await client.post(
                            "/api/audio/mic-dsp", json={"boost_db": 18.0}, headers=hdrs
                        )
                    ).status == 503
                    assert (
                        await client.post(
                            "/api/audio-trigger", json={"strength": 8}, headers=hdrs
                        )
                    ).status == 503
                assert eng.get_snapshot()["audio"]["haptics_config"] == hap_before
                assert eng.get_snapshot()["audio"]["mic_dsp_config"] == mic_before
                assert eng.get_audio_trigger_status()["config"] == a2t_before

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# CONCURRENCY-008: Smart install cancellation shields, drains & rolls back files
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency008_smart_install_cancel_drains_and_rolls_back(tmp_path: pathlib.Path) -> None:
    """CONCURRENCY-008: Cancelling smart-install drains worker and uninstalls orphaned files."""
    data_dir = tmp_path / "data"
    game_dir = tmp_path / "GameDir"
    game_dir.mkdir(parents=True)
    entry = _make_mod_entry("cancel_yield_mod", games=("cancel_game",))
    cat = ModCatalog(entries=(entry,))
    entered = threading.Event()
    release = threading.Event()
    worker_done = threading.Event()

    class _BlockingInstaller(ModInstaller):
        def install_staged_zip(
            self,
            mod_id: str,
            target_game_dir: pathlib.Path,
            *,
            version: str | None = None,
            game_id: str = "",
            expected_zip_sha256: str | None = None,
            _update_tx_token: str | None = None,
        ) -> InstalledModRecord:
            entered.set()
            release.wait(timeout=5.0)
            try:
                return super().install_staged_zip(
                    mod_id,
                    target_game_dir,
                    version=version,
                    game_id=game_id,
                    expected_zip_sha256=expected_zip_sha256,
                    _update_tx_token=_update_tx_token,
                )
            finally:
                worker_done.set()

    inst = _BlockingInstaller(
        staging_root=data_dir / "staging", backup_root=data_dir / "backups"
    )
    app, eng, dl, _i, _mgr = _make_app(data_dir, catalog=cat, installer=inst)
    cat.update_entries([entry])
    _ = app
    inst.stage_local_zip(
        "cancel_yield_mod", "mod.zip", _make_zip_bytes({"plugins/orphan.dll": b"payload"})
    )

    async def _run() -> None:
        from dualsense_bridge.web._easy_models import SmartModInstallRequest
        from dualsense_bridge.web.routes_easy import _run_smart_install

        req = SmartModInstallRequest(mod_id="cancel_yield_mod", game_id="cancel_game")
        task = asyncio.create_task(_run_smart_install(entry, req, game_dir, dl, inst, cat))
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.01)
        assert entered.is_set()
        task.cancel()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run())
    assert worker_done.is_set()
    assert inst.list_installed() == []
    assert not (game_dir / "plugins" / "orphan.dll").exists()
    assert eng.get_snapshot()["arbitration"]["direct_hid_yield_games"] == []


# ---------------------------------------------------------------------------
# CONCURRENCY-010: /api/audio/live/stop offloads get_auto_chains off event loop
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency010_live_stop_offloads_get_auto_chains(tmp_path: pathlib.Path) -> None:
    """CONCURRENCY-010: Blocking get_auto_chains in /api/audio/live/stop does not stall loop."""

    class _SlowChainsEngine(DualSenseWorkbenchEngine):
        def get_auto_chains(self) -> Any:
            time.sleep(0.18)
            return super().get_auto_chains()

    data_dir = tmp_path / "data"
    eng = _make_engine(data_dir, engine_cls=_SlowChainsEngine)
    app, _e, _dl, _inst, _mgr = _make_app(data_dir, engine=eng)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            gaps_ms: list[float] = []
            stop_hb = False

            async def _heartbeat() -> None:
                prev = time.perf_counter()
                while not stop_hb:
                    await asyncio.sleep(0.01)
                    now = time.perf_counter()
                    gaps_ms.append((now - prev) * 1000.0)
                    prev = now

            hb_task = asyncio.create_task(_heartbeat())
            try:
                resp = await client.post("/api/audio/live/stop", json={}, headers=hdrs)
                assert resp.status == 200
            finally:
                stop_hb = True
                await hb_task
            assert gaps_ms, "Expected heartbeat samples during live stop"
            assert max(gaps_ms) < 100.0, f"Event loop stalled for {max(gaps_ms):.1f}ms"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-022: Strict JSON validation in backup import & BridgeLocalClient._raw_request
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug022_strict_backup_json_and_client_serialization_errors(tmp_path: pathlib.Path) -> None:
    """BUG-022: Reject NaN/Infinity/depth>64 in read_backup_file_safe; wrap client dumps errors."""
    for idx, payload in enumerate(
        (
            '{"v": NaN}',
            '{"v": Infinity}',
            '{"v": -Infinity}',
            '{"v": 1e500}',
            '{"v": ' + ("[" * 65) + "1" + ("]" * 65) + "}",
            '{"v": ' + ("[" * 2500) + "1" + ("]" * 2500) + "}",
        )
    ):
        bad_file = tmp_path / f"bad_{idx}.json"
        bad_file.write_text(payload, encoding="utf-8")
        with pytest.raises(ClientValidationError):
            cdisc.read_backup_file_safe(bad_file)

    bad_cli = tmp_path / "bad_cli.json"
    bad_cli.write_text('{"schema_version": NaN}', encoding="utf-8")
    rc, _out, _err = _run_ctl(["backup", "import", str(bad_cli)])
    assert rc == 2

    # BridgeLocalClient._raw_request wraps non-finite & unserializable payloads as validation error
    client = BridgeLocalClient("127.0.0.1", _find_unused_loopback_port(), timeout=0.5)
    for bad_body in ({"val": float("nan")}, {"val": float("inf")}, {"val": object()}):
        with pytest.raises(ClientValidationError):
            client._raw_request("POST", "/api/settings", payload=bad_body)


# ---------------------------------------------------------------------------
# BUG-027: GET /api/settings preserves on-disk schema_version
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug027_get_settings_preserves_disk_schema_version(tmp_path: pathlib.Path) -> None:
    """BUG-027: GET /api/settings defaults schema_version to 1 and preserves custom disk value."""
    data_dir = tmp_path / "data"
    app, eng, _dl, _inst, _mgr = _make_app(data_dir)
    st_store = resolve_engine_settings_store(eng)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            r_def = await client.get("/api/settings")
            assert r_def.status == 200
            assert (await r_def.json())["settings"]["schema_version"] == 1

            st_store.path.parent.mkdir(parents=True, exist_ok=True)
            st_store.path.write_text(
                json.dumps({"schema_version": 999, "default_profile": "fps_competitive"}),
                encoding="utf-8",
            )
            r_custom = await client.get("/api/settings")
            assert r_custom.status == 200
            assert (await r_custom.json())["settings"]["schema_version"] == 999

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-031: build_overlay_url and ctl overlay-url allowlisted show & show_exe
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug031_overlay_url_show_and_show_exe_options() -> None:
    """BUG-031: build_overlay_url & ctl overlay-url emit allowlisted show/show_exe & reject bad."""
    assert (
        build_overlay_url("127.0.0.1", 8765, show="triggers,haptics,pad", show_exe="1")
        == "http://127.0.0.1:8765/overlay?show_exe=1&show=triggers,haptics,pad"
    )
    assert (
        build_overlay_url("127.0.0.1", 8765, show=["gyro", "battery", "gyro"], show_exe=True)
        == "http://127.0.0.1:8765/overlay?show_exe=1&show=gyro,battery"
    )
    assert (
        build_overlay_url("127.0.0.1", 8765, show=None, show_exe=False)
        == "http://127.0.0.1:8765/overlay"
    )

    bad_shows: tuple[Any, ...] = ("", "bogus", "triggers,invalid", "triggers&evil=1", 123)
    for bad_show in bad_shows:
        with pytest.raises(ClientValidationError):
            build_overlay_url("127.0.0.1", 8765, show=bad_show)

    bad_exes: tuple[Any, ...] = ("2", "yes", "true", 1)
    for bad_exe in bad_exes:
        with pytest.raises(ClientValidationError):
            build_overlay_url("127.0.0.1", 8765, show_exe=bad_exe)

    rc_ok, out_ok, _err_ok = _run_ctl(
        [
            "--host", "127.0.0.1", "--port", "8765",
            "overlay-url", "--show", "triggers,pad", "--show-exe", "1", "--json",
        ]
    )
    assert rc_ok == 0
    assert (
        json.loads(out_ok)["url"]
        == "http://127.0.0.1:8765/overlay?show_exe=1&show=triggers,pad"
    )

    rc_bad, _out_bad, _err_bad = _run_ctl(
        ["--host", "127.0.0.1", "--port", "8765", "overlay-url", "--show", "triggers,badtok"]
    )
    assert rc_bad == 2


# ---------------------------------------------------------------------------
# LEGAL-001: GET /api/legal/notices endpoint
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_legal001_get_legal_notices_endpoint(tmp_path: pathlib.Path) -> None:
    """LEGAL-001: GET /api/legal/notices returns LICENSE, NOTICE, THIRD_PARTY_LICENSES, combined."""
    data_dir = tmp_path / "data"
    app, _eng, _dl, _inst, _mgr = _make_app(data_dir)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/api/legal/notices")
            assert resp.status == 200
            body = await resp.json()
            assert body["ok"] is True
            for key in ("license", "notice", "third_party_licenses", "combined"):
                assert isinstance(body[key], str) and len(body[key].strip()) > 20
                assert body["data"][key] == body[key]
            assert "MIT" in body["license"]
            assert "propcache" in body["notice"]
            assert "yarl" in body["notice"]
            assert body["license"] in body["combined"]
            assert body["notice"] in body["combined"]

            # Negative: unexpected query params rejected with 400
            r_bad = await client.get("/api/legal/notices?unexpected=1")
            assert r_bad.status == 400

    asyncio.run(_run())
