"""Wave 4A Builder 2 — v0.6.4 HiDPI Tray Icon, RU Menu, Mutex, Power Events, Clipboard & ctl."""

from __future__ import annotations

import argparse
import ast
import ctypes
import json
import os
import pathlib
import struct
import threading
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge import _cli_runtime as cr
from dualsense_bridge.core._runtime import _tray_icon as ti
from dualsense_bridge.core._runtime._easy_preset import get_autostart_audit
from dualsense_bridge.core._runtime._power_events import (
    Win32PowerEventsWatcher,
    apply_engine_resume,
    apply_engine_suspend,
    register_wts_session_notifications,
    unregister_wts_session_notifications,
)
from dualsense_bridge.core._runtime._win32_clipboard import copy_text_to_clipboard
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.win32_tray import (
    POINT,
    TrayCallbacks,
    TrayState,
    format_tray_tooltip,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import client as wc


def test_t1_win01_hidpi_png_tray_icons_all_statuses_and_cache_zero_leak() -> None:
    statuses: tuple[ti.TrayVisualStatus, ...] = (
        "standby", "usb", "bt", "haptics", "paused", "low_battery"
    )
    rendered_dark: dict[str, bytes] = {}
    for st in statuses:
        png_d = ti.render_tray_icon_png(st, light_theme=False, size=32)
        png_l = ti.render_tray_icon_png(st, light_theme=True, size=32)
        assert png_d.startswith(b"\x89PNG\r\n\x1a\n")
        assert b"IHDR" in png_d and b"IDAT" in png_d and b"IEND" in png_d
        w, h = struct.unpack(">II", png_d[16:24])
        assert (w, h) == (32, 32)
        assert png_d != png_l
        rendered_dark[st] = png_d
    assert len(set(rendered_dark.values())) == len(statuses)

    # Verify visual status resolution across all 6 states
    assert ti.resolve_tray_visual_status(TrayState(connected=False)) == "standby"
    assert ti.resolve_tray_visual_status(
        TrayState(connected=False, connection_mode="mock")
    ) == "standby"
    assert ti.resolve_tray_visual_status(
        TrayState(manual_pause=True, connected=True, connection_mode="usb")
    ) == "paused"
    assert ti.resolve_tray_visual_status(
        TrayState(yield_active=True, connected=True, connection_mode="usb")
    ) == "paused"
    assert ti.resolve_tray_visual_status(
        TrayState(low_battery=True, connected=True, connection_mode="bluetooth")
    ) == "low_battery"
    assert ti.resolve_tray_visual_status(
        TrayState(live_haptics_running=True, connected=True, connection_mode="usb")
    ) == "haptics"
    assert ti.resolve_tray_visual_status(
        TrayState(connected=True, connection_mode="usb")
    ) == "usb"
    assert ti.resolve_tray_visual_status(
        TrayState(connected=True, connection_mode="bluetooth")
    ) == "bt"

    created: list[int] = []
    destroyed: list[int] = []
    next_h = [1000]

    def _create_icon(*_a: Any) -> int:
        next_h[0] += 1
        created.append(next_h[0])
        return next_h[0]

    def _destroy_icon(h: int) -> int:
        destroyed.append(h)
        return 1

    u32 = SimpleNamespace(
        CreateIconFromResourceEx=_create_icon,
        DestroyIcon=_destroy_icon,
        LoadIconW=lambda _i, _id: 999,
    )
    libs = SimpleNamespace(user32=u32, shell32=None)
    cache = ti.TrayIconCache(icon_size=32)
    h1 = cache.get_icon(libs, "usb", light_theme=False)
    h1_again = cache.get_icon(libs, "usb", light_theme=False)
    h2 = cache.get_icon(libs, "bt", light_theme=True)
    assert h1 == h1_again and h1 != h2
    assert len(created) == 2
    cache.destroy_all(u32)
    assert sorted(destroyed) == sorted(created)


def test_cj17_cj49_w2bug09_ru_menu_checked_eco_standby_grayed_and_tpm_bottomalign() -> None:
    appended: list[tuple[int, int, str]] = []
    defaults: list[int] = []
    tpm_flags: list[int] = []
    next_menu = [50]

    def _create_popup() -> int:
        next_menu[0] += 1
        return next_menu[0]

    def _append_menu(_hmenu: int, flags: int, item_id: int, label: str | None) -> int:
        appended.append((flags, int(item_id), str(label or "")))
        return 1

    def _set_default(_hmenu: int, cmd: int, _by_pos: int) -> int:
        defaults.append(cmd)
        return 1

    def _track_popup(_hmenu: int, flags: int, *_rest: Any) -> int:
        tpm_flags.append(flags)
        return 0

    u32 = SimpleNamespace(
        CreatePopupMenu=_create_popup,
        AppendMenuW=_append_menu,
        SetMenuDefaultItem=_set_default,
        GetCursorPos=lambda _pt: 1,
        SetForegroundWindow=lambda _hwnd: 1,
        TrackPopupMenuEx=_track_popup,
        PostMessageW=lambda *_a: 1,
        DestroyMenu=lambda _hm: 1,
    )
    # CJ-17: auto_eco_enabled=True while eco_active=False (90% battery) -> Эко-режим CHECKED!
    # W2-BUG-09: Standby (connected=False) -> Живая аудио-хаптика GRAYED!
    st = TrayState(
        connected=False, connection_mode="mock",
        battery_percent=90, eco_active=False, auto_eco_enabled=True, manual_pause=True,
    )
    pt = POINT(100, 200)
    ti.show_tray_context_menu(
        u32, 1, pt, st, TrayCallbacks(), safe_call=lambda _l, fn, *a: fn(*a) if fn else None,
    )
    assert tpm_flags and (tpm_flags[0] & ti.TPM_BOTTOMALIGN) == ti.TPM_BOTTOMALIGN
    assert defaults == [ti.MENU_OPEN_UI]
    eco_rows = [r for r in appended if r[1] == ti.MENU_TOGGLE_ECO]
    assert eco_rows and (eco_rows[0][0] & ti.MF_CHECKED) == ti.MF_CHECKED
    live_rows = [r for r in appended if r[1] == ti.MENU_TOGGLE_LIVE_HAPTICS]
    assert live_rows and (live_rows[0][0] & ti.MF_GRAYED) == ti.MF_GRAYED
    pause_rows = [r for r in appended if r[1] == ti.MENU_TOGGLE_PAUSE]
    assert pause_rows and (pause_rows[0][0] & ti.MF_CHECKED) == ti.MF_CHECKED

    tip = format_tray_tooltip(st)
    assert "DS5SenseLink" in tip and len(tip) <= 127


@allow_mock("WAIVER-081")
def test_t1_win03_power_events_suspend_resume_debounce_and_wts(tmp_path: pathlib.Path) -> None:
    events: list[str] = []
    registered: list[int] = []
    unregistered: list[int] = []

    def _reg(_flags: int, _params: Any, out_handle: Any) -> int:
        out_handle._obj.value = 777
        registered.append(777)
        return 0

    def _unreg(handle: Any) -> int:
        unregistered.append(int(handle.value if hasattr(handle, "value") else handle))
        return 0

    powrprof = SimpleNamespace(
        PowerRegisterSuspendResumeNotification=_reg,
        PowerUnregisterSuspendResumeNotification=_unreg,
    )
    done = threading.Event()

    def _on_resume() -> None:
        events.append("resume")
        done.set()

    watcher = Win32PowerEventsWatcher(
        on_suspend=lambda: events.append("suspend"),
        on_resume=_on_resume,
        resume_debounce_s=0.04,
        _powrprof=powrprof,
    )
    assert watcher.start() is True
    assert registered == [777]
    watcher.handle_power_event(0x0004)
    watcher.handle_power_event(0x0012)
    watcher.handle_power_event(0x0007)
    assert done.wait(timeout=1.5)
    time.sleep(0.05)
    assert events == ["suspend", "resume"]
    watcher.stop()
    assert unregistered == [777]

    wts = SimpleNamespace(
        WTSRegisterSessionNotification=lambda _h, _f: 1,
        WTSUnRegisterSessionNotification=lambda _h: 1,
    )
    assert register_wts_session_notifications(1234, _wtsapi32=wts) is True
    assert unregister_wts_session_notifications(1234, _wtsapi32=wts) is True

    eng = DualSenseWorkbenchEngine(MockDualSenseTransport(), profile_dir=tmp_path / "p")
    apply_engine_suspend(eng)
    apply_engine_resume(eng)


def test_t1_win05_clipboard_copy_and_error_path_globalfree_zero_leak() -> None:
    freed: list[int] = []
    set_data_calls: list[tuple[int, int]] = []
    mem_buf = ctypes.create_unicode_buffer(64)
    ptr_val = ctypes.addressof(mem_buf)

    def _gfree(h: int) -> int:
        freed.append(h)
        return 0

    def _set_clip(fmt: int, h: int) -> int:
        set_data_calls.append((fmt, h))
        return h

    k32_ok = SimpleNamespace(
        GlobalAlloc=lambda _f, _sz: ptr_val,
        GlobalLock=lambda _h: ptr_val,
        GlobalUnlock=lambda _h: 1,
        GlobalFree=_gfree,
    )
    u32_ok = SimpleNamespace(
        OpenClipboard=lambda _h: 1,
        EmptyClipboard=lambda: 1,
        SetClipboardData=_set_clip,
        CloseClipboard=lambda: 1,
    )
    assert copy_text_to_clipboard("Hello DualSense", _user32=u32_ok, _kernel32=k32_ok) is True
    assert set_data_calls and set_data_calls[0][0] == 13  # CF_UNICODETEXT
    assert freed == []

    # When SetClipboardData fails (returns 0), MUST call GlobalFree to avoid memory leak!
    u32_fail = SimpleNamespace(
        OpenClipboard=lambda _h: 1,
        EmptyClipboard=lambda: 1,
        SetClipboardData=lambda _fmt, _h: 0,
        CloseClipboard=lambda: 1,
    )
    assert copy_text_to_clipboard("Leak check", _user32=u32_fail, _kernel32=k32_ok) is False
    assert freed == [ptr_val]


@allow_mock("WAIVER-082")
def test_cj50_t1_win02_mutex_runtime_json_zero_pii_and_fast_handoff(
    tmp_path: pathlib.Path,
) -> None:
    name = cr.compute_instance_mutex_name(tmp_path)
    assert name.startswith("Local\\DualSenseBridge_v1_")
    assert len(name) == len("Local\\DualSenseBridge_v1_") + 16

    closed: list[int] = []
    err_state = [0]

    def _create_mutex(_sec: Any, _own: int, _nm: str) -> int:
        return 5001

    def _close_handle(h: int) -> int:
        closed.append(h)
        return 1

    k32 = SimpleNamespace(CreateMutexW=_create_mutex, CloseHandle=_close_handle)
    m1 = cr.SingleInstanceMutex(
        data_dir=tmp_path, _kernel32=k32, _get_last_error=lambda: err_state[0], _platform="win32",
    )
    assert m1.acquire() is True

    # Second instance sees ERROR_ALREADY_EXISTS (183) -> returns False and closes handle!
    err_state[0] = 183
    m2 = cr.SingleInstanceMutex(
        data_dir=tmp_path, _kernel32=k32, _get_last_error=lambda: err_state[0], _platform="win32",
    )
    assert m2.acquire() is False
    assert closed == [5001]
    m1.release()
    assert closed == [5001, 5001]

    # Atomic Zero-PII runtime.json (uses live os.getpid() per BUG-016/CONCURRENCY-019)
    p = cr.write_runtime_state("127.0.0.1", 8799, pid=os.getpid(), data_dir=tmp_path)
    assert p is not None and p.is_file()
    raw_txt = p.read_text(encoding="utf-8")
    parsed = json.loads(raw_txt)
    assert set(parsed.keys()) <= {"schema", "pid", "host", "port", "started_at", "version"}
    assert "Users" not in raw_txt and "token" not in raw_txt.lower()
    assert wc.discover_runtime_endpoint(data_dir=tmp_path) == ("127.0.0.1", 8799)

    opened: list[str] = []
    t0 = time.perf_counter()
    with patch.object(cr, "probe_existing_bridge_instance", return_value=True):
        assert cr.handoff_to_running_instance(
            "127.0.0.1", 8765, open_browser=True,
            open_url=lambda u: opened.append(u), data_dir=tmp_path,
        ) is True
    assert (time.perf_counter() - t0) < 0.05
    assert opened == ["http://127.0.0.1:8799"]
    cr.remove_runtime_state(data_dir=tmp_path)
    assert not p.exists()


def test_t1_win04_autostart_audit_startup_approved_readonly(tmp_path: pathlib.Path) -> None:
    exe_file = tmp_path / "DualSenseBridge.exe"
    exe_file.write_bytes(b"MZ")
    writes: list[str] = []

    class _FakeKey:
        def __init__(self, path: str) -> None:
            self.path = path

        def __enter__(self) -> _FakeKey:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    def _open_key(_root: Any, subkey: str, *_a: Any) -> _FakeKey:
        return _FakeKey(subkey)

    def _query_val(key: _FakeKey, name: str) -> tuple[Any, int]:
        if "StartupApproved" in key.path:
            return (bytes([0x03]) + b"\x00" * 11, 3)
        if name == "DualSenseBridge":
            return (f'"{exe_file}" serve --tray --port 8765', 1)
        raise FileNotFoundError(name)

    def _set_val(*_a: Any) -> None:
        writes.append("write")

    fake_winreg = SimpleNamespace(
        HKEY_CURRENT_USER=1,
        KEY_READ=1,
        OpenKey=_open_key,
        QueryValueEx=_query_val,
        SetValueEx=_set_val,
    )
    audit = get_autostart_audit(
        executable=str(exe_file), _platform="win32", _winreg_mod=fake_winreg,
    )
    assert audit["enabled"] is True
    assert audit["disabled_in_task_manager"] is True
    assert audit["stale_path"] is False
    assert audit["port"] == 8765
    assert writes == []


@allow_mock("WAIVER-082")
def test_t1_win06_ctl_cli_pack_overlay_url_soft_fail_and_stdlib_only(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str],
) -> None:
    src = pathlib.Path("src/dualsense_bridge/web/client.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported.isdisjoint({"aiohttp", "pydantic", "fastapi", "httpx"})

    url = wc.build_overlay_url(
        "127.0.0.1", 8765, layout="compact", theme="chroma",
        blur="0", opacity="75", scale="125", hide_offline="1", lang="ru",
    )
    assert url.startswith("http://127.0.0.1:8765/overlay?")
    assert all(tok in url for tok in ("layout=compact", "theme=chroma", "blur=0", "lang=ru"))
    with pytest.raises(wc.ClientValidationError):
        wc.build_overlay_url("127.0.0.1", 8765, theme="neon_xss")

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    wc.register_ctl_subparser(sub)

    args_ov = parser.parse_args(["ctl", "overlay-url", "--layout", "bar", "--theme", "esports"])
    assert wc.run_ctl_command(args_ov) == 0
    assert "layout=bar" in capsys.readouterr().out

    args_sf = parser.parse_args(["ctl", "--port", "59991", "--soft-fail", "pause"])
    with patch.object(
        wc.BridgeLocalClient, "post", side_effect=wc.ClientTransportError("offline")
    ):
        assert wc.run_ctl_command(args_sf) == 0

    calls: list[tuple[str, str]] = []

    def _fake_get(self: Any, path: str, **_kw: Any) -> dict[str, Any]:
        calls.append(("GET", path))
        if path == "/api/easy/status":
            return {"ok": True, "data": {"easy": {"preset": "auto"}}}
        if path == "/api/status":
            return {"ok": True, "data": {"audio": {"live_haptics": {"running": False}}}}
        if path.startswith("/api/doctor/export"):
            return {"ok": True, "data": {"markdown": "# DualSense Doctor\nZero-PII"}}
        return {"ok": True, "data": {}}

    def _fake_post(self: Any, path: str, _payload: Any = None, **_kw: Any) -> dict[str, Any]:
        calls.append(("POST", path))
        return {"ok": True, "data": {"manual_pause": True}}

    with (
        patch.object(wc.BridgeLocalClient, "get", _fake_get),
        patch.object(wc.BridgeLocalClient, "post", _fake_post),
    ):
        assert wc.run_ctl_command(parser.parse_args(["ctl", "pause"])) == 0
        assert wc.run_ctl_command(parser.parse_args(["ctl", "resume"])) == 0
        assert wc.run_ctl_command(parser.parse_args(["ctl", "easy", "cycle", "--prev"])) == 0
        assert wc.run_ctl_command(parser.parse_args(["ctl", "haptics", "toggle"])) == 0
        assert wc.run_ctl_command(parser.parse_args(["ctl", "doctor", "--markdown"])) == 0
        out = capsys.readouterr().out
        assert "# DualSense Doctor" in out
    assert ("POST", "/api/bridge/pause") in calls
    assert ("POST", "/api/easy/preset") in calls
    assert ("POST", "/api/audio/live/start") in calls
    assert any(p.startswith("/api/doctor/export") for _, p in calls)


def test_b3_block05_bind_serve_site_partial_failure_cleans_up_runtime_and_watcher(
    tmp_path: pathlib.Path,
) -> None:
    import asyncio

    from dualsense_bridge import cli as cli_mod

    rt_path = tmp_path / "runtime.json"
    stopped: list[bool] = []
    fake_pw = SimpleNamespace(stop=lambda: stopped.append(True))

    async def _boom_tray(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("tray failed")

    fake_site = SimpleNamespace(
        start=lambda: asyncio.sleep(0),
        _server=SimpleNamespace(sockets=[]),
    )

    @allow_mock("WAIVER-082")
    async def _run() -> None:
        with (
            patch("aiohttp.web.TCPSite", return_value=fake_site),
            patch.object(cli_mod, "_verify_bound_sockets", return_value=8765),
            patch.object(cli_mod, "_announce_server_ready", return_value="http://127.0.0.1:8765"),
            patch.object(cli_mod, "_start_tray_controller", side_effect=_boom_tray),
            patch.object(cr, "user_data_dir", return_value=tmp_path),
            patch.object(cr, "start_power_events_watcher", return_value=fake_pw),
        ):
            tx = MockDualSenseTransport()
            eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p")
            with pytest.raises(RuntimeError, match="tray failed"):
                await cli_mod._bind_serve_site(
                    SimpleNamespace(),  # type: ignore[arg-type]
                    tx, eng, host="127.0.0.1", port=8765, open_browser=False,
                    enable_tray=True, shutdown_event=asyncio.Event(), tray_backend=None,
                )

    asyncio.run(_run())
    assert stopped == [True]
    assert not rt_path.exists()


def test_j1b_discover_runtime_endpoint_rejects_junction_oversize_and_overflow(
    tmp_path: pathlib.Path,
) -> None:
    import sys

    # 1. Oversized runtime.json (>4096 bytes) rejected via bounded read
    big_dir = tmp_path / "big"
    big_dir.mkdir()
    (big_dir / "runtime.json").write_bytes(b"{" + b" " * 5000 + b"}")
    assert wc.discover_runtime_endpoint(data_dir=big_dir) is None

    # 2. Live Windows NTFS junction refusal (non-admin _winapi.CreateJunction)
    if sys.platform == "win32":
        import _winapi

        ext_dir = tmp_path / "external_runtime"
        ext_dir.mkdir()
        (ext_dir / "runtime.json").write_text(
            json.dumps({"host": "127.0.0.1", "port": 9999}), encoding="utf-8"
        )
        junc_dir = tmp_path / "junc_data_dir"
        _winapi.CreateJunction(str(ext_dir), str(junc_dir))
        try:
            assert wc.discover_runtime_endpoint(data_dir=junc_dir) is None
        finally:
            junc_dir.rmdir()

    # 3. OverflowError & invalid poll_interval_s converted cleanly to ClientValidationError
    with pytest.raises(wc.ClientValidationError):
        wc.validate_timeout(10**400)
    cli = wc.BridgeLocalClient(host="127.0.0.1", port=8765)
    with pytest.raises(wc.ClientValidationError):
        cli.wait_ready(wait_timeout=10**400)
    with pytest.raises(wc.ClientValidationError):
        cli.wait_ready(wait_timeout=1.0, poll_interval_s=10**400)
    with pytest.raises(wc.ClientValidationError):
        cli.wait_ready(wait_timeout=1.0, poll_interval_s=True)
