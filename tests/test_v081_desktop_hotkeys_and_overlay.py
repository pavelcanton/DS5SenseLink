"""Comprehensive tests for DS5SenseLink v0.8.1: App Window, Hotkeys & OBS Mini-Pad."""

from __future__ import annotations

import asyncio
import json
import pathlib
import shutil
import subprocess
import sys
from collections.abc import Coroutine
from typing import Any, TypeVar
from unittest.mock import MagicMock, patch

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__, _cli_runtime, cli
from dualsense_bridge.core._runtime import _tray_icon as _ti
from dualsense_bridge.core._runtime._easy_prefs import (
    DEFAULT_GLOBAL_HOTKEYS,
    DEFAULT_UI_OPEN_MODE,
    HOTKEY_ACTIONS,
    EasyPrefsStore,
    parse_global_hotkey,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.win32_tray import (
    NullTrayBackend,
    TrayCallbacks,
    TrayState,
    Win32TrayBackend,
    Win32TrayLibs,
    WindowsTrayController,
    build_tray_state,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _client_discovery as _cd
from dualsense_bridge.web.routes_ops import APP_TRAY_KEY
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"

_T = TypeVar("_T")


def _run_async(coro: Coroutine[Any, Any, _T]) -> _T:
    return asyncio.run(coro)


@allow_mock("WAIVER-086")
def _make_app(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    transport = MockDualSenseTransport(wire_mode="usb")
    engine = DualSenseWorkbenchEngine(transport, explicit_mock=True)
    app = create_web_app(engine)
    return engine, app


# ---------------------------------------------------------------------------
# 1. Global hotkey parser & EasyPrefsStore desktop_prefs persistence
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_parse_global_hotkey_valid_and_rejected() -> None:
    mods, vk, canon = parse_global_hotkey("alt + ctrl + f9")
    assert mods == (0x0001 | 0x0002 | 0x4000)
    assert vk == 0x78
    assert canon == "Ctrl+Alt+F9"

    mods2, vk2, canon2 = parse_global_hotkey("shift+ctrl+p")
    assert mods2 == (0x0002 | 0x0004 | 0x4000)
    assert vk2 == ord("P")
    assert canon2 == "Ctrl+Shift+P"

    _, vk_num, canon_num = parse_global_hotkey("ctrl+0")
    assert vk_num == 0x30 and canon_num == "Ctrl+0"

    _, vk_pg, canon_pg = parse_global_hotkey("alt+pageup")
    assert vk_pg == 0x21 and canon_pg == "Alt+PageUp"

    for bad in (
        123,
        "",
        "F9",
        "Shift+F9",
        "Alt+F4",
        "Ctrl+C",
        "Ctrl+V",
        "Alt+1",
        "Ctrl+Alt+F9\r\n",
        "++Ctrl+Alt+F9++",
        "Ctrl+Ctrl+F9",
        "Win+F9",
        "Ctrl+Alt+Space",
        "Ctrl+Alt+Shift+Win+F9",
    ):
        with pytest.raises(ValueError):
            parse_global_hotkey(bad)


@pytest.mark.unit
def test_easy_prefs_store_desktop_prefs_defaults_persistence_and_validation(
    tmp_path: pathlib.Path,
) -> None:
    store = EasyPrefsStore(tmp_path / "easy_prefs.json")
    defaults = store.get_desktop_prefs()
    assert defaults["ui_open_mode"] == DEFAULT_UI_OPEN_MODE == "app_window"
    assert defaults["global_hotkeys_enabled"] is False
    assert defaults["global_hotkey_bindings"] == DEFAULT_GLOBAL_HOTKEYS

    saved = store.save_desktop_prefs(
        ui_open_mode="browser",
        global_hotkeys_enabled=True,
        global_hotkey_bindings={
            "pause": "ctrl+shift+p",
            "cycle_preset": "ctrl+alt+f10",
            "toggle_haptics": "alt+home",
        },
    )
    assert saved["ui_open_mode"] == "browser"
    assert saved["global_hotkeys_enabled"] is True
    assert saved["global_hotkey_bindings"] == {
        "pause": "Ctrl+Shift+P",
        "cycle_preset": "Ctrl+Alt+F10",
        "toggle_haptics": "Alt+Home",
    }

    # Reload from fresh store instance confirms atomic persistence
    reloaded = EasyPrefsStore(tmp_path / "easy_prefs.json").load()["desktop_prefs"]
    assert reloaded == saved

    # Reject invalid values without clobbering saved prefs
    with pytest.raises(ValueError, match="ui_open_mode"):
        store.save_desktop_prefs(ui_open_mode="electron")
    with pytest.raises(ValueError, match="global_hotkeys_enabled"):
        store.save_desktop_prefs(global_hotkeys_enabled="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Duplicate"):
        store.save_desktop_prefs(
            global_hotkey_bindings={"pause": "Ctrl+Alt+F10", "cycle_preset": "Ctrl+Alt+F10"}
        )
    with pytest.raises(ValueError, match="Unknown hotkey action"):
        store.save_desktop_prefs(global_hotkey_bindings={"unknown": "Ctrl+Alt+F9"})
    with pytest.raises(ValueError, match="mapping"):
        store.save_desktop_prefs(global_hotkey_bindings="Ctrl+Alt+F9")  # type: ignore[arg-type]

    assert store.get_desktop_prefs() == saved

    # Corrupt / colliding partial desktop_prefs in JSON recovers with ZERO duplicate combos
    (tmp_path / "easy_prefs.json").write_text(
        json.dumps(
            {
                "desktop_prefs": {
                    "ui_open_mode": "bad",
                    "global_hotkeys_enabled": "truthy",
                    "global_hotkey_bindings": {
                        "pause": "Ctrl+Alt+F10",
                        "cycle_preset": "Alt+F4",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    recovered = store.get_desktop_prefs()
    assert recovered["ui_open_mode"] == "app_window"
    assert recovered["global_hotkeys_enabled"] is False
    vals = list(recovered["global_hotkey_bindings"].values())
    assert len(set(vals)) == len(HOTKEY_ACTIONS)
    assert recovered["global_hotkey_bindings"]["pause"] == "Ctrl+Alt+F10"


# ---------------------------------------------------------------------------
# 2. Chromium --app= launcher, fallback & CLI flags
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-086")
@pytest.mark.unit
def test_chromium_app_window_url_validation_discovery_and_launch(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _cd.is_trusted_loopback_http_url("http://127.0.0.1:8765") is True
    assert _cd.is_trusted_loopback_http_url("http://localhost:8765/?mode=simple") is True
    assert _cd.is_trusted_loopback_http_url("http://[::1]:8765") is True
    for bad_url in (
        "",
        "https://127.0.0.1:8765",
        "http://example.com:8765",
        "http://127.0.0.1:3240",
        "ms-settings:sound",
        "file:///C:/Windows/calc.exe",
        "http://user@127.0.0.1:8765",
        "http://127.0.0.1:8765/a b",
        "http://127.0.0.1:8765/a\"b",
        "http://127.0.0.1:8765\n--evil",
        "http://127.0.0.1",
    ):
        assert _cd.is_trusted_loopback_http_url(bad_url) is False

    # Non-Windows discovery returns None
    monkeypatch.setattr(sys, "platform", "linux")
    assert _cd.find_chromium_app_browser() is None

    # Windows fixed-directory discovery prioritizes Program Files over user-writable LOCALAPPDATA
    # and rejects UNC shares
    monkeypatch.setattr(sys, "platform", "win32")
    pf86 = tmp_path / "pf86"
    pf64 = tmp_path / "pf64"
    local = tmp_path / "local"
    for d in (pf86, pf64, local):
        d.mkdir()
    monkeypatch.setenv("ProgramFiles(x86)", r"\\attacker\share")
    monkeypatch.setenv("ProgramFiles", str(pf64))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    assert _cd.find_chromium_app_browser() is None

    local_edge = local / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    local_edge.parent.mkdir(parents=True)
    local_edge.write_bytes(b"MZ")
    assert _cd.find_chromium_app_browser() == str(local_edge)

    chrome = pf64 / "Google" / "Chrome" / "Application" / "chrome.exe"
    chrome.parent.mkdir(parents=True)
    chrome.write_bytes(b"MZ")
    # Program Files Chrome MUST beat user-writable LOCALAPPDATA Edge
    assert _cd.find_chromium_app_browser() == str(chrome)

    monkeypatch.setenv("ProgramFiles(x86)", str(pf86))
    edge = pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.write_bytes(b"MZ")
    assert _cd.find_chromium_app_browser() == str(edge)

    # launch_chromium_app_window invokes Popen with shell=False and rejects non-loopback / UNC
    with patch("subprocess.Popen") as mock_popen:
        assert _cd.launch_chromium_app_window("http://127.0.0.1:8765") is True
        mock_popen.assert_called_once()
        args, kwargs = mock_popen.call_args
        assert args[0] == [str(edge), "--app=http://127.0.0.1:8765", "--window-size=1320,860"]
        assert kwargs["shell"] is False

    with patch("subprocess.Popen") as mock_popen:
        assert _cd.launch_chromium_app_window("https://evil.example:443") is False
        assert _cd.launch_chromium_app_window("ms-settings:sound") is False
        assert (
            _cd.launch_chromium_app_window(
                "http://127.0.0.1:8765", browser_exe=r"\\attacker\share\msedge.exe"
            )
            is False
        )
        assert (
            _cd.launch_chromium_app_window(
                "http://127.0.0.1:8765", browser_exe=str(tmp_path / "script.bat")
            )
            is False
        )
        mock_popen.assert_not_called()

    with patch("subprocess.Popen", side_effect=OSError("blocked")):
        assert _cd.launch_chromium_app_window("http://127.0.0.1:8765") is False


@allow_mock("WAIVER-086")
@pytest.mark.unit
def test_cli_app_window_and_browser_flags_and_fallback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    parser = cli.build_parser()
    assert parser.parse_args(["serve"]).ui_open_mode is None
    assert parser.parse_args(["serve", "--app-window"]).ui_open_mode == "app_window"
    assert parser.parse_args(["serve", "--browser"]).ui_open_mode == "browser"
    with pytest.raises(SystemExit):
        parser.parse_args(["serve", "--app-window", "--browser"])

    # _open_ui_url respects mode & gracefully falls back to browser
    with (
        patch(
            "dualsense_bridge.web._client_discovery.launch_chromium_app_window", return_value=True
        ) as m_aw,
        patch("dualsense_bridge.cli._open_browser_url") as m_br,
    ):
        cli._open_ui_url("http://127.0.0.1:8765", ui_open_mode="app_window")
        m_aw.assert_called_once_with("http://127.0.0.1:8765")
        m_br.assert_not_called()

    with (
        patch(
            "dualsense_bridge.web._client_discovery.launch_chromium_app_window", return_value=False
        ) as m_aw,
        patch("dualsense_bridge.cli._open_browser_url") as m_br,
    ):
        cli._open_ui_url("http://127.0.0.1:8765", ui_open_mode="app_window")
        m_aw.assert_called_once_with("http://127.0.0.1:8765")
        m_br.assert_called_once_with("http://127.0.0.1:8765")

    with (
        patch("dualsense_bridge.web._client_discovery.launch_chromium_app_window") as m_aw,
        patch("dualsense_bridge.cli._open_browser_url") as m_br,
    ):
        cli._open_ui_url("http://127.0.0.1:8765", ui_open_mode="browser")
        m_aw.assert_not_called()
        m_br.assert_called_once_with("http://127.0.0.1:8765")


# ---------------------------------------------------------------------------
# 3. Win32TrayBackend RegisterHotKey / WM_HOTKEY / Tray menu & callbacks
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-086")
def _make_fake_win32_libs(
    *, fail_hotkeys: set[int] | None = None
) -> tuple[Win32TrayLibs, dict[str, list[Any]]]:
    calls: dict[str, list[Any]] = {"reg": [], "unreg": [], "menu_items": []}
    fail_ids = fail_hotkeys or set()

    u32 = MagicMock()
    u32.RegisterWindowMessageW.return_value = 0xC123
    u32.RegisterClassExW.return_value = 1
    u32.CreateWindowExW.return_value = 0x1001
    u32.LoadIconW.return_value = 0x2001
    u32.CreateIconFromResourceEx.return_value = 0
    u32.CreatePopupMenu.side_effect = [0x3001, 0x3002, 0x3003]
    u32.TrackPopupMenuEx.return_value = _ti.MENU_TOGGLE_APP_WINDOW
    u32.TrackPopupMenu.return_value = _ti.MENU_TOGGLE_APP_WINDOW
    u32.PostMessageW.return_value = 1

    def _append_menu(hmenu: Any, flags: int, cid: int, text: str | None) -> int:
        calls["menu_items"].append((hmenu, flags, cid, text))
        return 1

    def _reg_hk(hwnd: Any, hid: int, mods: int, vk: int) -> int:
        calls["reg"].append((hwnd, hid, mods, vk))
        return 0 if hid in fail_ids else 1

    def _unreg_hk(hwnd: Any, hid: int) -> int:
        calls["unreg"].append((hwnd, hid))
        return 1

    u32.AppendMenuW.side_effect = _append_menu
    u32.RegisterHotKey.side_effect = _reg_hk
    u32.UnregisterHotKey.side_effect = _unreg_hk

    s32 = MagicMock()
    s32.Shell_NotifyIconW.return_value = 1
    k32 = MagicMock()
    k32.GetModuleHandleW.return_value = 0x4001
    return Win32TrayLibs(u32, s32, k32), calls


@pytest.mark.unit
def test_win32_tray_opt_in_hotkeys_wm_hotkey_conflict_and_cleanup() -> None:
    libs, calls = _make_fake_win32_libs(fail_hotkeys={2})
    backend = Win32TrayBackend(libs=libs)
    fired: list[str] = []
    cbs = TrayCallbacks(
        on_toggle_pause=lambda: fired.append("pause"),
        on_cycle_easy_preset=lambda: fired.append("cycle"),
        on_toggle_live_haptics=lambda: fired.append("haptics"),
        on_toggle_app_window=lambda: fired.append("toggle_app_window"),
    )
    state_box: list[TrayState] = [TrayState()]  # global_hotkeys_enabled=False by default
    assert backend.initialize(state_box[0], cbs, lambda: state_box[0]) is True
    assert calls["reg"] == []
    assert backend.get_hotkey_status() == dict.fromkeys(HOTKEY_ACTIONS, "disabled")

    # Enable global hotkeys -> WM_TRAY_UPDATE registers 3 hotkeys (id 2 fails -> conflict)
    state_box[0] = TrayState(global_hotkeys_enabled=True)
    backend.update_tooltip("tip", state_box[0])
    assert backend._handle_tray_msg(libs, 0x8000 + 2, 0, 0) is True  # WM_TRAY_UPDATE
    assert len(calls["reg"]) == 3
    assert backend.get_hotkey_status() == {
        "pause": "registered",
        "cycle_preset": "conflict",
        "toggle_haptics": "registered",
    }

    # WM_HOTKEY dispatches ONLY registered IDs (1 & 3), ignoring failed/unregistered id 2
    assert backend._handle_tray_msg(libs, _ti.WM_HOTKEY, 0, 1) is True
    assert backend._handle_tray_msg(libs, _ti.WM_HOTKEY, 0, 2) is True
    assert backend._handle_tray_msg(libs, _ti.WM_HOTKEY, 0, 3) is True
    assert fired == ["pause", "haptics"]

    # Context menu contains new v0.8.1 entries and dispatches MENU_TOGGLE_APP_WINDOW
    backend._show_context_menu()
    labels = [str(row[3]) for row in calls["menu_items"] if row[3]]
    assert "Открыть в браузере" in labels
    assert "Открывать в отдельном окне" in labels
    assert "Глобальные хоткеи в играх" in labels
    assert "toggle_app_window" in fired

    # Cleanup unregisters all registered hotkey IDs (1 & 3) and resets status
    backend.cleanup()
    unreg_ids = {hid for _, hid in calls["unreg"]}
    assert unreg_ids == {1, 3}
    assert backend.get_hotkey_status(wait_s=0.05) == dict.fromkeys(HOTKEY_ACTIONS, "disabled")


@allow_mock("WAIVER-086")
@pytest.mark.unit
def test_tray_callbacks_and_build_tray_state_desktop_prefs(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    transport = MockDualSenseTransport(wire_mode="usb")
    engine = DualSenseWorkbenchEngine(transport, explicit_mock=True)

    st0 = build_tray_state(engine)
    assert st0.ui_open_mode == "app_window"
    assert st0.global_hotkeys_enabled is False
    assert dict(st0.global_hotkey_bindings) == DEFAULT_GLOBAL_HOTKEYS

    async def _run_cbs() -> None:
        loop = asyncio.get_running_loop()
        shutdown = asyncio.Event()
        bg: set[asyncio.Task[None]] = set()
        ui_urls: list[str] = []
        browser_urls: list[str] = []
        state_pushes = 0

        def _on_changed() -> None:
            nonlocal state_pushes
            state_pushes += 1

        cbs = _cli_runtime.make_tray_callbacks(
            engine,
            "http://127.0.0.1:8765",
            shutdown,
            loop,
            bg,
            open_url=ui_urls.append,
            open_browser_url=browser_urls.append,
            on_state_changed=_on_changed,
        )
        assert cbs.on_open_ui and cbs.on_open_browser
        assert cbs.on_toggle_app_window and cbs.on_toggle_global_hotkeys
        assert cbs.on_cycle_easy_preset

        cbs.on_open_ui()
        cbs.on_open_browser()
        cbs.on_toggle_app_window()
        cbs.on_toggle_global_hotkeys()
        cbs.on_cycle_easy_preset()
        await asyncio.sleep(0)
        if bg:
            await asyncio.gather(*list(bg), return_exceptions=True)

        assert ui_urls == ["http://127.0.0.1:8765?mode=simple"]
        assert browser_urls == ["http://127.0.0.1:8765"]
        assert state_pushes >= 3
        st1 = build_tray_state(engine)
        assert st1.ui_open_mode == "browser"
        assert st1.global_hotkeys_enabled is True
        assert st1.easy_preset == "fps"

    _run_async(_run_cbs())
    transport.close()


# ---------------------------------------------------------------------------
# 4. Web routes: GET /manifest.webmanifest & GET/POST /api/desktop-prefs
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-086")
@pytest.mark.integration
def test_manifest_and_desktop_prefs_api_with_live_tray_sync(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert __version__ == "0.8.2"
    engine, app = _make_app(tmp_path, monkeypatch)

    class _RecordingTrayBackend(NullTrayBackend):
        def __init__(self) -> None:
            super().__init__()
            self.states: list[TrayState] = []

        def update_tooltip(self, tooltip: str, state: TrayState) -> None:
            super().update_tooltip(tooltip, state)
            self.states.append(state)

        def get_hotkey_status(self) -> dict[str, str]:
            enabled = bool(self.states and self.states[-1].global_hotkeys_enabled)
            return dict.fromkeys(HOTKEY_ACTIONS, "registered" if enabled else "disabled")

    rec_backend = _RecordingTrayBackend()
    tray = WindowsTrayController(backend=rec_backend)
    assert tray.start() is True
    app[APP_TRAY_KEY] = tray

    async def _exercise() -> None:
        async with TestClient(TestServer(app)) as client:
            # 1. Dynamic /manifest.webmanifest
            r_man = await client.get("/manifest.webmanifest")
            assert r_man.status == 200
            assert "application/manifest+json" in r_man.headers.get("Content-Type", "")
            assert r_man.headers.get("X-Content-Type-Options") == "nosniff"
            man = json.loads(await r_man.text())
            assert man["name"] == "DS5SenseLink"
            assert man["display"] == "standalone"
            assert man["icons"][0]["src"] == "/static/favicon.svg"

            # Grab CSRF token from /api/state
            st = await (await client.get("/api/state")).json()
            token = st["data"]["csrf_token"]
            hdrs = {
                "X-CSRF-Token": token,
                "Origin": f"http://127.0.0.1:{client.port}",
                "Content-Type": "application/json",
            }

            # 2. GET /api/desktop-prefs
            r_get = await client.get("/api/desktop-prefs")
            assert r_get.status == 200
            d0 = (await r_get.json())["data"]
            assert d0["desktop_prefs"]["ui_open_mode"] == "app_window"
            assert d0["desktop_prefs"]["global_hotkeys_enabled"] is False
            assert d0["tray_active"] is True
            assert isinstance(d0["chromium_available"], bool)
            assert d0["hotkey_status"] == dict.fromkeys(HOTKEY_ACTIONS, "disabled")

            # Unexpected query param rejected
            assert (await client.get("/api/desktop-prefs?extra=1")).status == 400

            # 3. POST /api/desktop-prefs CSRF + strict schema checks
            r_no_csrf = await client.post(
                "/api/desktop-prefs",
                json={"ui_open_mode": "browser"},
                headers={"Origin": hdrs["Origin"], "Content-Type": "application/json"},
            )
            assert r_no_csrf.status == 403

            for bad_body in (
                {},
                {"unknown": 1},
                {"ui_open_mode": None},
                {"ui_open_mode": "invalid"},
                {"global_hotkey_bindings": {"pause": "Alt+F4"}},
                {"global_hotkey_bindings": {"pause": "Ctrl+Alt+F9", "cycle_preset": "Ctrl+Alt+F9"}},
            ):
                r_bad = await client.post("/api/desktop-prefs", json=bad_body, headers=hdrs)
                assert r_bad.status == 400, f"Expected 400 for {bad_body!r}"

            # 4. Valid POST persists and immediately pushes to running tray controller
            r_ok = await client.post(
                "/api/desktop-prefs",
                json={
                    "ui_open_mode": "browser",
                    "global_hotkeys_enabled": True,
                    "global_hotkey_bindings": {
                        "pause": "ctrl+shift+p",
                        "cycle_preset": "ctrl+alt+f10",
                        "toggle_haptics": "ctrl+alt+f11",
                    },
                },
                headers=hdrs,
            )
            assert r_ok.status == 200
            d1 = (await r_ok.json())["data"]
            assert d1["desktop_prefs"]["ui_open_mode"] == "browser"
            assert d1["desktop_prefs"]["global_hotkeys_enabled"] is True
            assert d1["desktop_prefs"]["global_hotkey_bindings"]["pause"] == "Ctrl+Shift+P"
            assert d1["hotkey_status"] == dict.fromkeys(HOTKEY_ACTIONS, "registered")
            assert rec_backend.states and rec_backend.states[-1].global_hotkeys_enabled is True

    try:
        _run_async(_exercise())
    finally:
        tray.stop()
        engine._transport.close()


# ---------------------------------------------------------------------------
# 5. Frontend Node VM tests: OBS mini-pad (?show=pad), UI hotkeys, Desktop Prefs & EN i18n
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v081_frontend_overlay_pad_hotkeys_and_en_i18n_node_vm() -> None:
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert '<link rel="manifest" href="/manifest.webmanifest">' in index_html
    overlay_js = (STATIC_DIR / "overlay.js").read_text(encoding="utf-8")
    assert len(overlay_js.splitlines()) < 800
    assert ".style." not in overlay_js and "innerHTML" not in overlay_js
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    assert overlay_css.index(".hud-pad-sec {") < overlay_css.index(".hidden, [hidden]")

    script = r"""
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const staticDir = process.argv[1];

function makeClassList(initial = "") {
  const set = new Set(String(initial).split(/\s+/).filter(Boolean));
  return {
    add: (...xs) => xs.forEach((x) => set.add(x)),
    remove: (...xs) => xs.forEach((x) => set.delete(x)),
    toggle: (x, force) => {
      if (force === undefined) {
        if (set.has(x)) { set.delete(x); return false; }
        set.add(x); return true;
      }
      if (force) set.add(x); else set.delete(x);
      return Boolean(force);
    },
    contains: (x) => set.has(x),
    toString: () => Array.from(set).join(" "),
  };
}

function makeEl(id, tag = "div", cls = "") {
  const attrs = new Map();
  const listeners = new Map();
  const node = {
    id, tagName: tag.toUpperCase(), nodeType: 1, hidden: cls.includes("hidden"),
    value: "", checked: false, disabled: false, textContent: "", dataset: {},
    classList: makeClassList(cls), children: [], parentNode: null,
    get className() { return node.classList.toString(); },
    set className(v) { node.classList = makeClassList(v); },
    setAttribute(k, v) { attrs.set(k, String(v)); if (k === "id") node.id = String(v); },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    removeAttribute(k) { attrs.delete(k); },
    append(...kids) {
      kids.forEach((c) => {
        if (c && typeof c === "object") { c.parentNode = node; node.children.push(c); }
      });
    },
    replaceChildren(...kids) { node.children = []; node.append(...kids); },
    addEventListener(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    dispatch(ev, obj = {}) { (listeners.get(ev) || []).forEach((fn) => fn(obj)); },
    click() { node._clicked = (node._clicked || 0) + 1; node.dispatch("click", {}); },
    focus() { node._focused = true; },
    closest() { return null; },
    getContext() { return null; },
    querySelectorAll() { return []; },
  };
  return node;
}

// A) OBS overlay.js: bare /overlay keeps #ov-sec-pad hidden; ?show=...,pad renders live pad
function runOverlay(search) {
  const byId = new Map();
  const ids = [
    "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
    "ov-body", "ov-col-main", "ov-sec-triggers", "ov-sec-haptics", "ov-sec-gyro",
    "ov-sec-pad", "ov-lbl-triggers", "ov-lbl-haptics", "ov-lbl-gyro", "ov-lbl-pad",
    "ov-pad-act", "ov-trig-fb", "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val",
    "ov-trig-canvas", "ov-vcm-l", "ov-vcm-r", "ov-vcm-l-val", "ov-vcm-r-val",
    "ov-hap-mode", "ov-gyro-val", "ov-gyro-canvas",
    "ov-pad-l2", "ov-pad-r2", "ov-pad-l1", "ov-pad-r1", "ov-pad-tp",
    "ov-pad-lbl", "ov-pad-lbr", "ov-pad-du", "ov-pad-dd", "ov-pad-dl", "ov-pad-dr",
    "ov-pad-tri", "ov-pad-cir", "ov-pad-cro", "ov-pad-squ", "ov-pad-cre", "ov-pad-opt",
    "ov-pad-ps", "ov-pad-ls", "ov-pad-rs",
  ];
  ids.forEach((id) => {
    const cls = id === "ov-sec-pad" ? "hud-section hud-pad-sec hidden" : "";
    byId.set(id, makeEl(id, "div", cls));
  });
  const root = makeEl("html", "html");
  let wsInstance = null;
  class FakeWS {
    constructor() { this.readyState = 1; this.listeners = {}; wsInstance = this; }
    addEventListener(t, fn) { this.listeners[t] = fn; }
  }
  FakeWS.OPEN = 1; FakeWS.CONNECTING = 0;
  const ctx = {
    URLSearchParams, Math, Number, String, Boolean, Array, Object, Set, Map, JSON,
    setTimeout: () => 1, clearTimeout: () => {},
    fetch: () => Promise.resolve({ ok: false }),
    WebSocket: FakeWS,
    location: { protocol: "http:", host: "127.0.0.1:8765", search },
    document: {
      readyState: "complete", hidden: false, documentElement: root, body: makeEl("body", "body"),
      getElementById: (id) => byId.get(id) || null,
      addEventListener() {},
    },
    window: null,
  };
  ctx.window = ctx;
  ctx.addEventListener = () => {};
  vm.runInNewContext(fs.readFileSync(path.join(staticDir, "overlay.js"), "utf8"), ctx);
  return { byId, root, wsInstance };
}

const bare = runOverlay("");
assert.strictEqual(bare.byId.get("ov-sec-pad").hidden, true);
assert.strictEqual(bare.root.getAttribute("data-ov-pad"), null);

const withPad = runOverlay("?show=triggers,haptics,gyro,battery,pad&lang=ru");
assert.strictEqual(withPad.byId.get("ov-sec-pad").hidden, false);
assert.strictEqual(withPad.root.getAttribute("data-ov-pad"), "1");
assert.strictEqual(withPad.byId.get("ov-lbl-pad").textContent, "ГЕЙМПАД");
withPad.wsInstance.listeners.message({
  data: JSON.stringify({
    type: "telemetry",
    data: {
      connected: true, is_mock: true, explicit_mock: true,
      arbitration: { connection_mode: "usb", active_source: "DEFAULT", label: "Default" },
      output: { lightbar_rgb: [16, 185, 129] },
      input: {
        l2: 255, r2: 128, lx: 255, ly: 0, rx: 0, ry: 255,
        dpad: 0, buttons_0: 0x20, buttons_1: 0x41, buttons_2: 0x01,
        gyro: [0, 0, 0], accel: [0, 0, 0], battery_percent: 85, battery_status: "discharging",
      },
      audio: { live_haptics: { running: false } },
    },
  }),
});
assert.strictEqual(withPad.byId.get("ov-pad-cro").classList.contains("pad-on"), true);
assert.strictEqual(withPad.byId.get("ov-pad-l1").classList.contains("pad-on"), true);
assert.strictEqual(withPad.byId.get("ov-pad-ls").classList.contains("pad-on"), true);
assert.strictEqual(withPad.byId.get("ov-pad-ps").classList.contains("pad-on"), true);
assert.strictEqual(withPad.byId.get("ov-pad-du").classList.contains("pad-on"), true);
assert.strictEqual(withPad.byId.get("ov-pad-tri").classList.contains("pad-on"), false);
assert.strictEqual(withPad.byId.get("ov-pad-l2").getAttribute("width"), "44");
assert.strictEqual(withPad.byId.get("ov-pad-lbl").getAttribute("stroke"), "#10b981");
assert.ok(Number(withPad.byId.get("ov-pad-ls").getAttribute("cx")) > 85);

// B) visual_widgets.js: Shift+Esc panic reset, Alt+1..9 tabs & OBS pad builder
const apiCalls = [];
const alerts = [];
const docListeners = {};
const tabs = [makeEl("tab-btn-overview", "button"), makeEl("tab-btn-triggers", "button")];
const rootUi = makeEl("html", "html");
rootUi.setAttribute("data-ui-mode", "pro");
const byIdW = new Map();
const wCtx = {
  URLSearchParams, Math, Number, String, Boolean, Array, Object, Set, Map, JSON,
  Promise, RegExp, Date,
  navigator: {},
  location: { protocol: "http:", host: "127.0.0.1:8765" },
  document: {
    readyState: "complete", documentElement: rootUi, body: makeEl("body", "body"),
    getElementById: (id) => byIdW.get(id) || null,
    createElement: (tag) => {
      const n = makeEl("", tag);
      const origSet = n.setAttribute;
      n.setAttribute = (k, v) => {
        origSet(k, v);
        if (k === "id") byIdW.set(String(v), n);
      };
      return n;
    },
    createTextNode: (t) => ({ nodeType: 3, nodeValue: String(t) }),
    querySelectorAll: (sel) => (sel.includes('role="tab"') ? tabs : []),
    addEventListener: (ev, fn) => { docListeners[ev] = fn; },
  },
  DSB: {
    apiJson: (url, method, body) => {
      apiCalls.push([url, method, body]);
      return Promise.resolve({});
    },
    showAlert: (msg, level) => alerts.push([msg, level]),
  },
  DSB_I18N: { getLang: () => "ru" },
  addEventListener() {},
};
wCtx.window = wCtx;
vm.runInNewContext(fs.readFileSync(path.join(staticDir, "visual_widgets.js"), "utf8"), wCtx);

// OBS Builder includes pad toggle
const builder = wCtx.DSB_WIDGETS.buildObsUrlBuilder();
assert.ok(builder && byIdW.get("obs-b-pad"));
assert.ok(!byIdW.get("obs-url-output").value.includes("pad"));
byIdW.get("obs-b-pad").value = "1";
byIdW.get("obs-b-pad").dispatch("change");
const obsUrl = byIdW.get("obs-url-output").value;
assert.ok(obsUrl.includes("show=triggers%2Chaptics%2Cgyro%2Cbattery%2Cpad"));

// Alt+2 switches to second tab in Pro mode, ignored in Simple mode and inside INPUT
const noop = () => {};
docListeners.keydown({
  key: "2", altKey: true, ctrlKey: false, shiftKey: false, metaKey: false, preventDefault: noop,
});
assert.strictEqual(tabs[1]._clicked, 1);
docListeners.keydown({
  key: "2", altKey: true, target: { tagName: "INPUT" }, preventDefault: noop,
});
assert.strictEqual(tabs[1]._clicked, 1);
rootUi.setAttribute("data-ui-mode", "simple");
docListeners.keydown({ key: "2", altKey: true, preventDefault: noop });
assert.strictEqual(tabs[1]._clicked, 1);

// Shift+Escape triggers panic reset (left/right off + motors 0) and stops propagation
let prevented = false;
let stopped = false;
docListeners.keydown({
  key: "Escape", shiftKey: true, altKey: false, ctrlKey: false, metaKey: false,
  preventDefault() { prevented = true; },
  stopImmediatePropagation() { stopped = true; },
});
assert.strictEqual(prevented, true);
assert.strictEqual(stopped, true);
assert.strictEqual(apiCalls.length, 3);
assert.strictEqual(
  JSON.stringify(apiCalls[0]),
  JSON.stringify(["/api/triggers", "POST", { side: "left", trigger: { mode: "off" } }])
);
assert.strictEqual(
  JSON.stringify(apiCalls[1]),
  JSON.stringify(["/api/triggers", "POST", { side: "right", trigger: { mode: "off" } }])
);
assert.strictEqual(
  JSON.stringify(apiCalls[2]),
  JSON.stringify(["/api/output", "POST", { motor_left: 0, motor_right: 0 }])
);

// C) ru_errors.js translates every new v0.8.1 RU string cleanly to English
const i18nCtx = {
  URLSearchParams, Math, Number, String, Boolean, Array, Object, Set, Map, WeakMap, RegExp,
  localStorage: { getItem: () => "en", setItem() {} },
  location: { search: "" },
  document: {
    readyState: "complete", documentElement: makeEl("html", "html"),
    body: null, getElementById: () => null,
  },
  addEventListener() {},
};
i18nCtx.window = i18nCtx;
vm.runInNewContext(fs.readFileSync(path.join(staticDir, "ru_errors.js"), "utf8"), i18nCtx);
const cyr = /[\u0400-\u04FF]/;
[
  "Силуэт геймпада",
  "Выкл",
  "Откл",
  "Окно приложения и горячие клавиши",
  "Трей: активен",
  "Трей: не запущен",
  "Режим открытия интерфейса",
  "Отдельное окно приложения (Edge/Chrome --app)",
  "Обычная вкладка браузера",
  "Включить глобальные хоткеи в играх (Win32 RegisterHotKey, опц.)",
  "Пауза / продолжить мост",
  "Переключить пресет (Авто→Шутер→…)",
  "Вкл/выкл Audio-to-Haptics",
  "Сохранить настройки окна и хоткеев",
  "Сбросить по умолчанию",
  "Настройки окна приложения и горячих клавиш сохранены.",
  "Экстренный сброс: курки (0x05) и вибрация отключены.",
].forEach((s) => {
  const out = i18nCtx.DSB_I18N.t(s);
  assert.ok(!cyr.test(out), `Untranslated Cyrillic in: ${s} -> ${out}`);
});
"""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node executable not found on PATH"
    res = subprocess.run(  # noqa: S603
        [node_bin, "-e", script, str(STATIC_DIR)],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert res.returncode == 0, f"Node VM test failed:\n{res.stderr}\n{res.stdout}"
