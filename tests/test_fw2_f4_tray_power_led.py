"""Hard-oracle unit & edge-case tests for Feature Wave 2 Track 2 (F4): Tray, Power, LED."""

from __future__ import annotations

import ast
import ctypes
import math
import pathlib
import queue
import sys
import threading
import time
from typing import Any

import pytest

from dualsense_bridge.core import led_effects, power_guardian, win32_tray
from dualsense_bridge.core.led_effects import (
    VALID_DYNAMIC_LIGHTBAR_MODES,
    DynamicLightbarConfig,
    DynamicLightbarController,
    LightbarTickResult,
)
from dualsense_bridge.core.power_guardian import (
    IOCTL_BTH_DISCONNECT_DEVICE,
    BtDisconnectResult,
    PowerGuardian,
    PowerGuardianConfig,
    Win32BtDisconnectOps,
    battery_percent_to_fuel_bar,
    disconnect_bluetooth_device,
    mask_mac_address,
    parse_bth_addr,
)
from dualsense_bridge.core.win32_tray import (
    GUID,
    HWND_MESSAGE,
    IDI_APPLICATION,
    MAX_TOOLTIP_UTF16_UNITS,
    MENU_DISCONNECT_BT,
    MENU_OPEN_UI,
    MENU_QUIT,
    MENU_TOGGLE_ECO,
    MENU_TOGGLE_LIVE_HAPTICS,
    MF_CHECKED,
    MF_GRAYED,
    MF_SEPARATOR,
    MSG,
    NIM_ADD,
    NIM_DELETE,
    NIM_MODIFY,
    NOTIFYICONDATAW,
    POINT,
    TPM_NONOTIFY,
    TPM_RETURNCMD,
    TPM_RIGHTBUTTON,
    WM_CONTEXTMENU,
    WM_DESTROY,
    WM_LBUTTONDBLCLK,
    WM_NULL,
    WM_RBUTTONUP,
    WM_TRAY_CALLBACK,
    WNDCLASSEXW,
    NullTrayBackend,
    TrayCallbacks,
    TrayState,
    Win32TrayBackend,
    Win32TrayLibs,
    WindowsTrayController,
    format_tray_tooltip,
)
from dualsense_bridge.protocol.constants import LedBrightness
from dualsense_bridge.protocol.reports import InputState, TouchPoint

pytestmark = pytest.mark.unit

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_SRC_CORE = _REPO_ROOT / "src" / "dualsense_bridge" / "core"


# ---------------------------------------------------------------------------
# Fake Win32 Tray DLL Harness
# ---------------------------------------------------------------------------


class _FakeUser32:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.menu_items: list[tuple[int, int, str | None]] = []
        self.msg_queue: queue.Queue[tuple[int, int, int] | None] = queue.Queue()
        self.wndproc: Any = None
        self.registered_class: str | None = None
        self.next_menu_cmd: int = 0
        self.fail_register_class: bool = False
        self.fail_create_window: bool = False
        self.fail_create_menu: bool = False
        self.raise_on_track_menu: bool = False
        self.raise_on_destroy_window: bool = False
        self.open_menus: set[int] = set()
        self.next_hmenu: int = 500
        self.taskbar_msg_id: int = 0xC123
        self.hwnd_handle: int = 0x1001
        self.hicon_handle: int = 0x2002
        self.cursor_pos: tuple[int, int] = (320, 640)
        self.hwnd_parent_seen: Any = None
        self.load_icon_res_seen: Any = None
        self.wndproc_alive_at_unregister: bool | None = None
        self.backend_ref: Win32TrayBackend | None = None

    def RegisterWindowMessageW(self, name: str) -> int:  # noqa: N802
        self.calls.append(("RegisterWindowMessageW", (name,)))
        return self.taskbar_msg_id

    def RegisterClassExW(self, wc_ptr: Any) -> int:  # noqa: N802
        wc = wc_ptr._obj
        self.calls.append(("RegisterClassExW", (wc.cbSize, wc.lpszClassName)))
        if self.fail_register_class:
            return 0
        self.wndproc = wc.lpfnWndProc
        self.registered_class = wc.lpszClassName
        return 0xA101

    def UnregisterClassW(self, cls_name: str, hinst: Any) -> int:  # noqa: N802
        if self.backend_ref is not None:
            self.wndproc_alive_at_unregister = self.backend_ref._wndproc_ref is not None
        self.calls.append(("UnregisterClassW", (cls_name, hinst)))
        return 1

    def CreateWindowExW(  # noqa: N802
        self, ex: int, cls: str, title: str, style: int, x: int, y: int,
        w: int, h: int, parent: Any, menu: Any, hinst: Any, param: Any,
    ) -> int:
        _ = (ex, title, style, x, y, w, h, menu, hinst, param)
        self.hwnd_parent_seen = parent
        self.calls.append(("CreateWindowExW", (cls, parent)))
        return 0 if self.fail_create_window else self.hwnd_handle

    def DestroyWindow(self, hwnd: Any) -> int:  # noqa: N802
        self.calls.append(("DestroyWindow", (hwnd,)))
        if self.raise_on_destroy_window:
            raise RuntimeError("destroy failed")
        return 1

    def LoadIconW(self, hinst: Any, res: Any) -> int:  # noqa: N802
        self.load_icon_res_seen = res
        self.calls.append(("LoadIconW", (hinst, getattr(res, "value", res))))
        return self.hicon_handle

    def DefWindowProcW(self, hwnd: Any, msg: int, wp: int, lp: int) -> int:  # noqa: N802
        self.calls.append(("DefWindowProcW", (hwnd, msg, wp, lp)))
        return 42

    def GetMessageW(self, msg_ptr: Any, hwnd: Any, fmin: int, fmax: int) -> int:  # noqa: N802
        _ = (hwnd, fmin, fmax)
        item = self.msg_queue.get(timeout=3.0)
        if item is None:
            return 0
        m_id, wp, lp = item
        msg = msg_ptr._obj
        msg.hwnd = self.hwnd_handle
        msg.message = m_id
        msg.wParam = wp
        msg.lParam = lp
        return 1

    def TranslateMessage(self, msg_ptr: Any) -> int:  # noqa: N802
        _ = msg_ptr
        return 1

    def DispatchMessageW(self, msg_ptr: Any) -> int:  # noqa: N802
        msg = msg_ptr._obj
        assert self.wndproc is not None
        return int(self.wndproc(msg.hwnd, msg.message, msg.wParam, msg.lParam))

    def PostMessageW(self, hwnd: Any, msg: int, wp: int, lp: int) -> int:  # noqa: N802
        self.calls.append(("PostMessageW", (hwnd, msg, wp, lp)))
        if msg != WM_NULL:
            self.msg_queue.put((msg, wp, lp))
        return 1

    def PostQuitMessage(self, code: int) -> None:  # noqa: N802
        self.calls.append(("PostQuitMessage", (code,)))
        self.msg_queue.put(None)

    def CreatePopupMenu(self) -> int:  # noqa: N802
        self.calls.append(("CreatePopupMenu", ()))
        if self.fail_create_menu:
            return 0
        self.next_hmenu += 1
        self.open_menus.add(self.next_hmenu)
        self.menu_items.clear()
        return self.next_hmenu

    def AppendMenuW(  # noqa: N802
        self, hmenu: int, flags: int, item_id: int, text: str | None
    ) -> int:
        _ = hmenu
        self.menu_items.append((flags, item_id, text))
        return 1

    def GetCursorPos(self, pt_ptr: Any) -> int:  # noqa: N802
        pt_ptr._obj.x, pt_ptr._obj.y = self.cursor_pos
        self.calls.append(("GetCursorPos", self.cursor_pos))
        return 1

    def SetForegroundWindow(self, hwnd: Any) -> int:  # noqa: N802
        self.calls.append(("SetForegroundWindow", (hwnd,)))
        return 1

    def TrackPopupMenuEx(  # noqa: N802
        self, hmenu: int, flags: int, x: int, y: int, hwnd: Any, tpm: Any
    ) -> int:
        self.calls.append(("TrackPopupMenuEx", (hmenu, flags, x, y, hwnd, tpm)))
        if self.raise_on_track_menu:
            raise RuntimeError("track menu failed")
        return self.next_menu_cmd

    def DestroyMenu(self, hmenu: int) -> int:  # noqa: N802
        self.calls.append(("DestroyMenu", (hmenu,)))
        self.open_menus.discard(hmenu)
        return 1


class _FakeShell32:
    def __init__(self, user32: _FakeUser32) -> None:
        self._user32 = user32
        self.nid_events: list[tuple[int, int, str]] = []
        self.fail_add: bool = False
        self.raise_on_delete: bool = False

    def Shell_NotifyIconW(self, msg: int, nid_ptr: Any) -> int:  # noqa: N802
        nid = nid_ptr._obj
        self._user32.calls.append(("Shell_NotifyIconW", (msg, nid.cbSize, nid.szTip)))
        self.nid_events.append((msg, nid.cbSize, nid.szTip))
        if msg == NIM_ADD and self.fail_add:
            return 0
        if msg == NIM_DELETE and self.raise_on_delete:
            raise RuntimeError("nim delete boom")
        return 1


class _FakeKernel32Tray:
    def GetModuleHandleW(self, name: Any) -> int:  # noqa: N802
        _ = name
        return 0x400000


def _make_fake_tray_libs() -> tuple[Win32TrayLibs, _FakeUser32, _FakeShell32]:
    u32 = _FakeUser32()
    s32 = _FakeShell32(u32)
    k32 = _FakeKernel32Tray()
    return Win32TrayLibs(user32=u32, shell32=s32, kernel32=k32), u32, s32


# ---------------------------------------------------------------------------
# Static Safety, Architecture & ECC Oracle Checks
# ---------------------------------------------------------------------------


_NEST_NODES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.Match,
)


def _ast_max_depth(node: ast.AST, depth: int = 0) -> int:
    best = depth
    for child in ast.iter_child_nodes(node):
        inc = int(isinstance(child, _NEST_NODES))
        best = max(best, _ast_max_depth(child, depth + inc))
    return best


def test_static_safety_invariants_and_ecc_limits() -> None:
    forbidden_bt_api = "Bluetooth" + "RemoveDevice"
    src_root = _REPO_ROOT / "src"
    for py_file in src_root.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        assert forbidden_bt_api not in content, f"Forbidden token in {py_file}"

    limits = {
        "win32_tray.py": 480,
        "power_guardian.py": 480,
        "led_effects.py": 360,
    }
    forbidden_tokens = (
        forbidden_bt_api,
        "SendInput",
        "RuDesktop",
        "usbip2_ude.inf",
        "3240",
        "0xFC",
        "0xFD",
        "0xFE",
    )
    for filename, max_lines in limits.items():
        path = _SRC_CORE / filename
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        assert len(lines) < max_lines, f"{filename} has {len(lines)} lines (limit < {max_lines})"
        for tok in forbidden_tokens:
            assert tok not in text, f"Forbidden token {tok!r} found in {filename}"
        tree = ast.parse(text)
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"Runtime assert found in {filename}"
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = (node.end_lineno or node.lineno) - node.lineno + 1
                assert span < 50, f"{filename}:{node.name} is {span} lines (limit < 50)"
                depth = _ast_max_depth(node)
                assert depth <= 4, f"{filename}:{node.name} nesting depth {depth} > 4"


# ---------------------------------------------------------------------------
# 1. win32_tray.py Hard-Oracle Tests
# ---------------------------------------------------------------------------


def test_win32_struct_sizes_and_constants() -> None:
    is_64 = ctypes.sizeof(ctypes.c_void_p) == 8
    assert ctypes.sizeof(GUID) == 16
    assert ctypes.sizeof(POINT) == 8
    assert ctypes.sizeof(MSG) == (48 if is_64 else 28)
    assert ctypes.sizeof(WNDCLASSEXW) == (80 if is_64 else 48)
    if sys.platform == "win32":
        assert ctypes.sizeof(NOTIFYICONDATAW) == (976 if is_64 else 956)
    assert HWND_MESSAGE.value == ctypes.c_void_p(-3).value
    assert IDI_APPLICATION == 32512


def test_tooltip_formatting_pii_scrubbing_and_utf16_surrogate_truncation() -> None:
    s_usb = TrayState(
        connection_mode="usb", connected=True, battery_percent=85,
        battery_status="charging", active_label="Horizon Zero Dawn",
        live_haptics_running=True, eco_active=True,
    )
    tip = format_tray_tooltip(s_usb)
    assert "USB 85% (charging)" in tip
    assert "Horizon Zero Dawn" in tip
    assert "Haptics" in tip and "Eco" in tip

    s_disc = TrayState(connected=False, active_label="C:\\Users\\Alice\\game.exe AA:BB:CC:DD:EE:FF")
    disc_tip = format_tray_tooltip(s_disc)
    assert "Disconnected" in disc_tip and "Default" in disc_tip
    assert "Alice" not in disc_tip and "AA:BB:CC:DD:EE:FF" not in disc_tip

    pii_label = (
        " \x00\r\n\t\x7f\x85 /home/bob/run.sh \\\\srv\\share\\f "
        "bob@host.io ff-ee-dd-cc-bb-aa \ud800 SafeGame "
    )
    s_pii = TrayState(
        connected=True, connection_mode="bluetooth", battery_percent=120,
        battery_status="discharging", active_label=pii_label,
    )
    pii_tip = format_tray_tooltip(s_pii)
    assert "BT 100%" in pii_tip and "SafeGame" in pii_tip
    for leaked in ("bob", "srv", "ff-ee", "\x00", "\r", "\n"):
        assert leaked not in pii_tip

    # Astral emoji surrogate pair truncation (each emoji = 2 UTF-16 code units)
    emoji_label = "\U0001f3ae" * 80
    emoji_tip = format_tray_tooltip(TrayState(connected=True, active_label=emoji_label))
    utf16_bytes = emoji_tip.encode("utf-16-le")
    assert len(utf16_bytes) // 2 <= MAX_TOOLTIP_UTF16_UNITS
    assert utf16_bytes.decode("utf-16-le") == emoji_tip
    assert emoji_tip.endswith("...")

    # Odd-boundary astral test (surrogate is never split across the 124-unit cutoff)
    odd_tip = format_tray_tooltip(TrayState(connected=False, active_label="A" + "\U0001f3ae" * 70))
    assert len(odd_tip.encode("utf-16-le")) // 2 <= MAX_TOOLTIP_UTF16_UNITS
    assert odd_tip.encode("utf-16-le").decode("utf-16-le") == odd_tip
    assert win32_tray._truncate_utf16("abcdef", max_units=2) == ""


def test_win32_tray_backend_full_lifecycle_menu_taskbar_and_cleanup() -> None:
    libs, u32, s32 = _make_fake_tray_libs()
    backend = Win32TrayBackend(libs=libs)
    u32.backend_ref = backend

    events: list[str] = []
    callbacks = TrayCallbacks(
        on_open_ui=lambda: events.append("open"),
        on_toggle_live_haptics=lambda: events.append("haptics"),
        on_toggle_eco=lambda: events.append("eco"),
        on_disconnect_bt=lambda: events.append("disc_bt"),
        on_quit=lambda: events.append("quit"),
    )
    bt_state = TrayState(
        connection_mode="bluetooth", connected=True, battery_percent=42,
        battery_status="discharging", active_label="Apex",
        live_haptics_running=True, eco_active=True,
    )
    ctrl = WindowsTrayController(callbacks=callbacks, initial_state=bt_state, backend=backend)
    # update_state before start updates cached state without touching backend
    ctrl.update_state(bt_state)
    assert ctrl.start() is True
    assert ctrl.start() is True  # Idempotent
    assert ctrl.is_running is True and ctrl.current_state == bt_state
    assert u32.hwnd_parent_seen == HWND_MESSAGE
    assert getattr(u32.load_icon_res_seen, "value", None) == IDI_APPLICATION
    assert s32.nid_events[0][0] == NIM_ADD
    assert s32.nid_events[0][1] == ctypes.sizeof(NOTIFYICONDATAW)

    # Update state -> NIM_MODIFY
    ctrl.update_state(TrayState(
        connection_mode="bluetooth", connected=True, battery_percent=30,
        battery_status="discharging", active_label="Updated",
        live_haptics_running=False, eco_active=True,
    ))
    assert s32.nid_events[-1][0] == NIM_MODIFY and "Updated" in s32.nid_events[-1][2]

    # Double-click -> on_open_ui; unknown lParam event ignored
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_LBUTTONDBLCLK))
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, 0x0200))
    # Context menu selections via WM_RBUTTONUP & WM_CONTEXTMENU (including cancel & unknown id)
    for trigger_msg, cmd in (
        (WM_RBUTTONUP, MENU_OPEN_UI),
        (WM_CONTEXTMENU, MENU_TOGGLE_LIVE_HAPTICS),
        (WM_RBUTTONUP, MENU_TOGGLE_ECO),
        (WM_RBUTTONUP, MENU_DISCONNECT_BT),
        (WM_RBUTTONUP, 0),
        (WM_RBUTTONUP, 9999),
    ):
        u32.next_menu_cmd = cmd
        u32.msg_queue.put((WM_TRAY_CALLBACK, 0, trigger_msg))
        time.sleep(0.02)

    # TaskbarCreated -> re-adds icon (both success & failure branch)
    add_before = sum(1 for m, _, _ in s32.nid_events if m == NIM_ADD)
    u32.msg_queue.put((u32.taskbar_msg_id, 0, 0))
    s32.fail_add = True
    u32.msg_queue.put((u32.taskbar_msg_id, 0, 0))
    u32.msg_queue.put((0x0499, 1, 2))
    time.sleep(0.04)
    s32.fail_add = False
    add_after = sum(1 for m, _, _ in s32.nid_events if m == NIM_ADD)
    assert add_after == add_before + 2

    # Ordering: SetForegroundWindow BEFORE TrackPopupMenuEx, then WM_NULL, then DestroyMenu
    call_names = [name for name, _ in u32.calls]
    assert (
        call_names.index("SetForegroundWindow")
        < call_names.index("TrackPopupMenuEx")
        < call_names.index("DestroyMenu")
    )
    track_args = next(args for name, args in u32.calls if name == "TrackPopupMenuEx")
    assert track_args[1] == (TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY)
    assert any(name == "PostMessageW" and args[1] == WM_NULL for name, args in u32.calls)
    assert any(name == "DefWindowProcW" and args[1] == 0x0499 for name, args in u32.calls)
    assert len(u32.open_menus) == 0

    by_id = {item_id: flags for flags, item_id, _ in u32.menu_items}
    assert by_id[MENU_TOGGLE_ECO] & MF_CHECKED
    assert not (by_id[MENU_TOGGLE_LIVE_HAPTICS] & MF_CHECKED)
    assert not (by_id[MENU_DISCONNECT_BT] & MF_GRAYED)
    assert any(flags == MF_SEPARATOR for flags, _, _ in u32.menu_items)
    assert events == ["open", "open", "haptics", "eco", "disc_bt"]

    # Switch to USB -> Disconnect BT must be grayed AND blocked even if returned
    ctrl.update_state(TrayState(connection_mode="usb", connected=True, active_label="USBMode"))
    u32.next_menu_cmd = MENU_DISCONNECT_BT
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    time.sleep(0.03)
    by_id_usb = {item_id: flags for flags, item_id, _ in u32.menu_items}
    assert by_id_usb[MENU_DISCONNECT_BT] & MF_GRAYED
    assert events == ["open", "open", "haptics", "eco", "disc_bt"]

    # Stop -> verify NIM_DELETE -> DestroyWindow -> UnregisterClassW & WNDPROC lifetime
    ctrl.stop()
    ctrl.stop()
    assert ctrl.is_running is False
    assert u32.wndproc_alive_at_unregister is True
    assert backend._wndproc_ref is None
    cleanup_seq = [
        name if name != "Shell_NotifyIconW" else f"NIM_{args[0]}"
        for name, args in u32.calls
        if (name == "Shell_NotifyIconW" and args[0] == NIM_DELETE)
        or name in ("DestroyWindow", "UnregisterClassW")
    ]
    assert cleanup_seq == [f"NIM_{NIM_DELETE}", "DestroyWindow", "UnregisterClassW"]


def test_win32_tray_on_quit_calling_stop_from_pump_thread_no_deadlock() -> None:
    libs, u32, _ = _make_fake_tray_libs()
    backend = Win32TrayBackend(libs=libs)
    quit_done = threading.Event()
    ctrl_holder: list[WindowsTrayController] = []

    def on_quit() -> None:
        ctrl_holder[0].stop()
        quit_done.set()

    ctrl = WindowsTrayController(callbacks=TrayCallbacks(on_quit=on_quit), backend=backend)
    ctrl_holder.append(ctrl)
    assert ctrl.start() is True
    u32.next_menu_cmd = MENU_QUIT
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    assert quit_done.wait(timeout=2.0)
    deadline = time.monotonic() + 2.0
    while ctrl.is_running and time.monotonic() < deadline:
        time.sleep(0.01)
    assert ctrl.is_running is False


def test_win32_tray_error_resilience_and_failure_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    libs, u32, s32 = _make_fake_tray_libs()
    backend = Win32TrayBackend(libs=libs)

    def boom() -> None:
        raise RuntimeError("callback crash")

    ctrl = WindowsTrayController(callbacks=TrayCallbacks(on_open_ui=boom), backend=backend)
    assert ctrl.start() is True
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_LBUTTONDBLCLK))
    u32.raise_on_track_menu = True
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    time.sleep(0.04)
    assert len(u32.open_menus) == 0 and ctrl.is_running is True

    # CreatePopupMenu returning 0 is safely ignored
    u32.raise_on_track_menu = False
    u32.fail_create_menu = True
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    time.sleep(0.02)

    # _wndproc catches unexpected internal error cleanly
    saved_getter = backend._state_getter
    backend._state_getter = lambda: (_ for _ in ()).throw(RuntimeError("state boom"))
    assert backend._wndproc(u32.hwnd_handle, u32.taskbar_msg_id, 0, 0) == 0
    backend._state_getter = saved_getter

    # Cleanup resilience when NIM_DELETE and DestroyWindow raise -> UnregisterClassW still runs
    s32.raise_on_delete = True
    u32.raise_on_destroy_window = True
    ctrl.stop()
    assert any(name == "UnregisterClassW" for name, _ in u32.calls)
    assert backend._wndproc_ref is None

    # Failure paths in Win32TrayBackend.initialize()
    for fail_mode in ("register", "window", "add"):
        l2, u2, s2 = _make_fake_tray_libs()
        u2.fail_register_class = fail_mode == "register"
        u2.fail_create_window = fail_mode == "window"
        s2.fail_add = fail_mode == "add"
        b2 = Win32TrayBackend(libs=l2)
        c2 = WindowsTrayController(backend=b2)
        assert c2.start() is False and c2.is_running is False and c2.last_error is not None
        assert b2._wndproc_ref is None
        if fail_mode == "window":
            assert any(n == "UnregisterClassW" for n, _ in u2.calls)
        if fail_mode == "add":
            assert any(n == "DestroyWindow" for n, _ in u2.calls)
            assert any(n == "UnregisterClassW" for n, _ in u2.calls)

    # Non-Windows & headless NullTrayBackend paths
    monkeypatch.setattr(win32_tray.sys, "platform", "linux")
    b_linux = Win32TrayBackend()
    assert b_linux.initialize(TrayState(), TrayCallbacks(), TrayState) is False
    b_linux.cleanup()
    b_linux.run_message_loop()
    b_linux.update_tooltip("x", TrayState())
    b_linux.request_close()
    assert b_linux._wndproc(0, WM_DESTROY, 0, 0) == 0
    b_linux._show_context_menu()

    c_linux = WindowsTrayController()
    assert isinstance(c_linux._backend, NullTrayBackend)
    assert c_linux.start() is True
    c_linux.update_state(TrayState(connected=True, active_label="Headless"))
    assert "Headless" in c_linux._backend.last_tooltip
    c_linux.stop()
    assert c_linux._backend.cleaned_up is True

    # OSError loading WinDLL on win32
    monkeypatch.setattr(win32_tray.sys, "platform", "win32")

    def _raise_os() -> Win32TrayLibs:
        raise OSError("no dll")

    monkeypatch.setattr(win32_tray, "_get_win32_tray_libs", _raise_os)
    assert Win32TrayBackend().initialize(TrayState(), TrayCallbacks(), TrayState) is False

    # _get_win32_tray_libs real Win32 load + missing WinDLL guard
    monkeypatch.undo()
    win32_tray._get_win32_tray_libs.cache_clear()
    if sys.platform == "win32":
        real_libs = win32_tray._get_win32_tray_libs()
        assert real_libs.user32 is not None and real_libs.shell32 is not None
    win32_tray._get_win32_tray_libs.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    with pytest.raises(OSError):
        win32_tray._get_win32_tray_libs()
    win32_tray._get_win32_tray_libs.cache_clear()


def test_tray_controller_timeout_and_broken_backend() -> None:
    gate = threading.Event()

    class _HangingBackend:
        def initialize(self, s: TrayState, cb: TrayCallbacks, g: Any) -> bool:
            _ = (s, cb, g)
            gate.wait(timeout=1.0)
            return False

        def run_message_loop(self) -> None:
            pass

        def update_tooltip(self, tooltip: str, state: TrayState) -> None:
            _ = (tooltip, state)

        def request_close(self) -> None:
            gate.set()

        def cleanup(self) -> None:
            pass

    c_hang = WindowsTrayController(backend=_HangingBackend(), start_timeout_s=0.05)
    assert c_hang.start() is False
    assert c_hang.last_error == "Tray startup timed out"
    gate.set()
    c_hang.stop()

    class _ExplodingBackend:
        def initialize(self, s: TrayState, cb: TrayCallbacks, g: Any) -> bool:
            _ = (s, cb, g)
            return True

        def run_message_loop(self) -> None:
            time.sleep(0.05)
            raise RuntimeError("loop boom")

        def update_tooltip(self, tooltip: str, state: TrayState) -> None:
            _ = (tooltip, state)
            raise RuntimeError("tip boom")

        def request_close(self) -> None:
            raise RuntimeError("close boom")

        def cleanup(self) -> None:
            raise RuntimeError("cleanup boom")

    c_exp = WindowsTrayController(backend=_ExplodingBackend())
    assert c_exp.start() is True
    with pytest.raises(ValueError):
        c_exp.update_state("not a state")  # type: ignore[arg-type]
    c_exp.update_state(TrayState(connected=True))
    c_exp.stop()
    assert c_exp.is_running is False and c_exp.last_error == "loop boom"


# ---------------------------------------------------------------------------
# 2. power_guardian.py Hard-Oracle Tests
# ---------------------------------------------------------------------------


def test_power_guardian_config_validation_and_boundaries() -> None:
    cfg = PowerGuardianConfig()
    assert cfg.to_dict()["eco_motor_power_reduction"] == 0x44
    patched = cfg.with_patch({"auto_bt_disconnect_minutes": 15, "battery_fuel_bar_enabled": True})
    assert patched.auto_bt_disconnect_minutes == 15 and patched.battery_fuel_bar_enabled is True
    assert PowerGuardianConfig(auto_bt_disconnect_minutes=0).auto_bt_disconnect_minutes == 0
    assert PowerGuardianConfig(auto_bt_disconnect_minutes=5).auto_bt_disconnect_minutes == 5
    assert PowerGuardianConfig(auto_bt_disconnect_minutes=180).auto_bt_disconnect_minutes == 180

    with pytest.raises(ValueError):
        cfg.with_patch("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cfg.with_patch({"unknown_key": 1})

    for bad_mins in (-1, 1, 2, 3, 4, 181, True, False, 10.5, "10"):
        with pytest.raises(ValueError):
            PowerGuardianConfig(auto_bt_disconnect_minutes=bad_mins)  # type: ignore[arg-type]

    bad_kwargs: list[dict[str, Any]] = [
        {"enabled": 1},
        {"idle_trigger_disarm_enabled": "yes"},
        {"idle_disarm_seconds": True},
        {"idle_disarm_seconds": float("nan")},
        {"idle_disarm_seconds": float("inf")},
        {"idle_disarm_seconds": 10**400},
        {"idle_disarm_seconds": 9.9},
        {"idle_disarm_seconds": 7200.1},
        {"eco_battery_threshold_pct": True},
        {"eco_battery_threshold_pct": 4},
        {"eco_battery_threshold_pct": 51},
        {"eco_hysteresis_pct": 4},
        {"eco_hysteresis_pct": 26},
        {"eco_motor_power_reduction": -1},
        {"eco_motor_power_reduction": 256},
        {"eco_motor_power_reduction": False},
    ]
    for kwargs in bad_kwargs:
        with pytest.raises(ValueError):
            PowerGuardianConfig(**kwargs)


def test_battery_percent_to_fuel_bar_all_six_bands() -> None:
    expected = [
        (-5, 0x00), (0, 0x00), (5, 0x00), (6, 0x04), (20, 0x04),
        (21, 0x0A), (40, 0x0A), (41, 0x15), (60, 0x15),
        (61, 0x1B), (80, 0x1B), (81, 0x1F), (100, 0x1F), (120, 0x1F),
    ]
    for pct, mask in expected:
        assert battery_percent_to_fuel_bar(pct) == mask
    for bad in (True, False, 50.0, "50"):
        with pytest.raises(ValueError):
            battery_percent_to_fuel_bar(bad)  # type: ignore[arg-type]


def test_power_guardian_anchor_drift_noise_disarm_and_touch() -> None:
    pg = PowerGuardian(PowerGuardianConfig(idle_disarm_seconds=60.0))
    base = InputState(lx=128, ly=128, rx=128, ry=128, l2=0, r2=0)

    d0 = pg.evaluate(base, connection_mode="usb", connected=True, now=100.0)
    assert d0.idle_seconds == 0.0 and not d0.user_active and not d0.disarm_triggers

    # Stick noise (< 12), trigger noise (< 8), inactive touch jitter must NOT reset idle
    noisy = InputState(
        lx=139, ly=117, rx=128, ry=128, l2=7, r2=7,
        touch_0=TouchPoint(active=False, contact_id=5, x=999, y=888),
    )
    d1 = pg.evaluate(noisy, connection_mode="usb", connected=True, now=160.0)
    assert d1.idle_seconds == pytest.approx(60.0)
    assert not d1.user_active and d1.disarm_triggers

    # Slow drift anti-evasion: +2 per tick from 128 -> reaches 140 (delta 12 from anchor 128)
    for step in range(1, 6):
        drifted = InputState(lx=128 + step * 2)
        ds = pg.evaluate(drifted, connection_mode="usb", connected=True, now=160.0 + step)
        assert not ds.user_active and ds.disarm_triggers
    d_hit = pg.evaluate(InputState(lx=140), connection_mode="usb", connected=True, now=166.0)
    assert d_hit.user_active and d_hit.idle_seconds == 0.0 and not d_hit.disarm_triggers

    # Trigger delta == 8, button change, touch down/move/up all detect activity
    s_trig = InputState(lx=140, l2=8)
    assert pg.evaluate(s_trig, connection_mode="usb", connected=True, now=170.0).user_active
    s_btn = InputState(lx=140, l2=8, buttons_0=0x20)
    assert pg.evaluate(s_btn, connection_mode="usb", connected=True, now=175.0).user_active
    t_down = TouchPoint(active=True, contact_id=1, x=100, y=200)
    s_td = InputState(lx=140, l2=8, buttons_0=0x20, touch_0=t_down)
    assert pg.evaluate(s_td, connection_mode="usb", connected=True, now=180.0).user_active
    t_move = TouchPoint(active=True, contact_id=1, x=101, y=200)
    s_tm = InputState(lx=140, l2=8, buttons_0=0x20, touch_0=t_move)
    assert pg.evaluate(s_tm, connection_mode="usb", connected=True, now=185.0).user_active
    t_up = TouchPoint(active=False, contact_id=1, x=101, y=200)
    s_tu = InputState(lx=140, l2=8, buttons_0=0x20, touch_0=t_up)
    assert pg.evaluate(s_tu, connection_mode="usb", connected=True, now=190.0).user_active

    # Backward timestamp safety
    d_back = pg.evaluate(s_tu, connection_mode="usb", connected=True, now=150.0)
    assert d_back.idle_seconds == 0.0


def test_power_guardian_eco_hysteresis_fuel_bar_and_bt_disconnect_edge() -> None:
    pg = PowerGuardian(
        PowerGuardianConfig(
            eco_battery_threshold_pct=20,
            eco_hysteresis_pct=10,
            eco_motor_power_reduction=0x55,
            battery_fuel_bar_enabled=True,
            auto_bt_disconnect_minutes=5,
        )
    )
    # 25% BT discharging -> eco not entered yet
    d = pg.evaluate(
        InputState(battery_percent=25, battery_status="discharging"),
        connection_mode="bt",  # type: ignore[arg-type]
        connected=True, now=0.0,
    )
    assert not d.eco_active and d.motor_power_reduction is None and d.led_brightness is None
    assert d.player_leds_fuel_bar == 0x0A and d.to_dict()["led_brightness"] is None

    # Drops to 20% -> enters eco
    d = pg.evaluate(
        InputState(battery_percent=20, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=10.0,
    )
    assert d.eco_active and d.motor_power_reduction == 0x55
    assert d.led_brightness == LedBrightness.LOW
    assert d.to_dict()["led_brightness"] == int(LedBrightness.LOW)

    # Bounces to 29% -> holds eco in hysteresis band
    d = pg.evaluate(
        InputState(battery_percent=29, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=20.0,
    )
    assert d.eco_active is True

    # Reaches 30% -> exits eco
    d = pg.evaluate(
        InputState(battery_percent=30, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=30.0,
    )
    assert not d.eco_active and d.motor_power_reduction is None and d.led_brightness is None

    # Drops back to 25% -> remains off (hysteresis)
    d = pg.evaluate(
        InputState(battery_percent=25, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=40.0,
    )
    assert d.eco_active is False

    # Re-enter at 15%, then exit on charging / USB
    s15_d = InputState(battery_percent=15, battery_status="discharging")
    s15_c = InputState(battery_percent=15, battery_status="charging")
    assert pg.evaluate(s15_d, connection_mode="bluetooth", connected=True, now=50.0).eco_active
    assert not pg.evaluate(s15_c, connection_mode="bluetooth", connected=True, now=60.0).eco_active
    assert pg.evaluate(s15_d, connection_mode="bluetooth", connected=True, now=70.0).eco_active
    assert not pg.evaluate(s15_d, connection_mode="usb", connected=True, now=80.0).eco_active

    # Edge-triggered BT disconnect at 300s idle (fires ONCE)
    pg.reset()
    s_bt = InputState(battery_percent=50, battery_status="discharging")
    assert not pg.evaluate(
        s_bt, connection_mode="bluetooth", connected=True, now=100.0
    ).should_disconnect_bt
    assert not pg.evaluate(
        s_bt, connection_mode="bluetooth", connected=True, now=399.0
    ).should_disconnect_bt
    assert pg.evaluate(
        s_bt, connection_mode="bluetooth", connected=True, now=400.0
    ).should_disconnect_bt
    assert not pg.evaluate(
        s_bt, connection_mode="bluetooth", connected=True, now=410.0
    ).should_disconnect_bt

    # Activity resets edge -> fires once again after another 300s
    s_act = InputState(buttons_1=0x01, battery_percent=50, battery_status="discharging")
    assert not pg.evaluate(
        s_act, connection_mode="bluetooth", connected=True, now=420.0
    ).should_disconnect_bt
    assert pg.evaluate(
        s_act, connection_mode="bluetooth", connected=True, now=720.0
    ).should_disconnect_bt

    # Disconnect resets state cleanly
    d_off = pg.evaluate(s_bt, connection_mode="bluetooth", connected=False, now=730.0)
    assert d_off.idle_seconds == 0.0 and d_off.player_leds_fuel_bar is None
    assert not d_off.should_disconnect_bt

    # update_config with enabled=True (non-disabling patch) and enabled=False
    st_keep = pg.update_config({"idle_disarm_seconds": 120.0})
    assert st_keep["config"]["idle_disarm_seconds"] == 120.0
    st = pg.update_config({"enabled": False})
    assert st["config"]["enabled"] is False and st["eco_active"] is False
    assert pg.config.enabled is False and pg.get_status()["config"]["enabled"] is False
    s10 = InputState(battery_percent=10, battery_status="discharging")
    d_dis = pg.evaluate(s10, connection_mode="bluetooth", connected=True, now=800.0)
    assert not d_dis.eco_active and d_dis.player_leds_fuel_bar is None

    # Input validation
    with pytest.raises(ValueError):
        pg.evaluate("bad", connection_mode="usb", connected=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pg.evaluate(s_bt, connection_mode="wifi", connected=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pg.evaluate(s_bt, connection_mode=123, connected=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pg.evaluate(s_bt, connection_mode="usb", connected=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pg.evaluate(s_bt, connection_mode="usb", connected=True, now=float("nan"))
    with pytest.raises(ValueError):
        pg.evaluate(s_bt, connection_mode="usb", connected=True, now=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pg.evaluate(s_bt, connection_mode="usb", connected=True, now=10**400)

    # Default now=None after reset uses monotonic clock cleanly
    pg.reset()
    assert pg.evaluate(s_bt, connection_mode="mock", connected=True).idle_seconds == 0.0


def test_bt_mac_masking_parsing_and_disconnect_ops(monkeypatch: pytest.MonkeyPatch) -> None:
    assert IOCTL_BTH_DISCONNECT_DEVICE == 0x0041000C
    assert mask_mac_address("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:**:**:**"
    assert mask_mac_address("01-23-45-67-89-ab") == "01:23:45:**:**:**"
    assert mask_mac_address("not-a-mac") == "**:**:**:**:**:**"
    assert mask_mac_address(123) == "**:**:**:**:**:**"  # type: ignore[arg-type]

    assert parse_bth_addr("AA:BB:CC:DD:EE:FF") == 0xAABBCCDDEEFF
    assert parse_bth_addr("01:23:45:67:89:ab") == 0x0123456789AB
    for bad_mac in (
        "", "AA:BB:CC:DD:EE", "AA-BB-CC-DD-EE-FF", "GG:BB:CC:DD:EE:FF",
        "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", 12345,
    ):
        with pytest.raises(ValueError) as exc_info:
            parse_bth_addr(bad_mac)  # type: ignore[arg-type]
        if isinstance(bad_mac, str) and len(bad_mac) == 17:
            assert bad_mac not in str(exc_info.value)

    r_bad = disconnect_bluetooth_device("00:00:00:00:00:00")
    assert r_bad == BtDisconnectResult(
        False, "00:00:00:**:**:**", 0, 87, "Invalid Bluetooth MAC address (00:00:00:**:**:**)"
    )
    assert r_bad.to_dict()["error_code"] == 87

    monkeypatch.setattr(power_guardian.sys, "platform", "linux")
    r_lin = disconnect_bluetooth_device("11:22:33:44:55:66")
    assert not r_lin.ok and r_lin.error_code == 50 and "44:55:66" not in r_lin.message

    monkeypatch.setattr(power_guardian.sys, "platform", "win32")

    def _raise_missing(cls: Any) -> Any:
        _ = cls
        raise OSError("missing bthprops")

    monkeypatch.setattr(Win32BtDisconnectOps, "from_system", classmethod(_raise_missing))
    r_dll = disconnect_bluetooth_device("11:22:33:44:55:66")
    assert not r_dll.ok and r_dll.error_code == 126

    class _FakeBtOps:
        def __init__(
            self,
            radios: list[tuple[int, bool, int]],
            raise_on: int | None = None,
            leaked_no_find: int | None = None,
            end_err: int = 259,
        ) -> None:
            self._radios = radios
            self._idx = 0
            self._raise_on = raise_on
            self._leaked_no_find = leaked_no_find
            self._end_err = end_err
            self.closed_radios: list[int] = []
            self.closed_finds: list[int] = []
            self.addrs_seen: list[int] = []

        def find_first_radio(self) -> tuple[int | None, int | None, int]:
            if not self._radios:
                return None, self._leaked_no_find, 259
            self._idx = 1
            return 9001, self._radios[0][0], 0

        def find_next_radio(self, find_handle: int) -> tuple[int | None, int]:
            _ = find_handle
            if self._idx >= len(self._radios):
                return None, self._end_err
            h = self._radios[self._idx][0]
            self._idx += 1
            return h, 0

        def find_radio_close(self, find_handle: int) -> None:
            self.closed_finds.append(find_handle)

        def disconnect_acl(self, radio_handle: int, bth_addr: int) -> tuple[bool, int]:
            self.addrs_seen.append(bth_addr)
            if self._raise_on == radio_handle:
                raise RuntimeError("ioctl crash")
            for h, ok, err in self._radios:
                if h == radio_handle:
                    return ok, err
            return False, 31

        def close_handle(self, handle: int) -> None:
            self.closed_radios.append(handle)

    # No radio (both with and without stray handle)
    ops_clean_none = _FakeBtOps([], leaked_no_find=None)
    assert disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_clean_none).radios_tried == 0
    ops_none = _FakeBtOps([], leaked_no_find=77)
    r_none = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_none)
    assert not r_none.ok and r_none.radios_tried == 0 and ops_none.closed_radios == [77]

    # Multi-radio failover: radio 1 fails (1167), radio 2 succeeds
    ops_failover = _FakeBtOps([(101, False, 1167), (102, True, 0)])
    r_ok = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_failover)
    assert r_ok.ok and r_ok.radios_tried == 2 and r_ok.error_code == 0
    assert r_ok.masked_mac == "AA:BB:CC:**:**:**" and "DD:EE:FF" not in r_ok.message
    assert ops_failover.closed_radios == [101, 102] and ops_failover.closed_finds == [9001]
    assert ops_failover.addrs_seen == [0xAABBCCDDEEFF, 0xAABBCCDDEEFF]

    # Access denied & next_err propagation
    ops_denied = _FakeBtOps([(201, False, 5)])
    r_den = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_denied)
    assert not r_den.ok and r_den.error_code == 5 and "Access denied" in r_den.message
    assert ops_denied.closed_radios == [201] and ops_denied.closed_finds == [9001]

    ops_next_err = _FakeBtOps([(251, False, 0)], end_err=31)
    r_ne = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_next_err)
    assert not r_ne.ok and r_ne.error_code == 31

    # Exception handle-leak verification: both radio handle AND find handle closed on crash
    ops_boom = _FakeBtOps([(401, False, 0)], raise_on=401)
    with pytest.raises(RuntimeError, match="ioctl crash"):
        disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_boom)
    assert ops_boom.closed_radios == [401] and ops_boom.closed_finds == [9001]


def test_win32_bt_disconnect_ops_dll_bindings(monkeypatch: pytest.MonkeyPatch) -> None:
    ioctl_log: list[tuple[int, int, int, int]] = []
    closed_handles: list[int] = []
    closed_finds: list[int] = []
    next_calls = 0

    class _FakeBthProps:
        def BluetoothFindFirstRadio(self, params_ptr: Any, radio_ptr: Any) -> int:  # noqa: N802
            assert params_ptr._obj.dwSize == ctypes.sizeof(power_guardian._BluetoothFindRadioParams)
            radio_ptr._obj.value = 0x555
            return 0x777

        def BluetoothFindNextRadio(self, find_h: Any, radio_ptr: Any) -> int:  # noqa: N802
            nonlocal next_calls
            _ = find_h
            next_calls += 1
            if next_calls == 1:
                radio_ptr._obj.value = 0x666
                return 1
            return 0

        def BluetoothFindRadioClose(self, find_h: Any) -> int:  # noqa: N802
            closed_finds.append(int(find_h.value))
            return 1

    class _FakeKernel32Bt:
        def DeviceIoControl(  # noqa: N802
            self, handle: Any, code: int, in_ptr: Any, in_size: int,
            out_ptr: Any, out_size: int, ret_ptr: Any, ov: Any,
        ) -> int:
            _ = (out_ptr, out_size, ret_ptr, ov)
            ioctl_log.append((int(handle.value), code, int(in_ptr._obj.value), in_size))
            return 1 if int(handle.value) == 0x666 else 0

        def CloseHandle(self, handle: Any) -> int:  # noqa: N802
            closed_handles.append(int(handle.value))
            return 1

    ops = Win32BtDisconnectOps(
        bthprops=_FakeBthProps(), kernel32=_FakeKernel32Bt(), get_last_error=lambda: 1167
    )
    res = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops)
    assert res.ok is True and res.radios_tried == 2
    assert ioctl_log == [
        (0x555, IOCTL_BTH_DISCONNECT_DEVICE, 0xAABBCCDDEEFF, 8),
        (0x666, IOCTL_BTH_DISCONNECT_DEVICE, 0xAABBCCDDEEFF, 8),
    ]
    assert closed_handles == [0x555, 0x666] and closed_finds == [0x777]

    class _EmptyBthProps:
        def BluetoothFindFirstRadio(self, params_ptr: Any, radio_ptr: Any) -> int:  # noqa: N802
            _ = (params_ptr, radio_ptr)
            return 0

    ops_empty = Win32BtDisconnectOps(
        bthprops=_EmptyBthProps(), kernel32=_FakeKernel32Bt(), get_last_error=lambda: 259
    )
    assert ops_empty.find_first_radio() == (None, None, 259)
    assert ops.find_next_radio(0x777) == (None, 1167)

    # Real Windows WinDLL binding & missing WinDLL guard
    power_guardian._load_win32_bt_libs.cache_clear()
    if sys.platform == "win32":
        sys_ops = Win32BtDisconnectOps.from_system()
        assert isinstance(sys_ops, Win32BtDisconnectOps)
    power_guardian._load_win32_bt_libs.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    with pytest.raises(OSError):
        power_guardian._load_win32_bt_libs()
    power_guardian._load_win32_bt_libs.cache_clear()


# ---------------------------------------------------------------------------
# 3. led_effects.py Hard-Oracle Tests
# ---------------------------------------------------------------------------


def test_led_effects_config_validation() -> None:
    expected_modes = {"static", "battery", "charging_pulse", "audio_reactive"}
    assert set(VALID_DYNAMIC_LIGHTBAR_MODES) == expected_modes
    cfg = DynamicLightbarConfig()
    assert cfg.to_dict()["mode"] == "static"
    p = cfg.with_patch({"mode": "battery", "brightness": 0.5, "bt_max_hz": 5.0})
    assert p.mode == "battery" and p.brightness == 0.5 and p.bt_max_hz == 5.0

    with pytest.raises(ValueError):
        cfg.with_patch("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cfg.with_patch({"bogus": 1})

    for bad in (
        {"mode": "rainbow"},
        {"mode": 123},
        {"brightness": 0.05},
        {"brightness": 1.1},
        {"brightness": float("nan")},
        {"brightness": True},
        {"brightness": 10**400},
        {"bt_max_hz": 0.5},
        {"bt_max_hz": 10.1},
        {"usb_max_hz": 0.5},
        {"usb_max_hz": 61.0},
        {"min_channel_delta": 0},
        {"min_channel_delta": 33},
        {"min_channel_delta": False},
    ):
        with pytest.raises(ValueError):
            DynamicLightbarConfig(**bad)  # type: ignore[arg-type]


def test_led_effects_all_four_modes_and_brightness_scaling() -> None:
    ctrl = DynamicLightbarController(DynamicLightbarConfig(mode="static"))
    r_static = ctrl.tick(battery_percent=90, battery_status="discharging", now=1.0)
    assert r_static == LightbarTickResult(None, False, "static", False)
    assert r_static.to_dict()["rgb"] is None
    assert ctrl.evaluate(battery_percent=90, battery_status="discharging", now=2.0) is None

    # Battery curve: 100% green -> 40% amber -> 15% red -> <15% breathing red
    ctrl.update_config({"mode": "battery", "min_channel_delta": 1})
    ctrl.update_config({"bt_max_hz": 8.0})  # Non-mode/brightness patch preserves cache
    rgb_100 = ctrl.evaluate(battery_percent=100, battery_status="discharging", now=1.0)
    assert rgb_100 is not None and rgb_100[1] > 200 and rgb_100[0] == 0
    rgb_40 = ctrl.evaluate(battery_percent=40, battery_status="discharging", now=2.0)
    assert rgb_40 is not None and rgb_40[0] == 255 and 140 <= rgb_40[1] <= 180 and rgb_40[2] == 0
    rgb_15 = ctrl.evaluate(battery_percent=15, battery_status="discharging", now=3.0)
    assert rgb_15 is not None and rgb_15[0] == 255 and rgb_15[1] < 40

    low_samples = {
        ctrl.evaluate(battery_percent=8, battery_status="discharging", now=4.0 + i * 0.25)
        for i in range(6)
    }
    low_samples.discard(None)
    assert len(low_samples) >= 3

    ctrl.update_config({"brightness": 0.5})
    rgb_half = ctrl.evaluate(battery_percent=100, battery_status="discharging", now=5.0)
    assert rgb_half is not None and rgb_half[1] == round(rgb_100[1] * 0.5)

    # Charging pulse: breathing when charging, solid emerald when full, battery fallback otherwise
    ctrl.update_config({"mode": "charging_pulse", "brightness": 1.0})
    pulse_samples = {
        ctrl.evaluate(battery_percent=50, battery_status="charging", now=10.0 + i * 0.35)
        for i in range(6)
    }
    pulse_samples.discard(None)
    assert len(pulse_samples) >= 4
    rgb_full = ctrl.evaluate(battery_percent=100, battery_status="full", now=20.0)
    assert rgb_full == (0, 224, 112)
    rgb_fallback = ctrl.evaluate(battery_percent=40, battery_status="discharging", now=21.0)
    assert rgb_fallback == rgb_40

    # Audio reactive: idle Obsidian-Cobalt -> Cyan/Magenta peaks + NaN/Inf immunity
    ctrl.update_config({"mode": "audio_reactive", "brightness": 1.0})
    idle_rgb = ctrl.evaluate(
        battery_percent=80, battery_status="discharging",
        audio_rms=0.0, audio_peak=0.0, now=30.0,
    )
    assert idle_rgb == (12, 24, 72)

    for bad_a in (float("nan"), float("inf"), float("-inf"), 10**400, -5.0):
        res = ctrl.tick(
            battery_percent=80, battery_status="discharging",
            audio_rms=bad_a, audio_peak=bad_a, now=31.0,
        )
        assert res.rgb is not None and math.isfinite(ctrl.get_status()["audio_ema"])

    last_peak_rgb: tuple[int, int, int] | None = None
    for i in range(15):
        out = ctrl.evaluate(
            battery_percent=80, battery_status="discharging",
            audio_rms=1.0, audio_peak=1.0, now=32.0 + i * 0.05,
        )
        if out is not None:
            last_peak_rgb = out
    assert last_peak_rgb is not None and last_peak_rgb[0] > 180 and last_peak_rgb[2] > 180


def test_led_effects_bt_10hz_burst_cap_delta_suppression_and_edge_cases() -> None:
    cfg = DynamicLightbarConfig(
        mode="charging_pulse", bt_max_hz=10.0, usb_max_hz=30.0, min_channel_delta=1
    )
    ctrl = DynamicLightbarController(cfg)
    bt_emits = 0
    bt_rate_limited = 0
    for i in range(1000):
        r = ctrl.tick(
            battery_percent=50, battery_status="charging",
            connection_mode="bluetooth", now=i * 0.001,
        )
        if r.should_emit:
            bt_emits += 1
        elif r.rate_limited:
            bt_rate_limited += 1
    assert 1 <= bt_emits <= 10 and bt_rate_limited >= 990
    assert ctrl.get_status()["emit_count"] == bt_emits

    ctrl.reset()
    alias_emits = sum(
        1
        for i in range(1000)
        if ctrl.tick(
            battery_percent=50, battery_status="charging",
            connection_mode="bt",  # type: ignore[arg-type]
            now=i * 0.001,
        ).should_emit
    )
    assert 1 <= alias_emits <= 10

    ctrl.reset()
    usb_emits = sum(
        1
        for i in range(1000)
        if ctrl.tick(
            battery_percent=50, battery_status="charging",
            connection_mode="usb", now=i * 0.001,
        ).should_emit
    )
    assert 20 <= usb_emits <= 30

    # min_channel_delta suppression (not rate_limited, preserves emit slot)
    ctrl_d = DynamicLightbarController(
        DynamicLightbarConfig(mode="battery", min_channel_delta=10, bt_max_hz=10.0)
    )
    r1 = ctrl_d.tick(
        battery_percent=80, battery_status="discharging", connection_mode="bluetooth", now=1.0
    )
    assert r1.should_emit and not r1.rate_limited
    r2 = ctrl_d.tick(
        battery_percent=79, battery_status="discharging", connection_mode="bluetooth", now=2.0
    )
    assert not r2.should_emit and not r2.rate_limited and r2.rgb == r1.rgb
    assert ctrl_d.get_status()["delta_suppressed_count"] == 1
    r3 = ctrl_d.tick(
        battery_percent=20, battery_status="discharging", connection_mode="bluetooth", now=2.001
    )
    assert r3.should_emit and r3.rgb != r1.rgb

    # Backward timestamp safety -> rate-limited, recovers on next forward interval
    r_back = ctrl_d.tick(
        battery_percent=90, battery_status="discharging", connection_mode="bluetooth", now=1.5
    )
    assert not r_back.should_emit and r_back.rate_limited
    r_rec = ctrl_d.tick(
        battery_percent=90, battery_status="discharging", connection_mode="bluetooth", now=1.65
    )
    assert r_rec.should_emit

    assert ctrl_d.config.mode == "battery"
    assert led_effects._clamp_u8(-1.0) == 0 and led_effects._clamp_u8(300.0) == 255
    assert ctrl_d.tick(
        battery_percent=90, battery_status="discharging", connection_mode="mock"
    ).rgb is not None
    for bad_call in (
        {"battery_percent": True, "battery_status": "full"},
        {"battery_percent": 50, "battery_status": 123},
        {"battery_percent": 50, "battery_status": "full", "connection_mode": "zigbee"},
        {"battery_percent": 50, "battery_status": "full", "connection_mode": 42},
        {"battery_percent": 50, "battery_status": "full", "audio_rms": True},
        {"battery_percent": 50, "battery_status": "full", "now": True},
        {"battery_percent": 50, "battery_status": "full", "now": float("inf")},
        {"battery_percent": 50, "battery_status": "full", "now": 10**400},
    ):
        with pytest.raises(ValueError):
            ctrl_d.tick(**bad_call)  # type: ignore[arg-type]
