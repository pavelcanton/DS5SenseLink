"""Hard-oracle unit & edge-case tests for Feature Wave 2 Track 2 (F4): Tray, Power, LED."""

from __future__ import annotations

import ast
import ctypes
import json
import math
import pathlib
import queue
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core import led_effects, power_guardian, win32_tray
from dualsense_bridge.core._runtime._tray_icon import NOTIFYICONDATAW
from dualsense_bridge.core.led_effects import (
    VALID_DYNAMIC_LIGHTBAR_MODES,
    DynamicLightbarConfig,
    DynamicLightbarController,
    DynamicLightbarMode,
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
    MF_POPUP,
    MF_SEPARATOR,
    MSG,
    NIM_ADD,
    NIM_DELETE,
    NIM_MODIFY,
    POINT,
    TPM_BOTTOMALIGN,
    TPM_NONOTIFY,
    TPM_RETURNCMD,
    TPM_RIGHTBUTTON,
    WM_CONTEXTMENU,
    WM_DESTROY,
    WM_LBUTTONDBLCLK,
    WM_NULL,
    WM_RBUTTONUP,
    WM_TRAY_CALLBACK,
    WM_TRAY_UPDATE,
    WNDCLASSEXW,
    WS_EX_TOOLWINDOW,
    NullTrayBackend,
    TrayCallbacks,
    TrayState,
    Win32TrayBackend,
    Win32TrayLibs,
    WindowsTrayController,
    format_tray_tooltip,
)
from dualsense_bridge.protocol.constants import LedBrightness
from dualsense_bridge.protocol.reports import BatteryStatus, InputState, TouchPoint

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
        self.msg_queue: queue.Queue[tuple[int, int, int] | None] = queue.Queue(maxsize=64)
        self.wndproc: Any = None
        self.registered_class: str | None = None
        self.next_menu_cmd: int = 0
        self.fail_register_class: bool = False
        self.fail_create_window: bool = False
        self.fail_create_menu: bool = False
        self.raise_on_create_window: bool = False
        self.raise_on_load_icon: bool = False
        self.raise_on_track_menu: bool = False
        self.raise_on_destroy_window: bool = False
        self.open_menus: set[int] = set()
        self.child_menus: dict[int, list[int]] = {}
        self.next_hmenu: int = 500
        self.taskbar_msg_id: int = 0xC123
        self.hwnd_handle: int = 0x1001
        self.hicon_handle: int = 0x2002
        self.cursor_pos: tuple[int, int] = (320, 640)
        self.ex_style_seen: int | None = None
        self.hwnd_parent_seen: Any = object()
        self.load_icon_res_seen: Any = None
        self.wndproc_alive_at_unregister: bool | None = None
        self.backend_ref: Win32TrayBackend | None = None
        self.pump_thread_id: int | None = None
        self.post_null_hwnd_calls: int = 0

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
        _ = (title, style, x, y, w, h, menu, hinst, param)
        self.ex_style_seen = ex
        self.hwnd_parent_seen = parent
        self.calls.append(("CreateWindowExW", (ex, cls, parent)))
        if self.raise_on_create_window:
            raise RuntimeError("create window crash")
        return 0 if self.fail_create_window else self.hwnd_handle

    def DestroyWindow(self, hwnd: Any) -> int:  # noqa: N802
        self.calls.append(("DestroyWindow", (hwnd,)))
        if self.raise_on_destroy_window:
            raise RuntimeError("destroy failed")
        return 1

    def LoadIconW(self, hinst: Any, res: Any) -> int:  # noqa: N802
        self.load_icon_res_seen = res
        self.calls.append(("LoadIconW", (hinst, getattr(res, "value", res))))
        if self.raise_on_load_icon:
            raise RuntimeError("load icon crash")
        return self.hicon_handle

    def DefWindowProcW(self, hwnd: Any, msg: int, wp: int, lp: int) -> int:  # noqa: N802
        self.calls.append(("DefWindowProcW", (hwnd, msg, wp, lp)))
        return 42

    def GetMessageW(self, msg_ptr: Any, hwnd: Any, fmin: int, fmax: int) -> int:  # noqa: N802
        _ = (hwnd, fmin, fmax)
        self.pump_thread_id = threading.get_ident()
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
        if not hwnd:
            self.post_null_hwnd_calls += 1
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
        if not self.open_menus:
            self.menu_items.clear()
        self.next_hmenu += 1
        self.open_menus.add(self.next_hmenu)
        return self.next_hmenu

    def AppendMenuW(  # noqa: N802
        self, hmenu: int, flags: int, item_id: int, text: str | None
    ) -> int:
        if flags & MF_POPUP:
            self.child_menus.setdefault(hmenu, []).append(item_id)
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
        for child in self.child_menus.pop(hmenu, ()):
            self.open_menus.discard(child)
        return 1


class _FakeShell32:
    def __init__(self, user32: _FakeUser32) -> None:
        self._user32 = user32
        self.nid_events: list[tuple[int, int, str, int]] = []
        self.fail_add: bool = False
        self.raise_on_delete: bool = False

    def Shell_NotifyIconW(self, msg: int, nid_ptr: Any) -> int:  # noqa: N802
        nid = nid_ptr._obj
        tid = threading.get_ident()
        self._user32.calls.append(("Shell_NotifyIconW", (msg, nid.cbSize, nid.szTip)))
        self.nid_events.append((msg, nid.cbSize, nid.szTip, tid))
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

    limits = {"win32_tray.py": 480, "power_guardian.py": 480, "led_effects.py": 360}
    forbidden_tokens = (
        forbidden_bt_api, "SendInput", "RuDesktop", "usbip2_ude.inf", "3240",
        "0xFC", "0xFD", "0xFE",
    )
    for filename, max_lines in limits.items():
        text = (_SRC_CORE / filename).read_text(encoding="utf-8")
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
# 1. win32_tray.py Hard-Oracle & Regression Tests
# ---------------------------------------------------------------------------


def test_win32_struct_sizes_and_constants() -> None:
    is_64 = ctypes.sizeof(ctypes.c_void_p) == 8
    assert ctypes.sizeof(GUID) == 16
    assert ctypes.sizeof(POINT) == 8
    assert ctypes.sizeof(MSG) == (48 if is_64 else 28)
    assert ctypes.sizeof(WNDCLASSEXW) == (80 if is_64 else 48)
    if sys.platform == "win32":
        assert ctypes.sizeof(NOTIFYICONDATAW) == (976 if is_64 else 956)
    assert WS_EX_TOOLWINDOW == 0x00000080
    assert HWND_MESSAGE.value == ctypes.c_void_p(-3).value
    assert WM_TRAY_UPDATE == WM_TRAY_CALLBACK + 1
    assert IDI_APPLICATION == 32512


def test_tooltip_formatting_comprehensive_pii_scrubbing_and_utf16_truncation() -> None:
    bt_alias: Any = "bt"
    bad_status: Any = "C:\\Users\\Leaked\\evil\x00"
    s_usb = TrayState(
        connection_mode="usb", connected=True, battery_percent=85,
        battery_status="charging", active_label="Horizon Zero Dawn",
        live_haptics_running=True, eco_active=True,
    )
    tip = format_tray_tooltip(s_usb)
    assert "USB 85% (зарядка)" in tip and "Horizon Zero Dawn" in tip
    assert "Хаптика" in tip and "Эко" in tip

    # Legacy "bt" alias + invalid battery_status allowlist fallback
    s_bt_alias = TrayState(
        connection_mode=bt_alias, connected=True, battery_percent=55,
        battery_status=bad_status, active_label="Racing",
    )
    bt_tip = format_tray_tooltip(s_bt_alias)
    assert "BT 55% (неизв.)" in bt_tip and "Leaked" not in bt_tip and "\x00" not in bt_tip

    # Comprehensive PII bypass regressions (#391 #2 / #392 #3)
    pii_cases = [
        ("C:\\Users\\John Doe\\Documents\\game.exe", ("John", "Doe", "Documents", "game.exe")),
        ("\\\\MyServer\\Private Share\\Alice\\game.exe", ("MyServer", "Private", "Share", "Alice")),
        ("/Users/Jane Smith/Games/app", ("Jane", "Smith", "Games")),
        ("~/secret_file.txt ~alice/secret.txt", ("secret_file", "alice", "secret.txt")),
        ("~/My Documents/secret.txt", ("My", "Documents", "secret.txt")),
        ("$HOME/My Documents/secret.txt", ("HOME", "My", "Documents", "secret.txt")),
        ("${HOME}/My Files/Sub Dir/a.txt", ("HOME", "Files", "Sub", "a.txt")),
        ("$HOME/private/a ${HOME}/private/b", ("HOME", "private")),
        ("foo_C:\\Users\\John Doe\\game.exe", ("Users", "John", "Doe", "game.exe")),
        ("C:Users\\Alice\\game.exe \\Users\\Alice\\game.exe", ("Alice", "Users")),
        (
            "\\Device\\HarddiskVolume3\\Users\\Alice\\game.exe",
            ("Device", "HarddiskVolume3", "Alice"),
        ),
        ("%USERPROFILE%\\Desktop\\game.exe", ("USERPROFILE", "Desktop")),
        ("BT_AA:BB:CC:DD:EE:FF_pad user_alice@example.com_1", ("AA:BB:CC", "alice@example")),
        (
            "BTHENUM_AABBCCDDEEFF DualSense 112233445566 AABB.CCDD.EEFF",
            ("AABBCCDDEEFF", "112233445566", "AABB.CCDD.EEFF"),
        ),
        (" \x00\r\n\t\x7f\x85 \ud800 SafeGame ", ("\x00", "\r", "\n", "\x7f", "\ud800")),
    ]
    for raw_label, forbidden in pii_cases:
        out = format_tray_tooltip(TrayState(connected=False, active_label=raw_label))
        assert "<path>" not in out
        for leak in forbidden:
            assert leak not in out, f"Leaked {leak!r} from {raw_label!r} into {out!r}"

    # Normal titles with colons/slashes remain intact
    for safe_lbl in ("God of War: Ragnarok", "A: Story / Mode"):
        assert safe_lbl in format_tray_tooltip(TrayState(connected=False, active_label=safe_lbl))

    # Astral emoji surrogate pair truncation (2 UTF-16 code units each)
    emoji_tip = format_tray_tooltip(TrayState(connected=True, active_label="\U0001f3ae" * 80))
    utf16_bytes = emoji_tip.encode("utf-16-le")
    assert len(utf16_bytes) // 2 <= MAX_TOOLTIP_UTF16_UNITS
    assert utf16_bytes.decode("utf-16-le") == emoji_tip and emoji_tip.endswith("...")

    odd_tip = format_tray_tooltip(TrayState(connected=False, active_label="A" + "\U0001f3ae" * 70))
    assert len(odd_tip.encode("utf-16-le")) // 2 <= MAX_TOOLTIP_UTF16_UNITS
    assert odd_tip.encode("utf-16-le").decode("utf-16-le") == odd_tip
    assert win32_tray._truncate_utf16("abcdef", max_units=2) == ""

    # Defense-in-depth control char stripping in _build_nid
    backend = Win32TrayBackend()
    nid = backend._build_nid("Clean\x00\r\nTip\ud800OK", hwnd=0x10)
    assert nid.szTip == "CleanTipOK"


@allow_mock("WAIVER-017")
def test_w3_fix05_tray_tooltip_ansi_and_local_identity_scrubbing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import getpass
    import socket

    monkeypatch.setenv("USERNAME", "Bob")
    monkeypatch.setenv("USER", "Bob")
    monkeypatch.setenv("COMPUTERNAME", "DEVBOX-RIG-99")
    monkeypatch.setenv("HOSTNAME", "DEVBOX-RIG-99")
    monkeypatch.setenv("USERDOMAIN", "WORKGROUP")
    monkeypatch.setattr(getpass, "getuser", lambda: "Bob")
    monkeypatch.setattr(socket, "gethostname", lambda: "DEVBOX-RIG-99")

    # ANSI CSI sequence stripped cleanly (no leftover '[31m' or '[0m')
    ansi_tip = format_tray_tooltip(TrayState(connected=False, active_label="\x1b[31mRED\x1b[0m"))
    assert "RED" in ansi_tip
    assert "\x1b" not in ansi_tip and "[31m" not in ansi_tip and "[0m" not in ansi_tip

    # Short username ('Bob') and hyphenated hostname ('DEVBOX-RIG-99') scrubbed
    id_tip = format_tray_tooltip(
        TrayState(connected=True, active_label="Profile for Bob on DEVBOX-RIG-99")
    )
    for leaked in ("Bob", "DEVBOX-RIG-99", "DEVBOX"):
        assert leaked not in id_tip, f"Leaked {leaked!r} in {id_tip!r}"
    assert "Profile for" in id_tip


@allow_mock("WAIVER-016")
def test_win32_tray_backend_tool_window_pump_marshaling_menu_and_cleanup() -> None:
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
    bt_alias: Any = "bt"
    bt_state = TrayState(
        connection_mode=bt_alias, connected=True, battery_percent=42,
        battery_status="discharging", active_label="Apex",
        live_haptics_running=True, eco_active=True,
    )
    ctrl = WindowsTrayController(callbacks=callbacks, initial_state=bt_state, backend=backend)
    ctrl.update_state(bt_state)
    assert ctrl.start() is True
    assert ctrl.start() is True  # Idempotent
    assert ctrl.is_running is True and ctrl.current_state == bt_state
    # Invisible top-level tool window (WS_EX_TOOLWINDOW, hWndParent=None)
    assert u32.ex_style_seen == WS_EX_TOOLWINDOW
    assert u32.hwnd_parent_seen is None
    assert getattr(u32.load_icon_res_seen, "value", None) == IDI_APPLICATION
    assert s32.nid_events[0][0] == NIM_ADD
    assert s32.nid_events[0][1] == ctypes.sizeof(NOTIFYICONDATAW)

    # Pump-thread marshaling + latest-state coalescing via WM_TRAY_UPDATE
    caller_tid = threading.get_ident()
    ctrl.update_state(TrayState(
        connection_mode="bluetooth", connected=True, battery_percent=35,
        battery_status="discharging", active_label="StaleOne",
    ))
    ctrl.update_state(TrayState(
        connection_mode="bluetooth", connected=True, battery_percent=30,
        battery_status="discharging", active_label="LatestTwo",
        live_haptics_running=False, eco_active=True,
    ))
    time.sleep(0.05)
    assert any(name == "PostMessageW" and args[1] == WM_TRAY_UPDATE for name, args in u32.calls)
    mod_events = [e for e in s32.nid_events if e[0] == NIM_MODIFY]
    assert len(mod_events) >= 1
    assert mod_events[-1][3] == u32.pump_thread_id and mod_events[-1][3] != caller_tid
    assert "LatestTwo" in mod_events[-1][2]

    # Double-click -> on_open_ui; unknown lParam event ignored
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_LBUTTONDBLCLK))
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, 0x0200))
    for trigger_msg, cmd in (
        (WM_RBUTTONUP, MENU_OPEN_UI),
        (WM_CONTEXTMENU, MENU_TOGGLE_LIVE_HAPTICS),
        (WM_RBUTTONUP, MENU_TOGGLE_ECO),
        (WM_RBUTTONUP, MENU_DISCONNECT_BT),
        (WM_RBUTTONUP, 0),
        (WM_RBUTTONUP, 9999),
    ):
        if trigger_msg == WM_CONTEXTMENU:
            time.sleep(0.26)
        u32.next_menu_cmd = cmd
        u32.msg_queue.put((WM_TRAY_CALLBACK, 0, trigger_msg))
        time.sleep(0.02)

    # TaskbarCreated failure clears _icon_added (WM_TRAY_UPDATE skipped); success restores it
    s32.fail_add = True
    u32.msg_queue.put((u32.taskbar_msg_id, 0, 0))
    u32.msg_queue.put((WM_TRAY_UPDATE, 0, 0))
    time.sleep(0.03)
    assert backend._icon_added is False
    s32.fail_add = False
    u32.msg_queue.put((u32.taskbar_msg_id, 0, 0))
    u32.msg_queue.put((0x0499, 1, 2))
    time.sleep(0.03)
    assert backend._icon_added is True

    call_names = [name for name, _ in u32.calls]
    assert (
        call_names.index("SetForegroundWindow")
        < call_names.index("TrackPopupMenuEx")
        < call_names.index("DestroyMenu")
    )
    track_args = next(args for name, args in u32.calls if name == "TrackPopupMenuEx")
    assert track_args[1] == (TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_BOTTOMALIGN)
    assert any(name == "PostMessageW" and args[1] == WM_NULL for name, args in u32.calls)
    assert any(name == "DefWindowProcW" and args[1] == 0x0499 for name, args in u32.calls)
    assert len(u32.open_menus) == 0 and u32.post_null_hwnd_calls == 0

    by_id = {item_id: flags for flags, item_id, _ in u32.menu_items}
    assert by_id[MENU_TOGGLE_ECO] & MF_CHECKED
    assert not (by_id[MENU_TOGGLE_LIVE_HAPTICS] & MF_CHECKED)
    assert not (by_id[MENU_DISCONNECT_BT] & MF_GRAYED)
    assert any(flags == MF_SEPARATOR for flags, _, _ in u32.menu_items)
    assert events == ["open", "open", "haptics", "eco", "disc_bt"]

    # USB -> Disconnect BT grayed AND blocked even if returned
    ctrl.update_state(TrayState(connection_mode="usb", connected=True, active_label="USBMode"))
    u32.next_menu_cmd = MENU_DISCONNECT_BT
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    time.sleep(0.03)
    assert {i: f for f, i, _ in u32.menu_items}[MENU_DISCONNECT_BT] & MF_GRAYED
    assert events == ["open", "open", "haptics", "eco", "disc_bt"]

    # Stop -> NIM_DELETE -> DestroyWindow -> UnregisterClassW; post-cleanup no NULL PostMessageW
    ctrl.stop()
    ctrl.stop()
    backend.update_tooltip("late", TrayState())
    backend.request_close()
    assert ctrl.is_running is False and u32.post_null_hwnd_calls == 0
    assert u32.wndproc_alive_at_unregister is True and backend._wndproc_ref is None
    cleanup_seq = [
        name if name != "Shell_NotifyIconW" else f"NIM_{args[0]}"
        for name, args in u32.calls
        if (name == "Shell_NotifyIconW" and args[0] == NIM_DELETE)
        or name in ("DestroyWindow", "UnregisterClassW")
    ]
    assert cleanup_seq == [f"NIM_{NIM_DELETE}", "DestroyWindow", "UnregisterClassW"]


@allow_mock("WAIVER-016")
def test_win32_tray_lifecycle_races_concurrent_start_timeout_and_stop_during_init() -> None:
    # 1. Concurrent start() while initialize() in flight -> single init, both succeed
    init_entered = threading.Event()
    release_init = threading.Event()

    class _SlowInitBackend:
        def __init__(self) -> None:
            self.init_calls = 0
            self.loop_entered = threading.Event()
            self.cleaned = threading.Event()
            self._stop = threading.Event()

        def initialize(self, s: TrayState, cb: TrayCallbacks, g: Any) -> bool:
            _ = (s, cb, g)
            self.init_calls += 1
            init_entered.set()
            release_init.wait(timeout=2.0)
            return True

        def run_message_loop(self) -> None:
            self.loop_entered.set()
            self._stop.wait(timeout=2.0)

        def update_tooltip(self, tooltip: str, state: TrayState) -> None:
            _ = (tooltip, state)

        def request_close(self) -> None:
            self._stop.set()

        def cleanup(self) -> None:
            self._stop.set()
            self.cleaned.set()

    be_conc = _SlowInitBackend()
    ctrl_conc = WindowsTrayController(backend=be_conc, start_timeout_s=2.0)
    results: list[bool] = []
    t1 = threading.Thread(target=lambda: results.append(ctrl_conc.start()))
    t2 = threading.Thread(target=lambda: results.append(ctrl_conc.start()))
    t1.start()
    assert init_entered.wait(timeout=1.0)
    t2.start()
    time.sleep(0.03)
    release_init.set()
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)
    assert be_conc.init_calls == 1 and results == [True, True] and ctrl_conc.is_running
    ctrl_conc.stop()
    assert not ctrl_conc.is_running and be_conc.cleaned.is_set()

    # 2. Startup timeout cancels slow initialize() -> zero orphan icon or message loop!
    init_entered.clear()
    release_init.clear()
    be_to = _SlowInitBackend()
    ctrl_to = WindowsTrayController(backend=be_to, start_timeout_s=0.05)
    assert ctrl_to.start() is False
    assert ctrl_to.last_error == "Tray startup timed out"
    release_init.set()
    assert be_to.cleaned.wait(timeout=2.0)
    assert not be_to.loop_entered.is_set() and not ctrl_to.is_running
    ctrl_to.stop()

    # 3. stop() during startup cancels cleanly without stalling or leaking!
    init_entered.clear()
    release_init.clear()
    be_st = _SlowInitBackend()
    ctrl_st = WindowsTrayController(backend=be_st, start_timeout_s=2.0, stop_timeout_s=2.0)
    starter_res: list[bool] = []
    ts = threading.Thread(target=lambda: starter_res.append(ctrl_st.start()))
    ts.start()
    assert init_entered.wait(timeout=1.0)
    t_stop = threading.Thread(target=ctrl_st.stop)
    t_stop.start()
    time.sleep(0.03)
    release_init.set()
    t_stop.join(timeout=2.0)
    ts.join(timeout=2.0)
    assert be_st.cleaned.is_set() and not be_st.loop_entered.is_set()
    assert starter_res == [False] and not ctrl_st.is_running

    # 4. Immediate start() retry after failed initialize() with slow cleanup() (#406/#407 P1):
    # thread_1 MUST complete cleanup() before _starting=False/_ready_event.set() so thread_2's
    # live HWND / _wndproc_ref / is_running are NEVER clobbered or freed!
    libs_r, u32_r, s32_r = _make_fake_tray_libs()
    s32_r.fail_add = True
    cleanup_entered = threading.Event()
    release_cleanup = threading.Event()
    cleanup_done = threading.Event()
    init_count = 0

    class _SlowCleanupWin32Backend(Win32TrayBackend):
        def __init__(self, *, libs: Win32TrayLibs) -> None:
            super().__init__(libs=libs)
            self._slow_post_init = False

        def initialize(
            self, state: TrayState, callbacks: TrayCallbacks, state_getter: Any
        ) -> bool:
            nonlocal init_count
            init_count += 1
            ok = super().initialize(state, callbacks, state_getter)
            if not ok and init_count == 1:
                self._slow_post_init = True
            return ok

        def cleanup(self) -> None:
            if self._slow_post_init:
                self._slow_post_init = False
                cleanup_entered.set()
                release_cleanup.wait(timeout=2.0)
                super().cleanup()
                cleanup_done.set()
                return
            super().cleanup()

    be_retry = _SlowCleanupWin32Backend(libs=libs_r)
    ctrl_retry = WindowsTrayController(backend=be_retry, start_timeout_s=2.0)
    r_pair: list[bool] = []
    t_first = threading.Thread(target=lambda: r_pair.append(ctrl_retry.start()))
    t_second = threading.Thread(target=lambda: r_pair.append(ctrl_retry.start()))
    t_first.start()
    assert cleanup_entered.wait(timeout=1.0)
    # Concurrent start() during slow cleanup MUST wait instead of spawning overlapping init
    t_second.start()
    time.sleep(0.03)
    assert init_count == 1
    release_cleanup.set()
    t_first.join(timeout=2.0)
    t_second.join(timeout=2.0)
    assert cleanup_done.is_set() and r_pair == [False, False] and init_count == 1
    assert not ctrl_retry.is_running

    # Immediate retry now succeeds with intact HWND, WNDPROC, icon, and zero NIM_DELETE theft
    s32_r.fail_add = False
    assert ctrl_retry.start() is True
    assert ctrl_retry.is_running is True
    assert be_retry._hwnd == u32_r.hwnd_handle
    assert be_retry._wndproc_ref is not None and be_retry._icon_added is True
    assert not any(ev[0] == NIM_DELETE for ev in s32_r.nid_events)
    ctrl_retry.stop()
    assert not ctrl_retry.is_running and be_retry._wndproc_ref is None


@allow_mock("WAIVER-016")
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


@allow_mock("WAIVER-016", "WAIVER-017")
def test_win32_tray_direct_init_rollback_error_resilience_and_pii_free_logs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    libs, u32, s32 = _make_fake_tray_libs()
    backend = Win32TrayBackend(libs=libs)

    def boom() -> None:
        raise RuntimeError("C:\\Users\\Secret\\callback crash")

    ctrl = WindowsTrayController(callbacks=TrayCallbacks(on_open_ui=boom), backend=backend)
    assert ctrl.start() is True
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_LBUTTONDBLCLK))
    u32.raise_on_track_menu = True
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    time.sleep(0.04)
    assert len(u32.open_menus) == 0 and ctrl.is_running is True

    u32.raise_on_track_menu = False
    u32.fail_create_menu = True
    u32.msg_queue.put((WM_TRAY_CALLBACK, 0, WM_RBUTTONUP))
    time.sleep(0.02)

    saved_getter = backend._state_getter
    backend._state_getter = lambda: (_ for _ in ()).throw(RuntimeError("C:\\Users\\Secret\\boom"))
    assert backend._wndproc(u32.hwnd_handle, u32.taskbar_msg_id, 0, 0) == 0
    backend._state_getter = saved_getter

    s32.raise_on_delete = True
    u32.raise_on_destroy_window = True
    ctrl.stop()
    assert any(name == "UnregisterClassW" for name, _ in u32.calls)
    assert backend._wndproc_ref is None

    # Direct initialize() rollback on failure & exception (without controller!)
    for fail_mode in ("register", "window", "load_icon", "add", "exc"):
        l2, u2, s2 = _make_fake_tray_libs()
        u2.fail_register_class = fail_mode == "register"
        u2.fail_create_window = fail_mode == "window"
        u2.raise_on_create_window = fail_mode == "exc"
        u2.raise_on_load_icon = fail_mode == "load_icon"
        s2.fail_add = fail_mode == "add"
        b2 = Win32TrayBackend(libs=l2)
        if fail_mode in ("exc", "load_icon"):
            pat = "create window crash" if fail_mode == "exc" else "load icon crash"
            with pytest.raises(RuntimeError, match=pat):
                b2.initialize(TrayState(), TrayCallbacks(), TrayState)
            if fail_mode == "load_icon":
                assert any(n == "DestroyWindow" and a == (u2.hwnd_handle,) for n, a in u2.calls)
            assert any(n == "UnregisterClassW" for n, _ in u2.calls)
        else:
            assert b2.initialize(TrayState(), TrayCallbacks(), TrayState) is False
            if fail_mode == "window":
                assert any(n == "UnregisterClassW" for n, _ in u2.calls)
            if fail_mode == "add":
                assert any(n == "DestroyWindow" for n, _ in u2.calls)
                assert any(n == "UnregisterClassW" for n, _ in u2.calls)
        assert b2._wndproc_ref is None

    # Controller records failure cleanly when backend initialize returns False
    l3, u3, _ = _make_fake_tray_libs()
    u3.fail_register_class = True
    c3 = WindowsTrayController(backend=Win32TrayBackend(libs=l3))
    assert c3.start() is False and c3.last_error == "Tray backend initialization failed"

    # Non-Windows & headless NullTrayBackend paths (patch sys.platform directly!)
    monkeypatch.setattr(sys, "platform", "linux")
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
    monkeypatch.setattr(sys, "platform", "win32")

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
    # Verify _get_win32_tray_libs enforces LOAD_LIBRARY_SEARCH_SYSTEM32 (0x00000800)
    tray_calls: list[tuple[str, bool, int]] = []

    class _TrayDummyFn:
        argtypes: Any = None
        restype: Any = None

    class _TrayDummyDll:
        def __getattr__(self, item: str) -> Any:
            fn = _TrayDummyFn()
            setattr(self, item, fn)
            return fn

    def _fake_tray_win_dll(name: str, *, use_last_error: bool = False, winmode: int = 0) -> Any:
        tray_calls.append((name, use_last_error, winmode))
        return _TrayDummyDll()

    win32_tray._get_win32_tray_libs.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", _fake_tray_win_dll, raising=False)
    win32_tray._get_win32_tray_libs()
    assert tray_calls == [
        ("user32", True, 0x00000800),
        ("shell32", True, 0x00000800),
        ("kernel32", True, 0x00000800),
    ]
    win32_tray._get_win32_tray_libs.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    with pytest.raises(OSError):
        win32_tray._get_win32_tray_libs()
    win32_tray._get_win32_tray_libs.cache_clear()

    # Broken backend: _last_error MUST be PII-free (exception type only, no raw secret!)
    class _ExplodingBackend:
        def initialize(self, s: TrayState, cb: TrayCallbacks, g: Any) -> bool:
            _ = (s, cb, g)
            return True

        @allow_mock("WAIVER-016")
        def run_message_loop(self) -> None:
            time.sleep(0.03)
            raise RuntimeError("C:\\Users\\Alice\\secret_crash")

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
    assert c_exp.is_running is False
    assert c_exp.last_error == "Tray message loop failed (RuntimeError)"
    assert "Alice" not in c_exp.last_error


# ---------------------------------------------------------------------------
# 2. power_guardian.py Hard-Oracle & Regression Tests
# ---------------------------------------------------------------------------


def test_power_guardian_config_and_init_validation() -> None:
    cfg = PowerGuardianConfig()
    assert cfg.to_dict()["eco_motor_power_reduction"] == 0x44
    patched = cfg.with_patch({"auto_bt_disconnect_minutes": 15, "battery_fuel_bar_enabled": True})
    assert patched.auto_bt_disconnect_minutes == 15 and patched.battery_fuel_bar_enabled is True
    assert PowerGuardianConfig(auto_bt_disconnect_minutes=0).auto_bt_disconnect_minutes == 0
    assert PowerGuardianConfig(auto_bt_disconnect_minutes=5).auto_bt_disconnect_minutes == 5
    assert PowerGuardianConfig(auto_bt_disconnect_minutes=180).auto_bt_disconnect_minutes == 180

    # Strict __init__(config=...) rejects falsy {} and truthy "bad"
    bad_cfgs: tuple[object, ...] = ({}, [], "bad", 123)
    for bad_cfg in bad_cfgs:
        bad_any: Any = bad_cfg
        with pytest.raises(ValueError):
            PowerGuardian(config=bad_any)

    with pytest.raises(ValueError):
        cfg.with_patch("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cfg.with_patch({"unknown_key": 1})

    for bad_mins in (-1, 1, 2, 3, 4, 181, True, False, 10.5, "10"):
        bad_m: Any = bad_mins
        with pytest.raises(ValueError):
            PowerGuardianConfig(auto_bt_disconnect_minutes=bad_m)

    bad_kwargs: list[dict[str, Any]] = [
        {"enabled": 1}, {"idle_trigger_disarm_enabled": "yes"},
        {"idle_disarm_seconds": True}, {"idle_disarm_seconds": float("nan")},
        {"idle_disarm_seconds": float("inf")}, {"idle_disarm_seconds": 10**400},
        {"idle_disarm_seconds": 9.9}, {"idle_disarm_seconds": 7200.1},
        {"eco_battery_threshold_pct": True}, {"eco_battery_threshold_pct": 4},
        {"eco_battery_threshold_pct": 51}, {"eco_hysteresis_pct": 4},
        {"eco_hysteresis_pct": 26}, {"eco_motor_power_reduction": -1},
        {"eco_motor_power_reduction": 256}, {"eco_motor_power_reduction": False},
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
        bad_any: Any = bad
        with pytest.raises(ValueError):
            battery_percent_to_fuel_bar(bad_any)


def test_power_guardian_anchor_drift_noise_disarm_touch_and_extreme_ts() -> None:
    pg = PowerGuardian(PowerGuardianConfig(idle_disarm_seconds=60.0))
    base = InputState(lx=128, ly=128, rx=128, ry=128, l2=0, r2=0)

    d0 = pg.evaluate(base, connection_mode="usb", connected=True, now=100.0)
    assert d0.idle_seconds == 0.0 and not d0.user_active and not d0.disarm_triggers

    noisy = InputState(
        lx=139, ly=117, rx=128, ry=128, l2=7, r2=7,
        touch_0=TouchPoint(active=False, contact_id=5, x=999, y=888),
    )
    d1 = pg.evaluate(noisy, connection_mode="usb", connected=True, now=160.0)
    assert d1.idle_seconds == pytest.approx(60.0) and not d1.user_active and d1.disarm_triggers

    for step in range(1, 6):
        ds = pg.evaluate(
            InputState(lx=128 + step * 2), connection_mode="usb", connected=True, now=160.0 + step
        )
        assert not ds.user_active and ds.disarm_triggers
    d_hit = pg.evaluate(InputState(lx=140), connection_mode="usb", connected=True, now=166.0)
    assert d_hit.user_active and d_hit.idle_seconds == 0.0 and not d_hit.disarm_triggers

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
    assert pg.evaluate(s_tu, connection_mode="usb", connected=True, now=150.0).idle_seconds == 0.0

    # Extreme finite timestamp jump clamps idle_seconds to finite sys.float_info.max (valid JSON)
    pg.reset()
    pg.evaluate(base, connection_mode="usb", connected=True, now=-1e308)
    d_huge = pg.evaluate(base, connection_mode="usb", connected=True, now=1e308)
    assert math.isfinite(d_huge.idle_seconds) and d_huge.idle_seconds == sys.float_info.max
    json.dumps(d_huge.to_dict(), allow_nan=False)

    # idle_trigger_disarm_enabled=False never disarms
    pg_no_disarm = PowerGuardian(
        PowerGuardianConfig(idle_trigger_disarm_enabled=False, idle_disarm_seconds=10.0)
    )
    pg_no_disarm.evaluate(base, connection_mode="usb", connected=True, now=0.0)
    d_nd = pg_no_disarm.evaluate(base, connection_mode="usb", connected=True, now=999.0)
    assert not d_nd.disarm_triggers


def test_power_guardian_eco_hysteresis_fuel_bar_scoped_reset_and_disable_reenable() -> None:
    bt_alias: Any = "bt"
    pg = PowerGuardian(
        PowerGuardianConfig(
            eco_battery_threshold_pct=20, eco_hysteresis_pct=10,
            eco_motor_power_reduction=0x55, battery_fuel_bar_enabled=True,
            auto_bt_disconnect_minutes=5,
        )
    )
    d = pg.evaluate(
        InputState(battery_percent=25, battery_status="discharging"),
        connection_mode=bt_alias, connected=True, now=0.0,
    )
    assert not d.eco_active and d.motor_power_reduction is None and d.led_brightness is None
    assert d.player_leds_fuel_bar == 0x0A and d.to_dict()["led_brightness"] is None

    # Enter at 20%, hold at 29%, exit at 30%, stay off at 25%
    d = pg.evaluate(
        InputState(battery_percent=20, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=10.0,
    )
    assert d.eco_active and d.motor_power_reduction == 0x55
    assert d.led_brightness == LedBrightness.LOW
    assert d.to_dict()["led_brightness"] == int(LedBrightness.LOW)
    assert pg.evaluate(
        InputState(battery_percent=29, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=20.0,
    ).eco_active
    d_exit = pg.evaluate(
        InputState(battery_percent=30, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=30.0,
    )
    assert not d_exit.eco_active and d_exit.motor_power_reduction is None
    assert not pg.evaluate(
        InputState(battery_percent=25, battery_status="discharging"),
        connection_mode="bluetooth", connected=True, now=40.0,
    ).eco_active

    # Eco exits on charging, full, error, unknown, USB, mock, auto_eco_throttle_enabled=False
    s15_d = InputState(battery_percent=15, battery_status="discharging")
    for status_out in ("charging", "full", "error", "unknown"):
        assert pg.evaluate(s15_d, connection_mode="bluetooth", connected=True, now=50.0).eco_active
        s_out = InputState(battery_percent=15, battery_status=status_out)
        d_out = pg.evaluate(s_out, connection_mode="bluetooth", connected=True, now=55.0)
        assert not d_out.eco_active
    for mode_out in ("usb", "mock"):
        assert pg.evaluate(s15_d, connection_mode="bluetooth", connected=True, now=60.0).eco_active
        assert not pg.evaluate(s15_d, connection_mode=mode_out, connected=True, now=65.0).eco_active
    assert pg.evaluate(s15_d, connection_mode="bluetooth", connected=True, now=70.0).eco_active
    pg.update_config({"auto_eco_throttle_enabled": False})
    assert not pg.evaluate(s15_d, connection_mode="bluetooth", connected=True, now=75.0).eco_active
    pg.update_config({"auto_eco_throttle_enabled": True})

    def _bt_disc(g: PowerGuardian, s: InputState, ts: float) -> bool:
        d_bt = g.evaluate(s, connection_mode="bluetooth", connected=True, now=ts)
        return d_bt.should_disconnect_bt

    # Edge-triggered BT disconnect at 300s idle (fires ONCE)
    pg.reset()
    s_bt = InputState(battery_percent=50, battery_status="discharging")
    assert not _bt_disc(pg, s_bt, 100.0)
    assert not _bt_disc(pg, s_bt, 399.0)
    assert _bt_disc(pg, s_bt, 400.0)
    assert not _bt_disc(pg, s_bt, 410.0)

    # Scoped update_config: unrelated patch does NOT re-fire BT disconnect!
    pg.update_config({"battery_fuel_bar_enabled": False})
    assert not _bt_disc(pg, s_bt, 415.0)
    # Changing auto_bt_disconnect_minutes DOES reset edge
    pg.update_config({"auto_bt_disconnect_minutes": 6})
    assert _bt_disc(pg, s_bt, 470.0)
    pg.update_config({"auto_bt_disconnect_minutes": 5, "battery_fuel_bar_enabled": True})

    # Activity resets edge -> fires once again after another 300s
    s_act = InputState(buttons_1=0x01, battery_percent=50, battery_status="discharging")
    assert not _bt_disc(pg, s_act, 500.0)
    assert _bt_disc(pg, s_act, 800.0)

    # enabled=False -> True resets idle anchor (does NOT inherit stale 300s idle!)
    pg.update_config({"enabled": False})
    d_dis = pg.evaluate(s_act, connection_mode="bluetooth", connected=True, now=900.0)
    assert d_dis.idle_seconds == 0.0 and not d_dis.eco_active and d_dis.player_leds_fuel_bar is None
    assert pg.config.enabled is False and pg.get_status()["config"]["enabled"] is False
    pg.update_config({"enabled": True})
    d_re = pg.evaluate(s_act, connection_mode="bluetooth", connected=True, now=1500.0)
    assert d_re.idle_seconds == 0.0 and not d_re.disarm_triggers and not d_re.should_disconnect_bt

    # auto_bt_disconnect_minutes=0 never fires even after long idle
    pg_zero = PowerGuardian(PowerGuardianConfig(auto_bt_disconnect_minutes=0))
    pg_zero.evaluate(s_bt, connection_mode="bluetooth", connected=True, now=0.0)
    assert not _bt_disc(pg_zero, s_bt, 99999.0)

    # Disconnect resets state cleanly
    d_off = pg.evaluate(s_bt, connection_mode="bluetooth", connected=False, now=1600.0)
    assert d_off.idle_seconds == 0.0 and d_off.player_leds_fuel_bar is None
    assert not d_off.should_disconnect_bt

    # Input validation
    bad_evals: tuple[Callable[[], Any], ...] = (
        lambda: pg.evaluate("bad", connection_mode="usb", connected=True),  # type: ignore[arg-type]
        lambda: pg.evaluate(s_bt, connection_mode="wifi", connected=True),  # type: ignore[arg-type]
        lambda: pg.evaluate(s_bt, connection_mode=123, connected=True),  # type: ignore[arg-type]
        lambda: pg.evaluate(s_bt, connection_mode="usb", connected=1),  # type: ignore[arg-type]
        lambda: pg.evaluate(s_bt, connection_mode="usb", connected=True, now=float("nan")),
        lambda: pg.evaluate(s_bt, connection_mode="usb", connected=True, now=True),
        lambda: pg.evaluate(s_bt, connection_mode="usb", connected=True, now=10**400),
    )
    for fn_call in bad_evals:
        with pytest.raises(ValueError):
            fn_call()

    # Monotonic clock sampled inside lock safely
    pg.reset()
    assert pg.evaluate(s_bt, connection_mode="mock", connected=True).idle_seconds == 0.0


@allow_mock("WAIVER-017")
def test_bt_mac_masking_parsing_invalid_handle_and_fallback_ops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert IOCTL_BTH_DISCONNECT_DEVICE == 0x0041000C
    assert mask_mac_address("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:**:**:**"
    assert mask_mac_address("01-23-45-67-89-ab") == "01:23:45:**:**:**"
    # Mixed separator MUST redact completely (#392 #9)
    assert mask_mac_address("AA:BB-CC:DD-EE:FF") == "**:**:**:**:**:**"
    assert mask_mac_address("not-a-mac") == "**:**:**:**:**:**"
    bad_mac_int: Any = 123
    assert mask_mac_address(bad_mac_int) == "**:**:**:**:**:**"

    assert parse_bth_addr("AA:BB:CC:DD:EE:FF") == 0xAABBCCDDEEFF
    assert parse_bth_addr("01:23:45:67:89:ab") == 0x0123456789AB
    for bad_mac in (
        "", "AA:BB:CC:DD:EE", "AA-BB-CC-DD-EE-FF", "GG:BB:CC:DD:EE:FF",
        "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", 12345,
    ):
        bad_any: Any = bad_mac
        with pytest.raises(ValueError) as exc_info:
            parse_bth_addr(bad_any)
        if isinstance(bad_mac, str) and len(bad_mac) == 17:
            assert bad_mac not in str(exc_info.value)

    r_bad = disconnect_bluetooth_device("00:00:00:00:00:00")
    assert r_bad == BtDisconnectResult(
        False, "00:00:00:**:**:**", 0, 87, "Invalid Bluetooth MAC address (00:00:00:**:**:**)"
    )
    assert r_bad.to_dict()["error_code"] == 87

    monkeypatch.setattr(sys, "platform", "linux")
    r_lin = disconnect_bluetooth_device("11:22:33:44:55:66")
    assert not r_lin.ok and r_lin.error_code == 50 and "44:55:66" not in r_lin.message

    monkeypatch.setattr(sys, "platform", "win32")

    def _raise_missing(cls: Any) -> Any:
        _ = cls
        raise OSError("missing bthprops")

    monkeypatch.setattr(Win32BtDisconnectOps, "from_system", classmethod(_raise_missing))
    r_dll = disconnect_bluetooth_device("11:22:33:44:55:66")
    assert not r_dll.ok and r_dll.error_code == 126

    invalid_h = ctypes.c_void_p(-1).value or -1

    class _FakeBtOps:
        def __init__(
            self,
            radios: list[tuple[int, bool, int]],
            raise_on: int | None = None,
            find_h_override: int | None = 9001,
            leaked_no_find: int | None = None,
            end_err: int = 259,
        ) -> None:
            self._radios = radios
            self._idx = 0
            self._raise_on = raise_on
            self._find_h_override = find_h_override
            self._leaked_no_find = leaked_no_find
            self._end_err = end_err
            self.closed_radios: list[int] = []
            self.closed_finds: list[int] = []
            self.addrs_seen: list[int] = []

        def find_first_radio(self) -> tuple[int | None, int | None, int]:
            if not self._radios:
                return (
                    self._find_h_override if self._find_h_override in (invalid_h, -1) else None,
                    self._leaked_no_find,
                    259,
                )
            self._idx = 1
            return self._find_h_override, self._radios[0][0], 0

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

    # INVALID_HANDLE_VALUE rejected cleanly (never passed to close or ioctl)
    ops_inv = _FakeBtOps([], find_h_override=invalid_h, leaked_no_find=invalid_h)
    r_inv = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_inv)
    assert not r_inv.ok and r_inv.radios_tried == 0
    assert ops_inv.closed_radios == [] and ops_inv.closed_finds == []

    ops_none = _FakeBtOps([], leaked_no_find=77)
    r_none = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_none)
    assert not r_none.ok and r_none.radios_tried == 0 and ops_none.closed_radios == [77]

    # Multi-radio failover
    ops_failover = _FakeBtOps([(101, False, 1167), (102, True, 0)])
    r_ok = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_failover)
    assert r_ok.ok and r_ok.radios_tried == 2 and r_ok.error_code == 0
    assert r_ok.masked_mac == "AA:BB:CC:**:**:**" and "DD:EE:FF" not in r_ok.message
    assert ops_failover.closed_radios == [101, 102] and ops_failover.closed_finds == [9001]

    ops_denied = _FakeBtOps([(201, False, 5)])
    r_den = disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_denied)
    assert not r_den.ok and r_den.error_code == 5 and "Access denied" in r_den.message

    ops_next_err = _FakeBtOps([(251, False, 0)], end_err=31)
    assert disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_next_err).error_code == 31

    ops_boom = _FakeBtOps([(401, False, 0)], raise_on=401)
    with pytest.raises(RuntimeError, match="ioctl crash"):
        disconnect_bluetooth_device("AA:BB:CC:DD:EE:FF", ops=ops_boom)
    assert ops_boom.closed_radios == [401] and ops_boom.closed_finds == [9001]


@allow_mock("WAIVER-017")
def test_win32_bt_disconnect_ops_dll_bindings_and_bluetoothapis_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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

    # INVALID_HANDLE_VALUE from BluetoothFindFirstRadio -> filtered to None
    inv = ctypes.c_void_p(-1).value or -1

    class _InvBthProps:
        def BluetoothFindFirstRadio(self, params_ptr: Any, radio_ptr: Any) -> int:  # noqa: N802
            _ = params_ptr
            radio_ptr._obj.value = inv
            return inv

    ops_inv = Win32BtDisconnectOps(
        bthprops=_InvBthProps(), kernel32=_FakeKernel32Bt(), get_last_error=lambda: 259
    )
    assert ops_inv.find_first_radio() == (None, None, 259)
    assert ops.find_next_radio(0x777) == (None, 1167)

    # Real Windows load + BluetoothAPIs fallback + missing WinDLL guard
    power_guardian._load_win32_bt_libs.cache_clear()
    if sys.platform == "win32":
        assert isinstance(Win32BtDisconnectOps.from_system(), Win32BtDisconnectOps)

    # Simulate bthprops.cpl missing -> fallback to BluetoothAPIs
    dll_names_tried: list[str] = []

    class _DummyFn:
        argtypes: Any = None
        restype: Any = None

    class _DummyDll:
        def __getattr__(self, item: str) -> Any:
            fn = _DummyFn()
            setattr(self, item, fn)
            return fn

    dll_winmodes: list[int] = []

    def _fake_win_dll(name: str, *, use_last_error: bool = False, winmode: int = 0) -> Any:
        _ = use_last_error
        dll_names_tried.append(name)
        dll_winmodes.append(winmode)
        if name == "bthprops.cpl":
            raise OSError("bthprops missing")
        return _DummyDll()

    power_guardian._load_win32_bt_libs.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", _fake_win_dll, raising=False)
    power_guardian._load_win32_bt_libs()
    assert dll_names_tried == ["bthprops.cpl", "BluetoothAPIs", "kernel32"]
    assert dll_winmodes == [0x00000800, 0x00000800, 0x00000800]

    power_guardian._load_win32_bt_libs.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    with pytest.raises(OSError):
        power_guardian._load_win32_bt_libs()
    power_guardian._load_win32_bt_libs.cache_clear()


# ---------------------------------------------------------------------------
# 3. led_effects.py Hard-Oracle & Regression Tests
# ---------------------------------------------------------------------------


def test_led_effects_config_and_init_validation() -> None:
    expected_modes = {"static", "battery", "charging_pulse", "audio_reactive"}
    assert set(VALID_DYNAMIC_LIGHTBAR_MODES) == expected_modes
    cfg = DynamicLightbarConfig()
    assert cfg.to_dict()["mode"] == "static"
    p = cfg.with_patch({"mode": "battery", "brightness": 0.5, "bt_max_hz": 5.0})
    assert p.mode == "battery" and p.brightness == 0.5 and p.bt_max_hz == 5.0

    # Strict __init__(config=...) rejects falsy {} and truthy "bad"
    bad_cfgs: tuple[object, ...] = ({}, [], "bad", 42)
    for bad_cfg in bad_cfgs:
        bad_any: Any = bad_cfg
        with pytest.raises(ValueError):
            DynamicLightbarController(config=bad_any)

    with pytest.raises(ValueError):
        cfg.with_patch("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cfg.with_patch({"bogus": 1})

    for bad in (
        {"mode": "rainbow"}, {"mode": 123}, {"brightness": 0.05}, {"brightness": 1.1},
        {"brightness": float("nan")}, {"brightness": True}, {"brightness": 10**400},
        {"bt_max_hz": 0.5}, {"bt_max_hz": 10.1}, {"usb_max_hz": 0.5}, {"usb_max_hz": 61.0},
        {"min_channel_delta": 0}, {"min_channel_delta": 33}, {"min_channel_delta": False},
    ):
        with pytest.raises(ValueError):
            DynamicLightbarConfig(**bad)


def test_led_effects_all_modes_extreme_timestamps_and_strengthened_oracles() -> None:
    ctrl = DynamicLightbarController(DynamicLightbarConfig(mode="static"))
    r_static = ctrl.tick(battery_percent=90, battery_status="discharging", now=1.0)
    assert r_static == LightbarTickResult(None, False, "static", False)
    assert r_static.to_dict()["rgb"] is None
    assert ctrl.evaluate(battery_percent=90, battery_status="discharging", now=2.0) is None

    # Battery curve + boundaries (0, 14, -5, 120)
    ctrl.update_config({"mode": "battery", "min_channel_delta": 1, "bt_max_hz": 10.0})
    rgb_100 = ctrl.evaluate(battery_percent=100, battery_status="discharging", now=1.0)
    assert rgb_100 is not None and rgb_100[1] > 200 and rgb_100[0] == 0
    # Clamped 120 == 100 -> delta-suppressed
    assert ctrl.evaluate(battery_percent=120, battery_status="discharging", now=1.2) is None
    rgb_40 = ctrl.evaluate(battery_percent=40, battery_status="discharging", now=2.0)
    assert rgb_40 is not None and rgb_40[0] == 255 and 140 <= rgb_40[1] <= 180 and rgb_40[2] == 0
    rgb_15 = ctrl.evaluate(battery_percent=15, battery_status="discharging", now=3.0)
    assert rgb_15 is not None and rgb_15[0] == 255 and rgb_15[1] < 40
    for pct_low, ts_low in ((14, 3.2), (0, 3.5), (-5, 3.8)):
        out = ctrl.tick(battery_percent=pct_low, battery_status="discharging", now=ts_low)
        assert out.rgb is not None and all(type(c) is int and 0 <= c <= 255 for c in out.rgb)

    # Strengthened update_config cache test (#389 #7):
    # After emitting at t=4.0 on BT, changing bt_max_hz MUST preserve rate-limit cache!
    ctrl.reset()
    r_emit = ctrl.tick(
        battery_percent=100, battery_status="discharging", connection_mode="bluetooth", now=4.0
    )
    assert r_emit.should_emit
    ctrl.update_config({"bt_max_hz": 5.0})  # Non-mode/brightness patch preserves cache
    r_blocked = ctrl.tick(
        battery_percent=15, battery_status="discharging", connection_mode="bluetooth", now=4.05
    )
    assert not r_blocked.should_emit and r_blocked.rate_limited
    # Changing brightness CLEARS rate/delta cache so immediate tick at 4.06 emits!
    ctrl.update_config({"brightness": 0.5})
    r_bright = ctrl.tick(
        battery_percent=100, battery_status="discharging", connection_mode="bluetooth", now=4.06
    )
    assert r_bright.should_emit and r_bright.rgb is not None
    assert r_bright.rgb[1] == round(rgb_100[1] * 0.5)

    # Extreme precision-lost timestamps (1e308, -1e308) rejected with ValueError (BUG-039);
    # large ms-precise timestamps (1e11, -1e11) never crash math.sin
    ext_cases: tuple[tuple[DynamicLightbarMode, int, BatteryStatus], ...] = (
        ("battery", 8, "discharging"),
        ("charging_pulse", 50, "charging"),
        ("charging_pulse", 8, "discharging"),
    )
    for mode_name, b_pct, b_st in ext_cases:
        c_ext = DynamicLightbarController(
            DynamicLightbarConfig(mode=mode_name, min_channel_delta=1)
        )
        for ext_ts in (1e308, -1e308):
            with pytest.raises(ValueError):
                c_ext.tick(battery_percent=b_pct, battery_status=b_st, now=ext_ts)
        for ok_ts in (1e11, -1e11):
            res_ext = c_ext.tick(battery_percent=b_pct, battery_status=b_st, now=ok_ts)
            assert res_ext.rgb is not None
            assert all(type(c) is int and 0 <= c <= 255 for c in res_ext.rgb)

    # Charging pulse: charging breathes, full solid emerald, discharging/error/unknown fall back
    ctrl.update_config({"mode": "charging_pulse", "brightness": 1.0})
    pulse_samples = {
        ctrl.evaluate(battery_percent=50, battery_status="charging", now=10.0 + i * 0.35)
        for i in range(6)
    }
    pulse_samples.discard(None)
    assert len(pulse_samples) >= 4
    assert ctrl.evaluate(battery_percent=100, battery_status="full", now=20.0) == (0, 224, 112)
    for fb_st, ts_fb in (("discharging", 21.0), ("error", 22.0), ("unknown", 23.0)):
        c_fb = DynamicLightbarController(DynamicLightbarConfig(mode="charging_pulse"))
        assert c_fb.evaluate(battery_percent=40, battery_status=fb_st, now=ts_fb) == rgb_40

    # Strengthened audio_reactive + NaN/Inf EMA immunity AFTER _audio_ema > 0.5 (#389 #7)!
    ctrl.update_config({"mode": "audio_reactive", "brightness": 1.0})
    idle_rgb = ctrl.evaluate(
        battery_percent=80, battery_status="discharging",
        audio_rms=0.0, audio_peak=0.0, now=30.0,
    )
    assert idle_rgb == (12, 24, 72)

    last_peak_rgb: tuple[int, int, int] | None = None
    for i in range(15):
        out_p = ctrl.evaluate(
            battery_percent=80, battery_status="discharging",
            audio_rms=1.0, audio_peak=1.0, now=32.0 + i * 0.05,
        )
        if out_p is not None:
            last_peak_rgb = out_p
    assert last_peak_rgb is not None and last_peak_rgb[0] > 180 and last_peak_rgb[2] > 180
    assert ctrl.get_status()["audio_ema"] > 0.5

    # Now inject NaN / +Inf / -Inf / 10**400 while EMA > 0.5 -> stays finite, decays smoothly!
    for idx, bad_a in enumerate((float("nan"), float("inf"), float("-inf"), 10**400, -5.0)):
        res_bad = ctrl.tick(
            battery_percent=80, battery_status="discharging",
            audio_rms=bad_a, audio_peak=bad_a, now=35.0 + idx * 0.2,
        )
        assert res_bad.rgb is not None
        assert all(type(c) is int and 0 <= c <= 255 for c in res_bad.rgb)
        assert math.isfinite(ctrl.get_status()["audio_ema"])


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
    bt_alias: Any = "bt"
    alias_emits = sum(
        1
        for i in range(1000)
        if ctrl.tick(
            battery_percent=50, battery_status="charging",
            connection_mode=bt_alias, now=i * 0.001,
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

    # min_channel_delta suppression preserves emit slot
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

    # Backward timestamp safety -> rate-limited, recovers cleanly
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
    assert led_effects._clamp_u8(float("nan")) == 0 and led_effects._clamp_u8(float("inf")) == 0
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
            ctrl_d.tick(**bad_call)
