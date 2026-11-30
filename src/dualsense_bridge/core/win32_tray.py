"""Pure-ctypes Windows notification area (system tray) icon & menu controller (Layer 3)."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import itertools
import logging
import math
import re
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, NamedTuple, Protocol, cast

from dualsense_bridge.core._runtime._pii import scrub_local_identity
from dualsense_bridge.doctor import scrub_pii_text
from dualsense_bridge.protocol.reports import BatteryStatus
from dualsense_bridge.transport.base import ConnectionMode

logger = logging.getLogger(__name__)

WM_NULL, WM_DESTROY, WM_CLOSE, WM_CONTEXTMENU = 0x0000, 0x0002, 0x0010, 0x007B
WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_APP = 0x0203, 0x0205, 0x8000
WM_TRAY_CALLBACK, WM_TRAY_UPDATE, WM_TRAY_NOTIFY = WM_APP + 1, WM_APP + 2, WM_APP + 3
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 0x00000010
NIIF_INFO, NIIF_WARNING, NIIF_NOSOUND, NIIF_RESPECT_QUIET_TIME = 0x01, 0x02, 0x10, 0x80
NIN_BALLOONUSERCLICK = 0x0405
MAX_INFO_TITLE_UTF16_UNITS, MAX_INFO_BODY_UTF16_UNITS = 63, 255
AUTOSTART_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "DualSenseBridge"
_FORBIDDEN_AUTOSTART_PORT = 3240
WS_EX_TOOLWINDOW, IDI_APPLICATION, MAX_TOOLTIP_UTF16_UNITS = 0x00000080, 32512, 127
HWND_MESSAGE: ctypes.c_void_p = ctypes.c_void_p(-3)
MF_STRING, MF_GRAYED, MF_CHECKED, MF_SEPARATOR = 0x0000, 0x0001, 0x0008, 0x0800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD, _TPM_FLAGS = 0x0002, 0x0080, 0x0100, 0x0182
MENU_OPEN_UI, MENU_TOGGLE_LIVE_HAPTICS, MENU_TOGGLE_ECO = 1001, 1002, 1003
MENU_DISCONNECT_BT, MENU_QUIT = 1004, 1005
_MENU_ATTRS = {MENU_OPEN_UI: "on_open_ui", MENU_TOGGLE_LIVE_HAPTICS: "on_toggle_live_haptics",
               MENU_TOGGLE_ECO: "on_toggle_eco", MENU_DISCONNECT_BT: "on_disconnect_bt",
               MENU_QUIT: "on_quit"}
_CLASS_SEQ, _SEG = itertools.count(1), r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])"
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]")
_VALID_BAT = frozenset({"discharging", "charging", "full", "error", "unknown"})
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_SER_RE = re.compile(
    r"(?i)(?:file://[^\s\"'<>|,;)]+|(?<![a-z0-9])(?:serial(?:[_ -]?(?:no|num|number))?|s/n|sn)"
    r"\s*[:=#]\s*['\"]?[^\s\"'<>|,;)]+['\"]?)")
_EXTRA_PII_RE = re.compile("|".join((
    r"(?<![a-z0-9])(?:hid|usb|bth|bthenum)[#\\][^\s\"'<>|,;)]+",
    rf'["\']?<path>["\']?|(?:(?<![a-z0-9_])~[^\s/\\]*|\$\{{?HOME\}}?)[\\/]{_SEG}*[^\s]*',
    rf"(?<![a-z0-9_\\])\\{{1,2}}{_SEG}+[^\s]*|(?<![a-z0-9_])/{_SEG}+[^\s]*",
    rf"(?<![a-z0-9])[a-z]:(?:[\\/]|(?=\S)){_SEG}*[^\s]*",
    rf"(?<![0-9])(?<![0-9]\.)(?:{_OCT}\.){{3}}{_OCT}(?::\d{{1,5}})?(?![0-9])(?!\.[0-9])",
    r"(?<![0-9a-f])(?:(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|"
    r"[0-9a-f]{12})(?![0-9a-f])",
    r"(?<![a-z0-9])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}(?![a-z0-9])")), re.I)
_U32, _U16, _I32, _VP = ctypes.c_uint32, ctypes.c_uint16, ctypes.c_int32, ctypes.c_void_p
_WS, _WP, _LP = ctypes.c_wchar_p, ctypes.c_size_t, ctypes.c_ssize_t
WNDPROC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(_LP, _VP, _U32, _WP, _LP)
_StateGetter = Callable[[], "TrayState"]
class GUID(ctypes.Structure):
    _fields_ = [("Data1", _U32), ("Data2", _U16), ("Data3", _U16), ("Data4", ctypes.c_ubyte * 8)]
class POINT(ctypes.Structure):
    _fields_ = [("x", _I32), ("y", _I32)]
class MSG(ctypes.Structure):
    _fields_ = [("hwnd", _VP), ("message", _U32), ("wParam", _WP),
                ("lParam", _LP), ("time", _U32), ("pt", POINT)]
class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [("cbSize", _U32), ("style", _U32), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", _VP),
                ("hIcon", _VP), ("hCursor", _VP), ("hbrBackground", _VP),
                ("lpszMenuName", _WS), ("lpszClassName", _WS), ("hIconSm", _VP)]
class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", _U32), ("hWnd", _VP), ("uID", _U32), ("uFlags", _U32),
                ("uCallbackMessage", _U32), ("hIcon", _VP), ("szTip", ctypes.c_wchar * 128),
                ("dwState", _U32), ("dwStateMask", _U32), ("szInfo", ctypes.c_wchar * 256),
                ("uVersion", _U32), ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", _U32),
                ("guidItem", GUID), ("hBalloonIcon", _VP)]
@dataclass(frozen=True, slots=True)
class TrayCallbacks:
    on_open_ui: Callable[[], None] | None = None
    on_toggle_live_haptics: Callable[[], None] | None = None
    on_toggle_eco: Callable[[], None] | None = None
    on_disconnect_bt: Callable[[], None] | None = None
    on_quit: Callable[[], None] | None = None
    on_balloon_click: Callable[[], None] | None = None
@dataclass(frozen=True, slots=True)
class TrayState:
    connection_mode: ConnectionMode = "mock"
    connected: bool = False
    battery_percent: int = 0
    battery_status: BatteryStatus = "unknown"
    active_label: str = "Default"
    live_haptics_running: bool = False
    eco_active: bool = False
def _req_timeout(name: str, val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite numeric, got {type(val).__name__}")
    try:
        f = float(val)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return min(60.0, max(0.05, f))
def _safe_call(label: str, fn: Callable[..., Any] | None, *args: Any) -> None:
    if fn is not None:
        try:
            fn(*args)
        except Exception as exc:
            logger.warning("Tray operation %s failed (%s)", label, type(exc).__name__)
def _truncate_utf16(text: str, max_units: int = MAX_TOOLTIP_UTF16_UNITS) -> str:
    budget, used, out, fit = max(0, max_units - 3), 0, list[str](), list[str]()
    for ch in text:
        used += 2 if ord(ch) > 0xFFFF else 1
        if used > max_units:
            return "".join(fit) + ("..." if max_units >= 3 else "")
        out.append(ch)
        if used <= budget:
            fit.append(ch)
    return "".join(out)
def _scrub_tray_text(raw: str, max_units: int) -> str:
    clean = _SER_RE.sub("", _CTRL_RE.sub("", _ANSI_RE.sub("", raw)))
    text = scrub_local_identity(_EXTRA_PII_RE.sub("", scrub_pii_text(clean)), "")
    return _truncate_utf16(" ".join(text.split()), max_units)
def format_tray_tooltip(state: TrayState) -> str:
    """Format a PII-free tray tooltip strictly bounded to <= 127 UTF-16 code units."""
    label = _scrub_tray_text(state.active_label, MAX_TOOLTIP_UTF16_UNITS) or "Default"
    if not state.connected:
        return _truncate_utf16(f"DualSense Bridge | Disconnected | {label}")
    m_key = str(state.connection_mode).strip().lower()
    mode = {"usb": "USB", "bluetooth": "BT", "bt": "BT", "mock": "Mock"}.get(m_key, "Mock")
    bstat = state.battery_status if state.battery_status in _VALID_BAT else "unknown"
    pct = max(0, min(100, int(state.battery_percent)))
    tags = [f"DualSense Bridge | {mode} {pct}% ({bstat})", label]
    tags += ["Haptics"] * bool(state.live_haptics_running) + ["Eco"] * bool(state.eco_active)
    return _truncate_utf16(" | ".join(tags))
class TrayBackend(Protocol):
    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: _StateGetter) -> bool: ...
    def run_message_loop(self) -> None: ...
    def update_tooltip(self, tooltip: str, state: TrayState) -> None: ...
    def request_close(self) -> None: ...
    def cleanup(self) -> None: ...
class NullTrayBackend:
    """Headless / non-Windows no-op tray backend."""
    def __init__(self) -> None:
        self._stop_event = threading.Event()
        self.initialized, self.cleaned_up, self.last_tooltip = False, False, ""
        self.state_updates: list[TrayState] = []
        self.notifications: list[tuple[str, str, str]] = []
    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: _StateGetter) -> bool:
        self._stop_event.clear()
        self.initialized, self.cleaned_up = True, False
        self.update_tooltip(format_tray_tooltip(state), state)
        return True
    def run_message_loop(self) -> None: self._stop_event.wait()
    def update_tooltip(self, tooltip: str, state: TrayState) -> None:
        self.last_tooltip = tooltip
        self.state_updates.append(state)
    def show_notification(self, title: str, message: str, *, level: str = "info") -> bool:
        t = _scrub_tray_text(title, MAX_INFO_TITLE_UTF16_UNITS)
        m = _scrub_tray_text(message, MAX_INFO_BODY_UTF16_UNITS)
        self.notifications.append((t, m, level))
        return True
    def request_close(self) -> None: self._stop_event.set()
    def cleanup(self) -> None:
        self._stop_event.set()
        self.cleaned_up = True
class Win32TrayLibs(NamedTuple):
    user32: Any
    shell32: Any
    kernel32: Any
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
@functools.lru_cache(maxsize=1)
def _get_win32_tray_libs() -> Win32TrayLibs:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError("ctypes.WinDLL is unavailable on this platform")
    i32, ptr, mode = ctypes.c_int, ctypes.POINTER, _LOAD_LIBRARY_SEARCH_SYSTEM32
    u32, s32, k32 = (win_dll(n, use_last_error=True, winmode=mode)
                     for n in ("user32", "shell32", "kernel32"))
    pm, pwc, ppt, pnid = ptr(MSG), ptr(WNDCLASSEXW), ptr(POINT), ptr(NOTIFYICONDATAW)
    cw = [_U32, _WS, _WS, _U32, i32, i32, i32, i32, _VP, _VP, _VP, _VP]
    for name, args, res in (
        ("RegisterClassExW", [pwc], _U16), ("UnregisterClassW", [_WS, _VP], i32),
        ("CreateWindowExW", cw, _VP), ("DestroyWindow", [_VP], i32), ("DestroyMenu", [_VP], i32),
        ("DefWindowProcW", [_VP, _U32, _WP, _LP], _LP), ("GetCursorPos", [ppt], i32),
        ("GetMessageW", [pm, _VP, _U32, _U32], i32), ("TranslateMessage", [pm], i32),
        ("DispatchMessageW", [pm], _LP), ("PostQuitMessage", [i32], None),
        ("PostMessageW", [_VP, _U32, _WP, _LP], i32), ("LoadIconW", [_VP, _VP], _VP),
        ("RegisterWindowMessageW", [_WS], _U32), ("CreatePopupMenu", [], _VP),
        ("AppendMenuW", [_VP, _U32, _WP, _WS], i32), ("SetForegroundWindow", [_VP], i32),
        ("TrackPopupMenuEx", [_VP, _U32, i32, i32, _VP, _VP], i32)):
        fn = getattr(u32, name)
        fn.argtypes, fn.restype = args, res
    s32.Shell_NotifyIconW.argtypes, s32.Shell_NotifyIconW.restype = [_U32, pnid], i32
    k32.GetModuleHandleW.argtypes, k32.GetModuleHandleW.restype = [_WS], _VP
    return Win32TrayLibs(user32=u32, shell32=s32, kernel32=k32)


class Win32TrayBackend:
    """Pure-ctypes Win32 system tray backend with invisible tool window & pump-thread updates."""
    def __init__(self, *, libs: Win32TrayLibs | None = None, icon_id: int = 1) -> None:
        self._injected_libs, self._libs, self._icon_id = libs, libs, icon_id
        self._io_lock = threading.Lock()
        self._class_name = f"DualSenseBridgeTray_{next(_CLASS_SEQ)}"
        self._hinstance = self._hwnd = self._hicon = self._wndproc_ref = cast(Any, None)
        self._class_registered, self._icon_added, self._taskbar_created_msg = False, False, 0
        self._callbacks, self._state_getter = TrayCallbacks(), cast(_StateGetter, TrayState)
        self._pending_notify: tuple[str, str, int] | None = None
    def _build_nid(self, tooltip: str = "", *, hwnd: Any = None) -> NOTIFYICONDATAW:
        tip = _truncate_utf16(_CTRL_RE.sub("", tooltip), MAX_TOOLTIP_UTF16_UNITS)
        return NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW),
            hWnd=self._hwnd if hwnd is None else hwnd, uID=self._icon_id,
            uFlags=NIF_MESSAGE | NIF_ICON | NIF_TIP, uCallbackMessage=WM_TRAY_CALLBACK,
            hIcon=self._hicon, szTip=tip)
    def _init_win32(self, libs: Win32TrayLibs, state: TrayState) -> bool:
        u32, byref = libs.user32, ctypes.byref
        self._hinstance = libs.kernel32.GetModuleHandleW(None)
        self._taskbar_created_msg = int(u32.RegisterWindowMessageW("TaskbarCreated"))
        self._wndproc_ref = WNDPROC(self._wndproc)
        wc = WNDCLASSEXW(cbSize=ctypes.sizeof(WNDCLASSEXW), lpfnWndProc=self._wndproc_ref,
                         hInstance=self._hinstance, lpszClassName=self._class_name)
        if not u32.RegisterClassExW(byref(wc)):
            return False
        with self._io_lock:
            self._class_registered = True
        hwnd = u32.CreateWindowExW(WS_EX_TOOLWINDOW, self._class_name, "DualSenseBridgeTray",
                                   0, 0, 0, 0, 0, None, None, self._hinstance, None)
        if not hwnd:
            return False
        with self._io_lock:
            self._hwnd = hwnd
        self._hicon = u32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
        nid = self._build_nid(format_tray_tooltip(state), hwnd=hwnd)
        added = bool(libs.shell32.Shell_NotifyIconW(NIM_ADD, byref(nid)))
        with self._io_lock:
            self._icon_added = added
        return added
    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: _StateGetter) -> bool:
        self._callbacks, self._state_getter = callbacks, state_getter
        libs: Win32TrayLibs | None = self._injected_libs
        if libs is None and sys.platform == "win32":
            try:
                libs = _get_win32_tray_libs()
            except OSError:
                logger.warning("Win32 tray DLLs unavailable")
        with self._io_lock:
            self._libs = libs
        if libs is None:
            return False
        ok = False
        try:
            ok = self._init_win32(libs, state)
            return ok
        finally:
            if not ok:
                self.cleanup()
    def _handle_tray_msg(self, libs: Win32TrayLibs, msg: int, lparam: int) -> bool:
        if msg == WM_TRAY_CALLBACK:
            ev = int(lparam) & 0xFFFF
            if ev == WM_LBUTTONDBLCLK:
                _safe_call("on_open_ui", self._callbacks.on_open_ui)
            elif ev == NIN_BALLOONUSERCLICK:
                _safe_call(
                    "on_balloon_click",
                    self._callbacks.on_balloon_click or self._callbacks.on_open_ui,
                )
            elif ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self._show_context_menu()
            return True
        if msg == WM_TRAY_NOTIFY:
            with self._io_lock:
                hwnd, active, note = self._hwnd, self._icon_added, self._pending_notify
                self._pending_notify = None
            if hwnd and active and note is not None:
                title_s, body_s, flags = note
                nid = NOTIFYICONDATAW(
                    cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=hwnd, uID=self._icon_id,
                    uFlags=NIF_INFO, szInfoTitle=title_s, szInfo=body_s,
                    dwInfoFlags=flags | NIIF_RESPECT_QUIET_TIME | NIIF_NOSOUND,
                )
                libs.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
            return True
        tb = self._taskbar_created_msg
        if msg == WM_TRAY_UPDATE or (tb and msg == tb):
            readd = msg != WM_TRAY_UPDATE
            with self._io_lock:
                hwnd, active = self._hwnd, self._icon_added
            if hwnd and (readd or active):
                nid = self._build_nid(format_tray_tooltip(self._state_getter()), hwnd=hwnd)
                ok = bool(libs.shell32.Shell_NotifyIconW(
                    NIM_ADD if readd else NIM_MODIFY, ctypes.byref(nid)))
                if readd:
                    with self._io_lock:
                        self._icon_added = ok
            return True
        if msg in (WM_CLOSE, WM_DESTROY):
            libs.user32.PostQuitMessage(0)
            return True
        return False
    def _wndproc(self, hwnd: Any, msg: int, wparam: int, lparam: int) -> int:
        libs: Win32TrayLibs | None = None
        try:
            with self._io_lock:
                libs = self._libs
            if libs is None:
                return 0
            return 0 if self._handle_tray_msg(libs, msg, lparam) else int(
                libs.user32.DefWindowProcW(hwnd, msg, wparam, lparam))
        except BaseException as exc:
            logger.warning("Win32 tray window procedure failed (%s)", type(exc).__name__)
            if isinstance(exc, (SystemExit, KeyboardInterrupt)) and libs is not None:
                try:
                    libs.user32.PostQuitMessage(0)
                except BaseException:
                    return 0
            return 0
    def _show_context_menu(self) -> None:
        with self._io_lock:
            libs, hwnd = self._libs, self._hwnd
        if libs is None or not hwnd:
            return
        st, cmd, pt = self._state_getter(), 0, POINT()
        can_bt = st.connected and str(st.connection_mode).strip().lower() in ("bluetooth", "bt")
        u32, hmenu = libs.user32, libs.user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            items = (
                (MF_STRING, MENU_OPEN_UI, "Open Workbench UI"),
                (MF_CHECKED * st.live_haptics_running, MENU_TOGGLE_LIVE_HAPTICS,
                 "Toggle Live Haptics"),
                (MF_CHECKED * st.eco_active, MENU_TOGGLE_ECO, "Toggle Eco Mode"),
                (MF_STRING if can_bt else MF_GRAYED, MENU_DISCONNECT_BT, "Disconnect Bluetooth"),
                (MF_SEPARATOR, 0, None), (MF_STRING, MENU_QUIT, "Quit"))
            for fl, cid, lbl in items:
                u32.AppendMenuW(hmenu, fl, cid, lbl)
            u32.GetCursorPos(ctypes.byref(pt))
            u32.SetForegroundWindow(hwnd)
            cmd = int(u32.TrackPopupMenuEx(hmenu, _TPM_FLAGS, pt.x, pt.y, hwnd, None))
            u32.PostMessageW(hwnd, WM_NULL, 0, 0)
        finally:
            u32.DestroyMenu(hmenu)
        if attr := _MENU_ATTRS.get(cmd):
            cb = getattr(self._callbacks, attr) if can_bt or cmd != MENU_DISCONNECT_BT else None
            _safe_call(attr, cb)
    def run_message_loop(self) -> None:
        with self._io_lock:
            libs = self._libs
        if libs is not None:
            msg, u32 = MSG(), libs.user32
            while int(u32.GetMessageW(ctypes.byref(msg), None, 0, 0)) > 0:
                u32.TranslateMessage(ctypes.byref(msg))
                u32.DispatchMessageW(ctypes.byref(msg))
    def update_tooltip(self, tooltip: str, state: TrayState) -> None:
        with self._io_lock:
            libs, hwnd, active = self._libs, self._hwnd, self._icon_added
        if libs is not None and hwnd and active:
            libs.user32.PostMessageW(hwnd, WM_TRAY_UPDATE, 0, 0)
    def show_notification(self, title: str, message: str, *, level: str = "info") -> bool:
        """Queue a quiet, PII-scrubbed Win32 balloon toast (respects Focus Assist quiet time)."""
        clean_t = _scrub_tray_text(title, MAX_INFO_TITLE_UTF16_UNITS) or "DualSense Bridge"
        clean_m = _scrub_tray_text(message, MAX_INFO_BODY_UTF16_UNITS)
        if not clean_m:
            return False
        flags = NIIF_WARNING if level == "warn" else NIIF_INFO
        with self._io_lock:
            libs, hwnd, active = self._libs, self._hwnd, self._icon_added
            if libs is None or not hwnd or not active:
                return False
            self._pending_notify = (clean_t, clean_m, flags)
        return bool(libs.user32.PostMessageW(hwnd, WM_TRAY_NOTIFY, 0, 0))
    def request_close(self) -> None:
        with self._io_lock:
            libs, hwnd = self._libs, self._hwnd
        if libs is not None and hwnd:
            libs.user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
    def cleanup(self) -> None:
        with self._io_lock:
            libs, hwnd, icon_added = self._libs, self._hwnd, self._icon_added
            cls_reg, hinst = self._class_registered, self._hinstance
            self._hwnd, self._icon_added, self._class_registered = None, False, False
        try:
            if libs is None:
                return
            s32, u32 = libs.shell32, libs.user32
            if icon_added and hwnd:
                nid = self._build_nid("", hwnd=hwnd)
                _safe_call("NIM_DELETE", s32.Shell_NotifyIconW, NIM_DELETE, ctypes.byref(nid))
            if hwnd:
                _safe_call("DestroyWindow", u32.DestroyWindow, hwnd)
            if cls_reg:
                _safe_call("UnregisterClassW", u32.UnregisterClassW, self._class_name, hinst)
        finally:
            self._wndproc_ref = None


class WindowsTrayController:
    """Thread-safe daemon controller owning a Win32 or injectable notification tray backend."""
    def __init__(
        self, callbacks: TrayCallbacks | None = None, initial_state: TrayState | None = None, *,
        backend: TrayBackend | None = None, start_timeout_s: float = 3.0,
        stop_timeout_s: float = 3.0) -> None:
        self._callbacks, self._state = callbacks or TrayCallbacks(), initial_state or TrayState()
        be: TrayBackend = Win32TrayBackend() if sys.platform == "win32" else NullTrayBackend()
        self._backend: TrayBackend = be if backend is None else backend
        self._timeouts = (
            _req_timeout("start_timeout_s", start_timeout_s),
            _req_timeout("stop_timeout_s", stop_timeout_s),
        )
        self._lock, self._ready_event = threading.Lock(), threading.Event()
        self._thread: threading.Thread | None = None
        self._running = self._starting = self._stop_requested = self._start_ok = False
        self._last_error: str | None = None
    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running
    @property
    def current_state(self) -> TrayState:
        with self._lock:
            return self._state
    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error
    def _pump_main(self) -> None:
        try:
            ok = bool(self._backend.initialize(
                self.current_state, self._callbacks, lambda: self.current_state))
            with self._lock:
                run = ok and not self._stop_requested
                if run:
                    self._start_ok, self._running, self._starting = True, True, False
                    self._ready_event.set()
                if not ok and self._last_error is None:
                    self._last_error = "Tray backend initialization failed"
            if run:
                self._backend.run_message_loop()
        except Exception as exc:
            msg = f"Tray message loop failed ({type(exc).__name__})"
            logger.warning("%s", msg)
            with self._lock:
                self._start_ok, self._last_error = False, msg
        finally:
            with self._lock:
                self._running = False
            _safe_call("cleanup", self._backend.cleanup)
            with self._lock:
                if self._thread is threading.current_thread():
                    self._starting, self._thread = False, None
                    self._ready_event.set()
    def _wait_or_spawn(self, deadline: float) -> str:
        while True:
            wait_t: threading.Thread | None = None
            with self._lock:
                if self._running and not self._stop_requested:
                    return "running"
                cur, busy_stop = self._thread, (not self._starting or self._stop_requested)
                if cur is not None and cur.is_alive() and busy_stop:
                    wait_t = cur
                elif not self._starting:
                    th = threading.Thread(target=self._pump_main, name="tray-pump", daemon=True)
                    th.start()
                    self._ready_event.clear()
                    self._starting, self._stop_requested = True, False
                    self._start_ok, self._last_error, self._thread = False, None, th
                    return "wait_ready"
                else:
                    return "wait_ready"
            rem = deadline - time.monotonic()
            if wait_t is threading.current_thread() or rem <= 0.0:
                return "timeout"
            wait_t.join(timeout=rem)
            if wait_t.is_alive():
                return "timeout"
    def start(self) -> bool:
        """Start the tray pump daemon thread idempotently; returns True if icon is active."""
        deadline = time.monotonic() + self._timeouts[0]
        state = self._wait_or_spawn(deadline)
        if state == "running":
            return True
        if state == "timeout":
            with self._lock:
                self._last_error = "Tray startup timed out"
            return False
        if not self._ready_event.wait(timeout=max(0.0, deadline - time.monotonic())):
            with self._lock:
                self._stop_requested, self._last_error = True, "Tray startup timed out"
            _safe_call("request_close", self._backend.request_close)
            return False
        with self._lock:
            return self._start_ok and self._running and not self._stop_requested
    def update_state(self, state: TrayState) -> None:
        """Update cached tray state and push formatted tooltip to the active backend."""
        if not isinstance(state, TrayState):
            raise ValueError(f"state must be TrayState, got {type(state).__name__}")
        tooltip = format_tray_tooltip(state)
        with self._lock:
            self._state, running = state, self._running
        if running:
            _safe_call("update_tooltip", self._backend.update_tooltip, tooltip, state)
    def show_notification(self, title: str, message: str, *, level: str = "info") -> bool:
        """Display a quiet, PII-scrubbed tray notification when tray is running."""
        with self._lock:
            running = self._running
        if not running:
            return False
        fn = getattr(self._backend, "show_notification", None)
        if not callable(fn):
            return False
        try:
            return bool(fn(title, message, level=level))
        except Exception as exc:
            logger.warning("Tray notification failed (%s)", type(exc).__name__)
            return False
    def stop(self) -> None:
        """Post WM_CLOSE to stop the pump thread; safe when invoked from inside pump thread."""
        with self._lock:
            self._stop_requested = True
            thread, active = self._thread, self._running or self._starting
        if active:
            _safe_call("request_close", self._backend.request_close)
        if thread is not None and threading.current_thread() is not thread:
            if thread.is_alive():
                thread.join(timeout=self._timeouts[1])
            with self._lock:
                if self._thread is thread and thread.ident is not None and not thread.is_alive():
                    self._thread = None


def build_autostart_command(
    *, port: int = 8765, executable: str | None = None, frozen: bool | None = None
) -> str:
    """Build a safe HKCU\\...\\Run tray launch command (blocks reserved USB/IP port 3240)."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Autostart port must be int in [1, 65535], got {port!r}")
    if port == _FORBIDDEN_AUTOSTART_PORT:
        raise ValueError("Port 3240 is reserved for local USB/IP (e.g. RuDesktop)")
    exe = (sys.executable if executable is None else str(executable)).strip()
    if not exe or any(ch in exe for ch in ('"', "\r", "\n", "\x00")):
        raise ValueError("Invalid executable path for autostart")
    is_frz = bool(getattr(sys, "frozen", False)) if frozen is None else bool(frozen)
    if is_frz:
        return f'"{exe}" serve --tray --minimized --port {port}'
    return f'"{exe}" -m dualsense_bridge serve --tray --minimized --port {port}'


def _load_winreg(_winreg_mod: Any = None) -> Any:
    if _winreg_mod is not None:
        return _winreg_mod
    import winreg
    return winreg


def get_autostart_enabled(
    *, _platform: str | None = None, _winreg_mod: Any = None
) -> bool:
    """Return True iff DualSenseBridge autostart entry exists in HKCU\\...\\Run."""
    if (sys.platform if _platform is None else _platform) != "win32":
        return False
    wr = _load_winreg(_winreg_mod)
    try:
        with wr.OpenKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, wr.KEY_READ) as key:
            val, _ = wr.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            return bool(isinstance(val, str) and val.strip())
    except OSError:
        return False


def set_autostart_enabled(
    enabled: bool,
    *,
    port: int = 8765,
    executable: str | None = None,
    _platform: str | None = None,
    _winreg_mod: Any = None,
) -> bool:
    """Enable or disable HKCU\\...\\Run tray autostart (fail-closed on non-Windows/errors)."""
    if type(enabled) is not bool:
        raise ValueError(f"enabled must be a bool, got {type(enabled).__name__}")
    cmd = build_autostart_command(port=port, executable=executable) if enabled else ""
    if (sys.platform if _platform is None else _platform) != "win32":
        return False
    wr = _load_winreg(_winreg_mod)
    try:
        if enabled:
            with wr.CreateKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH) as key:
                wr.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, wr.REG_SZ, cmd)
            return True
        with (
            wr.OpenKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, wr.KEY_SET_VALUE) as key,
            contextlib.suppress(FileNotFoundError),
        ):
            wr.DeleteValue(key, AUTOSTART_VALUE_NAME)
        return False
    except OSError as exc:
        logger.warning("Autostart registry update failed (%s)", type(exc).__name__)
        return False
