"""Pure-ctypes Windows notification area (system tray) icon & menu controller (Layer 3)."""
from __future__ import annotations

import contextlib
import ctypes
import functools
import itertools
import logging
import math
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, NamedTuple, Protocol, cast

from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _tray_icon as _ti
from dualsense_bridge.protocol.reports import BatteryStatus
from dualsense_bridge.transport.base import ConnectionMode

logger = logging.getLogger(__name__)
AUTOSTART_REG_PATH, AUTOSTART_VALUE_NAME = _ep.AUTOSTART_REG_PATH, _ep.AUTOSTART_VALUE_NAME
build_autostart_command, get_autostart_enabled, set_autostart_enabled = (
    _ep.build_autostart_command, _ep.get_autostart_enabled, _ep.set_autostart_enabled)
WM_NULL, WM_DESTROY, WM_CLOSE, WM_SETTINGCHANGE, WM_CONTEXTMENU = 0, 2, 0x10, 0x1A, 0x7B
WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_APP = 0x0202, 0x0203, 0x0205, 0x8000
WM_TRAY_CALLBACK, WM_TRAY_UPDATE, WM_TRAY_NOTIFY = WM_APP + 1, WM_APP + 2, WM_APP + 3
NIM_ADD, NIM_MODIFY, NIM_DELETE, NIM_SETVERSION = 0, 1, 2, 4
NOTIFYICON_VERSION_4 = 4
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO, NIF_SHOWTIP = 1, 2, 4, 0x10, 0x00000080
NIIF_INFO, NIIF_WARNING, NIIF_NOSOUND, NIIF_RESPECT_QUIET_TIME = 0x01, 0x02, 0x10, 0x80
NIN_SELECT, NIN_KEYSELECT, NIN_BALLOONUSERCLICK = 0x0400, 0x0401, 0x0405
MAX_INFO_TITLE_UTF16_UNITS, MAX_INFO_BODY_UTF16_UNITS = 63, 255
WS_EX_TOOLWINDOW, IDI_APPLICATION, MAX_TOOLTIP_UTF16_UNITS = 0x00000080, 32512, 127
HWND_MESSAGE: ctypes.c_void_p = ctypes.c_void_p(-3)
MF_STRING, MF_GRAYED, MF_CHECKED, MF_POPUP, MF_SEPARATOR = 0x0000, 0x0001, 0x0008, 0x0010, 0x0800
TPM_RIGHTBUTTON, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD = 0x0002, 0x0020, 0x0080, 0x0100
_TPM_FLAGS = _ti.TPM_TRAY_FLAGS
MENU_OPEN_UI, MENU_TOGGLE_LIVE_HAPTICS, MENU_TOGGLE_ECO = (
    _ti.MENU_OPEN_UI, _ti.MENU_TOGGLE_LIVE_HAPTICS, _ti.MENU_TOGGLE_ECO)
MENU_DISCONNECT_BT, MENU_QUIT, MENU_OPEN_PRO, MENU_TOGGLE_PAUSE, MENU_COPY_DOCTOR_MD = (
    _ti.MENU_DISCONNECT_BT, _ti.MENU_QUIT, _ti.MENU_OPEN_PRO,
    _ti.MENU_TOGGLE_PAUSE, _ti.MENU_COPY_DOCTOR_MD)
_LCLICK_DEBOUNCE_S, _RCLICK_DEBOUNCE_S = 0.30, 0.25
_CLASS_SEQ, _CTRL_RE = itertools.count(1), _ti._CTRL_RE
_truncate_utf16, _scrub_tray_text = _ti.truncate_utf16, _ti.scrub_tray_text
_VALID_BAT = frozenset({"discharging", "charging", "full", "error", "unknown"})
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
    on_open_pro: Callable[[], None] | None = None
    on_select_easy_preset: Callable[[str], None] | None = None
    on_toggle_pause: Callable[[], None] | None = None
    on_toggle_live_haptics: Callable[[], None] | None = None
    on_toggle_eco: Callable[[], None] | None = None
    on_disconnect_bt: Callable[[], None] | None = None
    on_copy_doctor_md: Callable[[], None] | None = None
    on_open_windows_sound: Callable[[], None] | None = None
    on_open_windows_bt: Callable[[], None] | None = None
    on_open_windows_startup: Callable[[], None] | None = None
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
    auto_eco_enabled: bool = True
    manual_pause: bool = False
    easy_preset: str = "auto"
    yield_active: bool = False
    dock_sleep_active: bool = False
    low_battery: bool = False
def _req_timeout(name: str, val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite numeric, got {type(val).__name__}")
    try:
        if not math.isfinite(f := float(val)):
            raise ValueError(f"{name} must be finite, got {val!r}")
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    return min(60.0, max(0.05, f))
def _safe_call(label: str, fn: Callable[..., Any] | None, *args: Any) -> None:
    if fn is not None:
        try:
            fn(*args)
        except Exception as exc:
            logger.warning("Tray operation %s failed (%s)", label, type(exc).__name__)
def format_tray_tooltip(state: TrayState) -> str:
    label = _scrub_tray_text(state.active_label, MAX_TOOLTIP_UTF16_UNITS) or "Default"
    if not state.connected:
        return _truncate_utf16(f"DualSense Bridge | Не подключён | {label}")
    mode = {"usb": "USB", "bluetooth": "BT", "bt": "BT", "mock": "Mock"}.get(
        str(state.connection_mode).strip().lower(), "Mock")
    bstat = _ti.format_battery_status_ru(
        state.battery_status if state.battery_status in _VALID_BAT else "unknown")
    pct = max(0, min(100, int(state.battery_percent)))
    tags = ([f"DualSense Bridge | {mode} {pct}% ({bstat})", label]
            + ["Хаптика"] * state.live_haptics_running + ["Эко"] * state.eco_active
            + ["Пауза"] * state.manual_pause)
    return _truncate_utf16(" | ".join(tags))
class TrayBackend(Protocol):
    def initialize(self, st: TrayState, cb: TrayCallbacks, getter: _StateGetter) -> bool: ...
    def run_message_loop(self) -> None: ...
    def update_tooltip(self, tooltip: str, state: TrayState) -> None: ...
    def request_close(self) -> None: ...
    def cleanup(self) -> None: ...
class NullTrayBackend:
    def __init__(self) -> None:
        self._stop_event, self.initialized, self.cleaned_up = threading.Event(), False, False
        self.last_tooltip, self.state_updates = "", list[TrayState]()
        self.notifications: list[tuple[str, str, str]] = []
    def initialize(self, state: TrayState, cb: TrayCallbacks, getter: _StateGetter) -> bool:
        self._stop_event.clear()
        self.initialized, self.cleaned_up = True, False
        self.update_tooltip(format_tray_tooltip(state), state)
        return True
    def run_message_loop(self) -> None: self._stop_event.wait()
    def update_tooltip(self, tooltip: str, state: TrayState) -> None:
        self.last_tooltip = tooltip
        self.state_updates.append(state)
    def show_notification(self, title: str, message: str, *, level: str = "info") -> bool:
        self.notifications.append((_scrub_tray_text(title, MAX_INFO_TITLE_UTF16_UNITS),
                                   _scrub_tray_text(message, MAX_INFO_BODY_UTF16_UNITS), level))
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
    if (win_dll := getattr(ctypes, "WinDLL", None)) is None:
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
        ("SetMenuDefaultItem", [_VP, _U32, _U32], i32), ("DestroyIcon", [_VP], i32),
        ("FindWindowW", [_WS, _WS], _VP),
        ("TrackPopupMenuEx", [_VP, _U32, i32, i32, _VP, _VP], i32),
        ("CreateIconFromResourceEx", [_VP, _U32, i32, _U32, i32, i32, _U32], _VP)):
        fn = getattr(u32, name)
        fn.argtypes, fn.restype = args, res
    s32.Shell_NotifyIconW.argtypes, s32.Shell_NotifyIconW.restype = [_U32, pnid], i32
    ex = s32.ExtractIconExW
    ex.argtypes, ex.restype = [_WS, i32, ptr(_VP), ptr(_VP), _U32], _U32
    k32.GetModuleHandleW.argtypes, k32.GetModuleHandleW.restype = [_WS], _VP
    return Win32TrayLibs(u32, s32, k32)
class Win32TrayBackend:
    def __init__(self, *, libs: Win32TrayLibs | None = None, icon_id: int = 1) -> None:
        self._injected_libs, self._libs, self._icon_id = libs, libs, icon_id
        self._io_lock, self._icon_cache = threading.Lock(), _ti.TrayIconCache()
        self._class_name = f"DualSenseBridgeTray_{next(_CLASS_SEQ)}"
        self._hinstance = self._hwnd = self._hicon = self._wndproc_ref = cast(Any, None)
        self._class_registered, self._icon_added, self._taskbar_created_msg = False, False, 0
        self._callbacks, self._state_getter = TrayCallbacks(), cast(_StateGetter, TrayState)
        self._pending_notify: tuple[str, str, int] | None = None
        self._last_lclick_ts, self._menu_open = 0.0, False
        self._last_rbuttonup_ts: float | None = None
        self._last_init_error: str | None = None
    @property
    def last_init_error(self) -> str | None: return self._last_init_error
    def _build_nid(self, tooltip: str = "", *, hwnd: Any = None, flags: int | None = None,
                   uversion: int = NOTIFYICON_VERSION_4, hicon: Any = None) -> NOTIFYICONDATAW:
        return NOTIFYICONDATAW(
            cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self._hwnd if hwnd is None else hwnd,
            uID=self._icon_id, uCallbackMessage=WM_TRAY_CALLBACK, uVersion=uversion,
            uFlags=(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP) if flags is None else flags,
            hIcon=self._hicon if hicon is None else hicon,
            szTip=_truncate_utf16(_CTRL_RE.sub("", tooltip), MAX_TOOLTIP_UTF16_UNITS))
    def _init_win32(self, libs: Win32TrayLibs, state: TrayState) -> bool:
        u32, byref, self._last_init_error = libs.user32, ctypes.byref, None
        self._hinstance = libs.kernel32.GetModuleHandleW(None)
        self._taskbar_created_msg = int(u32.RegisterWindowMessageW("TaskbarCreated"))
        self._wndproc_ref = WNDPROC(self._wndproc)
        wc = WNDCLASSEXW(cbSize=ctypes.sizeof(WNDCLASSEXW), lpfnWndProc=self._wndproc_ref,
                         hInstance=self._hinstance, lpszClassName=self._class_name)
        if not u32.RegisterClassExW(byref(wc)):
            return self._set_init_err("RegisterClassExW")
        with self._io_lock:
            self._class_registered = True
        if not (hwnd := u32.CreateWindowExW(WS_EX_TOOLWINDOW, self._class_name,
                "DualSenseBridgeTray", 0, 0, 0, 0, 0, None, None, self._hinstance, None)):
            return self._set_init_err("CreateWindowExW")
        with self._io_lock:
            self._hwnd = hwnd
        hicon = self._icon_cache.get_icon(libs, _ti.resolve_tray_visual_status(state))
        added, self._hicon, self._last_init_error = _ti.add_tray_icon_with_fallback(
            libs, self._build_nid, tooltip=format_tray_tooltip(state), hwnd=hwnd,
            hicon=hicon, allow_retry_sleep=self._injected_libs is None)
        with self._io_lock:
            self._icon_added = added
        return added
    def _set_init_err(self, step: str) -> bool:
        self._last_init_error = _ti.format_win32_init_error(step)
        return False
    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: _StateGetter) -> bool:
        self._callbacks, self._state_getter, libs = callbacks, state_getter, self._injected_libs
        if libs is None and sys.platform == "win32":
            try:
                libs = _get_win32_tray_libs()
            except OSError:
                logger.warning("Win32 tray DLLs unavailable")
        with self._io_lock:
            self._libs = libs
        ok = False
        try:
            return (ok := libs is not None and self._init_win32(libs, state))
        finally:
            if libs is not None and not ok:
                self.cleanup()
    def _on_tray_left_click(self) -> None:
        now = time.monotonic()
        if (now - self._last_lclick_ts) >= _LCLICK_DEBOUNCE_S:
            self._last_lclick_ts = now
            _safe_call("on_open_ui", self._callbacks.on_open_ui)
    def _handle_tray_msg(self, libs: Win32TrayLibs, msg: int, lparam: int) -> bool:
        if msg == WM_TRAY_CALLBACK:
            ev = int(lparam) & 0xFFFF
            if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK, NIN_SELECT, NIN_KEYSELECT):
                self._on_tray_left_click()
            elif ev == NIN_BALLOONUSERCLICK:
                _safe_call("on_balloon_click",
                           self._callbacks.on_balloon_click or self._callbacks.on_open_ui)
            elif ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self._show_context_menu(ev=ev)
            return True
        if msg == WM_TRAY_NOTIFY:
            with self._io_lock:
                hwnd, active, note, self._pending_notify = (
                    self._hwnd, self._icon_added, self._pending_notify, None)
            if hwnd and active and note is not None:
                _ti.send_tray_balloon(libs, NOTIFYICONDATAW(
                    cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=hwnd, uID=self._icon_id,
                    uFlags=NIF_INFO, szInfoTitle=note[0], szInfo=note[1],
                    dwInfoFlags=note[2] | NIIF_RESPECT_QUIET_TIME | NIIF_NOSOUND))
            return True
        tb = self._taskbar_created_msg
        if msg in (WM_TRAY_UPDATE, WM_SETTINGCHANGE) or (tb and msg == tb):
            readd = bool(tb and msg == tb)
            with self._io_lock:
                hwnd, active = self._hwnd, self._icon_added
            if hwnd and (readd or active):
                cur = self._state_getter()
                self._hicon, ok = _ti.update_tray_icon(
                    libs, self._icon_cache, self._build_nid, hwnd=hwnd, state=cur,
                    tooltip=format_tray_tooltip(cur), readd=readd)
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
            return 0 if (libs is None or self._handle_tray_msg(libs, msg, lparam)) else int(
                libs.user32.DefWindowProcW(hwnd, msg, wparam, lparam))
        except BaseException as exc:
            logger.warning("Win32 tray window procedure failed (%s)", type(exc).__name__)
            if isinstance(exc, (SystemExit, KeyboardInterrupt)) and libs is not None:
                with contextlib.suppress(BaseException):
                    libs.user32.PostQuitMessage(0)
            return 0
    def _show_context_menu(self, *, ev: int = WM_RBUTTONUP) -> None:
        now = time.monotonic()
        if self._menu_open or (ev == WM_CONTEXTMENU and self._last_rbuttonup_ts is not None
                               and (now - self._last_rbuttonup_ts) < _RCLICK_DEBOUNCE_S):
            return
        with self._io_lock:
            libs, hwnd = self._libs, self._hwnd
        if libs is None or not hwnd:
            return
        self._menu_open = True
        self._last_rbuttonup_ts = now if ev == WM_RBUTTONUP else self._last_rbuttonup_ts
        try:
            _ti.show_tray_context_menu(libs.user32, hwnd, POINT(), self._state_getter(),
                                       self._callbacks, safe_call=_safe_call)
        finally:
            self._menu_open = False
            if ev == WM_RBUTTONUP:
                self._last_rbuttonup_ts = time.monotonic()
    def run_message_loop(self) -> None:
        with self._io_lock:
            libs = self._libs
        if libs is not None:
            msg, u32 = MSG(), libs.user32
            while int(u32.GetMessageW(ctypes.byref(msg), None, 0, 0)) > 0:
                u32.TranslateMessage(ctypes.byref(msg))
                u32.DispatchMessageW(ctypes.byref(msg))
    def _post_msg(self, msg: int, *, need_active: bool = False,
                  note: tuple[str, str, int] | None = None) -> bool:
        with self._io_lock:
            libs, hwnd, active = self._libs, self._hwnd, self._icon_added
            if libs is None or not hwnd or (need_active and not active):
                return False
            self._pending_notify = note if note is not None else self._pending_notify
        return bool(libs.user32.PostMessageW(hwnd, msg, 0, 0))
    def update_tooltip(self, tooltip: str, state: TrayState) -> None:
        self._post_msg(WM_TRAY_UPDATE, need_active=True)
    def show_notification(self, title: str, message: str, *, level: str = "info") -> bool:
        t = _scrub_tray_text(title, MAX_INFO_TITLE_UTF16_UNITS) or "DualSense Bridge"
        m = _scrub_tray_text(message, MAX_INFO_BODY_UTF16_UNITS)
        fl = NIIF_WARNING if level == "warn" else NIIF_INFO
        return bool(m) and self._post_msg(WM_TRAY_NOTIFY, need_active=True, note=(t, m, fl))
    def request_close(self) -> None: self._post_msg(WM_CLOSE)
    def cleanup(self) -> None:
        with self._io_lock:
            libs, hwnd, icon_added = self._libs, self._hwnd, self._icon_added
            cls_reg, hinst = self._class_registered, self._hinstance
            self._hwnd, self._icon_added, self._class_registered = None, False, False
        try:
            if libs is not None:
                _ti.cleanup_win32_tray(
                    libs, self._icon_cache, self._build_nid, hwnd=hwnd, icon_added=icon_added,
                    cls_reg=cls_reg, class_name=self._class_name, hinst=hinst, safe_call=_safe_call)
        finally:
            self._hicon = self._wndproc_ref = None
class WindowsTrayController:
    def __init__(
        self, callbacks: TrayCallbacks | None = None, initial_state: TrayState | None = None, *,
        backend: TrayBackend | None = None, start_timeout_s: float = 3.0,
        stop_timeout_s: float = 3.0) -> None:
        self._callbacks, self._state = callbacks or TrayCallbacks(), initial_state or TrayState()
        be: TrayBackend = Win32TrayBackend() if sys.platform == "win32" else NullTrayBackend()
        self._backend: TrayBackend = be if backend is None else backend
        self._timeouts = (_req_timeout("start_timeout_s", start_timeout_s),
                          _req_timeout("stop_timeout_s", stop_timeout_s))
        self._lock, self._ready_event = threading.Lock(), threading.Event()
        self._thread: threading.Thread | None = None
        self._running = self._starting = self._stop_requested = self._start_ok = False
        self._last_error: str | None = None
    def _locked_attr(self, name: str) -> Any:
        with self._lock:
            return getattr(self, name)
    @property
    def is_running(self) -> bool: return bool(self._locked_attr("_running"))
    @property
    def current_state(self) -> TrayState: return cast(TrayState, self._locked_attr("_state"))
    @property
    def last_error(self) -> str | None: return cast(str | None, self._locked_attr("_last_error"))
    def _pump_main(self) -> None:
        try:
            ok = bool(self._backend.initialize(
                self.current_state, self._callbacks, lambda: self.current_state))
            with self._lock:
                if run := (ok and not self._stop_requested):
                    self._start_ok, self._running, self._starting = True, True, False
                    self._ready_event.set()
                elif not ok and self._last_error is None:
                    self._last_error = "Tray backend initialization failed"
            if run:
                self._backend.run_message_loop()
        except Exception as exc:
            logger.warning("%s", msg := f"Tray message loop failed ({type(exc).__name__})")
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
                cur, busy = self._thread, (not self._starting or self._stop_requested)
                if cur is not None and cur.is_alive() and busy:
                    wait_t = cur
                else:
                    if not self._starting:
                        th = threading.Thread(target=self._pump_main, name="tray-pump", daemon=True)
                        th.start()
                        self._ready_event.clear()
                        self._starting, self._stop_requested = True, False
                        self._start_ok, self._last_error, self._thread = False, None, th
                    return "wait_ready"
            if wait_t is threading.current_thread() or (rem := deadline - time.monotonic()) <= 0.0:
                return "timeout"
            wait_t.join(timeout=rem)
            if wait_t.is_alive():
                return "timeout"
    def start(self) -> bool:
        deadline = time.monotonic() + self._timeouts[0]
        if (state := self._wait_or_spawn(deadline)) == "running":
            return True
        if state == "timeout" or not self._ready_event.wait(max(0.0, deadline - time.monotonic())):
            with self._lock:
                self._stop_requested = self._stop_requested or state != "timeout"
                self._last_error = "Tray startup timed out"
            if state != "timeout":
                _safe_call("request_close", self._backend.request_close)
            return False
        with self._lock:
            return self._start_ok and self._running and not self._stop_requested
    def update_state(self, state: TrayState) -> None:
        if not isinstance(state, TrayState):
            raise ValueError(f"state must be TrayState, got {type(state).__name__}")
        with self._lock:
            if state == self._state:
                return
            self._state, running = state, self._running
        if running:
            _safe_call(
                "update_tooltip", self._backend.update_tooltip, format_tray_tooltip(state), state)
    def show_notification(self, title: str, message: str, *, level: str = "info") -> bool:
        fn = getattr(self._backend, "show_notification", None) if self.is_running else None
        try:
            return bool(fn(title, message, level=level)) if callable(fn) else False
        except Exception as exc:
            logger.warning("Tray notification failed (%s)", type(exc).__name__)
            return False
    def stop(self) -> None:
        with self._lock:
            self._stop_requested, th, active = True, self._thread, self._running or self._starting
        if active:
            _safe_call("request_close", self._backend.request_close)
        if th is not None and threading.current_thread() is not th:
            if th.is_alive():
                th.join(timeout=self._timeouts[1])
            with self._lock:
                if self._thread is th and th.ident is not None and not th.is_alive():
                    self._thread = None
