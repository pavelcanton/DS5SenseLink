"""Pure-ctypes Windows notification area (system tray) icon & menu controller (Layer 3)."""

from __future__ import annotations

import ctypes
import functools
import itertools
import logging
import re
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from dualsense_bridge.protocol.reports import BatteryStatus
from dualsense_bridge.transport.base import ConnectionMode

logger = logging.getLogger(__name__)

WM_NULL, WM_DESTROY, WM_CLOSE, WM_CONTEXTMENU = 0x0000, 0x0002, 0x0010, 0x007B
WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_APP, WM_TRAY_CALLBACK = 0x0203, 0x0205, 0x8000, 0x8001
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0x00000000, 0x00000001, 0x00000002
NIF_MESSAGE, NIF_ICON, NIF_TIP = 0x00000001, 0x00000002, 0x00000004
IDI_APPLICATION, MAX_TOOLTIP_UTF16_UNITS = 32512, 127
HWND_MESSAGE: ctypes.c_void_p = ctypes.c_void_p(-3)
MF_STRING, MF_GRAYED, MF_CHECKED, MF_SEPARATOR = 0x0000, 0x0001, 0x0008, 0x0800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x0002, 0x0080, 0x0100
MENU_OPEN_UI, MENU_TOGGLE_LIVE_HAPTICS, MENU_TOGGLE_ECO = 1001, 1002, 1003
MENU_DISCONNECT_BT, MENU_QUIT = 1004, 1005

_CLASS_SEQ = itertools.count(1)
_PII_PATTERNS = (
    re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]"),
    re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    re.compile(r"(?:[A-Za-z]:[\\/]|\\\\)[^\s]+|(?:~[^\s/]*)?/(?:[^\s/]+/)+[^\s]*"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
)
_WPARAM, _LPARAM, _LRESULT = ctypes.c_size_t, ctypes.c_ssize_t, ctypes.c_ssize_t
WNDPROC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    _LRESULT, ctypes.c_void_p, ctypes.c_uint32, _WPARAM, _LPARAM
)
_U32, _U16, _I32, _VP, _WS = (
    ctypes.c_uint32, ctypes.c_uint16, ctypes.c_int32, ctypes.c_void_p, ctypes.c_wchar_p
)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", _U32), ("Data2", _U16), ("Data3", _U16), ("Data4", ctypes.c_ubyte * 8)]


class POINT(ctypes.Structure):
    _fields_ = [("x", _I32), ("y", _I32)]


class MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", _VP), ("message", _U32), ("wParam", _WPARAM),
        ("lParam", _LPARAM), ("time", _U32), ("pt", POINT),
    ]


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", _U32), ("style", _U32), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int), ("hInstance", _VP), ("hIcon", _VP), ("hCursor", _VP),
        ("hbrBackground", _VP), ("lpszMenuName", _WS), ("lpszClassName", _WS), ("hIconSm", _VP),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", _U32), ("hWnd", _VP), ("uID", _U32), ("uFlags", _U32),
        ("uCallbackMessage", _U32), ("hIcon", _VP), ("szTip", ctypes.c_wchar * 128),
        ("dwState", _U32), ("dwStateMask", _U32), ("szInfo", ctypes.c_wchar * 256),
        ("uVersion", _U32), ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", _U32),
        ("guidItem", GUID), ("hBalloonIcon", _VP),
    ]


@dataclass(frozen=True, slots=True)
class TrayCallbacks:
    """Optional tray callbacks (all exceptions caught and logged cleanly)."""

    on_open_ui: Callable[[], None] | None = None
    on_toggle_live_haptics: Callable[[], None] | None = None
    on_toggle_eco: Callable[[], None] | None = None
    on_disconnect_bt: Callable[[], None] | None = None
    on_quit: Callable[[], None] | None = None


@dataclass(frozen=True, slots=True)
class TrayState:
    """Immutable bridge status rendered into the tray tooltip and context menu."""

    connection_mode: ConnectionMode = "mock"
    connected: bool = False
    battery_percent: int = 0
    battery_status: BatteryStatus = "unknown"
    active_label: str = "Default"
    live_haptics_running: bool = False
    eco_active: bool = False


def _safe_call(label: str, fn: Callable[..., Any] | None, *args: Any) -> None:
    if fn is not None:
        try:
            fn(*args)
        except Exception:
            logger.exception("Tray operation %s failed", label)


def _truncate_utf16(text: str, max_units: int = MAX_TOOLTIP_UTF16_UNITS) -> str:
    budget, used, out, fit = max(0, max_units - 3), 0, list[str](), list[str]()
    for ch in text:
        units = 2 if ord(ch) > 0xFFFF else 1
        if used + units > max_units:
            return "".join(fit) + ("..." if max_units >= 3 else "")
        out.append(ch)
        used += units
        if used <= budget:
            fit.append(ch)
    return "".join(out)


def format_tray_tooltip(state: TrayState) -> str:
    """Format a PII-free tray tooltip strictly bounded to <= 127 UTF-16 code units."""
    text = state.active_label
    for pattern in _PII_PATTERNS:
        text = pattern.sub("", text)
    label = " ".join(text.split()) or "Default"
    if not state.connected:
        return _truncate_utf16(f"DualSense Bridge | Disconnected | {label}")
    mode = {"usb": "USB", "bluetooth": "BT", "mock": "Mock"}.get(state.connection_mode, "Mock")
    pct = max(0, min(100, int(state.battery_percent)))
    tags = [f"DualSense Bridge | {mode} {pct}% ({state.battery_status})", label]
    for on, name in ((state.live_haptics_running, "Haptics"), (state.eco_active, "Eco")):
        if on:
            tags.append(name)
    return _truncate_utf16(" | ".join(tags))


class TrayBackend(Protocol):
    """Injectable OS tray backend for deterministic testing and headless platforms."""

    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: Callable[[], TrayState]
    ) -> bool: ...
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

    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: Callable[[], TrayState]
    ) -> bool:
        del callbacks, state_getter
        self._stop_event.clear()
        self.initialized, self.cleaned_up = True, False
        self.update_tooltip(format_tray_tooltip(state), state)
        return True

    def run_message_loop(self) -> None:
        self._stop_event.wait()

    def update_tooltip(self, tooltip: str, state: TrayState) -> None:
        self.last_tooltip = tooltip
        self.state_updates.append(state)

    def request_close(self) -> None:
        self._stop_event.set()

    def cleanup(self) -> None:
        self._stop_event.set()
        self.cleaned_up = True


@dataclass(frozen=True, slots=True)
class Win32TrayLibs:
    """Bound Win32 DLLs for Win32TrayBackend (injectable for deterministic unit tests)."""

    user32: Any
    shell32: Any
    kernel32: Any


@functools.lru_cache(maxsize=1)
def _get_win32_tray_libs() -> Win32TrayLibs:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError("ctypes.WinDLL is unavailable on this platform")
    i32 = ctypes.c_int
    u32, s32 = win_dll("user32", use_last_error=True), win_dll("shell32", use_last_error=True)
    k32 = win_dll("kernel32", use_last_error=True)
    pm, pwc, ppt = ctypes.POINTER(MSG), ctypes.POINTER(WNDCLASSEXW), ctypes.POINTER(POINT)
    cw = [_U32, _WS, _WS, _U32, i32, i32, i32, i32, _VP, _VP, _VP, _VP]
    specs: tuple[tuple[str, list[Any], Any], ...] = (
        ("RegisterClassExW", [pwc], _U16), ("UnregisterClassW", [_WS, _VP], i32),
        ("CreateWindowExW", cw, _VP), ("DestroyWindow", [_VP], i32), ("DestroyMenu", [_VP], i32),
        ("DefWindowProcW", [_VP, _U32, _WPARAM, _LPARAM], _LRESULT),
        ("GetMessageW", [pm, _VP, _U32, _U32], i32), ("TranslateMessage", [pm], i32),
        ("DispatchMessageW", [pm], _LRESULT), ("PostQuitMessage", [i32], None),
        ("PostMessageW", [_VP, _U32, _WPARAM, _LPARAM], i32), ("LoadIconW", [_VP, _VP], _VP),
        ("RegisterWindowMessageW", [_WS], _U32), ("CreatePopupMenu", [], _VP),
        ("AppendMenuW", [_VP, _U32, _WPARAM, _WS], i32), ("SetForegroundWindow", [_VP], i32),
        ("GetCursorPos", [ppt], i32), ("TrackPopupMenuEx", [_VP, _U32, i32, i32, _VP, _VP], i32),
    )
    for name, args, res in specs:
        fn = getattr(u32, name)
        fn.argtypes, fn.restype = args, res
    p_nid = ctypes.POINTER(NOTIFYICONDATAW)
    s32.Shell_NotifyIconW.argtypes, s32.Shell_NotifyIconW.restype = [_U32, p_nid], i32
    k32.GetModuleHandleW.argtypes, k32.GetModuleHandleW.restype = [_WS], _VP
    return Win32TrayLibs(user32=u32, shell32=s32, kernel32=k32)


class Win32TrayBackend:
    """Pure-ctypes Win32 system tray backend with hidden message-only window & context menu."""

    def __init__(self, *, libs: Win32TrayLibs | None = None, icon_id: int = 1) -> None:
        self._injected_libs, self._libs, self._icon_id = libs, libs, icon_id
        self._class_name = f"DualSenseBridgeTray_{next(_CLASS_SEQ)}"
        self._hinstance: Any = None
        self._hwnd: Any = None
        self._hicon: Any = None
        self._wndproc_ref: Any = None
        self._class_registered, self._icon_added, self._taskbar_created_msg = False, False, 0
        self._callbacks: TrayCallbacks = TrayCallbacks()
        self._state_getter: Callable[[], TrayState] = TrayState

    def _build_nid(self, tooltip: str = "") -> NOTIFYICONDATAW:
        return NOTIFYICONDATAW(
            cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self._hwnd, uID=self._icon_id,
            uFlags=NIF_MESSAGE | NIF_ICON | NIF_TIP, uCallbackMessage=WM_TRAY_CALLBACK,
            hIcon=self._hicon, szTip=_truncate_utf16(tooltip, MAX_TOOLTIP_UTF16_UNITS),
        )

    def initialize(
        self, state: TrayState, callbacks: TrayCallbacks, state_getter: Callable[[], TrayState]
    ) -> bool:
        self._callbacks, self._state_getter = callbacks, state_getter
        if self._injected_libs is not None:
            self._libs = self._injected_libs
        elif sys.platform != "win32":
            return False
        else:
            try:
                self._libs = _get_win32_tray_libs()
            except OSError:
                logger.warning("Win32 tray DLLs unavailable")
                return False
        libs = self._libs
        self._hinstance = libs.kernel32.GetModuleHandleW(None)
        self._taskbar_created_msg = int(libs.user32.RegisterWindowMessageW("TaskbarCreated"))
        self._wndproc_ref = WNDPROC(self._wndproc)
        wc = WNDCLASSEXW(
            cbSize=ctypes.sizeof(WNDCLASSEXW), lpfnWndProc=self._wndproc_ref,
            hInstance=self._hinstance, lpszClassName=self._class_name,
        )
        if not libs.user32.RegisterClassExW(ctypes.byref(wc)):
            return False
        self._class_registered = True
        hwnd = libs.user32.CreateWindowExW(
            0, self._class_name, "DualSenseBridgeTray", 0, 0, 0, 0, 0,
            HWND_MESSAGE, None, self._hinstance, None,
        )
        if not hwnd:
            return False
        self._hwnd = hwnd
        self._hicon = libs.user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
        nid = self._build_nid(format_tray_tooltip(state))
        self._icon_added = bool(libs.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        return self._icon_added

    def _wndproc(self, hwnd: Any, msg: int, wparam: int, lparam: int) -> int:
        libs = self._libs
        if libs is None:
            return 0
        try:
            if msg == WM_TRAY_CALLBACK:
                ev = int(lparam) & 0xFFFF
                if ev == WM_LBUTTONDBLCLK:
                    _safe_call("on_open_ui", self._callbacks.on_open_ui)
                elif ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._show_context_menu()
                return 0
            if self._taskbar_created_msg and msg == self._taskbar_created_msg and self._hwnd:
                nid = self._build_nid(format_tray_tooltip(self._state_getter()))
                readded = bool(libs.shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
                self._icon_added = self._icon_added or readded
                return 0
            if msg in (WM_CLOSE, WM_DESTROY):
                libs.user32.PostQuitMessage(0)
                return 0
        except Exception:
            logger.exception("Unhandled error in Win32 tray window procedure")
            return 0
        return int(libs.user32.DefWindowProcW(hwnd, msg, wparam, lparam))

    def _show_context_menu(self) -> None:
        if self._libs is None or not self._hwnd:
            return
        u32 = self._libs.user32
        hmenu = u32.CreatePopupMenu()
        if not hmenu:
            return
        st, cmd = self._state_getter(), 0
        can_bt = st.connected and st.connection_mode == "bluetooth"
        try:
            hap_f = MF_CHECKED if st.live_haptics_running else 0
            eco_f = MF_CHECKED if st.eco_active else 0
            bt_f = MF_STRING if can_bt else MF_GRAYED
            for fl, cid, lbl in (
                (MF_STRING, MENU_OPEN_UI, "Open Workbench UI"),
                (hap_f, MENU_TOGGLE_LIVE_HAPTICS, "Toggle Live Haptics"),
                (eco_f, MENU_TOGGLE_ECO, "Toggle Eco Mode"),
                (bt_f, MENU_DISCONNECT_BT, "Disconnect Bluetooth"),
                (MF_SEPARATOR, 0, None), (MF_STRING, MENU_QUIT, "Quit"),
            ):
                u32.AppendMenuW(hmenu, fl, cid, lbl)
            pt = POINT()
            u32.GetCursorPos(ctypes.byref(pt))
            u32.SetForegroundWindow(self._hwnd)
            flags = TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY
            cmd = int(u32.TrackPopupMenuEx(hmenu, flags, pt.x, pt.y, self._hwnd, None))
            u32.PostMessageW(self._hwnd, WM_NULL, 0, 0)
        finally:
            u32.DestroyMenu(hmenu)
        cb = self._callbacks
        actions: dict[int, tuple[str, Callable[[], None] | None]] = {
            MENU_OPEN_UI: ("on_open_ui", cb.on_open_ui), MENU_QUIT: ("on_quit", cb.on_quit),
            MENU_TOGGLE_LIVE_HAPTICS: ("on_toggle_live_haptics", cb.on_toggle_live_haptics),
            MENU_TOGGLE_ECO: ("on_toggle_eco", cb.on_toggle_eco),
            MENU_DISCONNECT_BT: ("on_disconnect_bt", cb.on_disconnect_bt if can_bt else None),
        }
        if cmd in actions:
            _safe_call(*actions[cmd])

    def run_message_loop(self) -> None:
        if self._libs is None:
            return
        msg, u32 = MSG(), self._libs.user32
        while int(u32.GetMessageW(ctypes.byref(msg), None, 0, 0)) > 0:
            u32.TranslateMessage(ctypes.byref(msg))
            u32.DispatchMessageW(ctypes.byref(msg))

    def update_tooltip(self, tooltip: str, state: TrayState) -> None:
        del state
        if self._libs is not None and self._hwnd and self._icon_added:
            self._libs.shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._build_nid(tooltip)))

    def request_close(self) -> None:
        if self._libs is not None and self._hwnd:
            self._libs.user32.PostMessageW(self._hwnd, WM_CLOSE, 0, 0)

    def cleanup(self) -> None:
        libs = self._libs
        if libs is None:
            self._wndproc_ref = None
            return
        s32, u32 = libs.shell32, libs.user32
        try:
            if self._icon_added and self._hwnd:
                nid, self._icon_added = self._build_nid(""), False
                _safe_call("NIM_DELETE", s32.Shell_NotifyIconW, NIM_DELETE, ctypes.byref(nid))
            if self._hwnd:
                hwnd, self._hwnd = self._hwnd, None
                _safe_call("DestroyWindow", u32.DestroyWindow, hwnd)
            if self._class_registered:
                self._class_registered = False
                fn_u = u32.UnregisterClassW
                _safe_call("UnregisterClassW", fn_u, self._class_name, self._hinstance)
        finally:
            self._wndproc_ref = None


class WindowsTrayController:
    """Thread-safe daemon controller owning a Win32 or injectable notification tray backend."""

    def __init__(
        self, callbacks: TrayCallbacks | None = None, initial_state: TrayState | None = None,
        *, backend: TrayBackend | None = None,
        start_timeout_s: float = 3.0, stop_timeout_s: float = 3.0,
    ) -> None:
        self._callbacks, self._state = callbacks or TrayCallbacks(), initial_state or TrayState()
        be: TrayBackend = Win32TrayBackend() if sys.platform == "win32" else NullTrayBackend()
        self._backend: TrayBackend = backend if backend is not None else be
        self._start_timeout_s = max(0.05, float(start_timeout_s))
        self._stop_timeout_s = max(0.05, float(stop_timeout_s))
        self._lock, self._ready_event = threading.Lock(), threading.Event()
        self._thread: threading.Thread | None = None
        self._running, self._start_ok = False, False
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
                self.current_state, self._callbacks, lambda: self.current_state
            ))
            with self._lock:
                self._start_ok, self._running = ok, ok
                self._last_error = None if ok else "Tray backend initialization failed"
            self._ready_event.set()
            if ok:
                self._backend.run_message_loop()
        except Exception as exc:
            logger.exception("Tray message loop crashed")
            with self._lock:
                self._start_ok, self._last_error = False, str(exc)
        finally:
            _safe_call("cleanup", self._backend.cleanup)
            with self._lock:
                self._running = False
            self._ready_event.set()

    def start(self) -> bool:
        """Start the tray pump daemon thread idempotently; returns True if icon is active."""
        with self._lock:
            if self._running:
                return True
            self._ready_event.clear()
            self._start_ok, self._last_error = False, None
            thread = threading.Thread(target=self._pump_main, name="tray-pump", daemon=True)
            self._thread = thread
        thread.start()
        if not self._ready_event.wait(timeout=self._start_timeout_s):
            with self._lock:
                self._last_error = "Tray startup timed out"
            return False
        with self._lock:
            return self._start_ok

    def update_state(self, state: TrayState) -> None:
        """Update cached tray state and push formatted tooltip to the active backend."""
        if not isinstance(state, TrayState):
            raise ValueError(f"state must be TrayState, got {type(state).__name__}")
        tooltip = format_tray_tooltip(state)
        with self._lock:
            self._state, running = state, self._running
        if running:
            _safe_call("update_tooltip", self._backend.update_tooltip, tooltip, state)

    def stop(self) -> None:
        """Post WM_CLOSE to stop the pump thread; safe when invoked from inside pump thread."""
        with self._lock:
            thread, running = self._thread, self._running
        if running:
            _safe_call("request_close", self._backend.request_close)
        if thread is not None and thread.is_alive() and threading.current_thread() is not thread:
            thread.join(timeout=self._stop_timeout_s)
        if threading.current_thread() is not thread:
            with self._lock:
                self._thread = None
