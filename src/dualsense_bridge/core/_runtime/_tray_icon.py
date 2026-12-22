"""Pure-Python HiDPI dynamic tray icon renderer & Russian rich popup menu builder (Layer 3)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import re
import struct
import sys
import threading
import time
import zlib
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal

from dualsense_bridge.core._runtime import _easy_prefs as _eprefs

if TYPE_CHECKING:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine

from dualsense_bridge.core._runtime._pii import (
    ANSI_ESCAPE_RE,
    DISALLOWED_CTRL_RE,
    SERIAL_KV_RE,
    scrub_local_identity,
)
from dualsense_bridge.doctor import scrub_pii_text

TrayVisualStatus = Literal["standby", "usb", "bt", "haptics", "paused", "low_battery"]
MAX_TOOLTIP_UTF16_UNITS: int = 127
_SEG = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])"
_ANSI_RE = ANSI_ESCAPE_RE
_CTRL_RE = DISALLOWED_CTRL_RE
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_FILE_URI_RE = re.compile(r"(?i)file://[^\s\"'<>|,;)]+")
_SER_RE = SERIAL_KV_RE
_EXTRA_PII_RE = re.compile(
    "|".join(
        (
            r"file://[^\s\"'<>|,;)]+",
            r"(?<![a-z0-9])(?:hid|usb|bth|bthenum)[#\\][^\s\"'<>|,;)]+",
            rf'["\']?<path>["\']?|(?:(?<![a-z0-9_])~[^\s/\\]*|\$\{{?HOME\}}?)[\\/]{_SEG}*[^\s]*',
            rf"(?<![a-z0-9_\\])\\{{1,2}}{_SEG}+[^\s]*|(?<![a-z0-9_])/{_SEG}+[^\s]*",
            rf"(?<![a-z0-9])[a-z]:(?:[\\/]|(?=\S)){_SEG}*[^\s]*",
            rf"(?<![0-9])(?<![0-9]\.)(?:{_OCT}\.){{3}}{_OCT}(?::\d{{1,5}})?(?![0-9])(?!\.[0-9])",
            r"(?<![0-9a-f])(?:(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|"
            r"[0-9a-f]{12})(?![0-9a-f])",
            r"(?<![a-z0-9])[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}(?![a-z0-9])",
        )
    ),
    re.I,
)


def truncate_utf16(text: str, max_units: int = MAX_TOOLTIP_UTF16_UNITS) -> str:
    budget, used, out, fit = max(0, max_units - 3), 0, list[str](), list[str]()
    for ch in text:
        used += 2 if ord(ch) > 0xFFFF else 1
        if used > max_units:
            return "".join(fit) + ("..." if max_units >= 3 else "")
        out.append(ch)
        if used <= budget:
            fit.append(ch)
    return "".join(out)


def scrub_tray_text(raw: str, max_units: int) -> str:
    spaced = _CTRL_RE.sub(" ", _ANSI_RE.sub(" ", raw))
    clean = _FILE_URI_RE.sub("", _SER_RE.sub("", spaced))
    scrubbed = _SER_RE.sub("", scrub_pii_text(clean))
    scrubbed = scrub_local_identity(_EXTRA_PII_RE.sub("", scrubbed), "")
    return truncate_utf16(" ".join(scrubbed.split()), max_units)

MF_STRING: int = 0x0000
MF_GRAYED: int = 0x0001
MF_CHECKED: int = 0x0008
MF_POPUP: int = 0x0010
MF_SEPARATOR: int = 0x0800
TPM_RIGHTBUTTON: int = 0x0002
TPM_BOTTOMALIGN: int = 0x0020
TPM_NONOTIFY: int = 0x0080
TPM_RETURNCMD: int = 0x0100
TPM_TRAY_FLAGS: int = TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_BOTTOMALIGN
WM_NULL: int = 0x0000
IDI_APPLICATION: int = 32512

MENU_OPEN_UI: int = 1001
MENU_TOGGLE_LIVE_HAPTICS: int = 1002
MENU_TOGGLE_ECO: int = 1003
MENU_DISCONNECT_BT: int = 1004
MENU_QUIT: int = 1005
MENU_OPEN_PRO: int = 1010
MENU_TOGGLE_PAUSE: int = 1011
MENU_OPEN_BROWSER: int = 1012
MENU_EASY_AUTO: int = 1020
MENU_EASY_FPS: int = 1021
MENU_EASY_RACE: int = 1022
MENU_EASY_STORY: int = 1023
MENU_EASY_ECO: int = 1024
MENU_COPY_DOCTOR_MD: int = 1030
MENU_OPEN_SOUND: int = 1031
MENU_OPEN_BT_SETTINGS: int = 1032
MENU_OPEN_STARTUP: int = 1033
MENU_EXPORT_SUPPORT_BUNDLE: int = 1034
MENU_TOGGLE_APP_WINDOW: int = 1035
MENU_TOGGLE_GLOBAL_HOTKEYS: int = 1036
WM_HOTKEY: int = 0x0312
HOTKEY_ACTION_IDS: tuple[tuple[int, str, str], ...] = (
    (1, "pause", "on_toggle_pause"),
    (2, "cycle_preset", "on_cycle_easy_preset"),
    (3, "toggle_haptics", "on_toggle_live_haptics"),
)

_EASY_MENU_ITEMS: tuple[tuple[int, str, str], ...] = (
    (MENU_EASY_AUTO, "auto", "Авто"),
    (MENU_EASY_FPS, "fps", "Шутер (FPS)"),
    (MENU_EASY_RACE, "race", "Гонки"),
    (MENU_EASY_STORY, "story", "Сюжет"),
    (MENU_EASY_ECO, "eco", "Эко"),
)
_EASY_ID_TO_PRESET: dict[int, str] = {cid: preset for cid, preset, _ in _EASY_MENU_ITEMS}
_TOOL_MENU_ITEMS: tuple[tuple[int, str, str], ...] = (
    (MENU_COPY_DOCTOR_MD, "on_copy_doctor_md", "Скопировать отчёт Doctor (Markdown)"),
    (MENU_EXPORT_SUPPORT_BUNDLE, "on_export_support_bundle", "Скачать пакет диагностики"),
    (MENU_OPEN_SOUND, "on_open_windows_sound", "Настройки звука Windows"),
    (MENU_OPEN_BT_SETTINGS, "on_open_windows_bt", "Настройки Bluetooth Windows"),
    (MENU_OPEN_STARTUP, "on_open_windows_startup", "Автозапуск Windows"),
)
_DIRECT_MENU_ATTRS: dict[int, str] = {
    MENU_OPEN_UI: "on_open_ui",
    MENU_OPEN_PRO: "on_open_pro",
    MENU_OPEN_BROWSER: "on_open_browser",
    MENU_TOGGLE_PAUSE: "on_toggle_pause",
    MENU_TOGGLE_LIVE_HAPTICS: "on_toggle_live_haptics",
    MENU_TOGGLE_ECO: "on_toggle_eco",
    MENU_DISCONNECT_BT: "on_disconnect_bt",
    MENU_TOGGLE_APP_WINDOW: "on_toggle_app_window",
    MENU_TOGGLE_GLOBAL_HOTKEYS: "on_toggle_global_hotkeys",
    MENU_QUIT: "on_quit",
    **{cid: attr for cid, attr, _ in _TOOL_MENU_ITEMS},
}

_DOT_RGBA: dict[TrayVisualStatus, tuple[int, int, int, int]] = {
    "standby": (148, 163, 184, 255),
    "usb": (16, 185, 129, 255),
    "bt": (59, 130, 246, 255),
    "haptics": (6, 182, 212, 255),
    "paused": (245, 158, 11, 255),
    "low_battery": (239, 68, 68, 255),
}
_BAT_STATUS_RU: dict[str, str] = {
    "discharging": "разряд",
    "charging": "зарядка",
    "full": "полная",
    "error": "ошибка",
    "unknown": "неизв.",
}


def resolve_tray_visual_status(state: Any) -> TrayVisualStatus:
    """Map current TrayState to one of the 6 high-contrast HiDPI status dot states."""
    if not bool(getattr(state, "connected", False)):
        return "standby"
    if (
        bool(getattr(state, "manual_pause", False))
        or bool(getattr(state, "yield_active", False))
        or bool(getattr(state, "dock_sleep_active", False))
    ):
        return "paused"
    bat_pct = int(getattr(state, "battery_percent", 0))
    bat_stat = str(getattr(state, "battery_status", "unknown"))
    if bool(getattr(state, "low_battery", False)) or (bat_stat == "discharging" and bat_pct <= 15):
        return "low_battery"
    if bool(getattr(state, "live_haptics_running", False)):
        return "haptics"
    mode = str(getattr(state, "connection_mode", "usb")).strip().lower()
    if mode in ("bluetooth", "bt"):
        return "bt"
    return "usb"


def detect_taskbar_light_theme() -> bool:
    """Read HKCU Personalize\\SystemUsesLightTheme (True = Light taskbar, False = Dark)."""
    if sys.platform != "win32":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "SystemUsesLightTheme")
            return int(val) == 1
    except OSError:
        return False


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def _paint_disc(
    buf: bytearray, size: int, cx: float, cy: float, radius: float,
    rgba: tuple[int, int, int, int],
) -> None:
    r2 = radius * radius
    x0, x1 = max(0, int(cx - radius - 1)), min(size - 1, int(cx + radius + 1))
    y0, y1 = max(0, int(cy - radius - 1)), min(size - 1, int(cy + radius + 1))
    for y in range(y0, y1 + 1):
        dy = y + 0.5 - cy
        row = y * size * 4
        for x in range(x0, x1 + 1):
            dx = x + 0.5 - cx
            if (dx * dx + dy * dy) <= r2:
                off = row + x * 4
                buf[off : off + 4] = bytes(rgba)


def _paint_rect(
    buf: bytearray, size: int, x0: int, y0: int, x1: int, y1: int,
    rgba: tuple[int, int, int, int],
) -> None:
    px = bytes(rgba)
    for y in range(max(0, y0), min(size, y1)):
        row = y * size * 4
        for x in range(max(0, x0), min(size, x1)):
            off = row + x * 4
            buf[off : off + 4] = px


def render_tray_icon_png(
    status: TrayVisualStatus, *, light_theme: bool = False, size: int = 32
) -> bytes:
    """Render a crisp 32-bit RGBA PNG DualSense silhouette + status dot in pure Python."""
    dim = max(16, min(64, int(size)))
    buf = bytearray(dim * dim * 4)
    body = (24, 34, 52, 255) if light_theme else (241, 245, 249, 255)
    accent = (100, 116, 139, 255) if light_theme else (56, 189, 248, 255)
    ring = (255, 255, 255, 255) if light_theme else (15, 23, 42, 255)
    s = dim / 32.0
    # DualSense silhouette: center touchpad bridge + left/right sculpted grips
    _paint_rect(buf, dim, int(7 * s), int(8 * s), int(25 * s), int(19 * s), body)
    _paint_disc(buf, dim, 9.0 * s, 15.0 * s, 6.2 * s, body)
    _paint_disc(buf, dim, 23.0 * s, 15.0 * s, 6.2 * s, body)
    _paint_disc(buf, dim, 7.2 * s, 21.5 * s, 4.4 * s, body)
    _paint_disc(buf, dim, 24.8 * s, 21.5 * s, 4.4 * s, body)
    # Subtle center touchpad highlight bar
    _paint_rect(buf, dim, int(11 * s), int(10 * s), int(21 * s), int(14 * s), accent)
    # High-contrast bottom-right status badge with dark/light halo ring
    dot_rgba = _DOT_RGBA.get(status, _DOT_RGBA["standby"])
    _paint_disc(buf, dim, 24.5 * s, 24.5 * s, 6.8 * s, ring)
    _paint_disc(buf, dim, 24.5 * s, 24.5 * s, 5.2 * s, dot_rgba)
    raw = bytearray()
    stride = dim * 4
    for y in range(dim):
        raw.append(0)
        raw.extend(buf[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", dim, dim, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


class TrayIconCache:
    """Zero-leak HICON cache keyed by (status, light_theme) with ExtractIconExW/IDI fallback."""

    def __init__(self, *, icon_size: int = 32) -> None:
        self._size = max(16, min(64, int(icon_size)))
        self._handles: dict[tuple[TrayVisualStatus, bool], tuple[Any, bool]] = {}

    def _create_from_png(self, u32: Any, png_bytes: bytes) -> Any | None:
        fn = getattr(u32, "CreateIconFromResourceEx", None)
        if not callable(fn):
            return None
        try:
            buf = (ctypes.c_ubyte * len(png_bytes)).from_buffer_copy(png_bytes)
            hicon = fn(
                ctypes.byref(buf), len(png_bytes), 1, 0x00030000, self._size, self._size, 0
            )
            return hicon or None
        except (OSError, ctypes.ArgumentError, TypeError):
            return None

    def _extract_exe_icon(self, shell32: Any) -> Any | None:
        if not getattr(sys, "frozen", False):
            return None
        fn = getattr(shell32, "ExtractIconExW", None)
        if not callable(fn):
            return None
        try:
            small = ctypes.c_void_p(0)
            count = int(fn(sys.executable, 0, None, ctypes.byref(small), 1))
            return small.value if count > 0 and small.value else None
        except (OSError, ctypes.ArgumentError, TypeError):
            return None

    def get_icon(
        self, libs: Any, status: TrayVisualStatus, *, light_theme: bool | None = None
    ) -> Any:
        is_light = detect_taskbar_light_theme() if light_theme is None else bool(light_theme)
        key = (status, is_light)
        if key in self._handles:
            return self._handles[key][0]
        u32 = libs.user32
        png_bytes = render_tray_icon_png(status, light_theme=is_light, size=self._size)
        if (hicon := self._create_from_png(u32, png_bytes)) is not None:
            self._handles[key] = (hicon, True)
            return hicon
        if (exe_icon := self._extract_exe_icon(libs.shell32)) is not None:
            self._handles[key] = (exe_icon, True)
            return exe_icon
        fallback = u32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
        self._handles[key] = (fallback, False)
        return fallback

    def destroy_all(self, u32: Any) -> None:
        destroy_fn = getattr(u32, "DestroyIcon", None)
        handles = list(self._handles.values())
        self._handles.clear()
        if not callable(destroy_fn):
            return
        for hicon, owned in handles:
            if owned and hicon:
                with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
                    destroy_fn(hicon)


def _append_submenu(
    u32: Any, parent: Any, title: str, items: list[tuple[int, int, str]]
) -> None:
    sub = u32.CreatePopupMenu()
    if not sub:
        return
    attached = False
    try:
        for fl, cid, lbl in items:
            u32.AppendMenuW(sub, fl, cid, lbl)
        if u32.AppendMenuW(parent, MF_POPUP, int(sub), title):
            attached = True
    finally:
        if not attached:
            with contextlib.suppress(Exception):
                u32.DestroyMenu(sub)


def _populate_tray_menu(u32: Any, hmenu: Any, st: Any) -> tuple[bool, bool]:
    can_bt = bool(st.connected and str(st.connection_mode).strip().lower() in ("bluetooth", "bt"))
    can_live = bool(st.connected or st.live_haptics_running)
    cur_preset = str(getattr(st, "easy_preset", "auto") or "auto").lower()
    auto_eco = bool(getattr(st, "auto_eco_enabled", st.eco_active))
    paused = bool(getattr(st, "manual_pause", False))
    u32.AppendMenuW(hmenu, MF_STRING, MENU_OPEN_UI, "Открыть панель (Простой)")
    if callable(set_def := getattr(u32, "SetMenuDefaultItem", None)):
        with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
            set_def(hmenu, MENU_OPEN_UI, 0)
    u32.AppendMenuW(hmenu, MF_STRING, MENU_OPEN_PRO, "Открыть Pro Lab")
    u32.AppendMenuW(hmenu, MF_STRING, MENU_OPEN_BROWSER, "Открыть в браузере")
    u32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
    easy_items = [
        (MF_CHECKED if preset == cur_preset else MF_STRING, cid, lbl)
        for cid, preset, lbl in _EASY_MENU_ITEMS
    ]
    _append_submenu(u32, hmenu, "Режим ощущений", easy_items)
    u32.AppendMenuW(
        hmenu, MF_CHECKED if paused else MF_STRING, MENU_TOGGLE_PAUSE, "Пауза моста (Yield)"
    )
    live_flags = (MF_CHECKED if st.live_haptics_running else MF_STRING) | (
        0 if can_live else MF_GRAYED
    )
    u32.AppendMenuW(hmenu, live_flags, MENU_TOGGLE_LIVE_HAPTICS, "Живая аудио-хаптика")
    u32.AppendMenuW(hmenu, MF_CHECKED if auto_eco else MF_STRING, MENU_TOGGLE_ECO, "Эко-режим")
    u32.AppendMenuW(
        hmenu, MF_STRING if can_bt else MF_GRAYED, MENU_DISCONNECT_BT, "Отключить Bluetooth"
    )
    is_app_win = str(getattr(st, "ui_open_mode", "app_window") or "app_window") == "app_window"
    hk_on = bool(getattr(st, "global_hotkeys_enabled", False))
    tool_items = [
        (
            MF_CHECKED if is_app_win else MF_STRING,
            MENU_TOGGLE_APP_WINDOW,
            "Открывать в отдельном окне",
        ),
        (
            MF_CHECKED if hk_on else MF_STRING,
            MENU_TOGGLE_GLOBAL_HOTKEYS,
            "Глобальные хоткеи в играх",
        ),
        *[(MF_STRING, cid, lbl) for cid, _, lbl in _TOOL_MENU_ITEMS],
    ]
    _append_submenu(u32, hmenu, "Инструменты", tool_items)
    u32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
    u32.AppendMenuW(hmenu, MF_STRING, MENU_QUIT, "Выход")
    return can_bt, can_live


def dispatch_tray_command(
    cmd: int,
    callbacks: Any,
    *,
    can_bt: bool,
    can_live: bool,
    safe_call: Callable[..., None],
) -> None:
    """Dispatch selected Win32 popup menu command honoring Standby & BT guards."""
    if cmd == MENU_DISCONNECT_BT and not can_bt:
        return
    if cmd == MENU_TOGGLE_LIVE_HAPTICS and not can_live:
        return
    if (preset := _EASY_ID_TO_PRESET.get(cmd)) is not None:
        cb = getattr(callbacks, "on_select_easy_preset", None)
        safe_call("on_select_easy_preset", cb, preset)
        return
    if (attr := _DIRECT_MENU_ATTRS.get(cmd)) is not None:
        safe_call(attr, getattr(callbacks, attr, None))


def show_tray_context_menu(
    u32: Any,
    hwnd: Any,
    pt: Any,
    st: Any,
    callbacks: Any,
    *,
    safe_call: Callable[..., None],
) -> None:
    """Build, display (TPM_BOTTOMALIGN), destroy, and dispatch the Russian rich tray menu."""
    if not (hmenu := u32.CreatePopupMenu()):
        return
    cmd = 0
    can_bt = can_live = False
    try:
        can_bt, can_live = _populate_tray_menu(u32, hmenu, st)
        u32.GetCursorPos(ctypes.byref(pt))
        u32.SetForegroundWindow(hwnd)
        cmd = int(u32.TrackPopupMenuEx(hmenu, TPM_TRAY_FLAGS, pt.x, pt.y, hwnd, None))
        u32.PostMessageW(hwnd, WM_NULL, 0, 0)
    finally:
        u32.DestroyMenu(hmenu)
    dispatch_tray_command(cmd, callbacks, can_bt=can_bt, can_live=can_live, safe_call=safe_call)


def format_battery_status_ru(status: str) -> str:
    return _BAT_STATUS_RU.get(status, "неизв.")


_TRAY_LOGGER = logging.getLogger("dualsense_bridge.core.win32_tray")
_NIM_ADD, _NIM_MODIFY, _NIM_SETVERSION = 0, 1, 4
_NIF_MESSAGE, _NIF_ICON, _NIF_TIP, _NIF_SHOWTIP = 1, 2, 4, 0x00000080
_NOTIFYICON_VERSION_4 = 4


def _winerr_hex() -> str:
    return f"0x{ctypes.get_last_error() & 0xFFFFFFFF:08X}"


def _has_shell_taskbar(u32: Any) -> bool | None:
    find_w = getattr(u32, "FindWindowW", None)
    if not callable(find_w):
        return None
    try:
        return bool(find_w("Shell_TrayWnd", None))
    except (OSError, ctypes.ArgumentError, TypeError):
        return None


def bind_win32_tray_prototypes(
    u32: Any, s32: Any, k32: Any, *, msg_t: Any, wc_t: Any, pt_t: Any, nid_t: Any
) -> None:
    i32, u32t, u16t, ptr = ctypes.c_int, ctypes.c_uint32, ctypes.c_uint16, ctypes.POINTER
    vp, ws, wp, lp = ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_size_t, ctypes.c_ssize_t
    pm, pwc, ppt, pnid = ptr(msg_t), ptr(wc_t), ptr(pt_t), ptr(nid_t)
    cw = [u32t, ws, ws, u32t, i32, i32, i32, i32, vp, vp, vp, vp]
    for name, args, res in (
        ("RegisterClassExW", [pwc], u16t), ("UnregisterClassW", [ws, vp], i32),
        ("CreateWindowExW", cw, vp), ("DestroyWindow", [vp], i32), ("DestroyMenu", [vp], i32),
        ("DefWindowProcW", [vp, u32t, wp, lp], lp), ("GetCursorPos", [ppt], i32),
        ("GetMessageW", [pm, vp, u32t, u32t], i32), ("TranslateMessage", [pm], i32),
        ("DispatchMessageW", [pm], lp), ("PostQuitMessage", [i32], None),
        ("PostMessageW", [vp, u32t, wp, lp], i32), ("LoadIconW", [vp, vp], vp),
        ("RegisterWindowMessageW", [ws], u32t), ("CreatePopupMenu", [], vp),
        ("AppendMenuW", [vp, u32t, wp, ws], i32), ("SetForegroundWindow", [vp], i32),
        ("SetMenuDefaultItem", [vp, u32t, u32t], i32), ("DestroyIcon", [vp], i32),
        ("FindWindowW", [ws, ws], vp), ("TrackPopupMenuEx", [vp, u32t, i32, i32, vp, vp], i32),
        ("CreateIconFromResourceEx", [vp, u32t, i32, u32t, i32, i32, u32t], vp),
        ("RegisterHotKey", [vp, i32, u32t, u32t], i32),
        ("UnregisterHotKey", [vp, i32], i32)):
        fn = getattr(u32, name)
        fn.argtypes, fn.restype = args, res
    s32.Shell_NotifyIconW.argtypes, s32.Shell_NotifyIconW.restype = [u32t, pnid], i32
    ex = s32.ExtractIconExW
    ex.argtypes, ex.restype = [ws, i32, ptr(vp), ptr(vp), u32t], u32t
    k32.GetModuleHandleW.argtypes, k32.GetModuleHandleW.restype = [ws], vp


def format_win32_init_error(step: str) -> str:
    diag = f"{step} failed (winerr={_winerr_hex()})"
    _TRAY_LOGGER.warning("Win32 tray init failed: %s", diag)
    return diag


def cleanup_win32_tray(
    libs: Any,
    icon_cache: TrayIconCache,
    build_nid: Callable[..., Any],
    *,
    hwnd: Any,
    icon_added: bool,
    cls_reg: bool,
    class_name: str,
    hinst: Any,
    safe_call: Callable[..., None],
) -> None:
    """Release Win32 tray icon, cached HICONs, hidden HWND, and registered window class."""
    if icon_added and hwnd:
        safe_call(
            "NIM_DELETE",
            libs.shell32.Shell_NotifyIconW,
            2,
            ctypes.byref(build_nid("", hwnd=hwnd)),
        )
    safe_call("DestroyIcon", icon_cache.destroy_all, libs.user32)
    if hwnd:
        safe_call("DestroyWindow", libs.user32.DestroyWindow, hwnd)
    if cls_reg:
        safe_call("UnregisterClassW", libs.user32.UnregisterClassW, class_name, hinst)


def send_tray_balloon(libs: Any, nid: Any) -> None:
    libs.shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))


def update_tray_icon(
    libs: Any,
    icon_cache: TrayIconCache,
    build_nid: Callable[..., Any],
    *,
    hwnd: Any,
    state: Any,
    tooltip: str,
    readd: bool,
) -> tuple[Any, bool]:
    """Refresh tray icon & tooltip (or re-add on TaskbarCreated) on the pump thread."""
    hicon = icon_cache.get_icon(libs, resolve_tray_visual_status(state))
    nid = build_nid(tooltip, hwnd=hwnd, hicon=hicon)
    ok = bool(libs.shell32.Shell_NotifyIconW(_NIM_ADD if readd else _NIM_MODIFY, ctypes.byref(nid)))
    if readd and ok:
        libs.shell32.Shell_NotifyIconW(_NIM_SETVERSION, ctypes.byref(nid))
    return hicon, ok


def _try_legacy_tray_add(
    s32: Any, build_nid: Callable[..., Any], tooltip: str, hwnd: Any, icon: Any, flags: int
) -> bool:
    nid_legacy = build_nid(tooltip, hwnd=hwnd, flags=flags, uversion=0, hicon=icon)
    if not bool(s32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid_legacy))):
        return False
    nid_v4 = build_nid(tooltip, hwnd=hwnd, hicon=icon)
    s32.Shell_NotifyIconW(_NIM_SETVERSION, ctypes.byref(nid_v4))
    s32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid_v4))
    return True


def add_tray_icon_with_fallback(
    libs: Any,
    build_nid: Callable[..., Any],
    *,
    tooltip: str,
    hwnd: Any,
    hicon: Any,
    allow_retry_sleep: bool,
) -> tuple[bool, Any, str | None]:
    """Add Win32 tray icon with NIF_SHOWTIP/IDI fallback, retry & scrubbed Win32 error log."""
    s32, u32 = libs.shell32, libs.user32
    nid_primary = build_nid(tooltip, hwnd=hwnd, hicon=hicon)
    if bool(s32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid_primary))):
        s32.Shell_NotifyIconW(_NIM_SETVERSION, ctypes.byref(nid_primary))
        return True, hicon, None

    last_err, taskbar = _winerr_hex(), _has_shell_taskbar(u32)
    legacy_flags = _NIF_MESSAGE | (_NIF_ICON if hicon else 0) | _NIF_TIP
    attempts = 3 if (allow_retry_sleep and taskbar is not False) else 1
    for attempt in range(attempts):
        if attempt > 0:
            time.sleep(0.05)
        if _try_legacy_tray_add(s32, build_nid, tooltip, hwnd, hicon, legacy_flags):
            return True, hicon, None
        last_err = _winerr_hex()
        if attempt == 0 and taskbar is not False:
            with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
                idi = u32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
                if idi and idi != hicon and _try_legacy_tray_add(
                    s32, build_nid, tooltip, hwnd, idi, _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
                ):
                    return True, idi, None
                last_err = _winerr_hex()

    tb_tag = "absent" if taskbar is False else ("present" if taskbar is True else "unknown")
    diag = f"Shell_NotifyIconW(NIM_ADD) failed (winerr={last_err}, taskbar={tb_tag})"
    _TRAY_LOGGER.warning("Win32 tray init failed: %s", diag)
    return False, hicon, diag


_U32, _U16, _I32, _VP = ctypes.c_uint32, ctypes.c_uint16, ctypes.c_int32, ctypes.c_void_p
_WS, _WP, _LP = ctypes.c_wchar_p, ctypes.c_size_t, ctypes.c_ssize_t
WNDPROC = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(_LP, _VP, _U32, _WP, _LP)
_VALID_BAT = frozenset({"discharging", "charging", "full", "error", "unknown"})


class GUID(ctypes.Structure):
    _fields_ = [("Data1", _U32), ("Data2", _U16), ("Data3", _U16), ("Data4", ctypes.c_ubyte * 8)]


class POINT(ctypes.Structure):
    _fields_ = [("x", _I32), ("y", _I32)]


class MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", _VP), ("message", _U32), ("wParam", _WP),
        ("lParam", _LP), ("time", _U32), ("pt", POINT),
    ]


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", _U32), ("style", _U32), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", _VP),
        ("hIcon", _VP), ("hCursor", _VP), ("hbrBackground", _VP),
        ("lpszMenuName", _WS), ("lpszClassName", _WS), ("hIconSm", _VP),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", _U32), ("hWnd", _VP), ("uID", _U32), ("uFlags", _U32),
        ("uCallbackMessage", _U32), ("hIcon", _VP), ("szTip", ctypes.c_wchar * 128),
        ("dwState", _U32), ("dwStateMask", _U32), ("szInfo", ctypes.c_wchar * 256),
        ("uVersion", _U32), ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", _U32),
        ("guidItem", GUID), ("hBalloonIcon", _VP),
    ]


def format_tray_tooltip(state: Any) -> str:
    """Format sanitized UTF-16 bounded Windows notification-area tooltip text."""
    label = scrub_tray_text(state.active_label, 127) or "Default"
    if not state.connected:
        return truncate_utf16(f"DS5SenseLink | Не подключён | {label}")
    mode = {"usb": "USB", "bluetooth": "BT", "bt": "BT", "mock": "Mock"}.get(
        str(state.connection_mode).strip().lower(), "Mock"
    )
    bstat = format_battery_status_ru(
        state.battery_status if state.battery_status in _VALID_BAT else "unknown"
    )
    pct = max(0, min(100, int(state.battery_percent)))
    tags = (
        [f"DS5SenseLink | {mode} {pct}% ({bstat})", label]
        + ["Хаптика"] * state.live_haptics_running
        + ["Эко"] * state.eco_active
        + ["Пауза"] * state.manual_pause
    )
    return truncate_utf16(" | ".join(tags))


def req_timeout(name: str, val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite numeric, got {type(val).__name__}")
    try:
        if not math.isfinite(f := float(val)):
            raise ValueError(f"{name} must be finite, got {val!r}")
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    return min(60.0, max(0.05, f))


def _req_wait_s(val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"wait_s must be finite non-negative numeric, got {type(val).__name__}")
    try:
        f = float(val)
    except OverflowError as exc:
        raise ValueError("wait_s numeric value exceeds float range") from exc
    if not math.isfinite(f) or f < 0.0:
        raise ValueError(f"wait_s must be finite and >= 0.0, got {val!r}")
    return min(60.0, f)


def read_backend_hotkey_status(backend: Any, *, wait_s: float = 0.0) -> dict[str, str]:
    """Query backend global hotkey registration status (supports mock backends without wait_s)."""
    clean_wait = _req_wait_s(wait_s)
    fn = getattr(backend, "get_hotkey_status", None)
    if callable(fn):
        try:
            res = fn(wait_s=clean_wait) if clean_wait > 0.0 else fn()
        except TypeError:
            res = fn()
        if isinstance(res, dict):
            return {str(k): str(v) for k, v in res.items()}
    return dict.fromkeys(_eprefs.HOTKEY_ACTIONS, "disabled")


class TrayHotkeyManager:
    """Thread-safe opt-in Win32 RegisterHotKey lifecycle manager (owner HWND thread only)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._registered_ids: set[int] = set()
        self._sig: tuple[bool, tuple[tuple[str, str], ...]] | None = None
        self._target_sig: tuple[bool, tuple[tuple[str, str], ...]] | None = None
        self._req_seq: int = 0
        self._status: dict[str, str] = dict.fromkeys(_eprefs.HOTKEY_ACTIONS, "disabled")
        self._sync_done = threading.Event()
        self._sync_done.set()

    @staticmethod
    def _state_sig(state: Any) -> tuple[bool, tuple[tuple[str, str], ...]]:
        return (
            bool(getattr(state, "global_hotkeys_enabled", False)),
            tuple(getattr(state, "global_hotkey_bindings", ())),
        )

    def get_status(self, *, wait_s: float = 0.0) -> dict[str, str]:
        clean_wait = _req_wait_s(wait_s)
        if clean_wait > 0.0:
            self._sync_done.wait(clean_wait)
        with self._lock:
            return dict(self._status)

    def prepare_update(self, state: Any) -> None:
        sig = self._state_sig(state)
        with self._lock:
            self._req_seq += 1
            self._target_sig = sig
            if sig != self._sig:
                self._sync_done.clear()

    def mark_post_failed(self) -> None:
        with self._lock:
            self._target_sig = None
            self._sync_done.set()

    def unregister_all(self, user32: Any, hwnd: Any, *, reset_state: bool = False) -> None:
        unreg = getattr(user32, "UnregisterHotKey", None)
        ids = list(self._registered_ids)
        self._registered_ids.clear()
        if callable(unreg) and hwnd:
            for hid in ids:
                with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
                    unreg(hwnd, hid)
        if reset_state:
            with self._lock:
                self._req_seq += 1
                self._sig = self._target_sig = None
                self._status = dict.fromkeys(_eprefs.HOTKEY_ACTIONS, "disabled")
                self._sync_done.set()

    def sync(self, user32: Any, hwnd: Any, state: Any) -> None:
        sig = self._state_sig(state)
        with self._lock:
            start_seq = self._req_seq
            if sig == self._sig:
                self._target_sig = None
                self._sync_done.set()
                return
        self.unregister_all(user32, hwnd)
        next_status: dict[str, str] = dict.fromkeys(_eprefs.HOTKEY_ACTIONS, "disabled")
        reg = getattr(user32, "RegisterHotKey", None)
        if sig[0] and hwnd and callable(reg):
            bmap = dict(sig[1])
            for hid, act, _ in HOTKEY_ACTION_IDS:
                raw_combo = bmap.get(act, _eprefs.DEFAULT_GLOBAL_HOTKEYS[act])
                try:
                    mods, vk, _ = _eprefs.parse_global_hotkey(raw_combo)
                    ok = bool(reg(hwnd, hid, mods, vk))
                except (ValueError, OSError, ctypes.ArgumentError, TypeError):
                    ok = False
                if ok:
                    self._registered_ids.add(hid)
                    next_status[act] = "registered"
                else:
                    next_status[act] = "conflict"
        with self._lock:
            self._sig = sig
            self._status = next_status
            if self._req_seq == start_seq or self._target_sig in (None, sig):
                self._target_sig = None
                self._sync_done.set()

    def dispatch(self, wparam: int, callbacks: Any, safe_call: Callable[..., None]) -> None:
        hid = int(wparam)
        if hid not in self._registered_ids:
            return
        for reg_id, _, attr in HOTKEY_ACTION_IDS:
            if hid == reg_id:
                safe_call(attr, getattr(callbacks, attr, None))
                return


def _resolve_tray_auto_eco(engine: DualSenseWorkbenchEngine, pg: dict[str, Any]) -> bool:
    raw_cfg = pg.get("config")
    pg_cfg: dict[str, Any] = raw_cfg if isinstance(raw_cfg, dict) else {}
    if "enabled" not in pg_cfg or "auto_eco_throttle_enabled" not in pg_cfg:
        with contextlib.suppress(Exception):
            st_pg = engine.get_power_guardian_status()
            if isinstance(st_pg, dict) and isinstance(st_pg.get("config"), dict):
                pg_cfg = st_pg["config"]
    return bool(pg_cfg.get("enabled", True)) and bool(pg_cfg.get("auto_eco_throttle_enabled", True))


def _resolve_tray_desktop_prefs(
    engine: DualSenseWorkbenchEngine,
) -> tuple[str, bool, tuple[tuple[str, str], ...]]:
    open_mode: str = _eprefs.DEFAULT_UI_OPEN_MODE
    hk_enabled = False
    bindings: dict[str, str] = dict(_eprefs.DEFAULT_GLOBAL_HOTKEYS)
    get_store = getattr(engine, "get_easy_prefs_store", None)
    raw: object = None
    if callable(get_store):
        with contextlib.suppress(Exception):
            raw = get_store().get_desktop_prefs()
    if not isinstance(raw, dict):
        return open_mode, hk_enabled, tuple((act, bindings[act]) for act in _eprefs.HOTKEY_ACTIONS)
    if raw.get("ui_open_mode") in ("app_window", "browser"):
        open_mode = str(raw["ui_open_mode"])
    hk_enabled = raw.get("global_hotkeys_enabled") is True
    raw_b = raw.get("global_hotkey_bindings")
    if isinstance(raw_b, dict):
        for act in _eprefs.HOTKEY_ACTIONS:
            val = raw_b.get(act)
            if isinstance(val, str) and val:
                bindings[act] = val
    return open_mode, hk_enabled, tuple((act, bindings[act]) for act in _eprefs.HOTKEY_ACTIONS)


def build_tray_state_from_engine(engine: DualSenseWorkbenchEngine, state_cls: type[Any]) -> Any:
    """Project live DualSenseWorkbenchEngine snapshot and desktop prefs into TrayState."""
    snap = engine.get_snapshot()
    arb, inp = snap["arbitration"], snap["input"]
    standby_no_hw = bool(snap.get("is_mock")) and snap.get("explicit_mock") is False
    raw_pg = snap.get("power_guardian")
    pg: dict[str, Any] = raw_pg if isinstance(raw_pg, dict) else {}
    auto_eco, easy_preset = _resolve_tray_auto_eco(engine, pg), "auto"
    if isinstance(easy := snap.get("easy"), dict):
        easy_preset = str(easy.get("preset") or "auto")
    elif callable(get_easy := getattr(engine, "get_easy_controller", None)):
        with contextlib.suppress(Exception):
            if (ctrl := get_easy()) is not None:
                easy_preset = str(ctrl.get_state().preset)
    connected = False if standby_no_hw else bool(snap["connected"])
    bat_pct = 0 if standby_no_hw else int(inp["battery_percent"])
    ui_open_mode, hk_enabled, hk_bindings = _resolve_tray_desktop_prefs(engine)
    return state_cls(
        connection_mode=arb["connection_mode"], connected=connected, battery_percent=bat_pct,
        battery_status="unknown" if standby_no_hw else inp["battery_status"],
        active_label=str(arb.get("label") or "Default"),
        live_haptics_running=bool(snap["audio"]["live_haptics"]["running"]),
        eco_active=bool(pg.get("eco_active", False)), auto_eco_enabled=auto_eco,
        manual_pause=bool(snap.get("manual_pause", arb.get("manual_pause", False))),
        easy_preset=easy_preset, yield_active=bool(arb.get("yield_active", False)),
        dock_sleep_active=bool(snap.get("dock_sleep_active", False)),
        low_battery=bool(
            connected and str(inp["battery_status"]) == "discharging" and bat_pct <= 15),
        ui_open_mode=ui_open_mode, global_hotkeys_enabled=hk_enabled,
        global_hotkey_bindings=hk_bindings,
    )


__all__ = [
    "GUID",
    "HOTKEY_ACTION_IDS",
    "MENU_COPY_DOCTOR_MD",
    "MENU_DISCONNECT_BT",
    "MENU_EASY_AUTO",
    "MENU_EASY_ECO",
    "MENU_EASY_FPS",
    "MENU_EASY_RACE",
    "MENU_EASY_STORY",
    "MENU_EXPORT_SUPPORT_BUNDLE",
    "MENU_OPEN_BROWSER",
    "MENU_OPEN_BT_SETTINGS",
    "MENU_OPEN_PRO",
    "MENU_OPEN_SOUND",
    "MENU_OPEN_STARTUP",
    "MENU_OPEN_UI",
    "MENU_QUIT",
    "MENU_TOGGLE_APP_WINDOW",
    "MENU_TOGGLE_ECO",
    "MENU_TOGGLE_GLOBAL_HOTKEYS",
    "MENU_TOGGLE_LIVE_HAPTICS",
    "MENU_TOGGLE_PAUSE",
    "MF_POPUP",
    "MSG",
    "NOTIFYICONDATAW",
    "POINT",
    "TPM_BOTTOMALIGN",
    "TPM_TRAY_FLAGS",
    "WM_HOTKEY",
    "WNDCLASSEXW",
    "WNDPROC",
    "TrayHotkeyManager",
    "TrayIconCache",
    "TrayVisualStatus",
    "build_tray_state_from_engine",
    "detect_taskbar_light_theme",
    "dispatch_tray_command",
    "format_battery_status_ru",
    "format_tray_tooltip",
    "read_backend_hotkey_status",
    "render_tray_icon_png",
    "req_timeout",
    "resolve_tray_visual_status",
    "show_tray_context_menu",
]
