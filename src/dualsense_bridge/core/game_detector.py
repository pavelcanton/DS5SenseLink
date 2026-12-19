"""Windows foreground game detector & 57-game DualSense compatibility catalog (Layer 3)."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import re
import sys
import threading
import time
from collections.abc import Callable, Sequence
from ctypes import wintypes
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dualsense_bridge.core._runtime._fs_guard import (
    _has_ctrl_or_bidi,
    is_safe_exe_basename,
    is_windows_reserved_name,
)
from dualsense_bridge.core.profiles import sanitize_profile_id
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor._win32_toolhelp import (
    MAX_TOOLHELP_ENTRIES as _MAX_TOOLHELP_ENTRIES,
)
from dualsense_bridge.doctor._win32_toolhelp import (
    ProcessEntry32W as _ProcessEntry32W,
)
from dualsense_bridge.doctor._win32_toolhelp import (
    iter_toolhelp_processes as _shared_iter_toolhelp,
)
from dualsense_bridge.telemetry.models import VALID_TELEMETRY_SOURCES

PassthroughMode = Literal[
    "native_usb_yield",
    "direct_hid_mod_yield",
    "profile",
    "telemetry",
    "dsx_udp",
    "dsu",
]
_SAFE_GAME_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SAFE_MOD_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_ALLOWED_TELEMETRY_SOURCES: frozenset[str] = VALID_TELEMETRY_SOURCES


def _has_disallowed_control_char(text: str) -> bool:
    return _has_ctrl_or_bidi(text)


class GameCatalogEntry(BaseModel):
    """Strict validated schema for bundled, synced, and user-added game catalog entries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=120)
    exe_names: tuple[str, ...] = Field(min_length=1, max_length=16)
    profile_id: str = Field(default="default", min_length=1, max_length=48)
    category: str = Field(default="Custom", min_length=1, max_length=64)
    native_dualsense_usb: bool = False
    native_dualsense_bt: bool = False
    passthrough_mode: PassthroughMode = "profile"
    telemetry_source: str | None = Field(default=None, max_length=32)
    recommended_mods: tuple[str, ...] = Field(default=(), max_length=16)
    steam_app_id: int | None = Field(default=None, ge=1, le=999_999_999)
    notes: str = Field(default="", max_length=500)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if _has_disallowed_control_char(value):
            raise ValueError(f"Invalid game id {value!r}: control characters disallowed")
        cleaned = value.strip()
        if not _SAFE_GAME_ID_RE.match(cleaned) or is_windows_reserved_name(cleaned):
            raise ValueError(f"Invalid game id {value!r}: expected ^[a-zA-Z0-9_-]{{1,64}}$")
        return cleaned

    @field_validator("profile_id")
    @classmethod
    def _validate_profile_id(cls, value: str) -> str:
        return sanitize_profile_id(value)

    @field_validator("title", "category")
    @classmethod
    def _strip_required_text(cls, value: str) -> str:
        if _has_disallowed_control_char(value):
            raise ValueError("Text field must not contain control or surrogate characters")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Text field must be non-empty")
        return cleaned

    @field_validator("notes")
    @classmethod
    def _validate_notes(cls, value: str) -> str:
        if _has_disallowed_control_char(value):
            raise ValueError("notes must not contain control or surrogate characters")
        return value

    @field_validator("native_dualsense_usb", "native_dualsense_bt", mode="before")
    @classmethod
    def _validate_strict_bool(cls, value: object) -> bool:
        if type(value) is not bool:
            raise ValueError(f"Boolean field must be a bool, got {type(value).__name__}")
        return value

    @field_validator("steam_app_id", mode="before")
    @classmethod
    def _validate_steam_app_id(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"steam_app_id must be an int or None, got {type(value).__name__}")
        return value

    @field_validator("exe_names")
    @classmethod
    def _validate_exe_names(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in values:
            if _has_disallowed_control_char(raw):
                raise ValueError(f"Invalid executable filename: {raw!r}")
            item = raw.strip()
            if not is_safe_exe_basename(item):
                raise ValueError(f"Executable must be a valid .exe basename: {raw!r}")
            low = item.lower()
            if low not in seen:
                seen.add(low)
                cleaned.append(item)
        if not cleaned:
            raise ValueError("At least one valid .exe filename is required")
        return tuple(cleaned)

    @field_validator("recommended_mods")
    @classmethod
    def _validate_recommended_mods(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in values:
            if _has_disallowed_control_char(raw):
                raise ValueError(f"Invalid recommended mod id: {raw!r}")
            item = raw.strip()
            if not _SAFE_MOD_ID_RE.match(item) or is_windows_reserved_name(item):
                raise ValueError(f"Invalid recommended mod id: {raw!r}")
            if item not in seen:
                seen.add(item)
                cleaned.append(item)
        return tuple(cleaned)

    @field_validator("telemetry_source")
    @classmethod
    def _validate_telemetry_source(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _has_disallowed_control_char(value):
            raise ValueError(f"Invalid telemetry_source {value!r}: control characters disallowed")
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        if cleaned not in _ALLOWED_TELEMETRY_SOURCES:
            raise ValueError(f"Unsupported telemetry_source: {value!r}")
        return cleaned

    def to_metadata(self) -> GameMetadata:
        return GameMetadata(
            game_id=self.id,
            title=self.title,
            exe_names=tuple(self.exe_names),
            profile_id=self.profile_id,
            category=self.category,
            native_dualsense_usb=self.native_dualsense_usb,
            native_dualsense_bt=self.native_dualsense_bt,
            passthrough_mode=self.passthrough_mode,
            telemetry_source=self.telemetry_source,
            recommended_mods=tuple(self.recommended_mods),
            steam_app_id=self.steam_app_id,
            notes=self.notes,
        )


@dataclass(frozen=True, slots=True)
class GameMetadata:
    """Verified PC game DualSense support entry, yield policy, and recommended profile."""

    exe_names: tuple[str, ...]
    title: str
    profile_id: str
    native_dualsense_usb: bool
    native_dualsense_bt: bool
    notes: str
    game_id: str = ""
    category: str = "General"
    passthrough_mode: PassthroughMode = "profile"
    telemetry_source: str | None = None
    recommended_mods: tuple[str, ...] = ()
    steam_app_id: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.game_id,
            "title": self.title,
            "exe_names": list(self.exe_names),
            "profile_id": self.profile_id,
            "category": self.category,
            "native_dualsense_usb": self.native_dualsense_usb,
            "native_dualsense_bt": self.native_dualsense_bt,
            "passthrough_mode": self.passthrough_mode,
            "telemetry_source": self.telemetry_source,
            "recommended_mods": list(self.recommended_mods),
            "steam_app_id": self.steam_app_id,
            "notes": self.notes,
        }


def _parse_passthrough_mode(raw: object) -> PassthroughMode:
    val = str(raw)
    if val == "native_usb_yield":
        return "native_usb_yield"
    if val == "direct_hid_mod_yield":
        return "direct_hid_mod_yield"
    if val == "telemetry":
        return "telemetry"
    if val == "dsx_udp":
        return "dsx_udp"
    if val == "dsu":
        return "dsu"
    return "profile"


@functools.lru_cache(maxsize=1)
def _load_bundled_game_catalog() -> tuple[GameMetadata, ...]:
    raw_entries: list[dict[str, object]] = load_json_resource("games_catalog.json")
    return tuple(GameCatalogEntry.model_validate(row).to_metadata() for row in raw_entries)


if TYPE_CHECKING:
    GAME_CATALOG: tuple[GameMetadata, ...]


def __getattr__(name: str) -> object:
    if name == "GAME_CATALOG":
        val = _load_bundled_game_catalog()
        globals()["GAME_CATALOG"] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


@dataclass(frozen=True, slots=True)
class ForegroundProcess:
    """Foreground Windows process identity (numeric PID + lowercase exe basename)."""

    pid: int
    exe_name: str


class ProcessProbe(Protocol):
    """Injectable foreground process probe for deterministic tests."""

    def get_foreground_exe(self) -> str | None: ...


_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_DEFAULT_FG_CACHE_TTL_S = 1.5
_SYSTEM_EXES_FILTER: frozenset[str] = frozenset({
    "system", "registry", "memory compression", "vmmem", "wslservice.exe",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe", "conhost.exe", "fontdrvhost.exe", "sihost.exe",
    "taskhostw.exe", "ctfmon.exe", "runtimebroker.exe", "searchhost.exe", "searchindexer.exe",
    "searchapp.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "applicationframehost.exe", "lockapp.exe", "taskmgr.exe", "backgroundtaskhost.exe",
    "audiodg.exe", "spoolsv.exe", "wmiprvse.exe", "dllhost.exe", "dashost.exe",
    "wudfhost.exe", "msedgewebview2.exe", "textinputhost.exe", "widgetservice.exe",
    "widgets.exe", "crossdeviceresume.exe", "phoneexperiencehost.exe", "dataexchangehost.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe", "msmpeng.exe", "nissrv.exe",
    "mpdefendercoreservice.exe", "defenderaiplatformhost.exe", "defendersessionhelper.exe",
    "smartscreen.exe", "mousocoreworker.exe", "sppsvc.exe", "tiworker.exe",
    "trustedinstaller.exe", "aggregatorhost.exe", "systemsettings.exe",
    "systemsettingsbroker.exe", "gamingservices.exe", "gamingservicesnet.exe",
    "gamebar.exe", "gamebarpresencewriter.exe", "xboxpcappft.exe", "nvcontainer.exe",
    "nvdisplay.container.exe", "nvidia overlay.exe", "nvidia share.exe", "amdrsserv.exe",
    "radeonsoftware.exe", "igfxem.exe", "rtkauduservice64.exe", "crashpad_handler.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe",
    "python.exe", "pythonw.exe", "ds5senselink.exe", "ds5-senselink.exe",
    "dualsense-bridge.exe", "dualsensebridge.exe",
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "galaxyclient.exe",
    "eadesktop.exe", "upc.exe", "ubisoftconnect.exe", "battle.net.exe", "discord.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "code.exe",
    "onedrive.exe",
})
_MAX_ENUM_WINDOWS = 4096


@functools.lru_cache(maxsize=1)
def _get_win32_fg_libs() -> tuple[Any, Any]:
    """Return cached (user32, kernel32) WinDLLs with pure Toolhelp32 prototypes."""
    user32 = ctypes.WinDLL(
        "user32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    kernel32 = ctypes.WinDLL(
        "kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    with contextlib.suppress(AttributeError):
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.EnumWindows.argtypes = [ctypes.c_void_p, wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    with contextlib.suppress(AttributeError):
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL
    return user32, kernel32


def _iter_toolhelp_processes(kernel32: Any) -> list[tuple[int, str]]:
    """Enumerate (pid, exe_basename) pairs via shared Toolhelp32 snapshot (PPL-safe)."""
    return [
        (pid, name)
        for pid, _ppid, name in _shared_iter_toolhelp(kernel32, max_entries=_MAX_TOOLHELP_ENTRIES)
        if name
    ]


def _lookup_exe_via_toolhelp(kernel32: Any, target_pid: int) -> str | None:
    """Resolve lowercase szExeFile by PID via pure Toolhelp32 snapshot."""
    for pid, name in _iter_toolhelp_processes(kernel32):
        if pid == target_pid:
            return name.lower() or None
    return None


def _title_hint_from_exe(exe_name: str) -> str:
    stem = exe_name[:-4] if exe_name.lower().endswith(".exe") else exe_name
    cleaned = re.sub(r"[-_]+", " ", stem).strip()
    return cleaned[:80] or exe_name


def _collect_windowed_pids(u32: Any) -> tuple[int | None, set[int], bool]:
    """Return (foreground_pid, visible_titled_window_pids, enum_ok) without OpenProcess/PII."""
    if u32 is None:
        return None, set(), False
    fg_pid: int | None = None
    with contextlib.suppress(AttributeError, OSError, ctypes.ArgumentError, TypeError):
        hwnd = u32.GetForegroundWindow()
        if hwnd:
            pid = wintypes.DWORD(0)
            u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value:
                fg_pid = int(pid.value)
    enum_fn = getattr(u32, "EnumWindows", None)
    vis_fn = getattr(u32, "IsWindowVisible", None)
    len_fn = getattr(u32, "GetWindowTextLengthW", None)
    pid_fn = getattr(u32, "GetWindowThreadProcessId", None)
    if not (callable(enum_fn) and callable(vis_fn) and callable(len_fn) and callable(pid_fn)):
        return fg_pid, set(), False
    windowed: set[int] = set()
    seen_hwnds = 0
    wnd_proc_t = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
        wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
    )

    def _cb(hwnd: int, _lparam: int) -> int:
        nonlocal seen_hwnds
        seen_hwnds += 1
        if seen_hwnds > _MAX_ENUM_WINDOWS:
            return 0
        try:
            if vis_fn(hwnd) and int(len_fn(hwnd)) > 0:
                pid = wintypes.DWORD(0)
                pid_fn(hwnd, ctypes.byref(pid))
                if pid.value:
                    windowed.add(int(pid.value))
        except (OSError, ctypes.ArgumentError, TypeError, ValueError):
            return 1
        return 1

    try:
        cb = wnd_proc_t(_cb)
        enum_fn(ctypes.cast(cb, ctypes.c_void_p), 0)
    except (OSError, ctypes.ArgumentError, TypeError):
        return fg_pid, set(), False
    return fg_pid, windowed, seen_hwnds > 0


def list_running_process_candidates(
    *, limit: int = 128, libs: tuple[Any, Any] | None = None, _platform: str | None = None,
) -> list[dict[str, str]]:
    """Return Zero-PII running .exe candidates ranked foreground -> windowed -> other."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"limit must be int >= 1, got {limit!r}")
    if libs is None and (sys.platform if _platform is None else _platform) != "win32":
        return []
    u32, kernel32 = libs if libs is not None else _get_win32_fg_libs()
    fg_pid, windowed_pids, enum_ok = _collect_windowed_pids(u32)
    seen: dict[str, str] = {}
    ranks: dict[str, int] = {}
    for pid, raw_name in _iter_toolhelp_processes(kernel32):
        low = raw_name.lower()
        if not low.endswith(".exe") or low in _SYSTEM_EXES_FILTER:
            continue
        if not (is_safe_exe_basename(raw_name) and is_safe_exe_basename(low)):
            continue
        rank = 0 if (fg_pid is not None and pid == fg_pid) else (1 if pid in windowed_pids else 2)
        if low not in seen:
            seen[low] = _title_hint_from_exe(raw_name)
            ranks[low] = rank
        elif rank < ranks[low]:
            ranks[low] = rank
    if enum_ok and windowed_pids:
        ordered = [k for k in seen if ranks[k] < 2]
        ordered.sort(key=lambda k: (ranks[k], k))
    else:
        ordered = sorted(seen, key=lambda k: (ranks[k], k))
    return [{"exe_name": k, "title_hint": seen[k]} for k in ordered[:limit]]


class WindowsProcessProbe:
    """Pure Toolhelp32 Win32 foreground executable & PID detector with 1.5s TTL cache."""

    def __init__(
        self,
        *,
        libs: tuple[Any, Any] | None = None,
        cache_ttl_s: float = _DEFAULT_FG_CACHE_TTL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._libs = libs
        self._cache_ttl_s = max(0.0, float(cache_ttl_s))
        self._clock = clock
        self._cache_lock = threading.Lock()
        self._cached_key: tuple[int, int] | None = None
        self._cached_exe: str | None = None
        self._cached_ts: float = -1e9

    def clear_cache(self) -> None:
        with self._cache_lock:
            self._cached_key = None
            self._cached_exe = None
            self._cached_ts = -1e9

    def get_foreground_process(self) -> ForegroundProcess | None:
        if self._libs is None and sys.platform != "win32":
            return None
        user32, kernel32 = self._libs if self._libs is not None else _get_win32_fg_libs()
        hwnd = int(user32.GetForegroundWindow() or 0)
        if not hwnd:
            return None
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        pid_val = int(pid.value)
        if pid_val <= 0:
            return None
        key = (pid_val, hwnd)
        now = self._clock()
        with self._cache_lock:
            if (
                self._cache_ttl_s > 0.0
                and self._cached_key == key
                and (now - self._cached_ts) < self._cache_ttl_s
            ):
                exe_cached = self._cached_exe
                return ForegroundProcess(pid=pid_val, exe_name=exe_cached) if exe_cached else None
        exe = _lookup_exe_via_toolhelp(kernel32, pid_val)
        with self._cache_lock:
            self._cached_key, self._cached_exe, self._cached_ts = key, exe, now
        return ForegroundProcess(pid=pid_val, exe_name=exe) if exe else None

    def get_foreground_exe(self) -> str | None:
        proc = self.get_foreground_process()
        return proc.exe_name if proc is not None else None


class GameDetector:
    """Maps active foreground executable names to verified DualSense game metadata."""

    def __init__(
        self,
        probe: ProcessProbe | None = None,
        catalog: Sequence[GameMetadata] | None = None,
    ) -> None:
        self._probe = probe or WindowsProcessProbe()
        self._last_foreground: ForegroundProcess | None = None
        resolved = _load_bundled_game_catalog() if catalog is None else catalog
        self._state: tuple[
            tuple[GameMetadata, ...], dict[str, GameMetadata], dict[str, GameMetadata]
        ] = self._build_state(resolved)

    @property
    def last_foreground(self) -> ForegroundProcess | None:
        return self._last_foreground

    @staticmethod
    def _build_state(
        catalog: Sequence[GameMetadata],
    ) -> tuple[tuple[GameMetadata, ...], dict[str, GameMetadata], dict[str, GameMetadata]]:
        frozen = tuple(catalog)
        index = {exe.lower(): entry for entry in frozen for exe in entry.exe_names}
        by_id = {entry.game_id.casefold(): entry for entry in frozen if entry.game_id}
        return (frozen, index, by_id)

    def update_catalog(self, catalog: Sequence[GameMetadata]) -> None:
        """Atomically swap the active game catalog and lookup indices."""
        self._state = self._build_state(catalog)

    @property
    def catalog(self) -> tuple[GameMetadata, ...]:
        return self._state[0]

    def get_by_id(self, game_id: str) -> GameMetadata | None:
        return self._state[2].get(game_id.strip().casefold())

    def detect_active_game(self) -> tuple[str | None, GameMetadata | None]:
        """Return (foreground_exe, matched GameMetadata or None)."""
        exe = self._probe.get_foreground_exe()
        if not isinstance(exe, str):
            self._last_foreground = None
            return None, None
        cleaned = exe.strip().lower()
        if not cleaned:
            self._last_foreground = None
            return None, None
        self._last_foreground = ForegroundProcess(pid=0, exe_name=cleaned)
        return cleaned, self._state[1].get(cleaned)

    def detect_active_game_process(self) -> tuple[ForegroundProcess | None, GameMetadata | None]:
        """Return (ForegroundProcess or None, matched GameMetadata or None)."""
        get_proc = getattr(self._probe, "get_foreground_process", None)
        if callable(get_proc):
            proc = get_proc()
            if not isinstance(proc, ForegroundProcess):
                self._last_foreground = None
                return None, None
            cleaned = proc.exe_name.strip().lower()
            if not cleaned or proc.pid <= 0:
                self._last_foreground = None
                return None, None
            norm = ForegroundProcess(pid=proc.pid, exe_name=cleaned)
            self._last_foreground = norm
            return norm, self._state[1].get(cleaned)
        exe, game = self.detect_active_game()
        if exe is None:
            self._last_foreground = None
            return None, None
        fg = ForegroundProcess(pid=0, exe_name=exe)
        self._last_foreground = fg
        return fg, game
