"""Windows foreground game detector & 57-game DualSense compatibility catalog (Layer 3)."""

from __future__ import annotations

import ctypes
import functools
import pathlib
import re
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dualsense_bridge.data import load_json_resource

PassthroughMode = Literal[
    "native_usb_yield",
    "direct_hid_mod_yield",
    "profile",
    "telemetry",
    "dsx_udp",
]
_SAFE_GAME_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SAFE_EXE_NAME_RE = re.compile(r"^[a-zA-Z0-9._ -]{1,128}\.exe$", re.IGNORECASE)
_ALLOWED_TELEMETRY_SOURCES = frozenset({"forza", "f1", "ac_acc", "ac_evo", "beamng"})


class GameCatalogEntry(BaseModel):
    """Strict validated schema for bundled, synced, and user-added game catalog entries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=120)
    exe_names: list[str] = Field(min_length=1, max_length=16)
    profile_id: str = Field(default="default", min_length=1, max_length=48)
    category: str = Field(default="Custom", min_length=1, max_length=64)
    native_dualsense_usb: bool = False
    native_dualsense_bt: bool = False
    passthrough_mode: PassthroughMode = "profile"
    telemetry_source: str | None = Field(default=None, max_length=32)
    recommended_mods: list[str] = Field(default_factory=list, max_length=16)
    steam_app_id: int | None = Field(default=None, ge=1, le=999_999_999)
    notes: str = Field(default="", max_length=500)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_GAME_ID_RE.match(cleaned):
            raise ValueError(f"Invalid game id {value!r}: expected ^[a-zA-Z0-9_-]{{1,64}}$")
        return cleaned

    @field_validator("title", "category", "profile_id")
    @classmethod
    def _strip_required_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ord(ch) < 0x20 for ch in cleaned):
            raise ValueError("Text field must be non-empty without control characters")
        return cleaned

    @field_validator("exe_names")
    @classmethod
    def _validate_exe_names(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in values:
            item = raw.strip()
            if not item or "/" in item or "\\" in item or ".." in item or "\x00" in item:
                raise ValueError(f"Invalid executable filename: {raw!r}")
            if not _SAFE_EXE_NAME_RE.match(item):
                raise ValueError(f"Executable must be a valid .exe basename: {raw!r}")
            low = item.lower()
            if low not in seen:
                seen.add(low)
                cleaned.append(item)
        if not cleaned:
            raise ValueError("At least one valid .exe filename is required")
        return cleaned

    @field_validator("telemetry_source")
    @classmethod
    def _validate_telemetry_source(cls, value: str | None) -> str | None:
        if value is None:
            return None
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
    return "profile"


def _load_bundled_game_catalog() -> tuple[GameMetadata, ...]:
    raw_entries: list[dict[str, object]] = load_json_resource("games_catalog.json")
    return tuple(GameCatalogEntry.model_validate(row).to_metadata() for row in raw_entries)


GAME_CATALOG: tuple[GameMetadata, ...] = _load_bundled_game_catalog()


class ProcessProbe(Protocol):
    """Injectable foreground process probe for deterministic tests."""

    def get_foreground_exe(self) -> str | None: ...


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_IMAGE_PATH_BUFFER_CHARS = 1024


@functools.lru_cache(maxsize=1)
def _get_win32_fg_libs() -> tuple[Any, Any]:
    """Return cached (user32, kernel32) WinDLLs with configured foreground-process prototypes."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return user32, kernel32


class WindowsProcessProbe:
    """Lightweight Win32 foreground executable name detector (non-admin, 1024-char path safe)."""

    def __init__(self, *, libs: tuple[Any, Any] | None = None) -> None:
        self._libs = libs

    def get_foreground_exe(self) -> str | None:
        if self._libs is None and sys.platform != "win32":
            return None
        user32, kernel32 = self._libs if self._libs is not None else _get_win32_fg_libs()

        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == 0:
            return None

        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if not handle:
            return None
        try:
            buf_len = wintypes.DWORD(_IMAGE_PATH_BUFFER_CHARS)
            buf = ctypes.create_unicode_buffer(buf_len.value)
            if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                return None
            return pathlib.Path(buf.value).name.lower()
        finally:
            kernel32.CloseHandle(handle)


class GameDetector:
    """Maps active foreground executable names to verified DualSense game metadata."""

    def __init__(
        self,
        probe: ProcessProbe | None = None,
        catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    ) -> None:
        self._probe = probe or WindowsProcessProbe()
        self._state: tuple[
            tuple[GameMetadata, ...], dict[str, GameMetadata], dict[str, GameMetadata]
        ] = self._build_state(catalog)

    @staticmethod
    def _build_state(
        catalog: tuple[GameMetadata, ...],
    ) -> tuple[tuple[GameMetadata, ...], dict[str, GameMetadata], dict[str, GameMetadata]]:
        index = {exe.lower(): entry for entry in catalog for exe in entry.exe_names}
        by_id = {entry.game_id: entry for entry in catalog if entry.game_id}
        return (catalog, index, by_id)

    def update_catalog(self, catalog: tuple[GameMetadata, ...]) -> None:
        """Atomically swap the active game catalog and lookup indices."""
        self._state = self._build_state(catalog)

    @property
    def catalog(self) -> tuple[GameMetadata, ...]:
        return self._state[0]

    def get_by_id(self, game_id: str) -> GameMetadata | None:
        return self._state[2].get(game_id)

    def detect_active_game(self) -> tuple[str | None, GameMetadata | None]:
        """Return (foreground_exe, matched GameMetadata or None)."""
        exe = self._probe.get_foreground_exe()
        if not exe:
            return None, None
        return exe.lower(), self._state[1].get(exe.lower())
