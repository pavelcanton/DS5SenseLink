"""Pre-flight PC conflict & Win11 audio-hijack auditor (Layer 2b — strictly read-only).

Audits four common DualSense PC interference vectors with strict Zero-PII guarantees:
1. ``AUDIO_DEFAULT_HIJACK``: Windows default render/capture/comms stolen by DualSense.
2. ``DUALSENSE_HAPTICS_ENDPOINT_HEALTH``: 4-ch mix format, channel mask, mute, volume.
3. ``STEAM_INPUT_CONFLICT``: bounded, reparse-guarded read-only VDF audit vs bundled catalog.
4. ``COMPETING_HID_APPS``: exact lowercase `.exe` allowlist via Toolhelp32 snapshot.

Layer DAG invariant: Layer 2b NEVER imports Layer 3 (`dualsense_bridge.core.*`).
"""

from __future__ import annotations

import contextlib
import ctypes
import functools
import logging
import math
import os
import pathlib
import stat
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from ctypes import wintypes
from typing import Any, Protocol

from dualsense_bridge.audio.endpoint_volume import (
    DualSenseEndpointVolumeInfo,
    inspect_dualsense_capture_endpoints,
)
from dualsense_bridge.audio.wasapi_com import (
    AudioEndpointRoutingInfo,
    AudioRoutingSnapshot,
    inspect_audio_routing,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor._scrub import _scrub_pii_text
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticLevel
from dualsense_bridge.protocol.reports import DS5DongleSnapshot
from dualsense_bridge.transport._win32_enum import DongleProbeStatus, probe_ds5_dongle_status

logger = logging.getLogger(__name__)

_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_TH32CS_SNAPPROCESS: int = 0x00000002
_INVALID_HANDLE_VALUE: int | None = ctypes.c_void_p(-1).value
_MAX_PROCESS_ENUM: int = 4096

_IO_REPARSE_TAG_NAME_SURROGATE: int = 0x20000000
_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_MAX_VDF_BYTES: int = 4 * 1024 * 1024
_MAX_STEAM_USERDATA_DIRS: int = 16
_MAX_VDF_DEPTH: int = 32
_MAX_VDF_TOKENS: int = 500_000
_DUALSENSE_MIN_HEALTHY_VOLUME: float = 0.50
_DUALSENSE_VALID_4CH_MASKS: frozenset[int] = frozenset({0x0033, 0x0000})

COMPETING_HID_WARN_EXES: frozenset[str] = frozenset({
    "ds4windows.exe", "dsx.exe", "dualsensex.exe", "dualsensey.exe",
    "rewasd.exe", "rewasdengine.exe",
})
COMPETING_HID_INFO_EXES: frozenset[str] = frozenset({"playstationaccessories.exe"})
SPECIAL_K_EXES: frozenset[str] = frozenset(
    {"skif.exe", "skifsvc.exe", "skifsvc64.exe", "specialk.exe"}
)
PADWAVE_EXES: frozenset[str] = frozenset({"padwave.exe", "padwaveservice.exe"})


class _ProcessEntry32W(ctypes.Structure):
    """Win32 PROCESSENTRY32W struct for read-only Toolhelp32 process enumeration."""

    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
    ]


class BaseConflictProbe(Protocol):
    """Minimal 3-method read-only probe accepted by conflict & audio-routing audits."""

    def inspect_audio_routing(self) -> AudioRoutingSnapshot: ...
    def list_running_process_names(self) -> frozenset[str]: ...
    def find_steam_root(self) -> pathlib.Path | None: ...


class ConflictProbe(BaseConflictProbe, Protocol):
    """Full injectable read-only probe for deterministic conflict & audio-routing audits."""

    def probe_ds5_dongle(self) -> DongleProbeStatus: ...
    def inspect_dualsense_mic(self) -> tuple[DualSenseEndpointVolumeInfo, ...]: ...


def _is_unsafe_path_syntax(path_or_text: str | pathlib.Path) -> bool:
    raw = str(path_or_text)
    if not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return True
    norm = raw.replace("\\", "/")
    if norm.startswith(("//", "/??/")) or ".." in norm.split("/"):
        return True
    if ":" not in raw:
        return False
    valid_drive = len(raw) >= 3 and raw[0].isascii() and raw[0].isalpha() and raw[1] == ":"
    return not (valid_drive and raw[2] in ("\\", "/") and ":" not in raw[3:])


def _is_unsafe_reparse_or_symlink(path: pathlib.Path) -> bool:
    """Fail-closed UNC/device, symlink, junction, and Win32 name-surrogate reparse guard."""
    if _is_unsafe_path_syntax(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction) and isjunction(path):
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if (reparse_tag & _IO_REPARSE_TAG_NAME_SURROGATE) != 0:
        return True
    file_attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    return (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT) != 0 and reparse_tag == 0


def _has_unsafe_ancestor_reparse(path: pathlib.Path) -> bool:
    if _is_unsafe_path_syntax(path):
        return True
    target = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    parts = target.parts
    if not parts:
        return True
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _is_unsafe_reparse_or_symlink(cursor):
            return True
    return False


def _bind_toolhelp_kernel32() -> Any:
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        raise OSError("ctypes.WinDLL unavailable")
    k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def _is_valid_local_steam_dir(candidate: pathlib.Path) -> bool:
    if _has_unsafe_ancestor_reparse(candidate):
        return False
    try:
        return stat.S_ISDIR(os.lstat(candidate).st_mode)
    except OSError:
        return False


def _read_steam_registry_path() -> pathlib.Path | None:
    if sys.platform != "win32":
        return None
    import winreg

    candidates = (
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
    )
    for hive, subkey, value_name in candidates:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                raw_val, _ = winreg.QueryValueEx(key, value_name)
        except OSError:
            continue
        text = raw_val.strip() if isinstance(raw_val, str) else ""
        if not text or _is_unsafe_path_syntax(text):
            continue
        candidate = pathlib.Path(text)
        if _is_valid_local_steam_dir(candidate):
            return candidate
    return None


class WindowsConflictProbe:
    """Real read-only Windows probe for audio routing, running processes, and Steam config."""

    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        return inspect_audio_routing()

    def list_running_process_names(self) -> frozenset[str]:
        if sys.platform != "win32":
            return frozenset()
        snap_handle: Any = None
        k32: Any = None
        names: set[str] = set()
        try:
            k32 = _bind_toolhelp_kernel32()
            snap_handle = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
            if not snap_handle or int(snap_handle) in (-1, _INVALID_HANDLE_VALUE):
                return frozenset()
            entry = _ProcessEntry32W()
            entry.dwSize = ctypes.sizeof(_ProcessEntry32W)
            ok = bool(k32.Process32FirstW(snap_handle, ctypes.byref(entry)))
            steps = 0
            while ok and steps < _MAX_PROCESS_ENUM:
                exe = str(entry.szExeFile).strip().lower()
                if exe:
                    names.add(exe)
                steps += 1
                ok = bool(k32.Process32NextW(snap_handle, ctypes.byref(entry)))
        except OSError as exc:
            logger.debug("Process snapshot failed: %s", _scrub_pii_text(str(exc)))
        finally:
            valid_h = snap_handle and int(snap_handle) not in (-1, _INVALID_HANDLE_VALUE)
            if k32 is not None and valid_h:
                with contextlib.suppress(OSError):
                    k32.CloseHandle(snap_handle)
        return frozenset(names)

    def find_steam_root(self) -> pathlib.Path | None:
        return _read_steam_registry_path()

    def probe_ds5_dongle(self) -> DongleProbeStatus:
        return probe_ds5_dongle_status()

    def inspect_dualsense_mic(self) -> tuple[DualSenseEndpointVolumeInfo, ...]:
        return inspect_dualsense_capture_endpoints()


@functools.lru_cache(maxsize=1)
def _load_native_usb_steam_games() -> dict[int, tuple[str, str]]:
    """Load bundled native-USB DualSense Steam catalog entries via Layer 0 data loader."""
    raw = load_json_resource("games_catalog.json")
    result: dict[int, tuple[str, str]] = {}
    if not isinstance(raw, list):
        return result
    for entry in raw:
        if not isinstance(entry, dict) or entry.get("native_dualsense_usb") is not True:
            continue
        app_id = entry.get("steam_app_id")
        if isinstance(app_id, int) and not isinstance(app_id, bool) and app_id > 0:
            gid = str(entry.get("id", "")).strip()
            title = str(entry.get("title", "")).strip()
            if gid and title:
                result[app_id] = (gid, title)
    return result


def _read_quoted_vdf_token(text: str, pos: int) -> tuple[str, int]:
    pos += 1
    out: list[str] = []
    n = len(text)
    first_nl: tuple[int, int] | None = None
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            out.append(text[pos + 1])
            pos += 2
            continue
        if ch == '"':
            return "".join(out), pos + 1
        if ch in "\r\n" and first_nl is None:
            first_nl = (len(out), pos)
        out.append(ch)
        pos += 1
    if first_nl is not None:
        return "".join(out[: first_nl[0]]), first_nl[1]
    return "".join(out), pos


def _read_unquoted_vdf_token(text: str, pos: int) -> tuple[str, int]:
    start = pos
    n = len(text)
    while pos < n and text[pos] not in ' \t\r\n{}"':
        if text[pos] == "/" and pos + 1 < n and text[pos + 1] == "/":
            break
        pos += 1
    return text[start:pos], pos


def _iter_vdf_tokens(text: str) -> Iterator[tuple[str, str]]:
    """Iterative, bounded Valve KeyValues (VDF) tokenizer yielding ('brace'|'str', token)."""
    pos = 0
    n = len(text)
    emitted = 0
    while pos < n and emitted < _MAX_VDF_TOKENS:
        ch = text[pos]
        if ch in " \t\r\n":
            pos += 1
            continue
        if ch == "/" and pos + 1 < n and text[pos + 1] == "/":
            nl = text.find("\n", pos + 2)
            pos = n if nl < 0 else nl + 1
            continue
        if ch in "{}":
            yield ("brace", ch)
            pos += 1
            emitted += 1
            continue
        if ch == '"':
            tok, pos = _read_quoted_vdf_token(text, pos)
            yield ("str", tok)
            emitted += 1
            continue
        tok, pos = _read_unquoted_vdf_token(text, pos)
        if tok:
            yield ("str", tok)
            emitted += 1


def _apply_vdf_brace(
    tok: str, pending_key: str | None, stack: list[str], overflow_depth: int
) -> int:
    if tok == "{":
        if overflow_depth > 0 or len(stack) >= _MAX_VDF_DEPTH:
            return overflow_depth + 1
        stack.append((pending_key or "").lower())
        return 0
    if overflow_depth > 0:
        return overflow_depth - 1
    if stack:
        stack.pop()
    return 0


def _parse_steam_config_vdf(text: str) -> str | None:
    """Extract only SteamController_PSSupport from config.vdf (discards all PII keys)."""
    stack: list[str] = []
    overflow_depth = 0
    pending_key: str | None = None
    ps_support: str | None = None
    for kind, tok in _iter_vdf_tokens(text):
        if kind == "brace":
            overflow_depth = _apply_vdf_brace(tok, pending_key, stack, overflow_depth)
            pending_key = None
            continue
        if pending_key is None:
            pending_key = tok
            continue
        if overflow_depth == 0 and pending_key.lower() == "steamcontroller_pssupport":
            ps_support = tok.strip()
        pending_key = None
    return ps_support


def _parse_steam_localconfig_vdf(
    text: str, target_app_ids: frozenset[int]
) -> dict[int, str]:
    """Extract only UseSteamControllerConfig for target native-USB Steam app IDs."""
    stack: list[str] = []
    overflow_depth = 0
    pending_key: str | None = None
    overrides: dict[int, str] = {}
    for kind, tok in _iter_vdf_tokens(text):
        if kind == "brace":
            overflow_depth = _apply_vdf_brace(tok, pending_key, stack, overflow_depth)
            pending_key = None
            continue
        if pending_key is None:
            pending_key = tok
            continue
        if (
            overflow_depth == 0
            and pending_key.lower() == "usesteamcontrollerconfig"
            and len(stack) >= 2
            and stack[-2] == "apps"
            and stack[-1].isascii()
            and stack[-1].isdigit()
        ):
            app_id = int(stack[-1])
            if app_id in target_app_ids:
                overrides[app_id] = tok.strip()
        pending_key = None
    return overrides


def _safe_read_vdf_text(root: pathlib.Path, rel_parts: tuple[str, ...]) -> str | None:
    """Fail-closed, reparse-guarded, <= 4 MiB read-only VDF loader."""
    if _has_unsafe_ancestor_reparse(root):
        return None
    cur = root
    for part in rel_parts:
        cur = cur / part
        if _is_unsafe_reparse_or_symlink(cur):
            return None
    try:
        st = os.lstat(cur)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_VDF_BYTES:
            return None
        with cur.open("rb") as fh:
            raw = fh.read(_MAX_VDF_BYTES + 1)
    except OSError:
        return None
    if len(raw) > _MAX_VDF_BYTES:
        return None
    return raw.decode("utf-8", errors="ignore").lstrip("\ufeff")


def _list_safe_steam_userdata_dirs(steam_root: pathlib.Path) -> list[pathlib.Path]:
    userdata = steam_root / "userdata"
    if _is_unsafe_reparse_or_symlink(userdata):
        return []
    try:
        entries = sorted(os.scandir(userdata), key=lambda e: e.name)
    except OSError:
        return []
    dirs: list[pathlib.Path] = []
    for entry in entries:
        if len(dirs) >= _MAX_STEAM_USERDATA_DIRS:
            break
        if not (entry.name.isascii() and entry.name.isdigit()):
            continue
        cand = userdata / entry.name
        if _is_unsafe_reparse_or_symlink(cand):
            continue
        try:
            if stat.S_ISDIR(os.lstat(cand).st_mode):
                dirs.append(cand)
        except OSError:
            continue
    return dirs


def _merge_override_state(existing: str | None, new_val: str) -> str:
    if existing == "2" or new_val == "2":
        return "2"
    if existing == "1" or new_val == "1":
        return "1"
    return new_val


def _classify_global_ps_support(raw: str | None) -> str:
    if raw == "2":
        return "enabled_all"
    if raw == "1":
        return "enabled_without_support"
    if raw == "0":
        return "disabled"
    return "unknown"


def _build_steam_conflict_rows(
    global_state: str,
    overrides: dict[int, str],
    catalog: dict[int, tuple[str, str]],
) -> list[dict[str, object]]:
    conflicts: list[dict[str, object]] = []
    for app_id in sorted(overrides):
        val = overrides[app_id]
        detected: str | None = None
        if val == "2":
            detected = "per_game_forced_enabled"
        elif global_state == "enabled_all" and val != "0":
            detected = "global_forced_enabled"
        if detected is not None:
            gid, title = catalog[app_id]
            conflicts.append(
                {
                    "game_id": gid,
                    "title": title,
                    "steam_app_id": app_id,
                    "detected_state": detected,
                    "recommended_state": "disabled_for_native_usb",
                }
            )
    return conflicts


def audit_audio_default_hijack(snapshot: AudioRoutingSnapshot) -> DiagnosticItem:
    """Warn if Windows default render/capture/communications device is DualSense."""
    code, title = "AUDIO_DEFAULT_HIJACK", "Маршрутизация звука Windows по умолчанию"
    if not snapshot.probe_available:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Проверка аудиоустройств Windows по умолчанию недоступна на этой платформе.",
            details={"probe_available": False, "hijacked_roles": []},
        )
    role_map: tuple[tuple[str, AudioEndpointRoutingInfo | None], ...] = (
        ("render_console", snapshot.default_render_console),
        ("render_comms", snapshot.default_render_comms),
        ("capture_console", snapshot.default_capture_console),
        ("capture_comms", snapshot.default_capture_comms),
    )
    hijacked = [role for role, ep in role_map if ep is not None and ep.is_dualsense]
    roles_detail = {
        role: ({"label": ep.label, "is_dualsense": ep.is_dualsense} if ep is not None else None)
        for role, ep in role_map
    }
    if hijacked:
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=(
                f"DualSense выбран в Windows по умолчанию для: {', '.join(hijacked)}. "
                "Звук игр и системы может перехватываться с основных колонок/наушников."
            ),
            recommendation=(
                "Установите основные колонки или наушники по умолчанию для звука и связи "
                "в «Параметрах звука» Windows, чтобы 4-кан. DualSense остался для Bridge."
            ),
            details={"probe_available": True, "hijacked_roles": hijacked, "roles": roles_detail},
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="Устройства звука Windows по умолчанию не перехвачены контроллером DualSense.",
        details={"probe_available": True, "hijacked_roles": [], "roles": roles_detail},
    )


def _finite_volume_scalar(raw: float | None) -> float | None:
    if raw is None or isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    return val if math.isfinite(val) else None


def _endpoint_health_issues(ep: AudioEndpointRoutingInfo) -> list[str]:
    issues: list[str] = []
    if ep.channels < 4:
        issues.append("channels_lt_4")
    elif ep.channels == 4 and ep.channel_mask not in _DUALSENSE_VALID_4CH_MASKS:
        issues.append("unexpected_channel_mask")
    if ep.muted is True:
        issues.append("muted")
    vol = _finite_volume_scalar(ep.volume_scalar)
    if vol is not None and vol < _DUALSENSE_MIN_HEALTHY_VOLUME:
        issues.append("low_volume")
    return issues


def _endpoint_health_row(ep: AudioEndpointRoutingInfo) -> tuple[dict[str, object], list[str]]:
    issues = _endpoint_health_issues(ep)
    vol = _finite_volume_scalar(ep.volume_scalar)
    vol_pct = round(vol * 100.0, 1) if vol is not None else None
    row: dict[str, object] = {
        "label": ep.label, "channels": ep.channels,
        "channel_mask": f"0x{ep.channel_mask:04X}",
        "muted": ep.muted, "volume_pct": vol_pct, "issues": issues,
    }
    return row, issues


def audit_dualsense_haptics_health(snapshot: AudioRoutingSnapshot) -> DiagnosticItem:
    """Audit active DualSense USB WASAPI render endpoints for 4-ch VCM readiness."""
    code, title = "DUALSENSE_HAPTICS_ENDPOINT_HEALTH", "Состояние 4-кан. аудиовыхода DualSense"
    if not snapshot.probe_available:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Проверка 4-канального аудиовыхода DualSense недоступна на этой платформе.",
            details={"probe_available": False, "endpoints": []},
        )
    if not snapshot.dualsense_render_endpoints:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary=(
                "Активный USB-аудиовыход DualSense не найден "
                "(норма при Bluetooth или без геймпада)."
            ),
            details={"probe_available": True, "endpoints": []},
        )
    rows: list[dict[str, object]] = []
    all_issues: list[str] = []
    for ep in snapshot.dualsense_render_endpoints:
        row, issues = _endpoint_health_row(ep)
        rows.append(row)
        all_issues.extend(issues)
    if all_issues:
        uniq = sorted(set(all_issues))
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Найдены проблемы USB-хаптики DualSense: {', '.join(uniq)}.",
            recommendation=(
                "Нажмите «Починить громкость хаптики» или откройте «Параметры звука» Windows: "
                "включите звук DualSense (≥ 80%) и выберите Quadraphonic (4-кан., 0x0033)."
            ),
            details={"probe_available": True, "endpoints": rows},
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=(
            f"Проверено 4-кан. аудиовыходов DualSense: {len(rows)} "
            "(звук включён, громкость ≥ 50%, корректная схема каналов)."
        ),
        details={"probe_available": True, "endpoints": rows},
    )


def _collect_steam_overrides(
    steam_root: pathlib.Path, target_ids: frozenset[int]
) -> dict[int, str]:
    merged: dict[int, str] = {}
    for user_dir in _list_safe_steam_userdata_dirs(steam_root):
        lc_text = _safe_read_vdf_text(user_dir, ("config", "localconfig.vdf"))
        if lc_text is None:
            continue
        for app_id, val in _parse_steam_localconfig_vdf(lc_text, target_ids).items():
            merged[app_id] = _merge_override_state(merged.get(app_id), val)
    return merged


def _build_native_steam_catalog(
    catalog_games: Sequence[Any] | None = None,
) -> dict[int, tuple[str, str]]:
    if catalog_games is None:
        return _load_native_usb_steam_games()
    result: dict[int, tuple[str, str]] = {}
    for entry in catalog_games:
        if isinstance(entry, Mapping):
            native = entry.get("native_dualsense_usb") is True
            app_id = entry.get("steam_app_id")
            gid = str(entry.get("id") or entry.get("game_id") or "").strip()
            title = str(entry.get("title") or "").strip()
        else:
            native = getattr(entry, "native_dualsense_usb", False) is True
            app_id = getattr(entry, "steam_app_id", None)
            gid = str(getattr(entry, "id", "") or getattr(entry, "game_id", "")).strip()
            title = str(getattr(entry, "title", "")).strip()
        if (
            native
            and isinstance(app_id, int)
            and not isinstance(app_id, bool)
            and app_id > 0
            and gid
            and title
        ):
            result[app_id] = (gid, title)
    return result


def audit_steam_input_conflicts(
    steam_root: pathlib.Path | None, *, catalog_games: Sequence[Any] | None = None
) -> DiagnosticItem:
    """Read-only, reparse-guarded, Zero-PII Steam Input conflict audit against catalog."""
    code, title = "STEAM_INPUT_CONFLICT", "Steam Input и нативный DualSense SDK"
    if steam_root is None:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Установка Steam не обнаружена; проверка конфликтов Steam Input пропущена.",
            details={"steam_detected": False, "global_ps_support": "unknown", "conflicts": []},
        )
    if _has_unsafe_ancestor_reparse(steam_root):
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary="Папка Steam не прошла проверку symlink/reparse; чтение VDF пропущено.",
            recommendation="Убедитесь, что Steam установлен в обычную локальную папку.",
            details={
                "steam_detected": False, "global_ps_support": "blocked_reparse", "conflicts": []
            },
        )
    cfg_text = _safe_read_vdf_text(steam_root, ("config", "config.vdf"))
    global_state = _classify_global_ps_support(
        _parse_steam_config_vdf(cfg_text) if cfg_text is not None else None
    )
    catalog = _build_native_steam_catalog(catalog_games)
    conflicts = _build_steam_conflict_rows(
        global_state, _collect_steam_overrides(steam_root, frozenset(catalog)), catalog
    )
    det = {"steam_detected": True, "global_ps_support": global_state, "conflicts": conflicts}
    if conflicts or global_state == "enabled_all":
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=(
                "Steam Input может перехватывать нативный DualSense SDK "
                f"(глобально={global_state}, конфликтующих игр={len(conflicts)})."
            ),
            recommendation=(
                "В Steam → Настройки → Контроллер выберите «Включить для игр без поддержки» "
                "и отключите систему ввода Steam в свойствах нативных игр."
            ),
            details=det,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=f"Конфликтов Steam Input для нативных игр не найдено (глобально={global_state}).",
        details=det,
    )


def audit_competing_hid_apps(running_exes: frozenset[str]) -> DiagnosticItem:
    """Audit running processes against exact lowercase DualSense HID remapper allowlist."""
    code, title = "COMPETING_HID_APPS", "Конфликтующие HID-программы для DualSense"
    normalized = frozenset(name.strip().lower() for name in running_exes if name and name.strip())
    warn_apps = sorted(normalized & COMPETING_HID_WARN_EXES)
    info_apps = sorted(normalized & COMPETING_HID_INFO_EXES)
    details: dict[str, object] = {"warn_apps": warn_apps, "info_apps": info_apps}
    if warn_apps:
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Запущены конфликтующие HID-ремапперы: {', '.join(warn_apps)}.",
            recommendation=(
                "Закройте сторонние ремапперы на время работы DualSense Bridge, чтобы не было "
                "конфликтов адаптивных курков, подсветки и хаптики."
            ),
            details=details,
        )
    if info_apps:
        level: DiagnosticLevel = "info"
        return DiagnosticItem(
            code=code, title=title, level=level,
            summary=f"Запущена официальная утилита Sony: {', '.join(info_apps)}.",
            recommendation=(
                "Закройте PlayStation Accessories перед запуском живых тестов курков и хаптики."
            ),
            details=details,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="Конфликтующие HID-ремапперы DualSense не обнаружены.",
        details=details,
    )


def _safe_conflict_item(
    code: str, title: str, fn: Callable[[], DiagnosticItem]
) -> DiagnosticItem:
    try:
        return fn()
    except Exception as exc:
        err_msg = _scrub_pii_text(str(exc))
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Проверка конфликта временно недоступна: {err_msg}",
            details={"probe_error": err_msg},
        )


_DONGLE_WARNING_RU: Mapping[str, str] = {
    "DONGLE_LOCK_VOLUME": "блокировка громкости (lock_volume)",
    "DONGLE_TRIGGER_REDUCE": "ослабление адаптивных курков (trigger_reduce > 0)",
    "DONGLE_FORCED_MIC": "принудительный выбор микрофона",
    "DONGLE_FORCED_SPEAKER": "принудительный выбор динамика",
    "DONGLE_OUTDATED_FW": "устаревшая прошивка DS5Dongle (< 0.8.0)",
    "DONGLE_WEAK_RSSI": "слабый радиосигнал (< -78 dBm)",
}


def _check_dongle_telemetry_item(
    code: str, title: str, details: dict[str, object], snap: DS5DongleSnapshot
) -> DiagnosticItem:
    details["dongle_telemetry"] = snap.to_public_dict()
    if snap.warnings:
        notes = [_DONGLE_WARNING_RU.get(w, w) for w in snap.warnings]
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Обнаружены предупреждения DS5Dongle: {'; '.join(notes)}.",
            recommendation=(
                "Проверьте настройки донгла (без автоматической перепрошивки): отключите "
                "lock_volume и trigger_reduce, держите донгл ближе или обновите .uf2 вручную."
            ),
            details=details,
        )
    fw = snap.firmware_version or "unknown"
    rssi_part = f" · {snap.rssi_dbm} dBm" if snap.rssi_dbm is not None else ""
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=f"DS5Dongle v{fw}{rssi_part} активен; конфликтующих настроек не найдено.",
        details=details,
    )


def check_ds5_dongle_readiness(
    probe_status: DongleProbeStatus | None = None,
    *,
    dongle_telemetry: DS5DongleSnapshot | None = None,
) -> DiagnosticItem:
    """Passive Zero-PII check for USB-C / DS5Dongle (Pico 2 W VID_2E8A) readiness."""
    code, title = "DS5_DONGLE_READINESS", "Готовность DS5Dongle / Pico 2 W"
    st = probe_ds5_dongle_status() if probe_status is None else probe_status
    details = st.to_public_dict()
    if dongle_telemetry is not None and dongle_telemetry.detected:
        return _check_dongle_telemetry_item(code, title, details, dongle_telemetry)
    if st.connection_kind == "usb_or_dongle":
        return DiagnosticItem(
            code=code, title=title, level="ok",
            summary="DualSense подключён по USB-C или DS5Dongle (4-кан. аудио-хаптика готова).",
            details=details,
        )
    if st.pico_bootsel_detected or st.connection_kind == "pico_bootsel":
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Обнаружен Raspberry Pi Pico / Pico 2 W (VID_2E8A) в режиме BOOTSEL.",
            recommendation=(
                "Скачайте проверенный по SHA-256 файл DS5Dongle .uf2 в центре модов и "
                "скопируйте его вручную на диск RPI-RP2/RP2350 (защита Zero-Flash)."
            ),
            details=details,
        )
    if st.connection_kind == "bluetooth":
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary=(
                "DualSense подключён по Bluetooth "
                "(активна хаптика BT 0x32; USB/DS5Dongle добавляет 4-кан. аудио)."
            ),
            details=details,
        )
    return DiagnosticItem(
        code=code, title=title, level="info",
        summary="Контроллер DualSense (USB/BT) и донгл Pico 2 W сейчас не обнаружены.",
        details=details,
    )


def check_special_k_padwave_conflicts(
    running_exes: frozenset[str] | None = None,
    *,
    probe: BaseConflictProbe | None = None,
) -> DiagnosticItem:
    """Passive advisory for Special K / PadWave processes that can collide with DualSense."""
    code, title = "SPECIAL_K_PADWAVE_CONFLICT", "Совместимость со Special K и PadWave"
    raw = (
        (probe or WindowsConflictProbe()).list_running_process_names()
        if running_exes is None
        else running_exes
    )
    norm = frozenset(name.strip().lower() for name in raw if name and name.strip())
    sk_hits = sorted(norm & SPECIAL_K_EXES)
    pw_hits = sorted(norm & PADWAVE_EXES)
    details: dict[str, object] = {"special_k_apps": sk_hits, "padwave_apps": pw_hits}
    hits = sk_hits + pw_hits
    if hits:
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Обнаружен потенциальный конфликт перехвата DualSense: {', '.join(hits)}.",
            recommendation=(
                "Отключите PlayStation-хук в Special K или поставьте PadWave на паузу, пока "
                "DualSense Bridge управляет курками и 4-канальной хаптикой."
            ),
            details=details,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="Конфликтов со Special K и PadWave не обнаружено.",
        details=details,
    )


_MIC_SILENT_THRESHOLD: float = 0.05


def audit_dualsense_mic_zero_volume(
    endpoints: Sequence[DualSenseEndpointVolumeInfo] | None = None,
) -> DiagnosticItem:
    """Read-only check for Windows '0% silent DualSense microphone' bug (T1-HW-06)."""
    code, title = "DUALSENSE_MIC_ZERO_VOLUME", "Уровень микрофона DualSense (Windows 0%)"
    eps = inspect_dualsense_capture_endpoints() if endpoints is None else tuple(endpoints)
    if not eps:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Активный микрофон DualSense не найден (норма при Bluetooth или без геймпада).",
            details={"endpoints": [], "zero_or_muted": []},
        )
    rows: list[dict[str, object]] = []
    bad_labels: list[str] = []
    for ep in eps:
        vol = _finite_volume_scalar(ep.volume_scalar)
        vol_pct = round(vol * 100.0, 1) if vol is not None else None
        is_silent = ep.muted is True or (vol is not None and vol <= _MIC_SILENT_THRESHOLD)
        rows.append({"label": ep.label, "volume_pct": vol_pct, "muted": ep.muted})
        if is_silent:
            bad_labels.append(ep.label)
    if bad_labels:
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=(
                "Микрофон DualSense заглушён или установлен на 0% в Windows — "
                f"собеседники вас не услышат ({', '.join(bad_labels)})."
            ),
            recommendation=(
                "Нажмите «Исправить громкость микрофона» (выставит 80% и снимет mute) "
                "или проверьте микрофон в «Параметрах звука» Windows."
            ),
            details={
                "endpoints": rows, "zero_or_muted": bad_labels,
                "recommended_action": "fix_dualsense_mic_gain",
            },
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="Микрофон DualSense активен и не заглушён в Windows.",
        details={"endpoints": rows, "zero_or_muted": []},
    )


def _run_process_conflict_pair(
    probe: BaseConflictProbe,
) -> tuple[DiagnosticItem, DiagnosticItem]:
    try:
        exes = probe.list_running_process_names()
    except Exception as exc:
        err = _scrub_pii_text(str(exc))
        msg = f"Проверка запущенных процессов временно недоступна: {err}"
        return (
            DiagnosticItem(code="COMPETING_HID_APPS", title="Конфликтующие HID-программы",
                           level="warn", summary=msg, details={"probe_error": err}),
            DiagnosticItem(code="SPECIAL_K_PADWAVE_CONFLICT", title="Special K и PadWave",
                           level="warn", summary=msg, details={"probe_error": err}),
        )
    return (
        _safe_conflict_item("COMPETING_HID_APPS", "Конфликтующие HID-программы",
                            lambda: audit_competing_hid_apps(exes)),
        _safe_conflict_item("SPECIAL_K_PADWAVE_CONFLICT", "Special K и PadWave",
                            lambda: check_special_k_padwave_conflicts(exes)),
    )


def _run_audio_conflict_pair(
    probe: BaseConflictProbe,
) -> tuple[DiagnosticItem, DiagnosticItem]:
    try:
        audio_snap = probe.inspect_audio_routing()
    except Exception as exc:
        err = _scrub_pii_text(str(exc))
        msg = f"Проверка маршрутизации звука временно недоступна: {err}"
        return (
            DiagnosticItem(code="AUDIO_DEFAULT_HIJACK", title="Маршрутизация звука",
                           level="warn", summary=msg, details={"probe_error": err}),
            DiagnosticItem(code="DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
                           title="Аудиовыход хаптики DualSense",
                           level="warn", summary=msg, details={"probe_error": err}),
        )
    return (
        _safe_conflict_item("AUDIO_DEFAULT_HIJACK", "Маршрутизация звука",
                            lambda: audit_audio_default_hijack(audio_snap)),
        _safe_conflict_item("DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
                            "Аудиовыход хаптики DualSense",
                            lambda: audit_dualsense_haptics_health(audio_snap)),
    )


def _invoke_dongle_probe(
    probe: BaseConflictProbe, dongle_telemetry: DS5DongleSnapshot | None
) -> DiagnosticItem:
    dongle_fn = getattr(probe, "probe_ds5_dongle", None)
    if not callable(dongle_fn):
        raise RuntimeError("ConflictProbe does not implement probe_ds5_dongle")
    return check_ds5_dongle_readiness(dongle_fn(), dongle_telemetry=dongle_telemetry)


def _invoke_mic_probe(probe: BaseConflictProbe) -> DiagnosticItem:
    mic_fn = getattr(probe, "inspect_dualsense_mic", None)
    if not callable(mic_fn):
        raise RuntimeError("ConflictProbe does not implement inspect_dualsense_mic")
    return audit_dualsense_mic_zero_volume(mic_fn())


def _run_dongle_and_mic_checks(
    probe: BaseConflictProbe, dongle_telemetry: DS5DongleSnapshot | None
) -> tuple[DiagnosticItem, DiagnosticItem]:
    dongle_item = _safe_conflict_item(
        "DS5_DONGLE_READINESS", "Готовность DS5Dongle",
        lambda: _invoke_dongle_probe(probe, dongle_telemetry),
    )
    mic_item = _safe_conflict_item(
        "DUALSENSE_MIC_ZERO_VOLUME", "Микрофон DualSense (0%)",
        lambda: _invoke_mic_probe(probe),
    )
    return dongle_item, mic_item


def run_conflict_checks(
    conflict_probe: BaseConflictProbe | None = None,
    *,
    catalog_games: Sequence[Any] | None = None,
    dongle_telemetry: DS5DongleSnapshot | None = None,
) -> tuple[DiagnosticItem, ...]:
    """Run all seven read-only conflict, dongle & audio-routing checks with fault isolation."""
    probe: BaseConflictProbe = conflict_probe or WindowsConflictProbe()
    hijack_item, health_item = _run_audio_conflict_pair(probe)
    steam_item = _safe_conflict_item(
        "STEAM_INPUT_CONFLICT", "Steam Input",
        lambda: audit_steam_input_conflicts(probe.find_steam_root(), catalog_games=catalog_games),
    )
    apps_item, sk_item = _run_process_conflict_pair(probe)
    dongle_item, mic_item = _run_dongle_and_mic_checks(probe, dongle_telemetry)
    return (hijack_item, health_item, steam_item, apps_item, dongle_item, sk_item, mic_item)


__all__ = [
    "COMPETING_HID_INFO_EXES", "COMPETING_HID_WARN_EXES", "PADWAVE_EXES", "SPECIAL_K_EXES",
    "BaseConflictProbe", "ConflictProbe", "WindowsConflictProbe", "audit_audio_default_hijack",
    "audit_competing_hid_apps", "audit_dualsense_haptics_health",
    "audit_dualsense_mic_zero_volume", "audit_steam_input_conflicts",
    "check_ds5_dongle_readiness", "check_special_k_padwave_conflicts", "run_conflict_checks",
]
