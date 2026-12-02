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
import os
import pathlib
import stat
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from ctypes import wintypes
from typing import Any, Protocol

from dualsense_bridge.audio.wasapi_com import (
    AudioEndpointRoutingInfo,
    AudioRoutingSnapshot,
    inspect_audio_routing,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor._scrub import _scrub_pii_text
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticLevel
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

COMPETING_HID_WARN_EXES: frozenset[str] = frozenset(
    {
        "ds4windows.exe",
        "dsx.exe",
        "dualsensex.exe",
        "dualsensey.exe",
        "rewasd.exe",
        "rewasdengine.exe",
    }
)
COMPETING_HID_INFO_EXES: frozenset[str] = frozenset({"playstationaccessories.exe"})
SPECIAL_K_EXES: frozenset[str] = frozenset(
    {"skif.exe", "skifsvc.exe", "skifsvc64.exe", "specialk.exe"}
)
PADWAVE_EXES: frozenset[str] = frozenset({"padwave.exe", "padwaveservice.exe"})


class _ProcessEntry32W(ctypes.Structure):
    """Win32 PROCESSENTRY32W struct for read-only Toolhelp32 process enumeration."""

    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class ConflictProbe(Protocol):
    """Injectable read-only probe for deterministic conflict & audio-routing audits."""

    def inspect_audio_routing(self) -> AudioRoutingSnapshot: ...
    def list_running_process_names(self) -> frozenset[str]: ...
    def find_steam_root(self) -> pathlib.Path | None: ...


def _is_unsafe_reparse_or_symlink(path: pathlib.Path) -> bool:
    """Fail-closed symlink, junction, and Win32 name-surrogate reparse guard."""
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
        text = str(raw_val).strip()
        if text:
            candidate = pathlib.Path(text)
            if candidate.exists():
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
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            out.append(text[pos + 1])
            pos += 2
            continue
        if ch == '"':
            return "".join(out), pos + 1
        if ch in "\r\n":
            return "".join(out), pos
        out.append(ch)
        pos += 1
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


def _parse_steam_config_vdf(text: str) -> str | None:
    """Extract only SteamController_PSSupport from config.vdf (discards all PII keys)."""
    stack: list[str] = []
    pending_key: str | None = None
    ps_support: str | None = None
    for kind, tok in _iter_vdf_tokens(text):
        if kind == "brace":
            if tok == "{" and len(stack) < _MAX_VDF_DEPTH:
                stack.append((pending_key or "").lower())
            elif tok == "}" and stack:
                stack.pop()
            pending_key = None
            continue
        if pending_key is None:
            pending_key = tok
            continue
        if pending_key.lower() == "steamcontroller_pssupport":
            ps_support = tok.strip()
        pending_key = None
    return ps_support


def _parse_steam_localconfig_vdf(
    text: str, target_app_ids: frozenset[int]
) -> dict[int, str]:
    """Extract only UseSteamControllerConfig for target native-USB Steam app IDs."""
    stack: list[str] = []
    pending_key: str | None = None
    overrides: dict[int, str] = {}
    for kind, tok in _iter_vdf_tokens(text):
        if kind == "brace":
            if tok == "{" and len(stack) < _MAX_VDF_DEPTH:
                stack.append((pending_key or "").lower())
            elif tok == "}" and stack:
                stack.pop()
            pending_key = None
            continue
        if pending_key is None:
            pending_key = tok
            continue
        if (
            pending_key.lower() == "usesteamcontrollerconfig"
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
    cur = root
    if _is_unsafe_reparse_or_symlink(cur):
        return None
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
    code, title = "AUDIO_DEFAULT_HIJACK", "Windows Default Audio Routing (Hijack Check)"
    if not snapshot.probe_available:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Windows Core Audio default routing probe is unavailable on this host.",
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
                f"DualSense is set as Windows default audio for: {', '.join(hijacked)}. "
                "Desktop/game audio may be hijacked away from your main speakers/headset."
            ),
            recommendation=(
                "Set your main speakers or headset as Windows Default Device and Default "
                "Communication Device so DualSense 4-ch USB stays dedicated to Bridge haptics."
            ),
            details={"probe_available": True, "hijacked_roles": hijacked, "roles": roles_detail},
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=(
            "Windows default render/capture/communications devices are not hijacked by DualSense."
        ),
        details={"probe_available": True, "hijacked_roles": [], "roles": roles_detail},
    )


def _endpoint_health_issues(ep: AudioEndpointRoutingInfo) -> list[str]:
    issues: list[str] = []
    if ep.channels < 4:
        issues.append("channels_lt_4")
    elif ep.channels == 4 and ep.channel_mask not in _DUALSENSE_VALID_4CH_MASKS:
        issues.append("unexpected_channel_mask")
    if ep.muted is True:
        issues.append("muted")
    if ep.volume_scalar is not None and ep.volume_scalar < _DUALSENSE_MIN_HEALTHY_VOLUME:
        issues.append("low_volume")
    return issues


def _endpoint_health_row(ep: AudioEndpointRoutingInfo) -> tuple[dict[str, object], list[str]]:
    issues = _endpoint_health_issues(ep)
    vol_pct = round(ep.volume_scalar * 100.0, 1) if ep.volume_scalar is not None else None
    row: dict[str, object] = {
        "label": ep.label, "channels": ep.channels,
        "channel_mask": f"0x{ep.channel_mask:04X}",
        "muted": ep.muted, "volume_pct": vol_pct, "issues": issues,
    }
    return row, issues


def audit_dualsense_haptics_health(snapshot: AudioRoutingSnapshot) -> DiagnosticItem:
    """Audit active DualSense USB WASAPI render endpoints for 4-ch VCM readiness."""
    code, title = "DUALSENSE_HAPTICS_ENDPOINT_HEALTH", "DualSense 4-Ch Haptics Endpoint Health"
    if not snapshot.probe_available:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="DualSense WASAPI haptics endpoint health probe unavailable on this host.",
            details={"probe_available": False, "endpoints": []},
        )
    if not snapshot.dualsense_render_endpoints:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="No active DualSense USB render endpoint found (expected if BT or unplugged).",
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
            summary=f"DualSense USB haptics endpoint issue(s) detected: {', '.join(uniq)}.",
            recommendation=(
                "Open Windows Sound (mmsys.cpl), ensure DualSense is unmuted with volume >= 80%, "
                "and configure Speakers as Quadraphonic (4-ch, mask 0x0033)."
            ),
            details={"probe_available": True, "endpoints": rows},
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=(
            f"Verified {len(rows)} healthy DualSense 4-ch USB haptics endpoint(s) "
            "(unmuted, volume >= 50%, valid channel layout)."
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
    code, title = "STEAM_INPUT_CONFLICT", "Steam Input vs Native DualSense SDK Audit"
    if steam_root is None:
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Steam installation not detected; Steam Input conflict check skipped.",
            details={"steam_detected": False, "global_ps_support": "unknown", "conflicts": []},
        )
    if _is_unsafe_reparse_or_symlink(steam_root):
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary="Steam directory failed symlink/reparse safety check; skipping VDF inspection.",
            recommendation="Verify Steam is installed on a regular local directory (no symlink).",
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
                f"Steam Input may override native DualSense SDK "
                f"(global={global_state}, conflicting_games={len(conflicts)})."
            ),
            recommendation=(
                "In Steam Settings -> Controller, set PlayStation Controller Support to "
                "'Enabled in Games w/o Support' and disable Steam Input per-game for native titles."
            ),
            details=det,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=(
            f"No Steam Input conflicts found for native DualSense games (global={global_state})."
        ),
        details=det,
    )


def audit_competing_hid_apps(running_exes: frozenset[str]) -> DiagnosticItem:
    """Audit running processes against exact lowercase DualSense HID remapper allowlist."""
    code, title = "COMPETING_HID_APPS", "Competing DualSense HID Controller Apps"
    normalized = frozenset(name.strip().lower() for name in running_exes if name and name.strip())
    warn_apps = sorted(normalized & COMPETING_HID_WARN_EXES)
    info_apps = sorted(normalized & COMPETING_HID_INFO_EXES)
    details: dict[str, object] = {"warn_apps": warn_apps, "info_apps": info_apps}
    if warn_apps:
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Competing DualSense HID remapper(s) running: {', '.join(warn_apps)}.",
            recommendation=(
                "Close competing controller remappers before running DualSense Bridge so output "
                "reports (triggers, lightbar, haptics) do not collide."
            ),
            details=details,
        )
    if info_apps:
        level: DiagnosticLevel = "info"
        return DiagnosticItem(
            code=code, title=title, level=level,
            summary=f"Official Sony utility detected: {', '.join(info_apps)}.",
            recommendation=(
                "Close PlayStation Accessories before running live trigger/haptics tests."
            ),
            details=details,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="No competing DualSense HID controller remappers detected.",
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
            summary=f"Conflict check degraded: {err_msg}",
            details={"probe_error": err_msg},
        )


def check_ds5_dongle_readiness(
    probe_status: DongleProbeStatus | None = None,
) -> DiagnosticItem:
    """Passive Zero-PII check for USB-C / DS5Dongle (Pico 2 W VID_2E8A) readiness."""
    code, title = "DS5_DONGLE_READINESS", "DS5Dongle / Pico 2 W Readiness"
    st = probe_ds5_dongle_status() if probe_status is None else probe_status
    details = st.to_public_dict()
    if st.connection_kind == "usb_or_dongle":
        return DiagnosticItem(
            code=code, title=title, level="ok",
            summary="DualSense detected via USB-C or DS5Dongle (4-ch audio haptics ready).",
            details=details,
        )
    if st.pico_bootsel_detected or st.connection_kind == "pico_bootsel":
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary="Raspberry Pi Pico / Pico 2 W (VID_2E8A) detected in BOOTSEL / non-Sony mode.",
            recommendation=(
                "Download the SHA-256 verified DS5Dongle .uf2 release in Mod Hub and copy it "
                "manually to the RPI-RP2/RP2350 drive (Zero-Flash safety)."
            ),
            details=details,
        )
    if st.connection_kind == "bluetooth":
        return DiagnosticItem(
            code=code, title=title, level="info",
            summary=(
                "DualSense connected over Bluetooth "
                "(BT 0x32 haptics active; USB/DS5Dongle adds 4-ch audio)."
            ),
            details=details,
        )
    return DiagnosticItem(
        code=code, title=title, level="info",
        summary="No DualSense USB/Bluetooth controller or Pico 2 W dongle detected.",
        details=details,
    )


def check_special_k_padwave_conflicts(
    running_exes: frozenset[str] | None = None,
    *,
    probe: ConflictProbe | None = None,
) -> DiagnosticItem:
    """Passive advisory for Special K / PadWave processes that can collide with DualSense."""
    code, title = "SPECIAL_K_PADWAVE_CONFLICT", "Special K / PadWave DualSense Advisory"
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
            summary=f"Passive DualSense hook/audio conflict advisory: {', '.join(hits)}.",
            recommendation=(
                "Disable Special K PlayStation input hook or pause PadWave while DualSense Bridge "
                "drives adaptive triggers and 4-ch VCM haptics."
            ),
            details=details,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="No Special K or PadWave conflicts detected.",
        details=details,
    )


def run_conflict_checks(
    conflict_probe: ConflictProbe | None = None,
    *,
    catalog_games: Sequence[Any] | None = None,
) -> tuple[DiagnosticItem, ...]:
    """Run all four FEAT-01 conflict & Win11 audio-hijack checks with fault isolation."""
    probe = conflict_probe or WindowsConflictProbe()
    audio_snap: AudioRoutingSnapshot | None = None
    audio_err: str | None = None
    try:
        audio_snap = probe.inspect_audio_routing()
    except Exception as exc:
        audio_err = _scrub_pii_text(str(exc))
    if audio_snap is not None:
        hijack_item = _safe_conflict_item(
            "AUDIO_DEFAULT_HIJACK", "Audio Routing",
            lambda: audit_audio_default_hijack(audio_snap),
        )
        health_item = _safe_conflict_item(
            "DUALSENSE_HAPTICS_ENDPOINT_HEALTH", "DualSense Haptics Endpoint",
            lambda: audit_dualsense_haptics_health(audio_snap),
        )
    else:
        err_summary = f"Audio routing probe degraded: {audio_err}"
        hijack_item = DiagnosticItem(
            code="AUDIO_DEFAULT_HIJACK", title="Audio Routing", level="warn",
            summary=err_summary, details={"probe_error": audio_err},
        )
        health_item = DiagnosticItem(
            code="DUALSENSE_HAPTICS_ENDPOINT_HEALTH", title="DualSense Haptics Endpoint",
            level="warn", summary=err_summary, details={"probe_error": audio_err},
        )
    steam_item = _safe_conflict_item(
        "STEAM_INPUT_CONFLICT", "Steam Input Audit",
        lambda: audit_steam_input_conflicts(probe.find_steam_root(), catalog_games=catalog_games),
    )
    apps_item = _safe_conflict_item(
        "COMPETING_HID_APPS", "Competing HID Apps",
        lambda: audit_competing_hid_apps(probe.list_running_process_names()),
    )
    return (hijack_item, health_item, steam_item, apps_item)


__all__ = [
    "COMPETING_HID_INFO_EXES",
    "COMPETING_HID_WARN_EXES",
    "PADWAVE_EXES",
    "SPECIAL_K_EXES",
    "ConflictProbe",
    "WindowsConflictProbe",
    "audit_audio_default_hijack",
    "audit_competing_hid_apps",
    "audit_dualsense_haptics_health",
    "audit_steam_input_conflicts",
    "check_ds5_dongle_readiness",
    "check_special_k_padwave_conflicts",
    "run_conflict_checks",
]
