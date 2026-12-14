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
import functools
import logging
import math
import os
import pathlib
import stat
import sys
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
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
from dualsense_bridge.doctor._fs_primitives import _verify_open_handle_path
from dualsense_bridge.doctor._scrub import _scrub_pii_text
from dualsense_bridge.doctor._win32_toolhelp import (
    MAX_TOOLHELP_ENTRIES as _MAX_PROCESS_ENUM,
)
from dualsense_bridge.doctor._win32_toolhelp import (
    get_toolhelp_kernel32,
    try_iter_toolhelp_processes,
)
from dualsense_bridge.doctor.models import DiagnosticItem
from dualsense_bridge.protocol.reports import DS5DongleSnapshot
from dualsense_bridge.transport._win32_enum import DongleProbeStatus, probe_ds5_dongle_status

logger = logging.getLogger(__name__)
_LOAD_LIBRARY_SEARCH_SYSTEM32, _IO_REPARSE_TAG_NAME_SURROGATE = 0x00000800, 0x20000000
_FILE_ATTRIBUTE_REPARSE_POINT, _MAX_VDF_BYTES = 0x0400, 4 * 1024 * 1024
_MAX_STEAM_USERDATA_DIRS, _MAX_VDF_DEPTH, _MAX_VDF_TOKENS = 16, 32, 500_000
_DUALSENSE_MIN_HEALTHY_VOLUME = 0.50
_DUALSENSE_VALID_4CH_MASKS: frozenset[int] = frozenset({0x0033, 0x0000})
_AUDIO_ROLE_RU: dict[str, str] = {
    "render_console": "основной вывод звука", "render_comms": "вывод связи",
    "capture_console": "основной микрофон", "capture_comms": "микрофон связи",
}
_HAPTICS_ISSUE_RU: dict[str, str] = {
    "channels_lt_4": "меньше 4 каналов (нужен режим Quadraphonic)",
    "unexpected_channel_mask": "нестандартная схема каналов",
    "muted": "звук отключён (Mute)", "low_volume": "низкая громкость (< 50%)",
}
_STEAM_STATE_RU: dict[str, str] = {
    "enabled_all": "включена для всех игр",
    "enabled_without_support": "только для игр без поддержки",
    "disabled": "отключена", "unknown": "неизвестно",
}

COMPETING_HID_WARN_EXES: frozenset[str] = frozenset({
    "ds4windows.exe", "dsx.exe", "dualsensex.exe", "dualsensey.exe",
    "rewasd.exe", "rewasdengine.exe", "opends.exe", "dualsenseclient.exe",
    "zerksense5.exe", "hidmaestro.exe", "dualpulse.exe", "handheldcompanion.exe",
    "padforge.exe", "dsadvance.exe", "joyshockmapper.exe",
})
COMPETING_HID_INFO_EXES: frozenset[str] = frozenset({"playstationaccessories.exe"})
COMPETING_RGB_INFO_EXES: frozenset[str] = frozenset({"signalrgb.exe", "openrgb.exe"})
VIRTUAL_AUDIO_MIXER_EXES: frozenset[str] = frozenset({
    "voicemeeter.exe", "voicemeeterpro.exe", "voicemeeter8.exe",
    "voicemeeter8x64.exe", "steelseriessonar.exe",
})
SPECIAL_K_EXES: frozenset[str] = frozenset(
    {"skif.exe", "skifsvc.exe", "skifsvc64.exe", "specialk.exe"}
)
PADWAVE_EXES: frozenset[str] = frozenset({"padwave.exe", "padwaveservice.exe"})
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
    return get_toolhelp_kernel32()
def _is_valid_local_steam_dir(candidate: pathlib.Path) -> bool:
    if not candidate.is_absolute() or _has_unsafe_ancestor_reparse(candidate):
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
def _is_hidhide_service_installed_win32() -> bool:
    if sys.platform != "win32":
        return False
    import winreg
    sub = r"SYSTEM\CurrentControlSet\Services\HidHide"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub):
            return True
    except OSError:
        return False
class WindowsConflictProbe:
    """Real read-only Windows probe for audio routing, running processes, and Steam config."""
    def __init__(self) -> None:
        self._tls = threading.local()
    @property
    def _last_process_probe_failed(self) -> bool:
        return bool(getattr(self._tls, "last_process_probe_failed", False))
    @_last_process_probe_failed.setter
    def _last_process_probe_failed(self, value: bool) -> None:
        self._tls.last_process_probe_failed = bool(value)
    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        return inspect_audio_routing()
    def list_running_process_names(self) -> frozenset[str]:
        self._last_process_probe_failed = False
        if sys.platform != "win32":
            return frozenset()
        try:
            k32 = _bind_toolhelp_kernel32()
            rows = try_iter_toolhelp_processes(k32, max_entries=_MAX_PROCESS_ENUM)
            if rows is None:
                self._last_process_probe_failed = True
                return frozenset()
            return frozenset(name.lower() for _pid, _ppid, name in rows if name)
        except OSError as exc:
            self._last_process_probe_failed = True
            logger.debug("Process snapshot failed: %s", _scrub_pii_text(str(exc)))
            return frozenset()
    def find_steam_root(self) -> pathlib.Path | None:
        return _read_steam_registry_path()
    def probe_ds5_dongle(self) -> DongleProbeStatus:
        return probe_ds5_dongle_status()
    def inspect_dualsense_mic(self) -> tuple[DualSenseEndpointVolumeInfo, ...]:
        return inspect_dualsense_capture_endpoints()
    def is_hidhide_installed(self) -> bool:
        return _is_hidhide_service_installed_win32()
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
    start = pos + 1
    if (q := text.find('"', start)) >= 0 and "\\" not in (chunk := text[start:q]):
        return chunk, q + 1
    pos, out, n, first_nl = start, [], len(text), None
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
    while pos < n and text[pos] not in ' \t\r\n{}"[':
        if text[pos] == "/" and pos + 1 < n and text[pos + 1] == "/":
            break
        pos += 1
    return text[start:pos], pos
def _skip_vdf_conditional(text: str, pos: int) -> int:
    n = len(text)
    nl = text.find("\n", pos + 1)
    end = n if nl < 0 else nl
    close = text.find("]", pos + 1, end)
    return close + 1 if close >= 0 else end
def _iter_vdf_tokens(text: str) -> Iterator[tuple[str, str]]:
    """Iterative, bounded Valve KeyValues (VDF) tokenizer yielding ('brace'|'str', token)."""
    pos, n, emitted = 0, len(text), 0
    while pos < n and emitted < _MAX_VDF_TOKENS:
        ch = text[pos]
        if ch in " \t\r\n":
            pos += 1
            continue
        if ch == "/" and pos + 1 < n and text[pos + 1] == "/":
            nl = text.find("\n", pos + 2)
            pos = n if nl < 0 else nl + 1
            continue
        if ch == "[":
            pos = _skip_vdf_conditional(text, pos)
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
def _parse_bounded_steam_app_id(raw: str) -> int | None:
    if not (raw.isascii() and raw.isdigit()):
        return None
    trimmed = raw.lstrip("0") or "0"
    if len(trimmed) > 10:
        return None
    val = int(trimmed)
    return val if 1 <= val <= 0xFFFFFFFF else None
def _parse_steam_localconfig_vdf(
    text: str, target_app_ids: frozenset[int]
) -> dict[int, str]:
    """Extract only UseSteamControllerConfig for target native-USB Steam app IDs."""
    stack: list[str] = []
    overflow_depth, pending_key = 0, None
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
            and (app_id := _parse_bounded_steam_app_id(stack[-1])) is not None
            and app_id in target_app_ids
        ):
            overrides[app_id] = tok.strip()
        pending_key = None
    return overrides
def _is_safe_vdf_segment(part: object) -> bool:
    if not isinstance(part, str) or not part or part in (".", "..") or part != part.rstrip(" ."):
        return False
    if any(ch in part for ch in ("/", "\\", ":")) or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F for ch in part
    ):
        return False
    return not pathlib.Path(part).is_absolute()
def _open_and_read_verified_vdf(path: pathlib.Path, lstat_res: os.stat_result) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd, fh = os.open(path, flags), None
    try:
        fst = os.fstat(fd)
        ls_dev, ls_ino = getattr(lstat_res, "st_dev", 0), getattr(lstat_res, "st_ino", 0)
        f_dev, f_ino = getattr(fst, "st_dev", 0), getattr(fst, "st_ino", 0)
        same_dev = ls_dev == 0 or f_dev == 0 or f_dev == ls_dev
        same_ino = ls_ino == 0 or f_ino == 0 or f_ino == ls_ino
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > _MAX_VDF_BYTES or not (
            same_dev and same_ino
        ):
            os.close(fd)
            return None
        _verify_open_handle_path(fd, path)
        fh = os.fdopen(fd, "rb")
    except BaseException:
        if fh is None:
            with contextlib.suppress(OSError):
                os.close(fd)
        else:
            fh.close()
        raise
    with fh:
        raw: bytes = fh.read(_MAX_VDF_BYTES + 1)
    return None if len(raw) > _MAX_VDF_BYTES else raw
def _safe_read_vdf_text(root: pathlib.Path, rel_parts: tuple[str, ...]) -> str | None:
    """Fail-closed, reparse-guarded, fd-verified <= 4 MiB read-only VDF loader."""
    if not root.is_absolute() or _has_unsafe_ancestor_reparse(root) or not rel_parts:
        return None
    cur = root
    for part in rel_parts:
        if not _is_safe_vdf_segment(part):
            return None
        cur = cur / part
        if _is_unsafe_reparse_or_symlink(cur):
            return None
    try:
        st = os.lstat(cur)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_VDF_BYTES:
            return None
        raw = _open_and_read_verified_vdf(cur, st)
    except (OSError, ValueError):
        return None
    if raw is None:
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
def _override_priority(val: str) -> int:
    return 3 if val == "2" else (2 if val == "1" else (0 if val in ("0", "") else 1))
def _merge_override_state(existing: str | None, new_val: str) -> str:
    if existing is None:
        return new_val
    r_ex, r_new = _override_priority(existing), _override_priority(new_val)
    return (existing if r_ex > r_new else new_val) if r_ex != r_new else min(existing, new_val)
def _classify_global_ps_support(raw: str | None) -> str:
    return {"2": "enabled_all", "1": "enabled_without_support", "0": "disabled"}.get(
        raw or "", "unknown"
    )
def _build_steam_conflict_rows(
    global_state: str, overrides: dict[int, str], catalog: dict[int, tuple[str, str]]
) -> list[dict[str, object]]:
    conflicts: list[dict[str, object]] = []
    for app_id in sorted(overrides):
        val = overrides[app_id]
        detected = (
            "per_game_forced_enabled" if val == "2"
            else ("global_forced_enabled" if global_state == "enabled_all" and val != "0" else None)
        )
        if detected is not None:
            gid, title = catalog[app_id]
            conflicts.append({
                "game_id": gid, "title": title, "steam_app_id": app_id,
                "detected_state": detected, "recommended_state": "disabled_for_native_usb",
            })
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
        hijacked_ru = ", ".join(_AUDIO_ROLE_RU.get(r, r) for r in hijacked)
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=(f"DualSense выбран в Windows по умолчанию для: {hijacked_ru}. "
                     "Звук игр и системы может перехватываться с основных колонок/наушников."),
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
        det: dict[str, object] = {"probe_available": False, "endpoints": []}
        return DiagnosticItem(
            code=code, title=title, level="info", details=det,
            summary="Проверка 4-канального аудиовыхода DualSense недоступна на этой платформе.",
        )
    if not snapshot.dualsense_render_endpoints:
        det = {"probe_available": True, "endpoints": []}
        return DiagnosticItem(
            code=code, title=title, level="info", details=det,
            summary="USB-аудиовыход DualSense не найден (норма при BT или без геймпада).",
        )
    rows, all_issues = [], []
    for ep in snapshot.dualsense_render_endpoints:
        row, issues = _endpoint_health_row(ep)
        rows.append(row)
        all_issues.extend(issues)
    det = {"probe_available": True, "endpoints": rows}
    if all_issues:
        issues_ru = ", ".join(_HAPTICS_ISSUE_RU.get(tok, tok) for tok in sorted(set(all_issues)))
        return DiagnosticItem(
            code=code, title=title, level="warn", details=det,
            summary=f"Найдены проблемы USB-хаптики DualSense: {issues_ru}.",
            recommendation=(
                "Нажмите «Поднять громкость DualSense» или откройте «Параметры звука» Windows: "
                "включите звук DualSense (≥ 80%) и выберите Quadraphonic (4-кан., 0x0033)."
            ),
        )
    return DiagnosticItem(
        code=code, title=title, level="ok", details=det,
        summary=(f"Проверено 4-кан. аудиовыходов DualSense: {len(rows)} "
                 "(звук включён, громкость ≥ 50%, корректная схема каналов)."),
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
            native, app_id = entry.get("native_dualsense_usb") is True, entry.get("steam_app_id")
            gid = str(entry.get("id") or entry.get("game_id") or "").strip()
            title = str(entry.get("title") or "").strip()
        else:
            native = getattr(entry, "native_dualsense_usb", False) is True
            app_id = getattr(entry, "steam_app_id", None)
            gid = str(getattr(entry, "id", "") or getattr(entry, "game_id", "")).strip()
            title = str(getattr(entry, "title", "")).strip()
        if (native and isinstance(app_id, int) and not isinstance(app_id, bool)
                and app_id > 0 and gid and title):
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
    state_ru = _STEAM_STATE_RU.get(global_state, global_state)
    if conflicts or global_state == "enabled_all":
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=(
                "Steam Input может перехватывать нативный DualSense SDK "
                f"(глобально: {state_ru}, конфликтующих игр: {len(conflicts)})."
            ),
            recommendation=(
                "В Steam → Настройки → Контроллер выберите «Включить для игр без поддержки» "
                "и отключите систему ввода Steam в свойствах нативных игр."
            ),
            details=det,
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=f"Конфликтов Steam Input для нативных игр не найдено (глобально: {state_ru}).",
        details=det,
    )
def _competing_advisory_rec(info_apps: list[str], rgb_apps: list[str], mixers: list[str]) -> str:
    parts: list[str] = []
    if info_apps:
        parts.append("Закройте PlayStation Accessories после обновления прошивки.")
    if rgb_apps:
        parts.append("Отключите плагин DualSense LED внутри SignalRGB/OpenRGB.")
    if mixers:
        parts.append("Исключите 4-кан. аудиоустройство DualSense из Voicemeeter/Sonar.")
    return " ".join(parts)
def audit_competing_hid_apps(running_exes: frozenset[str]) -> DiagnosticItem:
    """Audit running processes against exact lowercase DualSense HID/RGB/mixer allowlists."""
    code, title = "COMPETING_HID_APPS", "Конфликтующие HID-программы для DualSense"
    norm = frozenset(name.strip().lower() for name in running_exes if name and name.strip())
    warn_apps = sorted(norm & COMPETING_HID_WARN_EXES)
    info_apps = sorted(norm & COMPETING_HID_INFO_EXES)
    rgb_apps = sorted(norm & COMPETING_RGB_INFO_EXES)
    mixers = sorted(norm & VIRTUAL_AUDIO_MIXER_EXES)
    details: dict[str, object] = {
        "warn_apps": warn_apps, "info_apps": info_apps,
        "rgb_apps": rgb_apps, "virtual_audio_mixers": mixers,
    }
    if warn_apps:
        extra = rgb_apps + mixers
        extra_s = f" Также активны: {', '.join(extra)}." if extra else ""
        rec = (
            "Закройте сторонние ремапперы на время работы DS5SenseLink, чтобы не было "
            "конфликтов адаптивных курков, подсветки и хаптики."
        )
        if extra:
            rec = f"{rec} {_competing_advisory_rec([], rgb_apps, mixers)}"
        return DiagnosticItem(
            code=code, title=title, level="warn", details=details, recommendation=rec,
            summary=f"Запущены конфликтующие HID-ремапперы: {', '.join(warn_apps)}.{extra_s}",
        )
    if info_apps or rgb_apps or mixers:
        found = ", ".join(info_apps + rgb_apps + mixers)
        return DiagnosticItem(
            code=code, title=title, level="info", details=details,
            summary=f"Обнаружены сопутствующие утилиты DualSense: {found}.",
            recommendation=_competing_advisory_rec(info_apps, rgb_apps, mixers),
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="Конфликтующие HID-ремапперы DualSense не обнаружены.", details=details,
    )
def audit_virtual_audio_mixers(running_exes: frozenset[str]) -> DiagnosticItem:
    """Passive advisory for Voicemeeter / SteelSeries Sonar virtual audio mixers."""
    code, title = "VIRTUAL_AUDIO_MIXER", "Виртуальные аудиомикшеры (Voicemeeter / Sonar)"
    norm = frozenset(name.strip().lower() for name in running_exes if name and name.strip())
    mixers = sorted(norm & VIRTUAL_AUDIO_MIXER_EXES)
    if mixers:
        return DiagnosticItem(
            code=code, title=title, level="info", details={"detected_mixers": mixers},
            summary=f"Обнаружены виртуальные аудиомикшеры: {', '.join(mixers)}.",
            recommendation=(
                "Исключите 4-канальное USB-аудиоустройство DualSense из микшера, "
                "чтобы не потерять каналы 3–4 (VCM-хаптику) при сведении в стерео."
            ),
        )
    return DiagnosticItem(
        code=code, title=title, level="ok", details={"detected_mixers": []},
        summary="Виртуальные аудиомикшеры (Voicemeeter / Sonar) не обнаружены.",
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
    fw_raw = (snap.firmware_version or "unknown").strip()
    fw_clean = fw_raw.lstrip("vV") if fw_raw.lower() != "unknown" else "unknown"
    fw_label = f"v{fw_clean}" if fw_clean != "unknown" else "unknown"
    rssi = snap.rssi_dbm
    rssi_part = f" · {rssi} dBm" if (rssi is not None and rssi < 0) else ""
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary=f"DS5Dongle {fw_label}{rssi_part} активен; конфликтующих настроек не найдено.",
        details=details,
    )
def check_ds5_dongle_readiness(
    probe_status: DongleProbeStatus | None = None,
    *, dongle_telemetry: DS5DongleSnapshot | None = None,
) -> DiagnosticItem:
    """Passive Zero-PII check for USB-C / DS5Dongle (Pico 2 W VID_2E8A) readiness."""
    code, title = "DS5_DONGLE_READINESS", "Готовность DS5Dongle / Pico 2 W"
    st = probe_ds5_dongle_status() if probe_status is None else probe_status
    details = st.to_public_dict()
    if dongle_telemetry is not None and dongle_telemetry.detected:
        return _check_dongle_telemetry_item(code, title, details, dongle_telemetry)
    if st.connection_kind == "usb_or_dongle":
        return DiagnosticItem(
            code=code, title=title, level="ok", details=details,
            summary="DualSense подключён по USB-C или DS5Dongle (4-кан. аудио-хаптика готова).",
        )
    if st.pico_bootsel_detected or st.connection_kind == "pico_bootsel":
        return DiagnosticItem(
            code=code, title=title, level="info", details=details,
            summary="Обнаружен Raspberry Pi Pico / Pico 2 W (VID_2E8A) в режиме BOOTSEL.",
            recommendation=(
                "Скачайте проверенный по SHA-256 файл DS5Dongle .uf2 в центре модов и "
                "скопируйте его вручную на диск RPI-RP2/RP2350 (защита Zero-Flash)."
            ),
        )
    if st.connection_kind == "bluetooth":
        return DiagnosticItem(
            code=code, title=title, level="info", details=details,
            summary="DualSense по Bluetooth (хаптика BT 0x32; USB/DS5Dongle даёт 4-кан. аудио).",
        )
    return DiagnosticItem(
        code=code, title=title, level="info", details=details,
        summary="Контроллер DualSense (USB/BT) и донгл Pico 2 W сейчас не обнаружены.",
    )
def check_special_k_padwave_conflicts(
    running_exes: frozenset[str] | None = None, *, probe: BaseConflictProbe | None = None
) -> DiagnosticItem:
    """Passive advisory for Special K / PadWave processes that can collide with DualSense."""
    code, title = "SPECIAL_K_PADWAVE_CONFLICT", "Совместимость со Special K и PadWave"
    raw = (
        (probe or WindowsConflictProbe()).list_running_process_names()
        if running_exes is None else running_exes
    )
    norm = frozenset(name.strip().lower() for name in raw if name and name.strip())
    sk_hits, pw_hits = sorted(norm & SPECIAL_K_EXES), sorted(norm & PADWAVE_EXES)
    details: dict[str, object] = {"special_k_apps": sk_hits, "padwave_apps": pw_hits}
    if (hits := sk_hits + pw_hits):
        return DiagnosticItem(
            code=code, title=title, level="warn", details=details,
            summary=f"Обнаружен потенциальный конфликт перехвата DualSense: {', '.join(hits)}.",
            recommendation=(
                "Отключите PlayStation-хук в Special K или поставьте PadWave на паузу, пока "
                "DS5SenseLink управляет курками и 4-канальной хаптикой."
            ),
        )
    return DiagnosticItem(
        code=code, title=title, level="ok",
        summary="Конфликтов со Special K и PadWave не обнаружено.", details=details,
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
            code=code, title=title, level="info", details={"endpoints": [], "zero_or_muted": []},
            summary="Активный микрофон DualSense не найден (норма при Bluetooth или без геймпада).",
        )
    rows, bad_labels = [], []
    for ep in eps:
        vol = _finite_volume_scalar(ep.volume_scalar)
        vol_pct = round(vol * 100.0, 1) if vol is not None else None
        rows.append({"label": ep.label, "volume_pct": vol_pct, "muted": ep.muted})
        if ep.muted is True or (vol is not None and vol <= _MIC_SILENT_THRESHOLD):
            bad_labels.append(ep.label)
    if bad_labels:
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Микрофон DualSense заглушён или на 0% в Windows ({', '.join(bad_labels)}).",
            recommendation=(
                "Нажмите «Исправить громкость микрофона» (выставит 80% и снимет mute) "
                "или проверьте микрофон в «Параметрах звука» Windows."
            ),
            details={"endpoints": rows, "zero_or_muted": bad_labels,
                     "recommended_action": "fix_dualsense_mic_gain"},
        )
    return DiagnosticItem(
        code=code, title=title, level="ok", details={"endpoints": rows, "zero_or_muted": []},
        summary="Микрофон DualSense активен и не заглушён в Windows.",
    )
def _run_process_conflict_pair(probe: BaseConflictProbe) -> tuple[DiagnosticItem, DiagnosticItem]:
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
    if bool(getattr(probe, "_last_process_probe_failed", False)):
        msg = "Не удалось получить снимок процессов Windows (Toolhelp32); проверка неполная."
        det: dict[str, object] = {"process_probe_failed": True}
        return (
            DiagnosticItem(code="COMPETING_HID_APPS", title="Конфликтующие HID-программы",
                           level="warn", summary=msg, details=det),
            DiagnosticItem(code="SPECIAL_K_PADWAVE_CONFLICT", title="Special K и PadWave",
                           level="warn", summary=msg, details=det),
        )
    return (
        _safe_conflict_item("COMPETING_HID_APPS", "Конфликтующие HID-программы",
                            lambda: audit_competing_hid_apps(exes)),
        _safe_conflict_item("SPECIAL_K_PADWAVE_CONFLICT", "Special K и PadWave",
                            lambda: check_special_k_padwave_conflicts(exes)),
    )
def _run_audio_conflict_pair(
    probe: BaseConflictProbe,
) -> tuple[DiagnosticItem, DiagnosticItem, AudioRoutingSnapshot | None]:
    try:
        audio_snap = probe.inspect_audio_routing()
    except Exception as exc:
        err = _scrub_pii_text(str(exc))
        msg = f"Проверка маршрутизации звука временно недоступна: {err}"
        return (
            DiagnosticItem(code="AUDIO_DEFAULT_HIJACK", title="Маршрутизация звука",
                           level="warn", summary=msg, details={"probe_error": err}),
            DiagnosticItem(code="DUALSENSE_HAPTICS_ENDPOINT_HEALTH", title="Аудиовыход хаптики",
                           level="warn", summary=msg, details={"probe_error": err}),
            None,
        )
    return (
        _safe_conflict_item("AUDIO_DEFAULT_HIJACK", "Маршрутизация звука",
                            lambda: audit_audio_default_hijack(audio_snap)),
        _safe_conflict_item("DUALSENSE_HAPTICS_ENDPOINT_HEALTH", "Аудиовыход хаптики DualSense",
                            lambda: audit_dualsense_haptics_health(audio_snap)),
        audio_snap,
    )
def _invoke_dongle_probe(
    probe: BaseConflictProbe, dongle_telemetry: DS5DongleSnapshot | None
) -> tuple[DiagnosticItem, DongleProbeStatus | None]:
    dongle_fn = getattr(probe, "probe_ds5_dongle", None)
    if not callable(dongle_fn):
        return DiagnosticItem(
            code="DS5_DONGLE_READINESS", title="Готовность DS5Dongle / Pico 2 W", level="info",
            summary="Проверка DS5Dongle не поддерживается текущим облегчённым зондом.",
            details={"probe_supported": False},
        ), None
    status = dongle_fn()
    return check_ds5_dongle_readiness(status, dongle_telemetry=dongle_telemetry), status
def _invoke_mic_probe(probe: BaseConflictProbe) -> DiagnosticItem:
    mic_fn = getattr(probe, "inspect_dualsense_mic", None)
    if not callable(mic_fn):
        return DiagnosticItem(
            code="DUALSENSE_MIC_ZERO_VOLUME", title="Уровень микрофона DualSense (Windows 0%)",
            level="info", summary="Проверка микрофона не поддерживается текущим зондом.",
            details={"probe_supported": False},
        )
    return audit_dualsense_mic_zero_volume(mic_fn())
def _run_dongle_and_mic_checks(
    probe: BaseConflictProbe, dongle_telemetry: DS5DongleSnapshot | None
) -> tuple[DiagnosticItem, DiagnosticItem, DongleProbeStatus | None]:
    status_box: list[DongleProbeStatus | None] = [None]
    def _run_dongle() -> DiagnosticItem:
        item, st = _invoke_dongle_probe(probe, dongle_telemetry)
        status_box[0] = st
        return item
    dongle_item = _safe_conflict_item("DS5_DONGLE_READINESS", "Готовность DS5Dongle", _run_dongle)
    mic_item = _safe_conflict_item(
        "DUALSENSE_MIC_ZERO_VOLUME", "Микрофон DualSense (0%)", lambda: _invoke_mic_probe(probe))
    return dongle_item, mic_item, status_box[0]
def _probe_hidhide_safe(probe: BaseConflictProbe) -> bool:
    fn = getattr(probe, "is_hidhide_installed", None)
    if not callable(fn):
        return False
    with contextlib.suppress(Exception):
        return bool(fn())
    return False
def _extra_cold_start_items(
    audio_snap: AudioRoutingSnapshot | None, dongle_status: DongleProbeStatus | None,
    *, hid_open_blocked: bool, apps_item: DiagnosticItem | None = None,
    hidhide_installed: bool = False,
) -> list[DiagnosticItem]:
    extras: list[DiagnosticItem] = []
    usb_attached = dongle_status is not None and (
        dongle_status.connection_kind == "usb_or_dongle" or dongle_status.dualsense_usb_count > 0)
    if (dongle_status is not None and usb_attached and audio_snap is not None
            and audio_snap.probe_available and not audio_snap.dualsense_render_endpoints):
        extras.append(DiagnosticItem(
            code="USB_AFTER_BT_AUDIO_LOCKED",
            title="USB-аудио DualSense не появилось (USB-after-BT)", level="warn",
            summary="DualSense подключён по USB, но Windows не видит 4-канальный аудиовыход.",
            recommendation="Удерживайте PS 10 сек до выключения геймпада, затем подключите USB-C.",
            details={"connection_kind": dongle_status.connection_kind, "render_endpoints": 0},
        ))
    if hid_open_blocked:
        extras.append(DiagnosticItem(
            code="HID_OPEN_BLOCKED", title="Эксклюзивная блокировка HID-устройства DualSense",
            level="warn", details={"hid_open_blocked": True},
            summary="Открытие DualSense HID заблокировано сторонней программой или HidHide.",
            recommendation=(
                "Закройте DS4Windows / DSX / reWASD / OpenDS / DualSenseClient или "
                "добавьте DS5SenseLink.exe в белый список HidHide."
            ),
        ))
    no_hid = (dongle_status is not None and dongle_status.dualsense_usb_count == 0
              and dongle_status.dualsense_bt_count == 0)
    if no_hid and hidhide_installed:
        extras.append(DiagnosticItem(
            code="HIDHIDE_ACTIVE_HINT", title="Служба HidHide установлена в системе", level="info",
            summary="DualSense не виден, но в Windows установлена служба HidHide.",
            recommendation="Добавьте DS5SenseLink.exe в белый список HidHide или паузу скрытия.",
            details={"hidhide_installed": True},
        ))
    mixers = (apps_item.details or {}).get("virtual_audio_mixers") if apps_item else None
    if isinstance(mixers, list) and mixers:
        extras.append(audit_virtual_audio_mixers(frozenset(str(m) for m in mixers)))
    return extras
def run_conflict_checks(
    conflict_probe: BaseConflictProbe | None = None, *,
    catalog_games: Sequence[Any] | None = None,
    dongle_telemetry: DS5DongleSnapshot | None = None, hid_open_blocked: bool = False,
) -> tuple[DiagnosticItem, ...]:
    """Run read-only conflict, dongle & audio-routing checks with fault isolation."""
    probe: BaseConflictProbe = conflict_probe or WindowsConflictProbe()
    hijack_item, health_item, audio_snap = _run_audio_conflict_pair(probe)
    steam_item = _safe_conflict_item(
        "STEAM_INPUT_CONFLICT", "Steam Input",
        lambda: audit_steam_input_conflicts(probe.find_steam_root(), catalog_games=catalog_games))
    apps_item, sk_item = _run_process_conflict_pair(probe)
    dongle_item, mic_item, dongle_status = _run_dongle_and_mic_checks(probe, dongle_telemetry)
    extras = _extra_cold_start_items(
        audio_snap, dongle_status, hid_open_blocked=hid_open_blocked,
        apps_item=apps_item, hidhide_installed=_probe_hidhide_safe(probe),
    )
    return (
        hijack_item, health_item, steam_item, apps_item, dongle_item, sk_item, mic_item, *extras
    )
__all__ = [
    "COMPETING_HID_INFO_EXES", "COMPETING_HID_WARN_EXES", "COMPETING_RGB_INFO_EXES",
    "PADWAVE_EXES", "SPECIAL_K_EXES", "VIRTUAL_AUDIO_MIXER_EXES",
    "BaseConflictProbe", "ConflictProbe", "WindowsConflictProbe", "audit_audio_default_hijack",
    "audit_competing_hid_apps", "audit_dualsense_haptics_health",
    "audit_dualsense_mic_zero_volume", "audit_steam_input_conflicts",
    "audit_virtual_audio_mixers", "check_ds5_dongle_readiness",
    "check_special_k_padwave_conflicts", "run_conflict_checks",
]
