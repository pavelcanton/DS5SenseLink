"""Read-only game scanner path policy, Zero-PII labels & safe FS guards (Layer 3)."""

from __future__ import annotations

import os
import pathlib
import sys
from collections.abc import Mapping
from typing import TypeVar, cast

from dualsense_bridge.core._runtime._fs_guard import (
    has_symlink_or_mount_ancestor,
    is_symlink_or_reparse,
    is_windows_reserved_name,
    read_bounded_regular_text,
)
from dualsense_bridge.paths import user_data_dir

MAX_MANIFEST_BYTES: int = 4 * 1024 * 1024  # 4 MiB read cap for VDF/ACF/Epic/XML manifests
MAX_CUSTOM_SCAN_DIRS: int = 32
_MAX_LAYOUT_SCAN_DIRS: int = 512
_MAX_CUSTOM_SCAN_DEPTH: int = 3
_MAX_CUSTOM_UE_DEPTH: int = 5
_MAX_CUSTOM_SCAN_DIRS: int = 512
_MAX_REG_SUBKEYS: int = 1024
_ILLEGAL_WIN_PATH_CHARS: frozenset[str] = frozenset('<>|?*"')
_GENERIC_GAME_SUBDIRS: frozenset[str] = frozenset(
    {
        "bin",
        "binaries",
        "win64",
        "win32",
        "wingdk",
        "x64",
        "x86",
        "x86_64",
        "game",
        "content",
        "retail",
        "engine",
        "shipping",
        "release",
    }
)
_SKIP_CUSTOM_ASSET_DIRS: frozenset[str] = frozenset(
    {
        "assets",
        "audio",
        "bik",
        "bonus",
        "cache",
        "cinematics",
        "content",
        "crashreportclient",
        "cutscenes",
        "directx",
        "dlc",
        "dotnet",
        "engine",
        "fonts",
        "intermediate",
        "lang",
        "languages",
        "locales",
        "localization",
        "logs",
        "mods",
        "movies",
        "music",
        "paks",
        "prereqs",
        "redist",
        "saved",
        "screenshots",
        "shadercache",
        "shaders",
        "sound",
        "sounds",
        "soundtrack",
        "support",
        "textures",
        "vcredist",
        "video",
        "videos",
        "voice",
        "voices",
        "webm",
        "_commonredist",
    }
)
_WIN_BLOCKED_TOP_DIRS: frozenset[str] = frozenset(
    {"windows", "programdata", "$recycle.bin", "system volume information", "recovery", "boot"}
)
_LOCALAPPDATA_BLOCKED_SUBDIRS: tuple[str, ...] = (
    "Programs",
    "Microsoft",
    "Packages",
    "DualSenseBridge",
)
_POSIX_PROTECTED_ROOTS: frozenset[str] = frozenset(
    {"etc", "usr", "bin", "sbin", "proc", "sys", "dev", "system"}
)
_WIN_PROTECTED_ENV_VARS: tuple[str, ...] = (
    "SystemRoot",
    "WINDIR",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "APPDATA",
)
_WIN_EXACT_BLOCKED_ENV_VARS: tuple[str, ...] = ("USERPROFILE", "LOCALAPPDATA")
_T = TypeVar("_T")


def _scanner_hook(name: str, fallback: _T) -> _T:
    """Resolve test-patched symbols on core.game_scanner without creating an import cycle."""
    mod = sys.modules.get("dualsense_bridge.core.game_scanner")
    if mod is None:
        return fallback
    return cast(_T, getattr(mod, name, fallback))


def _extract_leaf_label(raw_dir: str) -> str:
    """Return Zero-PII leaf folder basename ONLY (no parent paths, drives, or usernames)."""
    if not isinstance(raw_dir, str):
        return ""
    cleaned = raw_dir.strip()
    if not cleaned:
        return ""
    parts = [seg for seg in cleaned.replace("\\", "/").split("/") if seg and seg != "."]
    if not parts:
        return ""
    leaf = parts[-1].strip()
    if not leaf or ":" in leaf or leaf == ".." or _has_control_chars(leaf):
        return ""
    return leaf[:128]


def _has_control_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if (
            cp < 0x20
            or cp == 0x7F
            or 0x80 <= cp <= 0x9F
            or 0xD800 <= cp <= 0xDFFF
            or cp in (0x2028, 0x2029, 0x200E, 0x200F, 0x061C)
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
        ):
            return True
    return False


def _validate_local_abs_dir_str(raw: str) -> pathlib.Path | None:
    """Reject UNC, device prefixes, NUL bytes, '..' segments, reserved/ADS names, and rel paths."""
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned:
        return None
    norm_slash = cleaned.replace("\\", "/")
    if norm_slash.startswith(("//", "/??/")) or ".." in norm_slash.split("/"):
        return None
    candidate = pathlib.Path(cleaned)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    for seg in candidate.parts[1:]:
        if ":" in seg or is_windows_reserved_name(seg):
            return None
    return candidate


def _resolve_local_dir(raw: str) -> pathlib.Path | None:
    """Validate and resolve a local non-symlink/junction directory without SMB/UNC egress."""
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    candidate = _validate_local_abs_dir_str(raw)
    if candidate is None or candidate == candidate.parent:
        return None
    try:
        if (
            has_symlink_or_mount_ancestor(candidate)
            or is_sym(candidate)
            or not candidate.exists()
        ):
            return None
        resolved = candidate.resolve()
        if (
            resolved == resolved.parent
            or str(resolved).replace("/", "\\").startswith("\\\\")
            or not resolved.is_dir()
        ):
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _read_manifest_text(path: pathlib.Path, *, max_bytes: int = MAX_MANIFEST_BYTES) -> str:
    """Read a regular non-symlink UTF-8 launcher manifest with a strict 4 MiB cap."""
    return read_bounded_regular_text(
        path, max_bytes=max_bytes, encoding="utf-8", errors="ignore"
    )


def _resolve_env_path(var: str) -> pathlib.Path | None:
    env_val = os.environ.get(var, "").strip()
    if not env_val or _has_control_chars(env_val):
        return None
    try:
        return pathlib.Path(env_val).resolve()
    except OSError:
        return None


def _is_locallow_path(resolved: pathlib.Path) -> bool:
    parts_low = [p.lower() for p in resolved.parts]
    return any(
        parts_low[i] == "appdata" and parts_low[i + 1] == "locallow"
        for i in range(len(parts_low) - 1)
    )


def _is_protected_env_root(resolved: pathlib.Path) -> bool:
    for var in _WIN_PROTECTED_ENV_VARS:
        prot = _resolve_env_path(var)
        if prot is not None and (
            resolved == prot or resolved.is_relative_to(prot) or prot.is_relative_to(resolved)
        ):
            return True
    for var in _WIN_EXACT_BLOCKED_ENV_VARS:
        exact = _resolve_env_path(var)
        if exact is None:
            continue
        if resolved == exact or exact.is_relative_to(resolved):
            return True
        if var == "USERPROFILE" and (
            resolved.is_relative_to(exact / ".ssh")
            or resolved.is_relative_to(exact / "AppData" / "LocalLow")
        ):
            return True
        if var == "LOCALAPPDATA" and (
            any(resolved.is_relative_to(exact / sub) for sub in _LOCALAPPDATA_BLOCKED_SUBDIRS)
            or resolved.is_relative_to(exact.parent / "LocalLow")
        ):
            return True
    try:
        data_root = user_data_dir(create=False).resolve()
        if resolved == data_root or resolved.is_relative_to(data_root):
            return True
    except OSError:
        pass
    return _is_locallow_path(resolved)


def _is_protected_scan_root(resolved: pathlib.Path) -> bool:
    parts = resolved.parts
    if len(parts) >= 2 and len(parts[0]) >= 2 and parts[0][1] == ":":
        top = parts[1].lower()
        if top in _WIN_BLOCKED_TOP_DIRS or top.startswith("program files"):
            return True
        if len(parts) == 2 and top == "users":
            return True
    elif len(parts) >= 2 and parts[0] == "/" and parts[1].lower() in _POSIX_PROTECTED_ROOTS:
        return True
    return _is_protected_env_root(resolved)


def _validate_scan_dir_syntax(raw: str | pathlib.Path) -> pathlib.Path:
    if not isinstance(raw, (str, pathlib.Path)):
        raise ValueError("Custom scan directory must be a path string")
    raw_str = str(raw)
    cleaned = raw_str.strip()
    if not cleaned or _has_control_chars(raw_str):
        raise ValueError("Invalid custom scan directory")
    if any(ch in _ILLEGAL_WIN_PATH_CHARS for ch in cleaned):
        raise ValueError("Custom scan directory contains illegal path characters")
    candidate = _validate_local_abs_dir_str(cleaned)
    if candidate is None or candidate == candidate.parent:
        raise ValueError("Custom scan directory must be a non-root local absolute directory")
    return candidate


def validate_scan_dir_policy(raw: str | pathlib.Path) -> pathlib.Path:
    """Validate custom scan folder syntax & security policy WITHOUT requiring drive mount."""
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    candidate = _validate_scan_dir_syntax(raw)
    if has_symlink_or_mount_ancestor(candidate) or is_sym(candidate):
        raise ValueError("Refusing symlink or junction custom scan directory")
    normalized = pathlib.Path(os.path.abspath(str(candidate)))
    if (
        normalized == normalized.parent
        or str(normalized).replace("/", "\\").startswith("\\\\")
    ):
        raise ValueError("Custom scan directory must resolve to a local directory")
    if _is_protected_scan_root(normalized):
        raise ValueError("Refusing protected system directory for custom game scanning")
    try:
        if candidate.exists():
            resolved = candidate.resolve()
            if (
                resolved == resolved.parent
                or str(resolved).replace("/", "\\").startswith("\\\\")
                or not resolved.is_dir()
            ):
                raise ValueError("Custom scan directory must resolve to a local directory")
            if _is_protected_scan_root(resolved):
                raise ValueError("Refusing protected system directory for custom game scanning")
            return resolved
    except OSError:
        return normalized
    return normalized


def validate_safe_scan_dir(raw: str | pathlib.Path) -> pathlib.Path:
    """Validate a standalone custom game folder fail-closed (no roots/system/UNC/reparse)."""
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    candidate = _validate_scan_dir_syntax(raw)
    if has_symlink_or_mount_ancestor(candidate) or is_sym(candidate):
        raise ValueError("Refusing symlink or junction custom scan directory")
    try:
        if not candidate.exists():
            raise ValueError("Custom scan directory does not exist")
        resolved = candidate.resolve()
    except OSError as exc:
        raise ValueError("Custom scan directory is not accessible") from exc
    if (
        resolved == resolved.parent
        or str(resolved).replace("/", "\\").startswith("\\\\")
        or not resolved.is_dir()
    ):
        raise ValueError("Custom scan directory must resolve to a local directory")
    if _is_protected_scan_root(resolved):
        raise ValueError("Refusing protected system directory for custom game scanning")
    return resolved


def _list_safe_child_dirs(
    cur: pathlib.Path, segment: str, *, limit: int | None = None
) -> list[pathlib.Path]:
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    seg_low = segment.lower()
    out: list[pathlib.Path] = []
    try:
        with os.scandir(cur) as entries:
            for entry in entries:
                if limit is not None and len(out) >= limit:
                    break
                if segment != "*" and entry.name.lower() != seg_low:
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_dir(follow_symlinks=False) and not is_sym(child):
                    out.append(child)
    except OSError:
        return []
    return out


def _resolve_safe_layout_dirs(
    root: pathlib.Path, segments: tuple[str, ...]
) -> list[pathlib.Path]:
    dirs = [root]
    explored = 0
    for seg in segments:
        nxt: list[pathlib.Path] = []
        for cur in dirs:
            if explored >= _MAX_LAYOUT_SCAN_DIRS:
                break
            remaining = _MAX_LAYOUT_SCAN_DIRS - len(nxt)
            if remaining <= 0:
                break
            explored += 1
            nxt.extend(_list_safe_child_dirs(cur, seg, limit=remaining))
        if not nxt:
            return []
        dirs = nxt
    return dirs[:_MAX_LAYOUT_SCAN_DIRS]


def _find_safe_exe_in_dir(
    leaf_dir: pathlib.Path, wanted_lower: frozenset[str] | Mapping[str, object]
) -> pathlib.Path | None:
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    try:
        with os.scandir(leaf_dir) as entries:
            for entry in entries:
                if entry.name.lower() not in wanted_lower:
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_file(follow_symlinks=False) and not is_sym(child):
                    return child
    except OSError:
        return None
    return None


def _list_safe_dir_files(
    base: pathlib.Path, *, prefix: str = "", suffix: str = ""
) -> list[pathlib.Path]:
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    pref_low, suf_low = prefix.lower(), suffix.lower()
    out: list[pathlib.Path] = []
    try:
        with os.scandir(base) as entries:
            for entry in entries:
                low = entry.name.lower()
                if not low.startswith(pref_low) or not low.endswith(suf_low):
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_file(follow_symlinks=False) and not is_sym(child):
                    out.append(child)
    except OSError:
        return []
    return sorted(out)


def _extract_safe_exe_basename(raw_exe: object) -> str | None:
    if not isinstance(raw_exe, str):
        return None
    cleaned = raw_exe.strip()
    if not cleaned or _has_control_chars(cleaned):
        return None
    norm = cleaned.replace("\\", "/")
    if ".." in norm.split("/"):
        return None
    base = pathlib.PurePosixPath(norm).name.strip()
    if not base or not base.lower().endswith(".exe") or is_windows_reserved_name(base):
        return None
    return base.lower()


def _iter_hklm_subkey_names(subkey: str) -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    names: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            for idx in range(_MAX_REG_SUBKEYS):
                try:
                    names.append(winreg.EnumKey(key, idx))
                except OSError:
                    break
    except OSError:
        return []
    return names


def _query_hklm_values(subkey: str, value_names: tuple[str, ...]) -> dict[str, str]:
    if sys.platform != "win32":
        return {}
    import winreg

    found: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            for vname in value_names:
                try:
                    raw_val, _ = winreg.QueryValueEx(key, vname)
                except OSError:
                    continue
                if isinstance(raw_val, str) and raw_val.strip():
                    found[vname] = raw_val
    except OSError:
        return {}
    return found
