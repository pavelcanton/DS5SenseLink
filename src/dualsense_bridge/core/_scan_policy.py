"""Read-only game scanner path policy, Zero-PII labels & safe FS guards (Layer 3)."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Any, TypeVar, cast

from dualsense_bridge.core._runtime._fs_guard import (
    _has_ctrl_or_bidi,
    _is_unc_or_device_path,
    _stat_is_symlink_or_reparse,
    atomic_write_text,
    has_symlink_or_mount_ancestor,
    is_symlink_or_reparse,
    is_windows_reserved_name,
    loads_strict_json,
    lock_for_path,
    quarantine_corrupt_file,
    read_bounded_regular_bytes,
    read_bounded_regular_text,
    refuse_symlink_or_reparse,
)
from dualsense_bridge.paths import (
    ALLOWED_PF_GAME_LIBRARY_SUBPATHS,
    default_catalogs_dir,
    user_data_dir,
)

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
    "DS5SenseLink",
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
    return _has_ctrl_or_bidi(text)


def _validate_local_abs_dir_str(raw: str) -> pathlib.Path | None:
    """Reject UNC, device prefixes, NUL bytes, '..' segments, trailing space/dot, reserved/ADS."""
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned:
        return None
    norm_slash = cleaned.replace("\\", "/")
    if norm_slash.startswith(("//", "/??/")) or ".." in norm_slash.split("/"):
        return None
    raw_segs = [s for s in norm_slash.split("/") if s]
    if any(seg.endswith((" ", ".")) for seg in raw_segs[1:]):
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


_WIN_PF_ENV_VARS: frozenset[str] = frozenset({"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"})


def _is_allowed_pf_game_subtree(resolved: pathlib.Path, pf_root: pathlib.Path) -> bool:
    """Allow strictly nested game folders under standard Program Files game-library subtrees."""
    if resolved == pf_root or not resolved.is_relative_to(pf_root):
        return False
    rel_parts = tuple(p.lower() for p in resolved.relative_to(pf_root).parts)
    return any(
        len(rel_parts) > len(lib) and rel_parts[: len(lib)] == lib
        for lib in ALLOWED_PF_GAME_LIBRARY_SUBPATHS
    )


def _is_protected_env_root(resolved: pathlib.Path) -> bool:
    for var in _WIN_PROTECTED_ENV_VARS:
        prot = _resolve_env_path(var)
        if prot is None:
            continue
        if var in _WIN_PF_ENV_VARS and _is_allowed_pf_game_subtree(resolved, prot):
            continue
        if resolved == prot or resolved.is_relative_to(prot) or prot.is_relative_to(resolved):
            return True
    for var in _WIN_EXACT_BLOCKED_ENV_VARS:
        exact = _resolve_env_path(var)
        if exact is None:
            continue
        if resolved == exact or exact.is_relative_to(resolved):
            return True
        if var == "USERPROFILE":
            if resolved.is_relative_to(exact):
                rel_parts = resolved.relative_to(exact).parts
                if rel_parts and rel_parts[0].startswith("."):
                    return True
            if resolved.is_relative_to(exact / "AppData" / "LocalLow"):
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
        if top in _WIN_BLOCKED_TOP_DIRS:
            return True
        if top.startswith("program files"):
            pf_root = pathlib.Path(parts[0]) / parts[1]
            if not _is_allowed_pf_game_subtree(resolved, pf_root):
                return True
        if len(parts) == 2 and top == "users":
            return True
    elif len(parts) >= 2 and parts[0] == "/" and parts[1].lower() in _POSIX_PROTECTED_ROOTS:
        return True
    return _is_protected_env_root(resolved)


def _resolve_deepest_existing_ancestor(path: pathlib.Path) -> pathlib.Path:
    """Resolve the deepest existing ancestor to catch 8.3 short names (e.g. PROGRA~1) offline."""
    tail: list[str] = []
    cur = path
    while cur != cur.parent:
        try:
            if cur.exists():
                return cur.resolve().joinpath(*reversed(tail))
        except OSError:
            break
        tail.append(cur.name)
        cur = cur.parent
    return path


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
    effective = _resolve_deepest_existing_ancestor(normalized)
    if (
        effective == effective.parent
        or str(effective).replace("/", "\\").startswith("\\\\")
    ):
        raise ValueError("Custom scan directory must resolve to a local directory")
    if _is_protected_scan_root(normalized) or _is_protected_scan_root(effective):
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
        return effective
    return effective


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


def _entry_is_symlink_or_reparse(
    entry: os.DirEntry[str],
    child: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool],
) -> bool:
    stat_fn = getattr(entry, "stat", None)
    if is_sym is not is_symlink_or_reparse or stat_fn is None:
        return is_sym(child)
    if _is_unc_or_device_path(child):
        return True
    try:
        st = stat_fn(follow_symlinks=False)
    except OSError:
        return True
    return _stat_is_symlink_or_reparse(st)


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
                if entry.is_dir(follow_symlinks=False) and not _entry_is_symlink_or_reparse(
                    entry, child, is_sym
                ):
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


def _find_all_safe_exes_in_dir(
    leaf_dir: pathlib.Path, wanted_lower: frozenset[str] | Mapping[str, object]
) -> list[pathlib.Path]:
    is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
    hits: list[pathlib.Path] = []
    try:
        with os.scandir(leaf_dir) as entries:
            for entry in entries:
                if entry.name.lower() not in wanted_lower:
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_file(follow_symlinks=False) and not _entry_is_symlink_or_reparse(
                    entry, child, is_sym
                ):
                    hits.append(child)
    except OSError:
        return []
    hits.sort(key=lambda p: p.name.lower())
    return hits


def _find_safe_exe_in_dir(
    leaf_dir: pathlib.Path, wanted_lower: frozenset[str] | Mapping[str, object]
) -> pathlib.Path | None:
    hits = _find_all_safe_exes_in_dir(leaf_dir, wanted_lower)
    return hits[0] if hits else None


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
                if entry.is_file(follow_symlinks=False) and not _entry_is_symlink_or_reparse(
                    entry, child, is_sym
                ):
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


_USER_SCAN_DIRS_FILE = "user_scan_dirs.json"
_MAX_SCAN_DIRS_JSON_BYTES = 512 * 1024
MAX_USER_SCAN_DIRS = MAX_CUSTOM_SCAN_DIRS


def _scan_dir_dedup_key(path_text: str) -> str:
    return os.path.normcase(os.path.normpath(path_text)).rstrip("\\/")


def _resolve_scan_dirs_root(data_dir: pathlib.Path | None) -> pathlib.Path:
    return data_dir if data_dir is not None else default_catalogs_dir()


def _read_scan_dirs_raw(root: pathlib.Path, *, raise_on_io_error: bool = False) -> list[str]:
    path = root / _USER_SCAN_DIRS_FILE
    if has_symlink_or_mount_ancestor(path) or is_symlink_or_reparse(path):
        if raise_on_io_error:
            raise ValueError(f"Refusing symlink or junction file: {path.name!r}")
        return []
    if not path.exists():
        return []
    try:
        raw_bytes = read_bounded_regular_bytes(path, max_bytes=_MAX_SCAN_DIRS_JSON_BYTES)
        parsed: Any = loads_strict_json(raw_bytes.decode("utf-8-sig"), max_depth=8)
    except FileNotFoundError:
        return []
    except (UnicodeDecodeError, ValueError, RecursionError):
        return []
    except OSError:
        if raise_on_io_error:
            raise
        return []
    return [item for item in parsed if isinstance(item, str)] if isinstance(parsed, list) else []


def _dedupe_scan_dirs(
    items: Sequence[str | pathlib.Path],
    validator: Callable[[str | pathlib.Path], pathlib.Path],
    *,
    strict: bool,
    cap: int | None = None,
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        try:
            resolved = str(validator(item))
        except ValueError:
            if strict:
                raise
            continue
        key = _scan_dir_dedup_key(resolved)
        if key not in seen:
            seen.add(key)
            out.append(resolved)
            if cap is not None and len(out) >= cap:
                break
    return out


def _backup_corrupt_scan_dirs_if_needed(target: pathlib.Path) -> None:
    if (
        is_symlink_or_reparse(target)
        or has_symlink_or_mount_ancestor(target)
        or not target.exists()
    ):
        return
    try:
        raw = read_bounded_regular_text(target, max_bytes=_MAX_SCAN_DIRS_JSON_BYTES)
        parsed = loads_strict_json(raw, max_depth=8)
        if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
            return
    except (UnicodeDecodeError, ValueError, RecursionError):
        quarantine_corrupt_file(target, max_bytes=_MAX_SCAN_DIRS_JSON_BYTES * 2)
        return
    except OSError:
        return
    quarantine_corrupt_file(target, max_bytes=_MAX_SCAN_DIRS_JSON_BYTES * 2)


def _encode_bounded_scan_dirs(cleaned: list[str]) -> str:
    indented = json.dumps(cleaned, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if len(indented.encode("utf-8")) <= _MAX_SCAN_DIRS_JSON_BYTES:
        return indented
    compact = json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    if len(compact.encode("utf-8")) <= _MAX_SCAN_DIRS_JSON_BYTES:
        return compact
    raise ValueError(
        f"user_scan_dirs.json exceeds {_MAX_SCAN_DIRS_JSON_BYTES}-byte safety cap"
    )


def _write_scan_dirs_validated_locked(
    dirs: Sequence[str | pathlib.Path],
    root: pathlib.Path,
    *,
    validator: Callable[[str | pathlib.Path], pathlib.Path],
) -> list[str]:
    if isinstance(dirs, (str, bytes, bytearray)):
        raise ValueError("user_scan_dirs must be a sequence of directory paths")
    cleaned = _dedupe_scan_dirs(dirs, validator, strict=True)
    if len(cleaned) > MAX_USER_SCAN_DIRS:
        raise ValueError(f"Maximum of {MAX_USER_SCAN_DIRS} custom scan directories allowed")
    encoded = _encode_bounded_scan_dirs(cleaned)
    refuse_symlink_or_reparse(root, label="user data directory")
    target = root / _USER_SCAN_DIRS_FILE
    _backup_corrupt_scan_dirs_if_needed(target)
    atomic_write_text(target, encoded)
    return cleaned


def _write_scan_dirs_validated(
    dirs: Sequence[str | pathlib.Path],
    data_dir: pathlib.Path | None,
    *,
    validator: Callable[[str | pathlib.Path], pathlib.Path],
) -> list[str]:
    root = _resolve_scan_dirs_root(data_dir)
    with lock_for_path(root / _USER_SCAN_DIRS_FILE):
        return _write_scan_dirs_validated_locked(dirs, root, validator=validator)


def load_user_scan_dirs(
    data_dir: pathlib.Path | None = None,
    *,
    include_offline: bool = False,
) -> list[str]:
    """Load persisted custom scan dirs (mounted-only by default; offline-safe if requested)."""
    root = _resolve_scan_dirs_root(data_dir)
    if is_symlink_or_reparse(root) or has_symlink_or_mount_ancestor(root):
        return []
    validator = validate_scan_dir_policy if include_offline else validate_safe_scan_dir
    with lock_for_path(root / _USER_SCAN_DIRS_FILE):
        raw_items = _read_scan_dirs_raw(root, raise_on_io_error=False)
    return _dedupe_scan_dirs(raw_items, validator, strict=False, cap=MAX_USER_SCAN_DIRS)


def save_user_scan_dirs(
    dirs: Sequence[str | pathlib.Path],
    data_dir: pathlib.Path | None = None,
) -> list[str]:
    """Validate all custom game folders fail-closed, dedupe, bound <= 32, and persist."""
    return _write_scan_dirs_validated(dirs, data_dir, validator=validate_safe_scan_dir)


def add_user_scan_dir(
    raw_dir: str | pathlib.Path,
    data_dir: pathlib.Path | None = None,
) -> list[str]:
    """Validate new dir strictly while preserving policy-valid offline persisted drives."""
    resolved = str(validate_safe_scan_dir(raw_dir))
    root = _resolve_scan_dirs_root(data_dir)
    refuse_symlink_or_reparse(root, label="user data directory")
    with lock_for_path(root / _USER_SCAN_DIRS_FILE):
        stored = _read_scan_dirs_raw(root, raise_on_io_error=True)
        current = _dedupe_scan_dirs(
            stored, validate_scan_dir_policy, strict=False, cap=MAX_USER_SCAN_DIRS
        )
        key = _scan_dir_dedup_key(resolved)
        if any(_scan_dir_dedup_key(existing) == key for existing in current):
            return current
        return _write_scan_dirs_validated_locked(
            [*current, resolved], root, validator=validate_scan_dir_policy
        )


def remove_user_scan_dir(
    raw_dir: str | pathlib.Path,
    data_dir: pathlib.Path | None = None,
) -> list[str]:
    """Remove a persisted custom scan dir while preserving other policy-valid offline drives."""
    if not isinstance(raw_dir, (str, pathlib.Path)) or not str(raw_dir).strip():
        raise ValueError("Custom scan directory must be a non-empty path")
    root = _resolve_scan_dirs_root(data_dir)
    if is_symlink_or_reparse(root) or has_symlink_or_mount_ancestor(root):
        raise ValueError("Refusing symlink or junction user data directory")
    target_keys = {_scan_dir_dedup_key(str(raw_dir).strip())}
    with contextlib.suppress(ValueError):
        target_keys.add(_scan_dir_dedup_key(str(validate_scan_dir_policy(raw_dir))))
    with lock_for_path(root / _USER_SCAN_DIRS_FILE):
        stored = _read_scan_dirs_raw(root, raise_on_io_error=True)
        remaining_raw = [item for item in stored if _scan_dir_dedup_key(item) not in target_keys]
        if len(remaining_raw) == len(stored):
            raise KeyError("Custom scan directory not found")
        valid_remaining = _dedupe_scan_dirs(
            remaining_raw, validate_scan_dir_policy, strict=False, cap=MAX_USER_SCAN_DIRS
        )
        return _write_scan_dirs_validated_locked(
            valid_remaining, root, validator=validate_scan_dir_policy
        )


class _DirScanCache:
    """Single-pass bounded os.scandir cache shared across custom layout probing and BFS."""

    def __init__(self, budget: int) -> None:
        self.remaining = max(0, budget)
        self._cache: dict[pathlib.Path, tuple[list[pathlib.Path], list[pathlib.Path]]] = {}
        self._safe_dirs: dict[pathlib.Path, bool] = {}

    def mark_safe(self, cur: pathlib.Path) -> None:
        self._safe_dirs[cur] = True

    def is_safe_dir(self, cur: pathlib.Path) -> bool:
        cached = self._safe_dirs.get(cur)
        if cached is not None:
            return cached
        is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
        safe = not is_sym(cur)
        self._safe_dirs[cur] = safe
        return safe

    def scan(self, cur: pathlib.Path) -> tuple[list[pathlib.Path], list[pathlib.Path]]:
        cached = self._cache.get(cur)
        if cached is not None:
            return cached
        is_sym = _scanner_hook("is_symlink_or_reparse", is_symlink_or_reparse)
        if self.remaining <= 0 or not self.is_safe_dir(cur):
            return [], []
        self.remaining -= 1
        files: list[pathlib.Path] = []
        dirs: list[pathlib.Path] = []
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            self._cache[cur] = (files, dirs)
            return files, dirs
        use_fast_stat = is_sym is is_symlink_or_reparse
        for entry in entries:
            child = pathlib.Path(entry.path)
            stat_fn = getattr(entry, "stat", None) if use_fast_stat else None
            if stat_fn is not None:
                try:
                    st = stat_fn(follow_symlinks=False)
                except OSError:
                    continue
                if _is_unc_or_device_path(child) or _stat_is_symlink_or_reparse(st):
                    continue
                if stat.S_ISREG(st.st_mode):
                    files.append(child)
                elif stat.S_ISDIR(st.st_mode):
                    dirs.append(child)
                continue
            try:
                is_f = entry.is_file(follow_symlinks=False)
                is_d = not is_f and entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_f and not is_sym(child):
                files.append(child)
            elif is_d and not is_sym(child):
                dirs.append(child)
        self._cache[cur] = (files, dirs)
        self._safe_dirs[cur] = True
        for child_dir in dirs:
            self._safe_dirs[child_dir] = True
        return files, dirs

    def list_child_dirs(
        self,
        cur: pathlib.Path,
        segment: str,
        *,
        skip_assets: bool = False,
        limit: int | None = None,
    ) -> list[pathlib.Path]:
        _, dirs = self.scan(cur)
        seg_low = segment.lower()
        out: list[pathlib.Path] = []
        for child in dirs:
            low = child.name.lower()
            if segment != "*" and low != seg_low:
                continue
            if skip_assets and segment == "*" and low in _SKIP_CUSTOM_ASSET_DIRS:
                continue
            out.append(child)
            if limit is not None and len(out) >= limit:
                break
        return out

    def is_cached(self, cur: pathlib.Path) -> bool:
        return cur in self._cache

    def resolve_layout_dirs(
        self, root: pathlib.Path, segments: tuple[str, ...]
    ) -> list[pathlib.Path]:
        dirs = [root]
        for seg in segments:
            nxt: list[pathlib.Path] = []
            for cur in dirs:
                remaining = _MAX_LAYOUT_SCAN_DIRS - len(nxt)
                if remaining <= 0:
                    break
                if self.remaining <= 0 and cur not in self._cache:
                    continue
                nxt.extend(
                    self.list_child_dirs(
                        cur, seg, skip_assets=(seg == "*"), limit=remaining
                    )
                )
            if not nxt:
                return []
            dirs = nxt
        return dirs[:_MAX_LAYOUT_SCAN_DIRS]

    def round_robin_wildcard_dirs(
        self,
        base_dirs: Sequence[pathlib.Path],
        prefix: tuple[str, ...],
        *,
        per_parent_cap: int = 64,
    ) -> list[pathlib.Path]:
        buckets: list[list[pathlib.Path]] = []
        for base in base_dirs:
            if not self.is_safe_dir(base):
                continue
            pdirs = self.resolve_layout_dirs(base, prefix) if prefix else [base]
            cands: list[pathlib.Path] = []
            for pdir in pdirs:
                if self.remaining <= 0 and pdir not in self._cache:
                    continue
                rem = per_parent_cap - len(cands)
                if rem <= 0:
                    break
                cands.extend(self.list_child_dirs(pdir, "*", skip_assets=True, limit=rem))
            if cands:
                buckets.append(cands)
        ordered: list[pathlib.Path] = []
        idx = 0
        while buckets:
            nxt: list[list[pathlib.Path]] = []
            for b in buckets:
                ordered.append(b[idx])
                if idx + 1 < len(b):
                    nxt.append(b)
            buckets = nxt
            idx += 1
        return ordered


_CATALOG_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slugify_user_id(prefix: str, label: str) -> str:
    slug = _CATALOG_SLUG_RE.sub("_", label.strip().lower()).strip("_") or "entry"
    candidate = f"{prefix}_{slug}"[:56].rstrip("_")
    return f"{prefix}_item_{slug[:40]}" if is_windows_reserved_name(candidate) else candidate


def resolve_user_entry_id(
    data: dict[str, Any],
    *,
    prefix: str,
    label_key: str,
    default_label: str,
    existing_folded_ids: frozenset[str] = frozenset(),
    existing_user_labels: dict[str, str] | None = None,
    existing_user_ids_by_fold: dict[str, str] | None = None,
) -> None:
    raw_val = data.get("id")
    if raw_val is not None and not (isinstance(raw_val, str) and not raw_val.strip()):
        return
    raw_label = data.get(label_key)
    label = raw_label if isinstance(raw_label, str) and raw_label.strip() else default_label
    norm_lbl, base = label.strip().casefold(), slugify_user_id(prefix, label)
    base_cf, id_map = base.casefold(), existing_user_ids_by_fold or {}
    if existing_user_labels is not None:
        hit = next(
            (
                fid
                for fid, lbl in existing_user_labels.items()
                if lbl == norm_lbl and (fid == base_cf or fid.startswith(f"{base_cf}_"))
            ),
            None,
        )
        if hit is not None:
            data["id"] = id_map.get(hit, base if hit == base_cf else hit)
            return
    candidate, suffix = base, 2
    while candidate.casefold() in existing_folded_ids or is_windows_reserved_name(candidate):
        tag = f"_{suffix}"
        candidate, suffix = f"{base[: 64 - len(tag)].rstrip('_')}{tag}", suffix + 1
    data["id"] = candidate


def check_id_case_collision(
    new_id: str, layers: Sequence[Sequence[Any]], *, kind: str
) -> None:
    folded = new_id.casefold()
    for bucket in layers:
        for item in bucket:
            if item.id != new_id and item.id.casefold() == folded:
                raise ValueError(
                    f"Case-colliding {kind} id {new_id!r} conflicts with existing {item.id!r}"
                )


def validate_user_mod_policy(
    entry: Any,
    protected_layers: Sequence[Sequence[Any]],
    user_layer: Sequence[Any] = (),
) -> None:
    """Enforce SEC-001: forbid user_mods shadowing curated mods or claiming trust='verified'."""
    entry_id = str(getattr(entry, "id", ""))
    folded = entry_id.casefold()
    for bucket in protected_layers:
        for item in bucket:
            if item.id.casefold() == folded:
                raise ValueError(
                    f"User mod id {entry_id!r} cannot shadow curated catalog mod {item.id!r}"
                )
    if getattr(entry, "trust", None) == "verified":
        raise ValueError(
            f"User mod {entry_id!r} cannot claim trust='verified'; "
            "use 'community' or 'nexus_compliant'"
        )
    if user_layer:
        check_id_case_collision(entry_id, (user_layer,), kind="mod")


def sanitize_merged_user_mod(
    entry: _T, protected_fold: frozenset[str]
) -> _T | None:
    """Drop user mods shadowing curated IDs and strip trust='verified' on disk load."""
    entry_id = str(getattr(entry, "id", ""))
    if entry_id.casefold() in protected_fold:
        return None
    if getattr(entry, "trust", None) == "verified":
        copy_fn = getattr(entry, "model_copy", None)
        if callable(copy_fn):
            return cast(_T, copy_fn(update={"trust": "community"}))
    return entry


def replace_or_append_user(
    bucket: Sequence[_T], entry: _T, *, kind: str, max_entries: int = 256
) -> list[_T]:
    entry_id = getattr(entry, "id", None)
    idx = next((i for i, item in enumerate(bucket) if getattr(item, "id", None) == entry_id), None)
    if idx is None and len(bucket) >= max_entries:
        raise ValueError(f"Maximum of {max_entries} custom {kind}s reached")
    updated: list[_T] = list(bucket)
    if idx is not None:
        updated[idx] = entry
        return updated
    updated.append(entry)
    return updated
