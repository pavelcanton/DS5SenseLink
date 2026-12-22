"""Crash-recoverable transaction journal & portable prefs validators for config backup (Layer 3)."""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import logging
import os
import pathlib
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._easy_prefs import (
    _VALID_PRESETS,
    _VALID_UI_OPEN_MODES,
    DEFAULT_GLOBAL_HOTKEYS,
    DEFAULT_UI_OPEN_MODE,
    HOTKEY_ACTIONS,
    _sanitize_exe_name,
    _sanitize_id,
    parse_global_hotkey,
)

BackupImportMode = Literal["merge", "replace"]
BACKUP_SCHEMA_VERSION: int = 1
BACKUP_KIND: str = "dualsense_bridge_config_backup"
MAX_BACKUP_BYTES: int = 512 * 1024
ALLOWED_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version", "kind", "app_version", "exported_at",
        "profiles", "user_games", "user_mods", "easy_prefs", "pro_settings",
    }
)
PORTABLE_EASY_KEYS: frozenset[str] = frozenset(
    {
        "easy_mode", "chords_enabled", "ignored_exes", "direct_hid_yield_games",
        "force_profile_games", "dismissed_mod_suggestions", "desktop_prefs",
    }
)
EASY_LIST_KEYS: tuple[str, ...] = (
    "ignored_exes", "direct_hid_yield_games", "force_profile_games", "dismissed_mod_suggestions",
)
DESKTOP_PREFS_KEYS: frozenset[str] = frozenset(
    {"ui_open_mode", "global_hotkeys_enabled", "global_hotkey_bindings"}
)
FORBIDDEN_BACKUP_TOKENS: tuple[str, ...] = (
    "user_scan_dirs", "nexus_api_key", "api_key", "mac_address", "serial", "csrf_token",
)

BACKUP_JOURNAL_FILENAME: str = ".config_backup_tx.json"
BACKUP_JOURNAL_KIND: str = "dualsense_bridge_backup_tx_journal"
BACKUP_JOURNAL_SCHEMA_VERSION: int = 1
_MAX_JOURNAL_BYTES: int = 8 * 1024 * 1024
_MAX_PROFILE_JSON_BYTES: int = 64 * 1024
_SAFE_PROFILE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
_ALLOWED_SINGLE_FILES: frozenset[str] = frozenset(
    {"user_games.json", "user_mods.json", "settings.json", "settings.json.bak", "easy_prefs.json"}
)

logger = logging.getLogger(__name__)
_ACTIVE_GUARD = threading.Lock()
_ACTIVE_JOURNALS: set[str] = set()


def _norm_key(path: pathlib.Path) -> str:
    norm = _fg.strip_extended_path_prefix(os.path.abspath(str(path)))
    return os.path.normcase(norm)


def _mark_active(path: pathlib.Path) -> None:
    with _ACTIVE_GUARD:
        _ACTIVE_JOURNALS.add(_norm_key(path))


def _unmark_active(path: pathlib.Path) -> None:
    with _ACTIVE_GUARD:
        _ACTIVE_JOURNALS.discard(_norm_key(path))


def _is_active(path: pathlib.Path) -> bool:
    with _ACTIVE_GUARD:
        return _norm_key(path) in _ACTIVE_JOURNALS


def _rel_under_root(root: pathlib.Path, target: pathlib.Path) -> str | None:
    try:
        res_root = pathlib.Path(_fg.strip_extended_path_prefix(str(root.resolve())))
        res_target = pathlib.Path(_fg.strip_extended_path_prefix(str(target.resolve())))
        rel = res_target.relative_to(res_root)
    except (OSError, ValueError):
        return None
    if not rel.parts or ".." in rel.parts:
        return None
    return rel.as_posix()


def _resolve_confined(root: pathlib.Path, rel_posix: object) -> pathlib.Path | None:
    if not isinstance(rel_posix, str) or not rel_posix or "\\" in rel_posix or ":" in rel_posix:
        return None
    parts = rel_posix.split("/")
    if any(not p or p in (".", "..") for p in parts):
        return None
    candidate = root.joinpath(*parts)
    if _fg.has_symlink_or_mount_ancestor(candidate) or _fg.is_symlink_or_reparse(candidate):
        return None
    try:
        res_root = pathlib.Path(_fg.strip_extended_path_prefix(str(root.resolve())))
        res_cand = pathlib.Path(_fg.strip_extended_path_prefix(str(candidate.resolve())))
        if not res_cand.is_relative_to(res_root) or res_cand == res_root:
            return None
    except (OSError, ValueError):
        return None
    return candidate


def _b64_encode(raw: bytes | None) -> str | None:
    return None if raw is None else base64.b64encode(raw).decode("ascii")


def _b64_decode(val: object, *, max_bytes: int) -> bytes | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError("Journal payload must be base64 string or null")
    try:
        raw = base64.b64decode(val.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Corrupt base64 payload in backup journal") from exc
    if len(raw) > max_bytes:
        raise ValueError("Backup journal entry exceeds safety cap")
    return raw


def _encode_file_slot(
    root: pathlib.Path, path: pathlib.Path | None, raw: bytes | None, *, skip: bool = False
) -> dict[str, Any] | None:
    if path is None:
        return None
    rel = _rel_under_root(root, path)
    if rel is None or path.name not in _ALLOWED_SINGLE_FILES:
        return None
    return {"rel": rel, "skip": bool(skip), "raw_b64": None if skip else _b64_encode(raw)}


def begin_backup_journal(
    data_root: pathlib.Path,
    *,
    profiles_dir: pathlib.Path | None,
    prior_profiles: Mapping[str, bytes],
    incoming_profile_ids: Sequence[str],
    single_file_slots: Sequence[tuple[pathlib.Path | None, bytes | None, bool]],
) -> pathlib.Path:
    """Persist durable pre-image journal before destructive mode='replace' mutations."""
    _fg.refuse_symlink_or_reparse(data_root, label="backup journal directory")
    journal_path = data_root / BACKUP_JOURNAL_FILENAME
    _fg.refuse_symlink_or_reparse(journal_path, label="backup journal")
    prof_rel = _rel_under_root(data_root, profiles_dir) if profiles_dir is not None else None
    files: list[dict[str, Any]] = []
    for path, raw, skip in single_file_slots:
        if (slot := _encode_file_slot(data_root, path, raw, skip=skip)) is not None:
            files.append(slot)
    doc: dict[str, Any] = {
        "schema_version": BACKUP_JOURNAL_SCHEMA_VERSION,
        "kind": BACKUP_JOURNAL_KIND,
        "state": "pending",
        "mode": "replace",
        "pid": os.getpid(),
        "created_at": round(time.time(), 3),
        "profiles_rel": prof_rel,
        "prior_profiles": {
            pid: _b64_encode(raw) for pid, raw in sorted(prior_profiles.items())
        },
        "incoming_profile_ids": sorted(set(incoming_profile_ids)),
        "files": files,
    }
    encoded = json.dumps(doc, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > _MAX_JOURNAL_BYTES:
        raise ValueError("Backup transaction journal exceeds safety cap")
    with _fg.lock_for_path(journal_path):
        _mark_active(journal_path)
        try:
            _fg.atomic_write_text(journal_path, encoded)
        except BaseException:
            _unmark_active(journal_path)
            raise
    return journal_path


def clear_backup_journal(journal_path: pathlib.Path | None) -> None:
    """Remove committed or rolled-back transaction journal leaving zero orphan files."""
    if journal_path is None:
        return
    try:
        with _fg.lock_for_path(journal_path), contextlib.suppress(OSError, ValueError):
            if not _fg.is_symlink_or_reparse(journal_path):
                _fg.unlink_with_retry(journal_path, missing_ok=True)
    finally:
        _unmark_active(journal_path)


def _is_safe_profile_id(pid: object) -> bool:
    return (
        isinstance(pid, str)
        and bool(_SAFE_PROFILE_ID_RE.match(pid))
        and not _fg.is_windows_reserved_name(pid)
    )


def _default_validate_profile_bytes(pid: str, raw: bytes) -> bool:
    if len(raw) > _MAX_PROFILE_JSON_BYTES:
        return False
    try:
        parsed = _fg.loads_strict_json(raw.decode("utf-8-sig"), max_depth=16)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(parsed, dict) and parsed.get("id") == pid


def _restore_journal_profiles(
    root: pathlib.Path,
    doc: Mapping[str, Any],
    profile_validator: Callable[[str, bytes], bool] | None,
) -> None:
    prof_dir = _resolve_confined(root, doc.get("profiles_rel"))
    if prof_dir is None:
        return
    prior_raw = doc.get("prior_profiles")
    prior_map: dict[str, bytes] = {}
    if isinstance(prior_raw, Mapping):
        for pid, b64_val in prior_raw.items():
            if not _is_safe_profile_id(pid):
                continue
            with contextlib.suppress(ValueError):
                decoded = _b64_decode(b64_val, max_bytes=_MAX_PROFILE_JSON_BYTES)
                if decoded is not None:
                    prior_map[pid] = decoded
    incoming = doc.get("incoming_profile_ids")
    if isinstance(incoming, list):
        for pid in incoming:
            if _is_safe_profile_id(pid) and pid not in prior_map:
                target = prof_dir / f"{pid}.json"
                if not _fg.is_symlink_or_reparse(target):
                    with contextlib.suppress(OSError):
                        _fg.unlink_with_retry(target, missing_ok=True)
    validator = profile_validator or _default_validate_profile_bytes
    for pid, raw in prior_map.items():
        if not validator(pid, raw):
            logger.warning("Skipping invalid profile %r in backup recovery journal", pid)
            continue
        target = prof_dir / f"{pid}.json"
        with contextlib.suppress(OSError, ValueError):
            _fg.atomic_write_bytes(target, raw)


def _restore_journal_single_files(root: pathlib.Path, doc: Mapping[str, Any]) -> None:
    files = doc.get("files")
    if not isinstance(files, list):
        return
    for slot in files:
        if not isinstance(slot, Mapping) or slot.get("skip") is True:
            continue
        target = _resolve_confined(root, slot.get("rel"))
        if target is None or target.name not in _ALLOWED_SINGLE_FILES:
            continue
        try:
            raw = _b64_decode(slot.get("raw_b64"), max_bytes=1024 * 1024)
        except ValueError:
            continue
        with contextlib.suppress(OSError, ValueError):
            if raw is None:
                if target.exists() and not _fg.is_symlink_or_reparse(target):
                    _fg.unlink_with_retry(target, missing_ok=True)
            else:
                _fg.atomic_write_bytes(target, raw)


def recover_pending_backup_journal(
    data_root: pathlib.Path,
    *,
    profile_validator: Callable[[str, bytes], bool] | None = None,
) -> bool:
    """Automatically roll back an interrupted mode='replace' journal on startup."""
    journal_path = data_root / BACKUP_JOURNAL_FILENAME
    if _is_active(journal_path):
        return False
    if _fg.has_symlink_or_mount_ancestor(journal_path) or _fg.is_symlink_or_reparse(journal_path):
        return False
    if not journal_path.exists():
        return False
    with _fg.lock_for_path(journal_path):
        if _is_active(journal_path) or not journal_path.exists():
            return False
        if _fg.is_symlink_or_reparse(journal_path):
            return False
        try:
            text = _fg.read_bounded_regular_text(journal_path, max_bytes=_MAX_JOURNAL_BYTES)
            parsed = _fg.loads_strict_json(text, max_depth=8)
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            with contextlib.suppress(OSError):
                _fg.unlink_with_retry(journal_path, missing_ok=True)
            return False
        if (
            not isinstance(parsed, dict)
            or parsed.get("kind") != BACKUP_JOURNAL_KIND
            or parsed.get("schema_version") != BACKUP_JOURNAL_SCHEMA_VERSION
            or parsed.get("state") != "pending"
        ):
            with contextlib.suppress(OSError):
                _fg.unlink_with_retry(journal_path, missing_ok=True)
            return False
        _restore_journal_profiles(data_root, parsed, profile_validator)
        _restore_journal_single_files(data_root, parsed)
        with contextlib.suppress(OSError):
            _fg.unlink_with_retry(journal_path, missing_ok=True)
        logger.warning("Recovered interrupted config backup replace transaction cleanly")
        return True


def check_bundle_size_and_keys(raw: Mapping[str, Any]) -> None:
    if not isinstance(raw, Mapping):
        raise ValueError("Backup bundle must be a JSON object")
    for key in raw:
        if not isinstance(key, str):
            raise ValueError("Backup bundle keys must be strings")
        low = key.strip().lower()
        if any(tok in low for tok in FORBIDDEN_BACKUP_TOKENS):
            raise ValueError(f"Forbidden key in backup bundle: {key!r}")
    unknown = sorted(set(raw.keys()) - ALLOWED_BUNDLE_KEYS)
    if unknown:
        raise ValueError(f"Unknown keys in backup bundle: {', '.join(unknown)}")
    _fg.check_json_depth(raw, max_depth=16)
    try:
        encoded = json.dumps(
            raw, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Backup bundle contains invalid Unicode surrogate characters") from exc
    if len(encoded) > MAX_BACKUP_BYTES:
        raise ValueError(f"Backup bundle exceeds {MAX_BACKUP_BYTES}-byte safety cap")
    ver = raw.get("schema_version")
    if type(ver) is not int or ver != BACKUP_SCHEMA_VERSION:
        raise ValueError(f"Unsupported backup schema_version: {ver!r}")
    if raw.get("kind") != BACKUP_KIND:
        raise ValueError(f"Invalid backup bundle kind: {raw.get('kind')!r}")


def validate_easy_mode_dict(raw: object) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError("easy_prefs.easy_mode must be an object or null")
    allowed = {
        "preset", "trigger_strength_pct", "haptics_strength_pct",
        "auto_adapt", "prev_eco_throttle", "prev_pg_enabled",
    }
    if unknown := sorted(set(raw.keys()) - allowed):
        raise ValueError(f"Unknown easy_mode keys: {', '.join(unknown)}")
    preset = str(raw.get("preset", "")).strip().lower()
    if preset not in _VALID_PRESETS:
        raise ValueError(f"Invalid easy_mode.preset: {preset!r}")
    trig, hap = raw.get("trigger_strength_pct", 80), raw.get("haptics_strength_pct", 80)
    adapt = raw.get("auto_adapt", True)
    if isinstance(trig, bool) or not isinstance(trig, int) or not (0 <= trig <= 100):
        raise ValueError("Invalid trigger_strength_pct")
    if isinstance(hap, bool) or not isinstance(hap, int) or not (0 <= hap <= 100):
        raise ValueError("Invalid haptics_strength_pct")
    if type(adapt) is not bool:
        raise ValueError("Invalid auto_adapt")
    p_eco, p_pg = raw.get("prev_eco_throttle"), raw.get("prev_pg_enabled")
    if p_eco is not None and type(p_eco) is not bool:
        raise ValueError("Invalid prev_eco_throttle")
    if p_pg is not None and type(p_pg) is not bool:
        raise ValueError("Invalid prev_pg_enabled")
    return {
        "preset": preset, "trigger_strength_pct": trig, "haptics_strength_pct": hap,
        "auto_adapt": adapt, "prev_eco_throttle": p_eco, "prev_pg_enabled": p_pg,
    }


def default_desktop_prefs() -> dict[str, Any]:
    return {
        "ui_open_mode": DEFAULT_UI_OPEN_MODE,
        "global_hotkeys_enabled": False,
        "global_hotkey_bindings": dict(DEFAULT_GLOBAL_HOTKEYS),
    }


def validate_desktop_prefs_dict(raw: object) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError("easy_prefs.desktop_prefs must be an object or null")
    if unknown := sorted(set(raw.keys()) - DESKTOP_PREFS_KEYS):
        raise ValueError(f"Unknown desktop_prefs keys: {', '.join(unknown)}")
    out: dict[str, Any] = {}
    if "ui_open_mode" in raw:
        raw_mode = raw["ui_open_mode"]
        if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in _VALID_UI_OPEN_MODES:
            raise ValueError(f"Invalid desktop_prefs.ui_open_mode: {raw_mode!r}")
        out["ui_open_mode"] = raw_mode.strip().lower()
    if "global_hotkeys_enabled" in raw:
        val = raw["global_hotkeys_enabled"]
        if type(val) is not bool:
            raise ValueError("Invalid desktop_prefs.global_hotkeys_enabled")
        out["global_hotkeys_enabled"] = val
    if "global_hotkey_bindings" in raw:
        raw_b = raw["global_hotkey_bindings"]
        if not isinstance(raw_b, Mapping):
            raise ValueError("desktop_prefs.global_hotkey_bindings must be an object")
        if bad_acts := sorted(set(raw_b.keys()) - set(HOTKEY_ACTIONS)):
            raise ValueError(f"Unknown desktop_prefs hotkey actions: {', '.join(bad_acts)}")
        bindings: dict[str, str] = {}
        seen_combos: set[str] = set()
        for act, combo in raw_b.items():
            _, _, canon = parse_global_hotkey(combo)
            if canon in seen_combos:
                raise ValueError("Duplicate hotkey combinations are not allowed")
            seen_combos.add(canon)
            bindings[str(act)] = canon
        out["global_hotkey_bindings"] = bindings
    return out


def resolve_effective_desktop_prefs(
    cur: Mapping[str, Any] | None,
    incoming: Mapping[str, Any] | None,
    *,
    mode: BackupImportMode,
) -> dict[str, Any]:
    if mode == "replace" or not isinstance(cur, Mapping):
        base = default_desktop_prefs()
    else:
        raw_b = cur.get("global_hotkey_bindings")
        base = {
            "ui_open_mode": cur.get("ui_open_mode", DEFAULT_UI_OPEN_MODE),
            "global_hotkeys_enabled": bool(cur.get("global_hotkeys_enabled", False)),
            "global_hotkey_bindings": dict(
                raw_b if isinstance(raw_b, Mapping) else DEFAULT_GLOBAL_HOTKEYS
            ),
        }
    if not isinstance(incoming, Mapping):
        return base
    if "ui_open_mode" in incoming:
        base["ui_open_mode"] = incoming["ui_open_mode"]
    if "global_hotkeys_enabled" in incoming:
        base["global_hotkeys_enabled"] = incoming["global_hotkeys_enabled"]
    if isinstance(inc_b := incoming.get("global_hotkey_bindings"), Mapping):
        merged_b = dict(base["global_hotkey_bindings"])
        for act, canon in inc_b.items():
            merged_b[str(act)] = str(canon)
        if len(set(merged_b.values())) != len(merged_b):
            raise ValueError("Duplicate hotkey combinations are not allowed")
        base["global_hotkey_bindings"] = merged_b
    return base


def validate_easy_prefs(raw: object) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError("easy_prefs must be a JSON object")
    if unknown := sorted(set(raw.keys()) - PORTABLE_EASY_KEYS):
        raise ValueError(f"Unknown easy_prefs keys: {', '.join(unknown)}")
    out: dict[str, Any] = {}
    if "easy_mode" in raw:
        out["easy_mode"] = validate_easy_mode_dict(raw["easy_mode"])
    if "chords_enabled" in raw:
        val = raw["chords_enabled"]
        if val is not None and type(val) is not bool:
            raise ValueError("easy_prefs.chords_enabled must be bool or null")
        out["chords_enabled"] = val
    if "ignored_exes" in raw:
        if not isinstance(raw["ignored_exes"], list) or len(raw["ignored_exes"]) > 128:
            raise ValueError("easy_prefs.ignored_exes must be a list of <= 128 items")
        out["ignored_exes"] = sorted({_sanitize_exe_name(x) for x in raw["ignored_exes"]})
    for list_key in ("direct_hid_yield_games", "force_profile_games", "dismissed_mod_suggestions"):
        if list_key in raw:
            vals = raw[list_key]
            if not isinstance(vals, list) or len(vals) > 256:
                raise ValueError(f"easy_prefs.{list_key} must be a list of <= 256 items")
            out[list_key] = sorted({_sanitize_id(x) for x in vals})
    if "desktop_prefs" in raw:
        out["desktop_prefs"] = validate_desktop_prefs_dict(raw["desktop_prefs"])
    return out


def diff_id_sets(
    existing_ids: set[str], incoming_ids: set[str], *, mode: BackupImportMode
) -> dict[str, list[str]]:
    return {
        "added": sorted(incoming_ids - existing_ids),
        "updated": sorted(incoming_ids & existing_ids),
        "removed": sorted(existing_ids - incoming_ids) if mode == "replace" else [],
    }


def snapshot_catalog_raw_files(
    cat_dir: pathlib.Path | None, *, max_bytes: int, tolerate_errors: bool
) -> list[tuple[pathlib.Path | None, bytes | None, bool]]:
    if not isinstance(cat_dir, pathlib.Path):
        return []
    slots: list[tuple[pathlib.Path | None, bytes | None, bool]] = []
    for fname in ("user_games.json", "user_mods.json"):
        fpath = cat_dir / fname
        try:
            _fg.refuse_symlink_or_reparse(fpath, label=fname)
            raw = (
                _fg.read_bounded_regular_bytes(fpath, max_bytes=max_bytes)
                if fpath.exists() else None
            )
            slots.append((fpath, raw, False))
        except (OSError, ValueError):
            if not tolerate_errors:
                raise
            slots.append((fpath, None, True))
    return slots


__all__ = [
    "ALLOWED_BUNDLE_KEYS",
    "BACKUP_JOURNAL_FILENAME",
    "BACKUP_JOURNAL_KIND",
    "BACKUP_JOURNAL_SCHEMA_VERSION",
    "BACKUP_KIND",
    "BACKUP_SCHEMA_VERSION",
    "DESKTOP_PREFS_KEYS",
    "EASY_LIST_KEYS",
    "FORBIDDEN_BACKUP_TOKENS",
    "MAX_BACKUP_BYTES",
    "PORTABLE_EASY_KEYS",
    "BackupImportMode",
    "begin_backup_journal",
    "check_bundle_size_and_keys",
    "clear_backup_journal",
    "default_desktop_prefs",
    "diff_id_sets",
    "recover_pending_backup_journal",
    "resolve_effective_desktop_prefs",
    "snapshot_catalog_raw_files",
    "validate_desktop_prefs_dict",
    "validate_easy_mode_dict",
    "validate_easy_prefs",
]
