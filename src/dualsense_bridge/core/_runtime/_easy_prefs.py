"""Unified atomic persistence for Simple-mode preferences (Layer 3 runtime)."""
from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import threading
from collections.abc import Collection
from typing import Any

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.paths import default_catalogs_dir

_MAX_PREFS_BYTES = 65_536
_MAX_ID_ITEMS = 256
_MAX_IGNORED_EXES = 128
_VALID_PRESETS: frozenset[str] = frozenset({"auto", "fps", "race", "story", "eco"})
_SAFE_ID_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_SAFE_EXE_RE = re.compile(r"^[a-z0-9_][a-z0-9._ -]{0,127}\.exe$")
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def _lock_for_path(path: pathlib.Path) -> threading.Lock:
    """Return a process-wide shared lock per normalized path (prevents split-lock lost updates)."""
    key = os.path.normcase(os.path.abspath(str(path)))
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


def _sanitize_id(raw: object) -> str:
    if not isinstance(raw, str):
        raise ValueError("identifier must be a string")
    cleaned = raw.strip().lower()
    if not cleaned or not _SAFE_ID_RE.match(cleaned) or _fg.is_windows_reserved_name(cleaned):
        raise ValueError(f"Invalid identifier: {raw!r}")
    return cleaned


def _sanitize_exe_name(raw: object) -> str:
    if not isinstance(raw, str):
        raise ValueError("exe must be a string")
    cleaned = raw.strip().lower()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or "\x00" in cleaned
        or not _SAFE_EXE_RE.match(cleaned)
        or _fg.is_windows_reserved_name(cleaned)
    ):
        raise ValueError(f"Invalid executable basename: {raw!r}")
    return cleaned


def _require_pct(name: str, val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 100):
        raise ValueError(f"{name} must be int in [0, 100], got {val!r}")
    return val


def _require_bool(name: str, val: object) -> bool:
    if type(val) is not bool:
        raise ValueError(f"{name} must be bool, got {type(val).__name__}")
    return val


def _extract_valid_ids(doc: dict[str, Any], key: str) -> list[str]:
    raw_items = doc.get(key)
    if not isinstance(raw_items, list):
        return []
    out: set[str] = set()
    for item in raw_items[:_MAX_ID_ITEMS]:
        with contextlib.suppress(ValueError):
            out.add(_sanitize_id(item))
    return sorted(out)


def _extract_valid_exes(doc: dict[str, Any]) -> tuple[str, ...]:
    raw_items = doc.get("ignored_exes")
    if not isinstance(raw_items, list):
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if len(out) >= _MAX_IGNORED_EXES:
            break
        with contextlib.suppress(ValueError):
            clean = _sanitize_exe_name(item)
            if clean not in seen:
                seen.add(clean)
                out.append(clean)
    return tuple(sorted(out))


def _backup_corrupt_prefs_file(target: pathlib.Path) -> None:
    """Snapshot a corrupt easy_prefs.json to easy_prefs.json.corrupt.bak before overwrite."""
    if _fg.has_symlink_or_mount_ancestor(target) or _fg.is_symlink_or_reparse(target):
        return
    if not target.exists():
        return
    bak = target.with_name(f"{target.name}.corrupt.bak")
    with contextlib.suppress(OSError, ValueError):
        _fg.refuse_symlink_or_reparse(bak, label="corrupt backup file")
        raw = _fg.read_bounded_regular_bytes(target, max_bytes=_MAX_PREFS_BYTES * 2)
        _fg.atomic_write_bytes(bak, raw)


class EasyPrefsStore:
    """Thread-safe atomic JSON preference store at default_catalogs_dir() / 'easy_prefs.json'."""

    def __init__(self, path: pathlib.Path | None = None) -> None:
        self._path = path

    @property
    def path(self) -> pathlib.Path:
        if self._path is not None:
            return self._path
        return default_catalogs_dir() / "easy_prefs.json"

    @property
    def _lock(self) -> threading.Lock:
        return _lock_for_path(self.path)

    def _read_doc_with_corrupt_locked(self) -> tuple[dict[str, Any], bool]:
        target = self.path
        try:
            if (
                not target.exists()
                or _fg.has_symlink_or_mount_ancestor(target)
                or _fg.is_symlink_or_reparse(target)
            ):
                return {}, False
            raw = _fg.read_bounded_regular_text(target, max_bytes=_MAX_PREFS_BYTES)
            parsed = _fg.loads_strict_json(raw, max_depth=8)
            if isinstance(parsed, dict):
                return dict(parsed), False
            return {}, True
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return {}, True

    def _read_doc_locked(self) -> dict[str, Any]:
        return self._read_doc_with_corrupt_locked()[0]

    def _write_doc_locked(self, doc: dict[str, Any], *, is_corrupt: bool = False) -> None:
        target = self.path
        if _fg.has_symlink_or_mount_ancestor(target) or _fg.is_symlink_or_reparse(target):
            raise OSError("Refusing to write easy_prefs.json through symlink or mount point")
        if is_corrupt:
            _backup_corrupt_prefs_file(target)
        _fg.atomic_write_text(target, json.dumps(doc, indent=2, sort_keys=True))

    def load(self) -> dict[str, Any]:
        """Load and return a sanitized snapshot of all persisted preferences."""
        with self._lock:
            doc = self._read_doc_locked()
        easy_raw = doc.get("easy_mode")
        easy_out: dict[str, Any] | None = None
        if isinstance(easy_raw, dict):
            preset = str(easy_raw.get("preset", "auto")).strip().lower()
            if preset in _VALID_PRESETS:
                trig = easy_raw.get("trigger_strength_pct", 80)
                hap = easy_raw.get("haptics_strength_pct", 80)
                adapt = easy_raw.get("auto_adapt", True)
                prev_eco = easy_raw.get("prev_eco_throttle")
                prev_pg = easy_raw.get("prev_pg_enabled")
                if (
                    not isinstance(trig, bool) and isinstance(trig, int) and 0 <= trig <= 100
                    and not isinstance(hap, bool) and isinstance(hap, int) and 0 <= hap <= 100
                    and type(adapt) is bool
                    and (prev_eco is None or type(prev_eco) is bool)
                    and (prev_pg is None or type(prev_pg) is bool)
                ):
                    easy_out = {
                        "preset": preset,
                        "trigger_strength_pct": trig,
                        "haptics_strength_pct": hap,
                        "auto_adapt": adapt,
                        "prev_eco_throttle": prev_eco,
                        "prev_pg_enabled": prev_pg,
                    }
        chords = doc.get("chords_enabled")
        return {
            "easy_mode": easy_out,
            "chords_enabled": chords if type(chords) is bool else None,
            "ignored_exes": list(_extract_valid_exes(doc)),
            "direct_hid_yield_games": _extract_valid_ids(doc, "direct_hid_yield_games"),
            "dismissed_mod_suggestions": _extract_valid_ids(doc, "dismissed_mod_suggestions"),
        }

    def save_easy_mode(
        self,
        *,
        preset: str,
        trigger_strength_pct: int,
        haptics_strength_pct: int,
        auto_adapt: bool,
        prev_eco_throttle: bool | None = None,
        prev_pg_enabled: bool | None = None,
    ) -> None:
        clean_preset = str(preset).strip().lower()
        if clean_preset not in _VALID_PRESETS:
            raise ValueError(f"Unsupported easy preset: {preset!r}")
        trig = _require_pct("trigger_strength_pct", trigger_strength_pct)
        hap = _require_pct("haptics_strength_pct", haptics_strength_pct)
        adapt = _require_bool("auto_adapt", auto_adapt)
        if prev_eco_throttle is not None:
            _require_bool("prev_eco_throttle", prev_eco_throttle)
        if prev_pg_enabled is not None:
            _require_bool("prev_pg_enabled", prev_pg_enabled)
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            doc["easy_mode"] = {
                "preset": clean_preset,
                "trigger_strength_pct": trig,
                "haptics_strength_pct": hap,
                "auto_adapt": adapt,
                "prev_eco_throttle": prev_eco_throttle,
                "prev_pg_enabled": prev_pg_enabled,
            }
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def save_chords_enabled(self, enabled: bool) -> None:
        flag = _require_bool("enabled", enabled)
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            doc["chords_enabled"] = flag
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def get_ignored_exes(self) -> tuple[str, ...]:
        with self._lock:
            return _extract_valid_exes(self._read_doc_locked())

    def add_ignored_exe(self, exe: str) -> tuple[str, ...]:
        clean = _sanitize_exe_name(exe)
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            cur = set(_extract_valid_exes(doc))
            if clean not in cur and len(cur) >= _MAX_IGNORED_EXES:
                raise ValueError(f"ignored_exes cap reached ({_MAX_IGNORED_EXES})")
            cur.add(clean)
            ordered = tuple(sorted(cur))
            doc["ignored_exes"] = list(ordered)
            self._write_doc_locked(doc, is_corrupt=is_corrupt)
            return ordered

    def remove_ignored_exe(self, exe: str) -> tuple[str, ...]:
        if isinstance(exe, str) and exe.strip() == "*":
            self.clear_ignored_exes()
            return ()
        clean = _sanitize_exe_name(exe)
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            cur = set(_extract_valid_exes(doc))
            cur.discard(clean)
            ordered = tuple(sorted(cur))
            doc["ignored_exes"] = list(ordered)
            self._write_doc_locked(doc, is_corrupt=is_corrupt)
            return ordered

    def clear_ignored_exes(self) -> None:
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            doc["ignored_exes"] = []
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def get_direct_hid_yield_games(self) -> frozenset[str]:
        with self._lock:
            return frozenset(_extract_valid_ids(self._read_doc_locked(), "direct_hid_yield_games"))

    def save_direct_hid_yield_games(self, games: Collection[str]) -> None:
        cleaned: set[str] = set()
        for raw in games:
            text = str(raw).strip().lower()
            if text:
                with contextlib.suppress(ValueError):
                    cleaned.add(_sanitize_id(text))
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            doc["direct_hid_yield_games"] = sorted(cleaned)[:_MAX_ID_ITEMS]
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def get_dismissed_mod_suggestions(self) -> frozenset[str]:
        with self._lock:
            return frozenset(
                _extract_valid_ids(self._read_doc_locked(), "dismissed_mod_suggestions")
            )

    def save_dismissed_mod_suggestions(self, ids: Collection[str]) -> None:
        cleaned: set[str] = set()
        for raw in ids:
            text = str(raw).strip().lower()
            if text:
                with contextlib.suppress(ValueError):
                    cleaned.add(_sanitize_id(text))
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            doc["dismissed_mod_suggestions"] = sorted(cleaned)[:_MAX_ID_ITEMS]
            self._write_doc_locked(doc, is_corrupt=is_corrupt)


__all__ = ["EasyPrefsStore"]
