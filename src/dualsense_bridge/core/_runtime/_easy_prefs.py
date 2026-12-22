"""Unified atomic persistence for Simple-mode preferences (Layer 3 runtime)."""
from __future__ import annotations

import contextlib
import json
import logging
import pathlib
import re
import threading
from collections.abc import Collection, Mapping
from typing import Any, Literal

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._fs_guard import read_bounded_regular_text
from dualsense_bridge.paths import default_catalogs_dir

logger = logging.getLogger(__name__)

UiOpenMode = Literal["app_window", "browser"]
HotkeyAction = Literal["pause", "cycle_preset", "toggle_haptics"]

_MAX_PREFS_BYTES = 65_536
_MAX_ID_ITEMS = 256
_MAX_IGNORED_EXES = 128
_VALID_PRESETS: frozenset[str] = frozenset({"auto", "fps", "race", "story", "eco"})
_VALID_UI_OPEN_MODES: frozenset[str] = frozenset({"app_window", "browser"})
DEFAULT_UI_OPEN_MODE: UiOpenMode = "app_window"
HOTKEY_ACTIONS: tuple[HotkeyAction, ...] = ("pause", "cycle_preset", "toggle_haptics")
DEFAULT_GLOBAL_HOTKEYS: dict[str, str] = {
    "pause": "Ctrl+Alt+F9",
    "cycle_preset": "Ctrl+Alt+F10",
    "toggle_haptics": "Ctrl+Alt+F11",
}
_MOD_ALT, _MOD_CONTROL, _MOD_SHIFT, _MOD_NOREPEAT = 0x0001, 0x0002, 0x0004, 0x4000
_HOTKEY_MOD_MAP: dict[str, tuple[int, str]] = {
    "ctrl": (_MOD_CONTROL, "Ctrl"),
    "control": (_MOD_CONTROL, "Ctrl"),
    "alt": (_MOD_ALT, "Alt"),
    "shift": (_MOD_SHIFT, "Shift"),
}
_HOTKEY_VK_MAP: dict[str, tuple[int, str]] = {
    **{f"f{i}": (0x6F + i, f"F{i}") for i in range(1, 13)},
    **{chr(c).lower(): (c, chr(c)) for c in range(ord("A"), ord("Z") + 1)},
    **{str(d): (0x30 + d, str(d)) for d in range(10)},
    "pause": (0x13, "Pause"),
    "insert": (0x2D, "Insert"),
    "home": (0x24, "Home"),
    "end": (0x23, "End"),
    "pageup": (0x21, "PageUp"),
    "pagedown": (0x22, "PageDown"),
}
_FORBIDDEN_HOTKEYS: frozenset[tuple[int, int]] = frozenset(
    {
        (_MOD_ALT, 0x73),  # Alt+F4
        *[(_MOD_CONTROL, ord(ch)) for ch in "CVXAZWQ"],
        *[(_MOD_ALT, 0x30 + d) for d in range(1, 10)],
    }
)
_FALLBACK_HOTKEY_POOL: tuple[str, ...] = (
    "Ctrl+Alt+F9",
    "Ctrl+Alt+F10",
    "Ctrl+Alt+F11",
    "Ctrl+Alt+F12",
    "Ctrl+Alt+F8",
    "Ctrl+Alt+F7",
)


def _has_disallowed_hotkey_char(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in raw)


def parse_global_hotkey(raw: object) -> tuple[int, int, str]:
    """Validate and parse a user-configured Win32 RegisterHotKey combo (no bare/OS-trap keys)."""
    if not isinstance(raw, str) or not raw or _has_disallowed_hotkey_char(raw):
        raise ValueError("Hotkey combo must be a printable ASCII string")
    raw_parts = raw.split("+")
    if any(not p.strip() for p in raw_parts):
        raise ValueError(f"Malformed hotkey combination: {raw!r}")
    parts = [p.strip() for p in raw_parts]
    if len(parts) < 2 or len(parts) > 4:
        raise ValueError(f"Hotkey must have modifiers + key (e.g. Ctrl+Alt+F9), got {raw!r}")
    mods = 0
    seen_mods: set[str] = set()
    for tok in parts[:-1]:
        hit = _HOTKEY_MOD_MAP.get(tok.lower())
        if hit is None:
            raise ValueError(f"Unsupported hotkey modifier: {tok!r}")
        if hit[1] in seen_mods:
            raise ValueError(f"Duplicate hotkey modifier: {tok!r}")
        seen_mods.add(hit[1])
        mods |= hit[0]
    if not (mods & (_MOD_CONTROL | _MOD_ALT)):
        raise ValueError("Hotkey must include Ctrl or Alt modifier")
    vk_hit = _HOTKEY_VK_MAP.get(parts[-1].lower())
    if vk_hit is None:
        raise ValueError(f"Unsupported hotkey key: {parts[-1]!r}")
    vk, key_lbl = vk_hit
    if (mods, vk) in _FORBIDDEN_HOTKEYS:
        raise ValueError(f"Forbidden system hotkey combination: {raw!r}")
    ordered_mods = [m for m in ("Ctrl", "Alt", "Shift") if m in seen_mods]
    canonical = "+".join([*ordered_mods, key_lbl])
    return mods | _MOD_NOREPEAT, vk, canonical


def _extract_desktop_prefs(doc: dict[str, Any]) -> dict[str, Any]:
    raw = doc.get("desktop_prefs")
    src = raw if isinstance(raw, dict) else {}
    raw_mode = str(src.get("ui_open_mode", DEFAULT_UI_OPEN_MODE)).strip().lower()
    open_mode: str = raw_mode if raw_mode in _VALID_UI_OPEN_MODES else DEFAULT_UI_OPEN_MODE
    hk_enabled = src.get("global_hotkeys_enabled") is True
    bindings: dict[str, str] = {}
    used: set[str] = set()
    raw_b = src.get("global_hotkey_bindings")
    if isinstance(raw_b, dict):
        for act in HOTKEY_ACTIONS:
            val = raw_b.get(act)
            if isinstance(val, str):
                with contextlib.suppress(ValueError):
                    _, _, canon = parse_global_hotkey(val)
                    if canon not in used:
                        bindings[act] = canon
                        used.add(canon)
    for act in HOTKEY_ACTIONS:
        if act in bindings:
            continue
        pref_def = DEFAULT_GLOBAL_HOTKEYS[act]
        chosen = (
            pref_def
            if pref_def not in used
            else next(c for c in _FALLBACK_HOTKEY_POOL if c not in used)
        )
        bindings[act] = chosen
        used.add(chosen)
    return {
        "ui_open_mode": open_mode,
        "global_hotkeys_enabled": hk_enabled,
        "global_hotkey_bindings": bindings,
    }
_PRO_FEATURE_SECTIONS: frozenset[str] = frozenset(
    {"power_guardian", "hardware_deck", "trigger_detents", "led_effects", "audio_trigger"}
)
_SAFE_ID_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_lock_for_path = _fg.lock_for_path


def _serialize_bounded_prefs(doc: dict[str, Any]) -> str:
    """Validate depth <= 8, reject NaN/Inf/surrogates, and enforce <= 64 KiB UTF-8 payload."""
    _fg.check_json_depth(doc, max_depth=8)
    try:
        indented = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        if len(indented.encode("utf-8")) <= _MAX_PREFS_BYTES:
            return indented
        compact = json.dumps(
            doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False
        )
        if len(compact.encode("utf-8")) <= _MAX_PREFS_BYTES:
            return compact
    except UnicodeEncodeError as exc:
        raise ValueError("easy_prefs.json contains invalid Unicode surrogate characters") from exc
    raise ValueError(f"easy_prefs.json exceeds {_MAX_PREFS_BYTES}-byte safety cap")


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
    if not _fg.is_safe_exe_basename(cleaned):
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
    """Quarantine a corrupt easy_prefs.json to a non-clobbering .corrupt.bak before overwrite."""
    _fg.quarantine_corrupt_file(target, max_bytes=_MAX_PREFS_BYTES * 2)


def _extract_pro_features(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = doc.get("pro_features")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for sec in _PRO_FEATURE_SECTIONS:
        val = raw.get(sec)
        if isinstance(val, dict):
            out[sec] = dict(val)
    return out


class EasyPrefsStore:
    """Thread-safe atomic JSON preference store at default_catalogs_dir() / 'easy_prefs.json'."""

    def __init__(self, path: pathlib.Path | None = None) -> None:
        self._path = path
        self._swept = False

    @property
    def path(self) -> pathlib.Path:
        if self._path is not None:
            return self._path
        return default_catalogs_dir() / "easy_prefs.json"

    @property
    def _lock(self) -> threading.Lock:
        return _lock_for_path(self.path)

    def _maybe_migrate_legacy_locked(self, target: pathlib.Path) -> dict[str, Any] | None:
        if self._path is not None or target.parent.name.lower() != "catalogs":
            return None
        legacy = target.parent.parent / "easy_prefs.json"
        if (
            not legacy.exists()
            or _fg.has_symlink_or_mount_ancestor(legacy)
            or _fg.is_symlink_or_reparse(legacy)
        ):
            return None
        try:
            raw = read_bounded_regular_text(legacy, max_bytes=_MAX_PREFS_BYTES)
            parsed = _fg.loads_strict_json(raw, max_depth=8)
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            return None
        if not isinstance(parsed, dict):
            return None
        doc = _fg.sanitize_json_extra_utf8(dict(parsed))
        with contextlib.suppress(OSError, ValueError):
            if not (
                _fg.has_symlink_or_mount_ancestor(target) or _fg.is_symlink_or_reparse(target)
            ):
                _fg.atomic_write_text(target, _serialize_bounded_prefs(doc))
        return doc

    def _read_doc_with_corrupt_locked(
        self, *, tolerate_oserror: bool = False
    ) -> tuple[dict[str, Any], bool]:
        target = self.path
        if not self._swept:
            self._swept = True
            with contextlib.suppress(OSError):
                _fg.sweep_orphan_tmp_files(target.parent)
        try:
            if (
                _fg.has_symlink_or_mount_ancestor(target)
                or _fg.is_symlink_or_reparse(target)
            ):
                return {}, False
            if not target.exists():
                migrated = self._maybe_migrate_legacy_locked(target)
                return (migrated, False) if migrated is not None else ({}, False)
            raw = read_bounded_regular_text(target, max_bytes=_MAX_PREFS_BYTES)
            parsed = _fg.loads_strict_json(raw, max_depth=8)
            if isinstance(parsed, dict):
                return _fg.sanitize_json_extra_utf8(dict(parsed)), False
            return {}, True
        except FileNotFoundError:
            return {}, False
        except OSError as exc:
            if tolerate_oserror:
                logger.warning(
                    "Falling back to default easy_prefs due to read error (%s)",
                    type(exc).__name__,
                )
                return {}, False
            raise
        except (UnicodeDecodeError, ValueError, RecursionError):
            return {}, True

    def _read_doc_locked(self) -> dict[str, Any]:
        return self._read_doc_with_corrupt_locked(tolerate_oserror=True)[0]

    def _write_doc_locked(self, doc: dict[str, Any], *, is_corrupt: bool = False) -> None:
        target = self.path
        if _fg.has_symlink_or_mount_ancestor(target) or _fg.is_symlink_or_reparse(target):
            raise OSError("Refusing to write easy_prefs.json through symlink or mount point")
        encoded = _serialize_bounded_prefs(doc)
        if is_corrupt:
            _backup_corrupt_prefs_file(target)
        _fg.atomic_write_text(target, encoded)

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
            "force_profile_games": _extract_valid_ids(doc, "force_profile_games"),
            "dismissed_mod_suggestions": _extract_valid_ids(doc, "dismissed_mod_suggestions"),
            "pro_features": _extract_pro_features(doc),
            "desktop_prefs": _extract_desktop_prefs(doc),
        }

    def get_desktop_prefs(self) -> dict[str, Any]:
        with self._lock:
            return _extract_desktop_prefs(self._read_doc_locked())

    def save_desktop_prefs(
        self,
        *,
        ui_open_mode: str | None = None,
        global_hotkeys_enabled: bool | None = None,
        global_hotkey_bindings: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            cur = _extract_desktop_prefs(doc)
            if ui_open_mode is not None:
                clean_mode = str(ui_open_mode).strip().lower()
                if clean_mode not in _VALID_UI_OPEN_MODES:
                    raise ValueError(f"Unsupported ui_open_mode: {ui_open_mode!r}")
                cur["ui_open_mode"] = clean_mode
            if global_hotkeys_enabled is not None:
                cur["global_hotkeys_enabled"] = _require_bool(
                    "global_hotkeys_enabled", global_hotkeys_enabled
                )
            if global_hotkey_bindings is not None:
                if not isinstance(global_hotkey_bindings, Mapping):
                    raise ValueError("global_hotkey_bindings must be a mapping")
                extra = set(global_hotkey_bindings.keys()) - set(HOTKEY_ACTIONS)
                if extra:
                    raise ValueError(f"Unknown hotkey action(s): {sorted(extra)}")
                merged = dict(cur["global_hotkey_bindings"])
                for act, raw_combo in global_hotkey_bindings.items():
                    _, _, canon = parse_global_hotkey(raw_combo)
                    merged[str(act)] = canon
                if len(set(merged.values())) != len(merged):
                    raise ValueError("Duplicate hotkey combinations are not allowed")
                cur["global_hotkey_bindings"] = merged
            doc["desktop_prefs"] = cur
            self._write_doc_locked(doc, is_corrupt=is_corrupt)
            return dict(cur)

    def save_pro_feature_config(self, section: str, config: dict[str, Any]) -> None:
        if section not in _PRO_FEATURE_SECTIONS:
            raise ValueError(f"Unsupported pro feature section: {section!r}")
        if not isinstance(config, dict):
            raise ValueError("Pro feature config must be a dict")
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            cur = _extract_pro_features(doc)
            cur[section] = dict(config)
            doc["pro_features"] = cur
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def clear_pro_features(self) -> None:
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            if "pro_features" not in doc and not is_corrupt:
                return
            doc.pop("pro_features", None)
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def clear_easy_mode(self) -> None:
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            if "easy_mode" not in doc and not is_corrupt:
                return
            doc.pop("easy_mode", None)
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def clear_chords_enabled(self) -> None:
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            if "chords_enabled" not in doc and not is_corrupt:
                return
            doc.pop("chords_enabled", None)
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def snapshot_raw_bytes(self) -> bytes | None:
        with self._lock:
            _fg.refuse_symlink_or_reparse(self.path, label="easy_prefs.json")
            if not self.path.exists():
                return None
            return _fg.read_bounded_regular_bytes(self.path, max_bytes=_MAX_PREFS_BYTES)

    def restore_raw_bytes(self, raw: bytes | None) -> None:
        with self._lock:
            _fg.refuse_symlink_or_reparse(self.path, label="easy_prefs.json")
            if raw is None:
                if self.path.exists():
                    _fg.unlink_with_retry(self.path, missing_ok=True)
                return
            _fg.atomic_write_bytes(self.path, raw)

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
        if isinstance(games, (str, bytes, bytearray)):
            raise ValueError("direct_hid_yield_games must be a collection of game IDs, not str")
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

    def get_force_profile_games(self) -> frozenset[str]:
        with self._lock:
            return frozenset(_extract_valid_ids(self._read_doc_locked(), "force_profile_games"))

    def save_force_profile_games(self, games: Collection[str]) -> None:
        if isinstance(games, (str, bytes, bytearray)):
            raise ValueError("force_profile_games must be a collection of game IDs, not str")
        cleaned: set[str] = set()
        for raw in games:
            text = str(raw).strip().lower()
            if text:
                with contextlib.suppress(ValueError):
                    cleaned.add(_sanitize_id(text))
        with self._lock:
            doc, is_corrupt = self._read_doc_with_corrupt_locked()
            doc["force_profile_games"] = sorted(cleaned)[:_MAX_ID_ITEMS]
            self._write_doc_locked(doc, is_corrupt=is_corrupt)

    def get_dismissed_mod_suggestions(self) -> frozenset[str]:
        with self._lock:
            return frozenset(
                _extract_valid_ids(self._read_doc_locked(), "dismissed_mod_suggestions")
            )

    def save_dismissed_mod_suggestions(self, ids: Collection[str]) -> None:
        if isinstance(ids, (str, bytes, bytearray)):
            raise ValueError("dismissed_mod_suggestions must be a collection of IDs, not str")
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


def _hydrate_legacy_pro_features(
    engine: Any, pro: dict[str, Any], *, flush: bool, skip_sections: frozenset[str]
) -> None:
    fw2, fw3 = getattr(engine, "_fw2", None), getattr(engine, "_fw3", None)
    for key, fn in (
        ("power_guardian", getattr(fw2, "update_power_guardian_config", None)),
        ("hardware_deck", getattr(fw2, "update_hardware_deck_config", None)),
        ("trigger_detents", getattr(fw3, "update_trigger_detents_config", None)),
        ("led_effects", getattr(fw2, "update_led_effects_config", None)),
    ):
        if key not in skip_sections and callable(fn) and isinstance(cfg := pro.get(key), dict):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                fn(cfg)
    if "audio_trigger" not in skip_sections and isinstance(a2t := pro.get("audio_trigger"), dict):
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            audio = getattr(engine, "_audio", None)
            if not flush and audio is not None and hasattr(audio, "update_audio_trigger_config"):
                mode = str(getattr(engine, "effective_connection_mode", "mock"))
                audio.update_audio_trigger_config(a2t, connection_mode=mode)
                if a2t.get("enabled") is False and (arb := getattr(engine, "_arbiter", None)):
                    arb.clear_layer("AUDIO_TRIGGER")
            elif callable(upd := getattr(engine, "update_audio_trigger_config", None)):
                upd(a2t)


def _hydrate_policy_games(engine: Any, kw: dict[str, Any], *, flush: bool) -> None:
    pol = getattr(engine, "_policy", None)
    tx = getattr(engine, "_transport", None)
    if not flush and pol is not None and tx is not None and hasattr(pol, "apply_connection_policy"):
        pol.apply_connection_policy(
            tx,
            force_override_native=None,
            simulated_connection_mode=None,
            direct_hid_yield_games=kw.get("direct_hid_yield_games"),
            force_profile_games=kw.get("force_profile_games"),
            now=None,
        )
        return
    engine.set_connection_policy(**kw)


def hydrate_engine_prefs(
    engine: Any, *, flush: bool = False, skip_pro_sections: Collection[str] = ()
) -> None:
    """Hydrate persisted Pro-mode feature configs and Easy prefs into a newly initialized engine."""
    try:
        doc = engine.get_easy_prefs_store().load()
    except (OSError, ValueError, RuntimeError):
        doc = {}
    if not isinstance(doc, dict):
        return
    if isinstance(pro := doc.get("pro_features"), dict):
        _hydrate_legacy_pro_features(
            engine, pro, flush=flush, skip_sections=frozenset(skip_pro_sections)
        )
    if type(chords := doc.get("chords_enabled")) is bool:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            fw2 = getattr(engine, "_fw2", None)
            if not flush and fw2 is not None and hasattr(fw2, "update_hardware_deck_config"):
                fw2.update_hardware_deck_config({"chords_enabled": chords})
            else:
                engine.update_hardware_deck_config({"chords_enabled": chords})
    pol_kw: dict[str, Any] = {}
    if isinstance(yield_games := doc.get("direct_hid_yield_games"), list) and yield_games:
        pol_kw["direct_hid_yield_games"] = frozenset(str(g) for g in yield_games)
    if isinstance(force_games := doc.get("force_profile_games"), list) and force_games:
        pol_kw["force_profile_games"] = frozenset(str(g) for g in force_games)
    if pol_kw:
        with contextlib.suppress(OSError, RuntimeError, TypeError, ValueError):
            _hydrate_policy_games(engine, pol_kw, flush=flush)
    if isinstance(doc.get("easy_mode"), dict):
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            engine.get_easy_controller()


__all__ = [
    "DEFAULT_GLOBAL_HOTKEYS",
    "DEFAULT_UI_OPEN_MODE",
    "HOTKEY_ACTIONS",
    "EasyPrefsStore",
    "HotkeyAction",
    "UiOpenMode",
    "hydrate_engine_prefs",
    "parse_global_hotkey",
]
