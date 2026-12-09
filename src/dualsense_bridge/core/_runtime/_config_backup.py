"""Zero-PII portable user configuration backup & restore service (Layer 3)."""

from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Mapping
from typing import Any, Literal

from dualsense_bridge import __version__
from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._easy_prefs import (
    _VALID_PRESETS,
    _sanitize_exe_name,
    _sanitize_id,
)
from dualsense_bridge.core._runtime._pro_settings import (
    PRO_SUBSYSTEM_KEYS,
    apply_pro_settings_live,
    default_pro_settings_document,
    resolve_engine_settings_store,
    snapshot_engine_pro_settings,
    validate_settings_document,
)
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.game_detector import GameCatalogEntry
from dualsense_bridge.core.profiles import BUILTIN_PROFILES, ProfileConfigModel
from dualsense_bridge.mods.catalog import ModCatalogEntry

BACKUP_SCHEMA_VERSION: int = 1
BACKUP_KIND: str = "dualsense_bridge_config_backup"
MAX_BACKUP_BYTES: int = 512 * 1024
MAX_BACKUP_PROFILES: int = 128
MAX_BACKUP_GAMES: int = 256
MAX_BACKUP_MODS: int = 256

BackupImportMode = Literal["merge", "replace"]

_ALLOWED_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "kind",
        "app_version",
        "exported_at",
        "profiles",
        "user_games",
        "user_mods",
        "easy_prefs",
        "pro_settings",
    }
)
_PORTABLE_EASY_KEYS: frozenset[str] = frozenset(
    {
        "easy_mode",
        "chords_enabled",
        "ignored_exes",
        "direct_hid_yield_games",
        "dismissed_mod_suggestions",
    }
)
_FORBIDDEN_BACKUP_TOKENS: tuple[str, ...] = (
    "user_scan_dirs",
    "nexus_api_key",
    "api_key",
    "mac_address",
    "serial",
    "csrf_token",
)


def _check_bundle_size_and_keys(raw: Mapping[str, Any]) -> None:
    if not isinstance(raw, Mapping):
        raise ValueError("Backup bundle must be a JSON object")
    for key in raw:
        if not isinstance(key, str):
            raise ValueError("Backup bundle keys must be strings")
        low = key.strip().lower()
        if any(tok in low for tok in _FORBIDDEN_BACKUP_TOKENS):
            raise ValueError(f"Forbidden key in backup bundle: {key!r}")
    unknown = sorted(set(raw.keys()) - _ALLOWED_BUNDLE_KEYS)
    if unknown:
        raise ValueError(f"Unknown keys in backup bundle: {', '.join(unknown)}")
    encoded = json.dumps(raw, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )
    if len(encoded) > MAX_BACKUP_BYTES:
        raise ValueError(f"Backup bundle exceeds {MAX_BACKUP_BYTES}-byte safety cap")
    _fg.check_json_depth(dict(raw), max_depth=16)
    ver = raw.get("schema_version")
    if type(ver) is not int or ver != BACKUP_SCHEMA_VERSION:
        raise ValueError(f"Unsupported backup schema_version: {ver!r}")
    if raw.get("kind") != BACKUP_KIND:
        raise ValueError(f"Invalid backup bundle kind: {raw.get('kind')!r}")


def _validate_profiles_list(raw: object) -> list[ProfileConfigModel]:
    if not isinstance(raw, list) or len(raw) > MAX_BACKUP_PROFILES:
        raise ValueError(f"profiles must be a list of at most {MAX_BACKUP_PROFILES} items")
    out: list[ProfileConfigModel] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValueError("Each profile entry must be a JSON object")
        prof = ProfileConfigModel.model_validate(dict(item))
        prof.to_output_command()
        folded = prof.id.casefold()
        if folded in seen:
            raise ValueError(f"Duplicate profile id in backup: {prof.id!r}")
        seen.add(folded)
        out.append(prof)
    return out


def _validate_games_list(raw: object) -> list[GameCatalogEntry]:
    if not isinstance(raw, list) or len(raw) > MAX_BACKUP_GAMES:
        raise ValueError(f"user_games must be a list of at most {MAX_BACKUP_GAMES} items")
    out: list[GameCatalogEntry] = []
    seen_ids: set[str] = set()
    seen_exes: set[str] = set()
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValueError("Each user_games entry must be a JSON object")
        entry = GameCatalogEntry.model_validate(dict(item))
        folded = entry.id.casefold()
        if folded in seen_ids:
            raise ValueError(f"Duplicate user_games id in backup: {entry.id!r}")
        exes = [e.lower() for e in entry.exe_names]
        if any(e in seen_exes for e in exes):
            raise ValueError(f"Duplicate executable in backup user_games: {entry.id!r}")
        seen_ids.add(folded)
        seen_exes.update(exes)
        out.append(entry)
    return out


def _validate_mods_list(raw: object) -> list[ModCatalogEntry]:
    if not isinstance(raw, list) or len(raw) > MAX_BACKUP_MODS:
        raise ValueError(f"user_mods must be a list of at most {MAX_BACKUP_MODS} items")
    out: list[ModCatalogEntry] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, Mapping):
            raise ValueError("Each user_mods entry must be a JSON object")
        entry = ModCatalogEntry.model_validate(dict(item))
        folded = entry.id.casefold()
        if folded in seen:
            raise ValueError(f"Duplicate user_mods id in backup: {entry.id!r}")
        seen.add(folded)
        out.append(entry)
    return out


def _validate_easy_mode_dict(raw: object) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError("easy_prefs.easy_mode must be an object or null")
    allowed = {
        "preset",
        "trigger_strength_pct",
        "haptics_strength_pct",
        "auto_adapt",
        "prev_eco_throttle",
        "prev_pg_enabled",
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
        "preset": preset,
        "trigger_strength_pct": trig,
        "haptics_strength_pct": hap,
        "auto_adapt": adapt,
        "prev_eco_throttle": p_eco,
        "prev_pg_enabled": p_pg,
    }


def _validate_easy_prefs(raw: object) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError("easy_prefs must be a JSON object")
    if unknown := sorted(set(raw.keys()) - _PORTABLE_EASY_KEYS):
        raise ValueError(f"Unknown easy_prefs keys: {', '.join(unknown)}")
    out: dict[str, Any] = {}
    if "easy_mode" in raw:
        out["easy_mode"] = _validate_easy_mode_dict(raw["easy_mode"])
    if "chords_enabled" in raw:
        val = raw["chords_enabled"]
        if val is not None and type(val) is not bool:
            raise ValueError("easy_prefs.chords_enabled must be bool or null")
        out["chords_enabled"] = val
    if "ignored_exes" in raw:
        if not isinstance(raw["ignored_exes"], list) or len(raw["ignored_exes"]) > 128:
            raise ValueError("easy_prefs.ignored_exes must be a list of <= 128 items")
        out["ignored_exes"] = sorted({_sanitize_exe_name(x) for x in raw["ignored_exes"]})
    for list_key in ("direct_hid_yield_games", "dismissed_mod_suggestions"):
        if list_key in raw:
            vals = raw[list_key]
            if not isinstance(vals, list) or len(vals) > 256:
                raise ValueError(f"easy_prefs.{list_key} must be a list of <= 256 items")
            out[list_key] = sorted({_sanitize_id(x) for x in vals})
    return out


def _diff_id_sets(
    existing_ids: set[str], incoming_ids: set[str], *, mode: BackupImportMode
) -> dict[str, list[str]]:
    added = sorted(incoming_ids - existing_ids)
    updated = sorted(incoming_ids & existing_ids)
    removed = sorted(existing_ids - incoming_ids) if mode == "replace" else []
    return {"added": added, "updated": updated, "removed": removed}


class ConfigBackupService:
    """Layer-3 Zero-PII export/import coordinator for portable user configuration."""

    def __init__(self, engine: Any, catalog_manager: CatalogManager | None = None) -> None:
        self._engine = engine
        self._catalog = catalog_manager

    def _export_portable_profiles(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for prof in self._engine.list_profiles():
            origin = self._engine.profile_origin(prof.id)
            if origin in ("custom", "builtin_override"):
                out.append(prof.model_dump(mode="json"))
        return sorted(out, key=lambda p: str(p["id"]))

    def _export_easy_prefs(self) -> dict[str, Any]:
        loaded = self._engine.get_easy_prefs_store().load()
        return {k: loaded[k] for k in sorted(_PORTABLE_EASY_KEYS) if k in loaded}

    def export_bundle(self) -> dict[str, Any]:
        """Export all portable user configuration as versioned Zero-PII JSON."""
        user_games = (
            [g.model_dump(mode="json") for g in self._catalog.list_user_games()]
            if self._catalog is not None
            else []
        )
        user_mods = (
            [m.model_dump(mode="json") for m in self._catalog.list_user_mods()]
            if self._catalog is not None
            else []
        )
        return {
            "schema_version": BACKUP_SCHEMA_VERSION,
            "kind": BACKUP_KIND,
            "app_version": __version__,
            "exported_at": round(time.time(), 3),
            "profiles": self._export_portable_profiles(),
            "user_games": user_games,
            "user_mods": user_mods,
            "easy_prefs": self._export_easy_prefs(),
            "pro_settings": snapshot_engine_pro_settings(self._engine),
        }

    def _validate_bundle(
        self, raw_bundle: Mapping[str, Any], *, mode: BackupImportMode
    ) -> tuple[
        list[ProfileConfigModel],
        list[GameCatalogEntry],
        list[ModCatalogEntry],
        dict[str, Any],
        dict[str, Any],
    ]:
        _check_bundle_size_and_keys(raw_bundle)
        profs = _validate_profiles_list(raw_bundle.get("profiles", []))
        games = _validate_games_list(raw_bundle.get("user_games", []))
        mods = _validate_mods_list(raw_bundle.get("user_mods", []))
        easy = _validate_easy_prefs(raw_bundle.get("easy_prefs"))
        raw_pro = raw_bundle.get("pro_settings")
        pro = validate_settings_document(raw_pro) if isinstance(raw_pro, Mapping) else {}
        if raw_pro is not None and not isinstance(raw_pro, Mapping):
            raise ValueError("pro_settings must be a JSON object")
        if self._catalog is not None:
            self._catalog.import_user_entries(
                games, mods, replace=(mode == "replace"), dry_run=True
            )
        return profs, games, mods, easy, pro

    def _build_diff(
        self,
        profs: list[ProfileConfigModel],
        games: list[GameCatalogEntry],
        mods: list[ModCatalogEntry],
        easy: dict[str, Any],
        pro: dict[str, Any],
        *,
        mode: BackupImportMode,
    ) -> dict[str, Any]:
        cur_p = {p["id"] for p in self._export_portable_profiles()}
        cur_g = {g.id for g in self._catalog.list_user_games()} if self._catalog else set()
        cur_m = {m.id for m in self._catalog.list_user_mods()} if self._catalog else set()
        cur_easy = self._export_easy_prefs()
        cur_pro = snapshot_engine_pro_settings(self._engine)
        changed_easy = sorted(k for k, v in easy.items() if cur_easy.get(k) != v)
        changed_pro = sorted(
            k
            for k in ("default_profile_id", *PRO_SUBSYSTEM_KEYS)
            if k in pro and cur_pro.get(k) != pro[k]
        )
        return {
            "profiles": _diff_id_sets(cur_p, {p.id for p in profs}, mode=mode),
            "user_games": _diff_id_sets(cur_g, {g.id for g in games}, mode=mode),
            "user_mods": _diff_id_sets(cur_m, {m.id for m in mods}, mode=mode),
            "easy_prefs": {"changed_keys": changed_easy},
            "pro_settings": {"changed_sections": changed_pro},
        }

    def _apply_profiles(self, profs: list[ProfileConfigModel], mode: BackupImportMode) -> None:
        incoming_ids = {p.id for p in profs}
        if mode == "replace":
            for existing in list(self._engine.list_profiles()):
                orig = self._engine.profile_origin(existing.id)
                if existing.id in incoming_ids:
                    continue
                if orig == "custom":
                    self._engine.delete_custom_profile(existing.id)
                elif orig == "builtin_override" and existing.id in BUILTIN_PROFILES:
                    self._engine.reset_builtin_profile(existing.id)
        for prof in profs:
            self._engine.save_custom_profile(prof)

    def _hydrate_live_easy_prefs(self, easy: dict[str, Any], mode: BackupImportMode) -> None:
        chords = easy.get("chords_enabled")
        if type(chords) is bool:
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                self._engine.update_hardware_deck_config({"chords_enabled": chords})
        if "direct_hid_yield_games" in easy or mode == "replace":
            store = self._engine.get_easy_prefs_store()
            yield_set = store.get_direct_hid_yield_games()
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                self._engine.set_connection_policy(direct_hid_yield_games=yield_set)
        if isinstance(easy.get("easy_mode"), dict):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                ctrl = self._engine.get_easy_controller()
                if hasattr(ctrl, "rehydrate_from_prefs"):
                    ctrl.rehydrate_from_prefs(clear_missing_yield=(mode == "replace"))
        elif mode == "replace":
            ctrl = getattr(self._engine, "_easy_ctrl", None)
            if ctrl is not None and hasattr(ctrl, "reset_local_state_without_haptics"):
                ctrl.reset_local_state_without_haptics()

    def _apply_easy_prefs(self, easy: dict[str, Any], mode: BackupImportMode) -> None:
        store = self._engine.get_easy_prefs_store()
        if mode == "replace":
            store.clear_pro_features()
        if isinstance(em := easy.get("easy_mode"), dict):
            store.save_easy_mode(
                preset=em["preset"],
                trigger_strength_pct=em["trigger_strength_pct"],
                haptics_strength_pct=em["haptics_strength_pct"],
                auto_adapt=em["auto_adapt"],
                prev_eco_throttle=em.get("prev_eco_throttle"),
                prev_pg_enabled=em.get("prev_pg_enabled"),
            )
        elif mode == "replace":
            store.clear_easy_mode()
        if isinstance(easy.get("chords_enabled"), bool):
            store.save_chords_enabled(easy["chords_enabled"])
        elif mode == "replace":
            store.clear_chords_enabled()
        if "ignored_exes" in easy:
            if mode == "replace":
                store.clear_ignored_exes()
            for exe in easy["ignored_exes"]:
                store.add_ignored_exe(exe)
        elif mode == "replace":
            store.clear_ignored_exes()
        if "direct_hid_yield_games" in easy:
            cur_y = set() if mode == "replace" else set(store.get_direct_hid_yield_games())
            store.save_direct_hid_yield_games(cur_y | set(easy["direct_hid_yield_games"]))
        elif mode == "replace":
            store.save_direct_hid_yield_games(())
        if "dismissed_mod_suggestions" in easy:
            cur_d = set() if mode == "replace" else set(store.get_dismissed_mod_suggestions())
            store.save_dismissed_mod_suggestions(cur_d | set(easy["dismissed_mod_suggestions"]))
        elif mode == "replace":
            store.save_dismissed_mod_suggestions(())
        self._hydrate_live_easy_prefs(easy, mode)

    def _apply_pro_settings(self, pro: dict[str, Any], mode: BackupImportMode) -> None:
        store = resolve_engine_settings_store(self._engine)
        if mode == "replace":
            full = {
                **default_pro_settings_document(),
                **{k: v for k, v in pro.items() if k != "schema_version"},
            }
            store.save_snapshot(full, preserve_extras=False)
            apply_pro_settings_live(self._engine, full)
            return
        if not pro:
            cur_id = getattr(self._engine, "default_profile_id", None)
            if isinstance(cur_id, str) and cur_id:
                apply_pro_settings_live(self._engine, {"default_profile_id": cur_id})
            return
        merged = {**store.load(), **{k: v for k, v in pro.items() if k != "schema_version"}}
        store.save_snapshot(merged, preserve_extras=True)
        apply_pro_settings_live(self._engine, merged)

    def _capture_rollback_state(self) -> dict[str, Any]:
        pro_store = resolve_engine_settings_store(self._engine)
        easy_store = self._engine.get_easy_prefs_store()
        easy_ctrl = getattr(self._engine, "_easy_ctrl", None)
        return {
            "profs": [
                self._engine.get_profile(str(p["id"])) for p in self._export_portable_profiles()
            ],
            "games": self._catalog.list_user_games() if self._catalog is not None else [],
            "mods": self._catalog.list_user_mods() if self._catalog is not None else [],
            "pro_live": snapshot_engine_pro_settings(self._engine),
            "pro_files": pro_store.snapshot_raw_files(),
            "easy_raw": easy_store.snapshot_raw_bytes(),
            "yield_games": frozenset(self._engine._direct_hid_yield_games),
            "easy_state": easy_ctrl.get_state() if easy_ctrl is not None else None,
        }

    def _rollback_apply(self, snap: dict[str, Any]) -> None:
        with contextlib.suppress(OSError, ValueError, RuntimeError, KeyError):
            self._apply_profiles(snap["profs"], "replace")
        if self._catalog is not None:
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                self._catalog.import_user_entries(snap["games"], snap["mods"], replace=True)
        pro_store = resolve_engine_settings_store(self._engine)
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            main_raw, bak_raw = snap["pro_files"]
            pro_store.restore_raw_files(main_raw, bak_raw)
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            apply_pro_settings_live(self._engine, snap["pro_live"])
        easy_store = self._engine.get_easy_prefs_store()
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            easy_store.restore_raw_bytes(snap["easy_raw"])
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            self._engine.set_connection_policy(direct_hid_yield_games=snap["yield_games"])
        easy_ctrl = getattr(self._engine, "_easy_ctrl", None)
        if easy_ctrl is not None and snap["easy_state"] is not None:
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                easy_ctrl.restore_local_state(snap["easy_state"])

    def import_bundle(
        self,
        raw_bundle: Mapping[str, Any],
        *,
        mode: BackupImportMode = "merge",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Validate fail-closed, compute diff preview, and optionally apply backup atomically."""
        if mode not in ("merge", "replace"):
            raise ValueError(f"mode must be 'merge' or 'replace', got {mode!r}")
        if type(dry_run) is not bool:
            raise ValueError(f"dry_run must be bool, got {type(dry_run).__name__}")
        profs, games, mods, easy, pro = self._validate_bundle(raw_bundle, mode=mode)
        diff = self._build_diff(profs, games, mods, easy, pro, mode=mode)
        if not dry_run:
            rb_snap = self._capture_rollback_state()
            try:
                self._apply_profiles(profs, mode)
                if self._catalog is not None:
                    self._catalog.import_user_entries(games, mods, replace=(mode == "replace"))
                self._apply_pro_settings(pro, mode)
                self._apply_easy_prefs(easy, mode)
            except BaseException:
                self._rollback_apply(rb_snap)
                raise
        return {
            "mode": mode,
            "dry_run": dry_run,
            "applied": not dry_run,
            "diff": diff,
            "counts": {
                "profiles": len(profs),
                "user_games": len(games),
                "user_mods": len(mods),
            },
        }


__all__ = [
    "BACKUP_KIND",
    "BACKUP_SCHEMA_VERSION",
    "MAX_BACKUP_BYTES",
    "BackupImportMode",
    "ConfigBackupService",
]
