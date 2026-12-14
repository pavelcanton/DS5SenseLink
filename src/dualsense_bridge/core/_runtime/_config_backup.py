"""Zero-PII portable user configuration backup & restore service (Layer 3)."""

from __future__ import annotations

import contextlib
import json
import threading
import time
import weakref
from collections.abc import Mapping
from typing import Any, Literal

from dualsense_bridge import __version__
from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._easy_prefs import (
    _VALID_PRESETS,
    _extract_valid_exes,
    _extract_valid_ids,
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
from dualsense_bridge.core._runtime._profile_overrides import (
    sync_effective_profile_overrides,
)
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.game_detector import GameCatalogEntry
from dualsense_bridge.core.profiles import BUILTIN_PROFILES, ArbitrationSlot, ProfileConfigModel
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
        "force_profile_games",
        "dismissed_mod_suggestions",
    }
)
_EASY_LIST_KEYS: tuple[str, ...] = (
    "ignored_exes",
    "direct_hid_yield_games",
    "force_profile_games",
    "dismissed_mod_suggestions",
)
_ENGINE_LOCKS_GUARD = threading.Lock()
_ENGINE_LOCKS: weakref.WeakKeyDictionary[Any, threading.RLock] = weakref.WeakKeyDictionary()
_FALLBACK_BACKUP_LOCK = threading.RLock()


def _engine_backup_lock(engine: Any) -> threading.RLock:
    with _ENGINE_LOCKS_GUARD:
        try:
            lock = _ENGINE_LOCKS.get(engine)
            if lock is None:
                lock = threading.RLock()
                _ENGINE_LOCKS[engine] = lock
            return lock
        except TypeError:
            return _FALLBACK_BACKUP_LOCK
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
    for list_key in ("direct_hid_yield_games", "force_profile_games", "dismissed_mod_suggestions"):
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
            try:
                origin = self._engine.profile_origin(prof.id)
            except KeyError:
                continue
            if origin in ("custom", "builtin_override"):
                out.append(prof.model_dump(mode="json"))
        return sorted(out, key=lambda p: str(p["id"]))

    def _export_easy_prefs(self, *, tolerate_corrupt: bool = False) -> dict[str, Any]:
        try:
            loaded = self._engine.get_easy_prefs_store().load()
        except ValueError:
            if not tolerate_corrupt:
                raise
            return {}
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

    def _validate_merge_caps(self, easy: dict[str, Any]) -> None:
        store = self._engine.get_easy_prefs_store()
        if "ignored_exes" in easy:
            merged_ign = set(store.get_ignored_exes()) | set(easy["ignored_exes"])
            if len(merged_ign) > 128:
                raise ValueError("Merged easy_prefs.ignored_exes exceeds 128-item cap")
        getters = (
            ("direct_hid_yield_games", store.get_direct_hid_yield_games),
            ("force_profile_games", store.get_force_profile_games),
            ("dismissed_mod_suggestions", store.get_dismissed_mod_suggestions),
        )
        for key, getter in getters:
            if key in easy:
                merged = set(getter()) | set(easy[key])
                if len(merged) > 256:
                    raise ValueError(f"Merged easy_prefs.{key} exceeds 256-item cap")

    def _validate_profile_store_collisions(
        self, profs: list[ProfileConfigModel], *, mode: BackupImportMode
    ) -> None:
        builtin_by_folded = {k.casefold(): k for k in BUILTIN_PROFILES}
        existing_by_folded = (
            {p.id.casefold(): p.id for p in self._engine.list_profiles()}
            if mode == "merge"
            else {}
        )
        for prof in profs:
            folded = prof.id.casefold()
            if (b_id := builtin_by_folded.get(folded)) is not None and b_id != prof.id:
                raise ValueError(
                    f"Case-colliding profile id {prof.id!r} conflicts with built-in {b_id!r}"
                )
            if (e_id := existing_by_folded.get(folded)) is not None and e_id != prof.id:
                raise ValueError(
                    f"Case-colliding profile id {prof.id!r} conflicts with existing {e_id!r}"
                )

    def _validate_default_profile_ref(
        self, profs: list[ProfileConfigModel], pro: dict[str, Any], *, mode: BackupImportMode
    ) -> None:
        if "default_profile_id" not in pro:
            return
        ref = str(pro["default_profile_id"]).strip()
        valid_ids = set(BUILTIN_PROFILES) | {p.id for p in profs}
        if mode == "merge":
            valid_ids |= {p.id for p in self._engine.list_profiles()}
        if ref not in valid_ids:
            raise ValueError(
                f"pro_settings.default_profile_id {pro['default_profile_id']!r} "
                "does not exist in resulting profiles"
            )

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
        self._validate_profile_store_collisions(profs, mode=mode)
        games = _validate_games_list(raw_bundle.get("user_games", []))
        mods = _validate_mods_list(raw_bundle.get("user_mods", []))
        easy = _validate_easy_prefs(raw_bundle.get("easy_prefs"))
        raw_pro = raw_bundle.get("pro_settings")
        if raw_pro is not None and not isinstance(raw_pro, Mapping):
            raise ValueError("pro_settings must be a JSON object")
        pro = validate_settings_document(raw_pro) if isinstance(raw_pro, Mapping) else {}
        if mode == "merge":
            self._validate_merge_caps(easy)
        self._validate_default_profile_ref(profs, pro, mode=mode)
        if self._catalog is not None:
            self._catalog.import_user_entries(
                games, mods, replace=(mode == "replace"), dry_run=True
            )
        return profs, games, mods, easy, pro

    def _diff_easy_keys(
        self, cur_easy: dict[str, Any], easy: dict[str, Any], *, mode: BackupImportMode
    ) -> list[str]:
        changed: list[str] = []
        if mode == "replace":
            for key in sorted(_PORTABLE_EASY_KEYS):
                if key in _EASY_LIST_KEYS:
                    if sorted(cur_easy.get(key) or ()) != sorted(easy.get(key) or ()):
                        changed.append(key)
                else:
                    eff = easy.get(key) if easy.get(key) is not None else None
                    if cur_easy.get(key) != eff:
                        changed.append(key)
            return changed
        for key, val in sorted(easy.items()):
            if key in _EASY_LIST_KEYS:
                cur_set = set(cur_easy.get(key) or ())
                if not set(val).issubset(cur_set):
                    changed.append(key)
            elif val is not None and cur_easy.get(key) != val:
                changed.append(key)
        return changed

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
        cur_easy = self._export_easy_prefs(tolerate_corrupt=(mode == "replace"))
        cur_pro = snapshot_engine_pro_settings(self._engine)
        changed_easy = self._diff_easy_keys(cur_easy, easy, mode=mode)
        if mode == "replace":
            eff_pro = {
                **default_pro_settings_document(),
                **{k: v for k, v in pro.items() if k != "schema_version"},
            }
            changed_pro = sorted(
                k for k in ("default_profile_id", *PRO_SUBSYSTEM_KEYS)
                if cur_pro.get(k) != eff_pro.get(k)
            )
        else:
            changed_pro = sorted(
                k for k in ("default_profile_id", *PRO_SUBSYSTEM_KEYS)
                if k in pro and cur_pro.get(k) != pro[k]
            )
        return {
            "profiles": _diff_id_sets(cur_p, {p.id for p in profs}, mode=mode),
            "user_games": _diff_id_sets(cur_g, {g.id for g in games}, mode=mode),
            "user_mods": _diff_id_sets(cur_m, {m.id for m in mods}, mode=mode),
            "easy_prefs": {"changed_keys": changed_easy},
            "pro_settings": {"changed_sections": changed_pro},
        }

    def _refresh_active_game_profile(
        self, incoming_ids: set[str], mode: BackupImportMode
    ) -> None:
        pol = getattr(self._engine, "_policy", None)
        if pol is None:
            return
        should_flush = False
        with contextlib.suppress(KeyError, OSError, RuntimeError, ValueError):
            with getattr(pol, "lock", contextlib.nullcontext()):
                ag = getattr(pol, "active_game", None)
                ag_pid = getattr(ag, "profile_id", None)
                if (
                    ag is not None
                    and isinstance(ag_pid, str)
                    and (mode == "replace" or ag_pid in incoming_ids)
                ):
                    tx_mode = pol.effective_connection_mode(
                        getattr(self._engine, "_transport", None)
                    )
                    pol.apply_yield_and_game_layer(ag, connection_mode=tx_mode, now=None)
                    sync_effective_profile_overrides(self._engine)
                    should_flush = True
            if should_flush and callable(flush := getattr(self._engine, "flush_output", None)):
                flush(note="backup_game_profile")

    def _prune_replaced_profiles(
        self, incoming_ids: set[str], *, preserve_manual_lab: bool = False, flush: bool = True
    ) -> None:
        direct_store = (
            getattr(self._engine, "_profiles", None)
            if (preserve_manual_lab or not flush)
            else None
        )
        del_fn = (
            direct_store.delete_custom
            if (direct_store is not None and callable(getattr(direct_store, "delete_custom", None)))
            else self._engine.delete_custom_profile
        )
        reset_fn = (
            direct_store.reset_builtin
            if (direct_store is not None and callable(getattr(direct_store, "reset_builtin", None)))
            else self._engine.reset_builtin_profile
        )
        for existing in list(self._engine.list_profiles()):
            if existing.id in incoming_ids:
                continue
            try:
                orig = self._engine.profile_origin(existing.id)
            except KeyError:
                continue
            if orig == "custom":
                with contextlib.suppress(KeyError):
                    del_fn(existing.id)
            elif orig == "builtin_override" and existing.id in BUILTIN_PROFILES:
                with contextlib.suppress(KeyError):
                    reset_fn(existing.id)

    def _refresh_default_slot_in_place(self, profile_id: str, *, flush: bool = True) -> None:
        with contextlib.suppress(KeyError, OSError, RuntimeError, ValueError):
            prof = self._engine.get_profile(profile_id)
            pol = getattr(self._engine, "_policy", None)
            arb = getattr(self._engine, "_arbiter", None)
            with getattr(pol, "lock", contextlib.nullcontext()):
                if arb is not None and hasattr(arb, "_lock") and hasattr(arb, "_slots"):
                    with arb._lock:
                        arb._slots["DEFAULT"] = ArbitrationSlot(
                            source="DEFAULT",
                            label=prof.id,
                            command=prof.to_output_command(),
                            expires_at=None,
                            explicit_led_brightness=None,
                        )
                self._engine._default_profile_id = prof.id
                fw3 = getattr(self._engine, "_fw3", None)
                if fw3 is not None and callable(getattr(fw3, "sync_primary_slot_profile", None)):
                    fw3.sync_primary_slot_profile(prof.id)
                sync_effective_profile_overrides(self._engine)
            if flush:
                flush_fn = getattr(self._engine, "_flush_output_safe", None) or getattr(
                    self._engine, "flush_output", None
                )
                if callable(flush_fn):
                    flush_fn(note="backup_default_profile")

    def _apply_profiles(
        self,
        profs: list[ProfileConfigModel],
        mode: BackupImportMode,
        *,
        preserve_manual_lab: bool = False,
        flush: bool = True,
    ) -> None:
        incoming_ids = {p.id for p in profs}
        if mode == "replace":
            self._prune_replaced_profiles(
                incoming_ids, preserve_manual_lab=preserve_manual_lab, flush=flush
            )
        for prof in profs:
            self._engine.save_custom_profile(prof)
        cur_def = getattr(self._engine, "default_profile_id", None)
        if isinstance(cur_def, str) and cur_def in incoming_ids:
            if mode == "merge" or preserve_manual_lab:
                self._refresh_default_slot_in_place(cur_def, flush=flush)
            else:
                with contextlib.suppress(KeyError, OSError, RuntimeError):
                    self._engine.select_profile(cur_def)
        if flush:
            self._refresh_active_game_profile(incoming_ids, mode)

    def _hydrate_live_easy_prefs(self, easy: dict[str, Any], mode: BackupImportMode) -> None:
        chords = easy.get("chords_enabled")
        if type(chords) is bool:
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                self._engine.update_hardware_deck_config({"chords_enabled": chords})
        store = self._engine.get_easy_prefs_store()
        if "direct_hid_yield_games" in easy or "force_profile_games" in easy or mode == "replace":
            kw: dict[str, Any] = {}
            if "direct_hid_yield_games" in easy or mode == "replace":
                kw["direct_hid_yield_games"] = store.get_direct_hid_yield_games()
            if "force_profile_games" in easy or mode == "replace":
                kw["force_profile_games"] = store.get_force_profile_games()
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                self._engine.set_connection_policy(**kw)
        if "dismissed_mod_suggestions" in easy or mode == "replace":
            chains = getattr(self._engine, "_auto_chains", None)
            if chains is not None and hasattr(chains, "_dismissed_mod_suggestions"):
                with contextlib.suppress(OSError, RuntimeError, ValueError):
                    fresh_dismissed = set(store.get_dismissed_mod_suggestions())
                    with getattr(chains, "_lock", contextlib.nullcontext()):
                        chains._dismissed_mod_suggestions = fresh_dismissed
        if isinstance(easy.get("easy_mode"), dict):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                ctrl = self._engine.get_easy_controller()
                if hasattr(ctrl, "rehydrate_from_prefs"):
                    ctrl.rehydrate_from_prefs(clear_missing_yield=(mode == "replace"))
        elif mode == "replace":
            ctrl = getattr(self._engine, "_easy_ctrl", None)
            if ctrl is not None and hasattr(ctrl, "reset_local_state_without_haptics"):
                ctrl.reset_local_state_without_haptics()

    @staticmethod
    def _merge_easy_list_key(
        doc: dict[str, Any], easy: dict[str, Any], key: str, mode: BackupImportMode
    ) -> None:
        if key not in easy:
            if mode == "replace":
                doc[key] = []
            return
        if mode == "replace":
            existing_vals: set[str] = set()
        elif key == "ignored_exes":
            existing_vals = set(_extract_valid_exes(doc))
        else:
            existing_vals = set(_extract_valid_ids(doc, key))
        merged = sorted(existing_vals | set(easy[key]))
        cap = 128 if key == "ignored_exes" else 256
        if len(merged) > cap:
            raise ValueError(f"Merged easy_prefs.{key} exceeds {cap}-item cap")
        doc[key] = merged

    def _apply_easy_prefs(self, easy: dict[str, Any], mode: BackupImportMode) -> None:
        store = self._engine.get_easy_prefs_store()
        with store._lock:
            doc, is_corrupt = store._read_doc_with_corrupt_locked()
            if mode == "replace":
                doc.pop("pro_features", None)
            if isinstance(em := easy.get("easy_mode"), dict):
                doc["easy_mode"] = {
                    "preset": em["preset"],
                    "trigger_strength_pct": em["trigger_strength_pct"],
                    "haptics_strength_pct": em["haptics_strength_pct"],
                    "auto_adapt": em["auto_adapt"],
                    "prev_eco_throttle": em.get("prev_eco_throttle"),
                    "prev_pg_enabled": em.get("prev_pg_enabled"),
                }
            elif mode == "replace":
                doc.pop("easy_mode", None)
            if isinstance(easy.get("chords_enabled"), bool):
                doc["chords_enabled"] = easy["chords_enabled"]
            elif mode == "replace":
                doc.pop("chords_enabled", None)
            for key in _EASY_LIST_KEYS:
                self._merge_easy_list_key(doc, easy, key, mode)
            store._write_doc_locked(doc, is_corrupt=is_corrupt)
        self._hydrate_live_easy_prefs(easy, mode)

    def _sync_active_profile_locked(self) -> None:
        pol = getattr(self._engine, "_policy", None)
        with getattr(pol, "lock", contextlib.nullcontext()):
            sync_effective_profile_overrides(self._engine)

    def _apply_pro_settings(self, pro: dict[str, Any], mode: BackupImportMode) -> dict[str, Any]:
        store = resolve_engine_settings_store(self._engine)
        if mode == "replace":
            full = {
                **default_pro_settings_document(),
                **{k: v for k, v in pro.items() if k != "schema_version"},
            }
            store.save_snapshot(full, preserve_extras=False)
            apply_pro_settings_live(self._engine, full, select_default=True)
            self._sync_active_profile_locked()
            return full
        if not pro:
            self._sync_active_profile_locked()
            return {}
        incoming_pro = {k: v for k, v in pro.items() if k != "schema_version"}
        merged = {**store.load(), **incoming_pro}
        store.save_snapshot(merged, preserve_extras=True)
        cur_def = getattr(self._engine, "default_profile_id", None)
        inc_def = incoming_pro.get("default_profile_id")
        def_changed = isinstance(inc_def, str) and inc_def != cur_def
        apply_pro_settings_live(self._engine, incoming_pro, select_default=def_changed)
        self._sync_active_profile_locked()
        return merged

    def _reconcile_post_easy_pro_state(
        self,
        easy: dict[str, Any],
        pro: dict[str, Any],
        applied_pro: dict[str, Any],
        mode: BackupImportMode,
    ) -> None:
        em = easy.get("easy_mode")
        if not isinstance(em, dict):
            return
        preset = em.get("preset")
        reapply: dict[str, Any] = {}
        if preset == "auto" and applied_pro:
            if "haptics" in pro and "haptics" in applied_pro:
                reapply["haptics"] = applied_pro["haptics"]
            if "connection_policy" in pro and "connection_policy" in applied_pro:
                reapply["connection_policy"] = applied_pro["connection_policy"]
        if (
            preset != "eco"
            and applied_pro
            and ("power_guardian" in pro or mode == "replace")
            and "power_guardian" in applied_pro
        ):
            reapply["power_guardian"] = applied_pro["power_guardian"]
        if reapply:
            apply_pro_settings_live(self._engine, reapply, select_default=False)
        if preset == "auto":
            self._sync_active_profile_locked()

    def _capture_live_runtime_rollback(self) -> dict[str, Any]:
        pol = getattr(self._engine, "_policy", None)
        with getattr(pol, "lock", contextlib.nullcontext()):
            yield_games = frozenset(self._engine._direct_hid_yield_games)
            force_games = frozenset(getattr(pol, "force_profile_games", ())) if pol else frozenset()
        chains = getattr(self._engine, "_auto_chains", None)
        dismissed_mods: frozenset[str] | None = None
        if chains is not None and hasattr(chains, "_dismissed_mod_suggestions"):
            with getattr(chains, "_lock", contextlib.nullcontext()):
                dismissed_mods = frozenset(chains._dismissed_mod_suggestions)
        easy_ctrl = getattr(self._engine, "_easy_ctrl", None)
        easy_meta: tuple[bool | None, bool | None] | None = None
        if easy_ctrl is not None and hasattr(easy_ctrl, "_lock"):
            with easy_ctrl._lock:
                easy_meta = (
                    getattr(easy_ctrl, "_prev_eco_throttle", None),
                    getattr(easy_ctrl, "_prev_pg_enabled", None),
                )
        manual_slot: Any = None
        manual_restore_slot: Any = None
        arb = getattr(self._engine, "_arbiter", None)
        if arb is not None and hasattr(arb, "_lock") and hasattr(arb, "_slots"):
            with arb._lock:
                manual_slot = arb._slots.get("MANUAL_LAB")
                if hasattr(arb, "_restore_slots"):
                    manual_restore_slot = arb._restore_slots.get("MANUAL_LAB")
        audio = getattr(self._engine, "_audio", None)
        live_hap = getattr(audio, "haptics_config", None)
        hap_base = getattr(self._engine, "_haptics_baseline", None)
        return {
            "yield_games": yield_games,
            "force_games": force_games,
            "dismissed_mods": dismissed_mods,
            "easy_state": easy_ctrl.get_state() if easy_ctrl is not None else None,
            "easy_meta": easy_meta,
            "manual_slot": manual_slot,
            "manual_restore_slot": manual_restore_slot,
            "live_haptics_cfg": live_hap,
            "haptics_baseline": hap_base,
        }

    def _capture_rollback_state(self, *, mode: BackupImportMode = "merge") -> dict[str, Any]:
        pro_store = resolve_engine_settings_store(self._engine)
        easy_store = self._engine.get_easy_prefs_store()
        pro_corrupt = easy_corrupt = False
        try:
            pro_files = pro_store.snapshot_raw_files()
        except ValueError:
            if mode != "replace":
                raise
            pro_files, pro_corrupt = (None, None), True
        try:
            easy_raw = easy_store.snapshot_raw_bytes()
        except ValueError:
            if mode != "replace":
                raise
            easy_raw, easy_corrupt = None, True
        profs: list[ProfileConfigModel] = []
        for p in self._export_portable_profiles():
            with contextlib.suppress(KeyError):
                profs.append(self._engine.get_profile(str(p["id"])))
        return {
            "profs": profs,
            "games": self._catalog.list_user_games() if self._catalog is not None else [],
            "mods": self._catalog.list_user_mods() if self._catalog is not None else [],
            "pro_live": snapshot_engine_pro_settings(self._engine),
            "pro_files": pro_files,
            "pro_corrupt": pro_corrupt,
            "easy_raw": easy_raw,
            "easy_corrupt": easy_corrupt,
            **self._capture_live_runtime_rollback(),
        }

    def _restore_manual_lab_slots(self, snap: dict[str, Any]) -> None:
        arb = getattr(self._engine, "_arbiter", None)
        if arb is None or not (hasattr(arb, "_lock") and hasattr(arb, "_slots")):
            return
        with arb._lock:
            if snap.get("manual_slot") is not None:
                arb._slots["MANUAL_LAB"] = snap["manual_slot"]
            else:
                arb._slots.pop("MANUAL_LAB", None)
            if hasattr(arb, "_restore_slots"):
                if snap.get("manual_restore_slot") is not None:
                    arb._restore_slots["MANUAL_LAB"] = snap["manual_restore_slot"]
                else:
                    arb._restore_slots.pop("MANUAL_LAB", None)

    def _restore_live_runtime_rollback(self, snap: dict[str, Any]) -> None:
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            pol = getattr(self._engine, "_policy", None)
            if pol is not None and callable(getattr(pol, "apply_connection_policy", None)):
                pol.apply_connection_policy(
                    getattr(self._engine, "_transport", None),
                    force_override_native=None,
                    simulated_connection_mode=None,
                    direct_hid_yield_games=snap["yield_games"],
                    force_profile_games=snap.get("force_games", frozenset()),
                    now=None,
                )
            else:
                self._engine.set_connection_policy(
                    direct_hid_yield_games=snap["yield_games"],
                    force_profile_games=snap.get("force_games", frozenset()),
                )
        chains = getattr(self._engine, "_auto_chains", None)
        if (
            chains is not None
            and snap.get("dismissed_mods") is not None
            and hasattr(chains, "_dismissed_mod_suggestions")
        ):
            with getattr(chains, "_lock", contextlib.nullcontext()):
                chains._dismissed_mod_suggestions = set(snap["dismissed_mods"])
        easy_ctrl = getattr(self._engine, "_easy_ctrl", None)
        if easy_ctrl is not None and snap["easy_state"] is not None:
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                easy_ctrl.restore_local_state(snap["easy_state"])
                if isinstance(em_meta := snap.get("easy_meta"), tuple) and hasattr(
                    easy_ctrl, "_lock"
                ):
                    with easy_ctrl._lock:
                        easy_ctrl._prev_eco_throttle, easy_ctrl._prev_pg_enabled = em_meta
        elif easy_ctrl is not None and hasattr(easy_ctrl, "reset_local_state_without_haptics"):
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                easy_ctrl.reset_local_state_without_haptics()
        self._restore_manual_lab_slots(snap)

    def _rollback_apply(self, snap: dict[str, Any]) -> None:
        self._restore_manual_lab_slots(snap)
        with contextlib.suppress(OSError, ValueError, RuntimeError, KeyError):
            self._apply_profiles(snap["profs"], "replace", preserve_manual_lab=True, flush=False)
        if self._catalog is not None:
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                self._catalog.import_user_entries(snap["games"], snap["mods"], replace=True)
        if not snap.get("pro_corrupt"):
            pro_store = resolve_engine_settings_store(self._engine)
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                main_raw, bak_raw = snap["pro_files"]
                pro_store.restore_raw_files(main_raw, bak_raw)
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            apply_pro_settings_live(
                self._engine, snap["pro_live"], select_default=False, flush=False
            )
            def_id = snap["pro_live"].get("default_profile_id")
            if isinstance(def_id, str) and def_id:
                self._refresh_default_slot_in_place(def_id, flush=False)
        if not snap.get("easy_corrupt"):
            easy_store = self._engine.get_easy_prefs_store()
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                easy_store.restore_raw_bytes(snap["easy_raw"])
        self._restore_live_runtime_rollback(snap)
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            self._sync_active_profile_locked()
            if (live_hap := snap.get("live_haptics_cfg")) is not None:
                upd_hap = getattr(self._engine, "update_haptics_config", None)
                if callable(upd_hap):
                    upd_hap(live_hap)
                if hasattr(self._engine, "_haptics_baseline"):
                    self._engine._haptics_baseline = snap.get("haptics_baseline")
        flush_fn = getattr(self._engine, "_flush_output_safe", None) or getattr(
            self._engine, "flush_output", None
        )
        if callable(flush_fn):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                flush_fn(note="backup_rollback")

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
        lock_ctx = _engine_backup_lock(self._engine) if not dry_run else contextlib.nullcontext()
        with lock_ctx:
            profs, games, mods, easy, pro = self._validate_bundle(raw_bundle, mode=mode)
            diff = self._build_diff(profs, games, mods, easy, pro, mode=mode)
            if not dry_run:
                rb_snap = self._capture_rollback_state(mode=mode)
                try:
                    self._apply_profiles(profs, mode)
                    if self._catalog is not None:
                        self._catalog.import_user_entries(
                            games, mods, replace=(mode == "replace")
                        )
                    applied_pro = self._apply_pro_settings(pro, mode)
                    self._apply_easy_prefs(easy, mode)
                    self._reconcile_post_easy_pro_state(easy, pro, applied_pro, mode)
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
