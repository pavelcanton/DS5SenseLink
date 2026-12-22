"""Strict request models, Zero-PII formatters & unknown-game tracker for Easy routes (Layer 4)."""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import threading
import time
from collections.abc import Collection, Mapping, Sequence
from typing import Annotated, Any, Literal

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_mods as _rm
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime._process_follow import IGNORED_NON_GAME_EXES
from dualsense_bridge.core.game_detector import GameMetadata
from dualsense_bridge.core.game_scanner import scan_installed_games
from dualsense_bridge.doctor.conflicts import WindowsConflictProbe, audit_steam_input_conflicts
from dualsense_bridge.mods import catalog as _mc
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModHealthStatus
from dualsense_bridge.transport._win32_enum import probe_ds5_dongle_status
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY

LearnMode = Literal["fps", "race", "story", "native_usb", "ignore"]
_ObjDict = dict[str, object]
_FORBIDDEN_PORT, _UNKNOWN_MIN_ELAPSED_S = 3240, 5.0
_DONGLE_UF2_FILENAME = "ds5-bridge-v0.8.0.uf2"
_DONGLE_UF2_URL = "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0"
_SCAN_DIR_ID_RE = re.compile(r"^dir_[0-9a-f]{16}\Z", re.ASCII)
_SEMVER_RE = re.compile(
    r"^(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z][0-9A-Za-z.\-]*))?(?:\+[0-9A-Za-z.\-]+)?$", re.ASCII)
_REV_R_RE = re.compile(r"^r(\d+)$", re.ASCII | re.IGNORECASE)
_PRE_CHUNK_RE = re.compile(r"\d+|[^\d]+", re.ASCII)
_MAX_VERSION_TOKEN_LEN = 65_536
_VALID_LEARN_MODES: frozenset[str] = frozenset({"fps", "race", "story", "native_usb", "ignore"})
LEARN_MODE_SPECS: dict[str, tuple[str, str, bool, str]] = {
    "fps": ("fps_shooter", "profile", False, "Shooter"),
    "race": ("racing_sim", "profile", False, "Racing"),
    "story": ("action_rpg", "profile", False, "Action/Adventure"),
    "native_usb": ("default", "native_usb_yield", True, "Native DualSense"),
}
_PRESET_BY_PROFILE: dict[str, _ep.EasyPresetId] = {
    "fps_shooter": "fps", "racing_sim": "race", "survival_horror": "story",
    "bow_adventure": "story", "tlou_stealth": "story", "action_rpg": "story",
    "melee_souls": "story", "rdr2_western": "story",
}
_PERKS_BY_MODE: dict[str, tuple[str, ...]] = {
    "direct_hid_yield": ("курки оружия", "нативная вибрация USB",
                         "авто-уступка игре (без конфликтов)"),
    "dsx_udp": ("адаптивные курки", "работает через встроенный мост"),
    "game_asset": ("иконки кнопок PlayStation",),
    "telemetry_companion": ("телеметрия тормоза и газа", "вибрация дороги"),
    "mod_loader": ("служебный загрузчик модов",),
    "companion": ("помощник для DualSense",),
}
def _is_safe_exe_basename(name: str) -> bool:
    from dualsense_bridge.core._runtime._fs_guard import is_safe_exe_basename
    return is_safe_exe_basename(name)
class UnknownGameTracker:
    """Thread-safe Zero-PII tracker for foreground unlisted executables (> 5s)."""
    def __init__(self) -> None:
        self._lock, self._ignored = threading.Lock(), set[str]()
        self._exe: str | None = None
        self._since: float = 0.0
    def observe(
        self, fg_exe: str | None, active_game_id: str | None, *, now: float | None = None,
        extra_ignored: Collection[str] = (),
    ) -> _ObjDict | None:
        ts = time.monotonic() if now is None else now
        low = fg_exe.strip().lower() if isinstance(fg_exe, str) else ""
        ext = {str(e).strip().lower() for e in extra_ignored} if extra_ignored else frozenset()
        with self._lock:
            if active_game_id or not _is_safe_exe_basename(low) or low in (
                IGNORED_NON_GAME_EXES | self._ignored | ext
            ):
                self._exe = None
                return None
            if self._exe != low:
                self._exe, self._since = low, ts
                return None
            elapsed = max(0.0, ts - self._since)
            if elapsed < _UNKNOWN_MIN_ELAPSED_S:
                return None
            return {"exe_name": low, "elapsed_s": round(elapsed, 1)}
    def mark_learned(self, exe_name: str, *, ignored: bool = False) -> None:
        low = exe_name.strip().lower()
        with self._lock:
            if ignored:
                self._ignored.add(low)
            if self._exe == low:
                self._exe = None
    def unignore(self, exe_name: str) -> None:
        low = exe_name.strip().lower()
        with self._lock:
            self._ignored.clear() if low == "*" else self._ignored.discard(low)

def _val_preset_opt(val: Any) -> str | None:
    cleaned = _hu.strict_optional_str(val, field_name="preset")
    if cleaned is not None and cleaned not in _ep.EASY_PRESET_ORDER:
        raise ValueError(f"preset must be one of {', '.join(_ep.EASY_PRESET_ORDER)}")
    return cleaned
def _val_learn_mode_opt(val: Any) -> str | None:
    cleaned = _hu.strict_optional_str(val, field_name="mode")
    if cleaned is not None and cleaned not in _VALID_LEARN_MODES:
        raise ValueError(f"mode must be one of {', '.join(sorted(_VALID_LEARN_MODES))}")
    return cleaned
def _val_exe_name(val: Any) -> str:
    cleaned = _hu.validate_safe_text(val, field_name="exe_name", min_len=5, max_len=132,
                                     require_non_blank=True).strip()
    if not _is_safe_exe_basename(cleaned):
        raise ValueError("exe_name must be a valid .exe basename")
    return cleaned
def _val_game_id(val: Any) -> str:
    return _hu.validate_catalog_id(val, field_name="game_id")
def _val_mod_id(val: Any) -> str:
    return _mc.sanitize_mod_id(
        _hu.validate_safe_text(val, field_name="mod_id", min_len=1, max_len=64,
                               require_non_blank=True))
def _val_scan_path(val: Any) -> str:
    s = _hu.validate_safe_text(
        val, field_name="path", min_len=1, max_len=512, require_non_blank=True).strip()
    norm = s.replace("\\", "/")
    tail = s[2:] if len(s) >= 2 and s[0].isalpha() and s[1] == ":" else s
    if norm.startswith(("//", "/??/")) or ".." in norm.split("/") or ":" in tail or any(
        ch in '<>|?*"' for ch in s
    ):
        raise ValueError("Invalid scan directory path")
    return s
def _val_scan_dir_id_opt(val: Any) -> str | None:
    s = _hu.validate_safe_optional_text(val, field_name="id", require_non_blank=True, max_len=32)
    if s is not None and not _SCAN_DIR_ID_RE.match(s):
        raise ValueError("Invalid scan directory id")
    return s
def _val_title_opt(v: Any) -> str | None:
    return _hu.validate_safe_optional_text(
        v, field_name="title", require_non_blank=True, max_len=120)
class _StrictModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return _hu.reject_null_fields(data)
class EasyPresetRequest(_StrictModel):
    preset: Annotated[_ep.EasyPresetId | None, BeforeValidator(_val_preset_opt)] = None
    trigger_strength: _hu.StrictOptInt = Field(default=None, ge=0, le=100)
    haptics_strength: _hu.StrictOptInt = Field(default=None, ge=0, le=100)
    auto_profile_enabled: _hu.StrictOptBool = None
    auto_adapt: _hu.StrictOptBool = None
    chords_enabled: _hu.StrictOptBool = None
    @model_validator(mode="after")
    def _validate_fields(self) -> EasyPresetRequest:
        ap, aa = self.auto_profile_enabled, self.auto_adapt
        if ap is not None and aa is not None and ap != aa:
            raise ValueError("Conflicting auto_profile_enabled and auto_adapt values")
        if all(v is None for v in (
            self.preset, self.trigger_strength, self.haptics_strength, ap, aa, self.chords_enabled
        )):
            raise ValueError("At least one preset field must be provided")
        return self
class LearnGameRequest(_StrictModel):
    exe_name: Annotated[str, BeforeValidator(_val_exe_name)]
    mode: Annotated[LearnMode | None, BeforeValidator(_val_learn_mode_opt)] = None
    choice: Annotated[LearnMode | None, BeforeValidator(_val_learn_mode_opt)] = None
    title: Annotated[str | None, BeforeValidator(_val_title_opt)] = None
    @model_validator(mode="after")
    def _validate_mode(self) -> LearnGameRequest:
        if self.mode is None and self.choice is None:
            raise ValueError("mode (or choice) is required")
        if self.mode is not None and self.choice is not None and self.mode != self.choice:
            raise ValueError("Conflicting mode and choice values")
        return self
    @property
    def resolved_mode(self) -> LearnMode:
        return self.mode if self.mode is not None else (self.choice or "ignore")
class DismissModHintRequest(_StrictModel):
    game_id: Annotated[str, BeforeValidator(_val_game_id)]
class AutostartRequest(_StrictModel):
    enabled: _hu.StrictBool
    port: _hu.StrictOptInt = Field(default=None, ge=1, le=65535)
    @model_validator(mode="after")
    def _block_port_3240(self) -> AutostartRequest:
        if self.port == _FORBIDDEN_PORT:
            raise ValueError("Port 3240 is reserved for local USB/IP")
        return self
class ScanDirAddRequest(_StrictModel):
    path: Annotated[str, BeforeValidator(_val_scan_path)]
class ScanDirDeleteRequest(_StrictModel):
    id: Annotated[str | None, BeforeValidator(_val_scan_dir_id_opt)] = None
    path: Annotated[
        str | None, BeforeValidator(lambda v: None if v is None else _val_scan_path(v))
    ] = None
    @model_validator(mode="after")
    def _one_target(self) -> ScanDirDeleteRequest:
        if (self.id is None) == (self.path is None):
            raise ValueError("Provide exactly one of 'id' or 'path'")
        return self
class SmartModInstallRequest(_StrictModel):
    game_id: Annotated[str, BeforeValidator(_val_game_id)]
    mod_id: Annotated[str, BeforeValidator(_val_mod_id)]
    update: _hu.StrictBool = False
def scan_dir_id(raw_dir: str) -> str:
    norm = os.path.normcase(os.path.normpath(raw_dir)).rstrip("\\/")
    return "dir_" + hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
def public_scan_dir(raw_dir: str) -> dict[str, str]:
    return {"id": scan_dir_id(raw_dir), "label": pathlib.Path(raw_dir).name.strip() or "Games"}
def dsx_is_running(app: web.Application) -> bool:
    from dualsense_bridge.web.routes_live import APP_DSX_KEY
    dsx = app.get(APP_DSX_KEY)
    return isinstance(dsx, DsxUdpServer) and dsx.is_running
_GUIDE_KEYS: tuple[str, ...] = (
    "recommended", "recommended_label", "role", "summary_ru", "what_it_adds",
    "community_review", "connection_req", "pair_with", "requires", "prerequisites_ru", "notes")
def lookup_mod_safe(cat: _mc.ModCatalog, mid: str) -> _mc.ModCatalogEntry | None:
    try:
        return cat.get(mid)
    except (KeyError, ValueError):
        return None
def mod_ui_tier(e: _mc.ModCatalogEntry) -> str:
    if e.tier == "github_release" and not e.requires_manual_exec and e.asset_type.lower() == "zip":
        return "tier1_auto"
    return "tier2_nexus" if e.tier == "nexusmods" else "tier2_manual"
def mod_perks(entry: _mc.ModCatalogEntry) -> list[str]:
    if entry.what_it_adds:
        return list(entry.what_it_adds[:3])
    if entry.role == "performance_fix":
        return ["снижает просадки FPS", "стабильная вибрация без отвалов"]
    return list(_PERKS_BY_MODE.get(entry.bridge_mode, ("адаптивные курки", "вибрация DualSense")))
def _smart_mod_sort_key(m: _mc.ModCatalogEntry) -> tuple[bool, bool, str]:
    return (m.role == "loader_dependency", not m.recommended, m.name.lower())
def _mod_guide_fields(m: _mc.ModCatalogEntry | None) -> dict[str, object]:
    if m is None:
        ls = ("what_it_adds", "pair_with", "requires", "prerequisites_ru")
        return {k: ([] if k in ls else (
            False if k == "recommended" else ("triggers_haptics" if k == "role" else "")
        )) for k in _GUIDE_KEYS}
    pub = m.to_public_dict()
    return {k: pub[k] for k in _GUIDE_KEYS}
def _norm_ver_token(raw: str) -> str:
    return (raw.strip().rsplit("/", 1)[-1].strip() if "/" in raw else raw.strip()).lstrip("vV")
def _uint_cmp_key(digits: str) -> tuple[int, str]:
    s = digits.lstrip("0") or "0"
    return (len(s), s)
def _pre_tok_key(tok: str) -> tuple[int, tuple[int, str], str]:
    return (0, _uint_cmp_key(tok), "") if (tok.isascii() and tok.isdigit()) else (
        1, (0, ""), tok.lower())
def _pre_key(pre: str | None) -> tuple[tuple[int, tuple[int, str], tuple[Any, ...]], ...]:
    if not pre:
        return ()
    return tuple(
        (0, _uint_cmp_key(s), ()) if (s.isascii() and s.isdigit())
        else (1, (0, ""), tuple(_pre_tok_key(t) for t in _PRE_CHUNK_RE.findall(s)))
        for s in pre.split(".")
    )
def is_update_available(current_ver: str, latest_ver: str) -> bool:
    cur, lat = _norm_ver_token(current_ver), _norm_ver_token(latest_ver)
    if (not cur or not lat or len(cur) > _MAX_VERSION_TOKEN_LEN
            or len(lat) > _MAX_VERSION_TOKEN_LEN
            or lat.lower() in ("latest", "nexusmods") or cur.lower() == lat.lower()):
        return False
    cr, lr = _REV_R_RE.match(cur), _REV_R_RE.match(lat)
    if cr and lr:
        return _uint_cmp_key(lr.group(1)) > _uint_cmp_key(cr.group(1))
    cm, lm = _SEMVER_RE.match(cur), _SEMVER_RE.match(lat)
    if cm and lm:
        ct = [_uint_cmp_key(x) for x in cm.group(1).split(".")]
        lt = [_uint_cmp_key(x) for x in lm.group(1).split(".")]
        w, z = max(len(ct), len(lt)), (1, "0")
        c_core, l_core = tuple(ct + [z] * (w - len(ct))), tuple(lt + [z] * (w - len(lt)))
        if l_core != c_core:
            return l_core > c_core
        c_pre, l_pre = cm.group(2), lm.group(2)
        return (l_pre is None) if (l_pre is None) != (c_pre is None) else (
            _pre_key(l_pre) > _pre_key(c_pre)
        )
    return True
def build_easy_payload(
    engine: Any, easy_ctrl: _ep.EasyPresetController, *, snapshot: Mapping[str, Any] | None = None,
) -> dict[str, object]:
    st = easy_ctrl.get_status()
    deck_cfg = engine.get_hardware_deck_status().get("config", {})
    chords = bool(deck_cfg.get("chords_enabled", False)) if isinstance(deck_cfg, Mapping) else False
    snap = snapshot if snapshot is not None else (
        engine.get_snapshot() if callable(getattr(engine, "get_snapshot", None)) else {})
    arb = snap.get("arbitration", {}) if isinstance(snap, Mapping) else {}
    live_auto = bool(arb["auto_profile_enabled"]) if (
        isinstance(arb, Mapping) and "auto_profile_enabled" in arb) else bool(st["auto_adapt"])
    src = str(arb.get("active_source", "")) if isinstance(arb, Mapping) else ""
    lbl = str(arb.get("label", "") or "") if isinstance(arb, Mapping) else ""
    return {
        "preset": st["preset"], "trigger_strength": st["trigger_strength_pct"],
        "haptics_strength": st["haptics_strength_pct"], "auto_profile_enabled": live_auto,
        "trigger_strength_pct": st["trigger_strength_pct"], "auto_adapt": live_auto,
        "haptics_strength_pct": st["haptics_strength_pct"], "chords_enabled": chords,
        "r2_deferred": st["r2_deferred"],
        "custom_pro_override": src == "MANUAL_LAB" and not lbl.startswith("easy:"),
        "restored_preset": st.get("restored_preset"),
        "playground_active": st.get("playground_active")}

def _enrich_conflict_row(row: _ObjDict, catalog: Sequence[GameMetadata]) -> _ObjDict:
    code = row.get("code")
    if code in ("AUDIO_DEFAULT_HIJACK", "USB_AFTER_BT_AUDIO_LOCKED"):
        row["action_uri"] = "ms-settings:sound"
    elif code == "STEAM_INPUT_CONFLICT" and not row.get("action_uri"):
        aid = row.get("steam_app_id")
        if (not (isinstance(aid, int) and not isinstance(aid, bool) and aid > 0)
                and _steam_conflict_app_ids is not _ORIG_STEAM_CONFLICT_APP_IDS):
            aid = ids[0] if (ids := sorted(_steam_conflict_app_ids(catalog))) else None
        if isinstance(aid, int) and not isinstance(aid, bool) and aid > 0:
            row["steam_app_id"], row["action_uri"] = aid, f"steam://nav/games/details/{aid}"
    return row
def format_conflicts(raw: Mapping[str, object], catalog: Sequence[GameMetadata] = ()) -> _ObjDict:
    raw_items = raw.get("items")
    lst: list[Any] = raw_items if isinstance(raw_items, list) else []
    items = [_enrich_conflict_row(dict(it), catalog) for it in lst
             if isinstance(it, Mapping) and it.get("level") in ("warn", "error")]
    hints = [_enrich_conflict_row(dict(it), catalog) for it in lst
             if isinstance(it, Mapping) and it.get("code") == "HIDHIDE_ACTIVE_HINT"]
    ok_raw, has_err = raw.get("ok_count"), any(i.get("level") == "error" for i in items)
    return {"ready": not items, "status": "error" if has_err else ("warn" if items else "ok"),
            "count": len(items), "ok_count": ok_raw if isinstance(ok_raw, int) else 0,
            "warn_count": len(items), "items": items, "hints": hints}
def format_mod_suggestion(
    raw: Mapping[str, object] | None, cat: _mc.ModCatalog,
    installed_ids: frozenset[str] = frozenset(),
) -> dict[str, object] | None:
    raw_mods = raw.get("mods") if raw else None
    if not raw or not isinstance(raw_mods, list):
        return None
    rows: list[tuple[_mc.ModCatalogEntry | None, dict[str, object]]] = []
    for row in raw_mods:
        if not isinstance(row, Mapping):
            continue
        mid = str(row.get("id", ""))
        if mid in installed_ids:
            continue
        entry = lookup_mod_safe(cat, mid)
        if entry is not None and entry.bridge_mode == "hardware_dongle":
            continue
        enriched: dict[str, object] = {**dict(row), **_mod_guide_fields(entry)}
        if entry is not None:
            enriched["perks"] = mod_perks(entry)
        rows.append((entry, enriched))
    if not rows:
        return None
    rows.sort(key=lambda p: _smart_mod_sort_key(p[0]) if p[0] is not None else (
        False, True, str(p[1].get("name", "")).lower()))
    primary, first = rows[0]
    return {
        "game_id": raw.get("game_id", ""), "game_title": raw.get("game_title", ""),
        "mod_id": primary.id if primary else first.get("id", ""),
        "mod_name": primary.name if primary else first.get("name", ""),
        "tier": mod_ui_tier(primary) if primary else "tier2_nexus",
        "page_url": primary.page_url if primary else "",
        "perks": mod_perks(primary) if primary else ["адаптивные курки", "вибрация DualSense"],
        **_mod_guide_fields(primary), "mods": [item for _, item in rows]}
def build_dongle_payload(
    cat: _mc.ModCatalog, *, telemetry: Mapping[str, object] | None = None
) -> dict[str, object]:
    out = probe_ds5_dongle_status().to_public_dict()
    out["uf2_filename"], out["checked_at"] = _DONGLE_UF2_FILENAME, round(time.time(), 3)
    de = lookup_mod_safe(cat, "awalol_ds5dongle")
    out["uf2_url"] = de.page_url if de is not None else _DONGLE_UF2_URL
    if de is not None and de.pinned_sha256:
        out["uf2_sha256"] = de.pinned_sha256
    if telemetry is not None:
        out["telemetry"] = dict(telemetry)
    return out
def _recommended_preset(pt_mode: str, profile_id: str) -> _ep.EasyPresetId:
    if pt_mode == "telemetry":
        return "race"
    if pt_mode in ("native_usb_yield", "direct_hid_mod_yield", "dsu"):
        return "auto"
    return _PRESET_BY_PROFILE.get(profile_id, "auto")
def _steam_conflict_app_ids(catalog: Sequence[GameMetadata]) -> set[int]:
    item = audit_steam_input_conflicts(
        WindowsConflictProbe().find_steam_root(), catalog_games=catalog)
    rows = item.details.get("conflicts") if isinstance(item.details, Mapping) else None
    return {
        r["steam_app_id"] for r in rows
        if isinstance(r, Mapping) and isinstance(r.get("steam_app_id"), int)
    } if isinstance(rows, list) else set()
_ORIG_STEAM_CONFLICT_APP_IDS = _steam_conflict_app_ids
def _format_smart_mod(
    m: _mc.ModCatalogEntry, rec: Mapping[str, object] | None, hs: ModHealthStatus | None,
    staged_ids: set[str],
) -> _ObjDict:
    cur_v = str(rec.get("version", "")) if rec else ""
    return {
        "id": m.id, "name": m.name, "tier": mod_ui_tier(m), "catalog_tier": m.tier,
        "version": m.version, "latest_version": m.version, "installed_version": cur_v,
        "bridge_mode": m.bridge_mode, "asset_type": m.asset_type,
        "requires_manual_exec": m.requires_manual_exec, "pinned_sha256": m.pinned_sha256,
        "page_url": m.page_url, "perks": mod_perks(m), "installed": rec is not None,
        "staged": m.id in staged_ids, "healthy": hs.healthy if hs else True,
        "missing_files_count": hs.missing_files_count if hs else 0,
        "backup_intact": hs.backup_intact if hs else True,
        "needs_game_verify": hs.needs_game_verify if hs else False,
        "can_auto_repair": hs.can_auto_repair if hs else False, "story_only": m.story_only,
        "update_available": is_update_available(cur_v, m.version) if rec else False,
        **_mod_guide_fields(m),
    }
def _smart_mods_for(
    game_id: str, cat: _mc.ModCatalog, inst_map: Mapping[str, Mapping[str, object]],
    hmap: Mapping[str, ModHealthStatus], staged_ids: set[str],
) -> list[_ObjDict]:
    entries = sorted(
        (m for m in cat.list_entries(game_id=game_id) if m.bridge_mode != "hardware_dongle"),
        key=_smart_mod_sort_key)
    return [_format_smart_mod(m, inst_map.get(m.id), hmap.get(m.id), staged_ids) for m in entries]
def _game_yield_flags(gid: str, pt_mode: str, mods: list[_ObjDict], y_set: set[str]) -> _ObjDict:
    rec = pt_mode == "direct_hid_mod_yield" or any(
        m.get("bridge_mode") == "direct_hid_yield" for m in mods)
    return {"direct_hid_yield_enabled": gid.strip().casefold() in y_set,
            "recommends_direct_hid_yield": rec}
def _manual_user_game_row(
    row: Mapping[str, object], mods: list[_ObjDict], y_set: set[str]
) -> _ObjDict:
    gid, title = str(row.get("id", "")), str(row.get("title", row.get("id", "")))
    exes, rec_mods = row.get("exe_names"), row.get("recommended_mods")
    exe_name = str(exes[0]) if isinstance(exes, list) and exes else None
    pt_mode = str(row.get("passthrough_mode", "profile"))
    prof_id = str(row.get("profile_id", "default"))
    return {
        "game_id": gid, "name": title, "title": title, "launcher": "manual", "source": "user",
        "exe_name": exe_name, "exe_found": exe_name, "steam_app_id": row.get("steam_app_id"),
        "passthrough_mode": pt_mode, "profile_id": prof_id,
        "category": str(row.get("category", "Custom")),
        "recommended_mods": list(rec_mods) if isinstance(rec_mods, list) else [],
        "recommended_preset": _recommended_preset(pt_mode, prof_id),
        "steam_input_conflict": False, "mods": mods, **_game_yield_flags(gid, pt_mode, mods, y_set)}
def collect_smart_games(app: web.Application, engine: Any) -> tuple[list[_ObjDict], int]:
    mgr, inst = app[APP_CATALOG_MANAGER_KEY], app[_rm.APP_MOD_INSTALLER_KEY]
    cat, dl = app[_rm.APP_MOD_CATALOG_KEY], app[_rm.APP_MOD_DOWNLOADER_KEY]
    scan_dirs = mgr.list_user_scan_dirs()
    installed = scan_installed_games(catalog=mgr.games, user_scan_dirs=scan_dirs)
    steam_bad = _steam_conflict_app_ids(mgr.games)
    inst_map = {str(r["mod_id"]): r for r in inst.list_installed() if r.get("mod_id")}
    staged_ids = {str(r["mod_id"]) for r in dl.list_staged() if r.get("mod_id")}
    arb = engine.get_snapshot().get("arbitration", {})
    y_games = arb.get("direct_hid_yield_games", []) if isinstance(arb, Mapping) else []
    y_set = {str(x).strip().casefold() for x in y_games if str(x).strip()}
    hmap = {s.mod_id: s for s in inst.verify_installed_health(
        catalog=cat, direct_hid_yield_games=y_games, dsx_udp_running=dsx_is_running(app))}
    user_rows = [r for r in mgr.list_games_dicts() if r.get("source") == "user" and r.get("id")]
    user_ids, out, seen_ids = {str(r["id"]) for r in user_rows}, [], set[str]()
    for g in installed:
        seen_ids.add(g.game_id)
        mods = _smart_mods_for(g.game_id, cat, inst_map, hmap, staged_ids)
        item: _ObjDict = {
            **g.to_public_dict(), "profile_id": g.profile_id,
            "recommended_preset": _recommended_preset(g.passthrough_mode, g.profile_id),
            "steam_input_conflict": bool(g.steam_app_id and g.steam_app_id in steam_bad),
            "mods": mods, **_game_yield_flags(g.game_id, g.passthrough_mode, mods, y_set)}
        if g.game_id in user_ids:
            item["source"] = "user"
        out.append(item)
    for row in user_rows:
        if (gid := str(row["id"])) not in seen_ids:
            out.append(_manual_user_game_row(
                row, _smart_mods_for(gid, cat, inst_map, hmap, staged_ids), y_set))
    return out, len(scan_dirs)
def collect_mod_updates(cat: _mc.ModCatalog, inst: Any) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    for rec in inst.list_installed():
        if (entry := lookup_mod_safe(cat, str(rec.get("mod_id", "")))) is None:
            continue
        cur_ver = str(rec.get("version", ""))
        items.append({
            "mod_id": entry.id,
            "game_id": str(rec.get("game_id") or (entry.games[0] if entry.games else "")),
            "current_version": cur_ver, "latest_version": entry.version,
            "update_available": is_update_available(cur_ver, entry.version)})
    return items
