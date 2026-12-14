"""Web REST routes for GitHub catalog sync and custom user games/mods CRUD (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import os
import pathlib
import stat
import threading
from typing import Annotated, Any

import aiohttp
from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, ValidationError, model_validator

import dualsense_bridge.core._scan_policy as _sp
import dualsense_bridge.core.game_scanner as _gs
from dualsense_bridge.core._runtime._easy_preset import PlaygroundSensation
from dualsense_bridge.core._runtime._fs_guard import (
    _stat_is_symlink_or_reparse,
    has_symlink_or_mount_ancestor,
    is_symlink_or_reparse,
)
from dualsense_bridge.core.catalog_sync import _USER_SCAN_DIRS_FILE, CatalogManager
from dualsense_bridge.core.game_detector import list_running_process_candidates
from dualsense_bridge.core.profiles import ProfileConfigModel, sanitize_profile_id
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.web.http_utils import (
    MOCK_STATE_LOCK,
    StrictBool,
    check_present_bools,
    check_present_ints,
    compat_ok_json,
    error_json,
    error_response_for,
    is_disallowed_text_char,
    parse_json_object,
    reject_null_fields,
    reject_unknown_keys,
    require_empty_json_object,
    sanitize_error_message,
    strict_int,
    strict_json_response,
    strict_str,
    validate_catalog_id,
    validate_rgb_strict,
    validate_safe_optional_text,
    validate_safe_text,
    validate_str_list,
    validate_trigger_dict_strict,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY

APP_CATALOG_MANAGER_KEY: web.AppKey[CatalogManager] = web.AppKey("catalog_manager", CatalogManager)

_CATALOG_GAME_OPT_TEXT: tuple[tuple[str, int], ...] = (
    ("profile_id", 48),
    ("category", 64),
    ("passthrough_mode", 32),
)
_CATALOG_GAME_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "title",
        "exe_names",
        "profile_id",
        "category",
        "native_dualsense_usb",
        "native_dualsense_bt",
        "passthrough_mode",
        "telemetry_source",
        "recommended_mods",
        "steam_app_id",
        "notes",
    }
)
_CATALOG_MOD_REQ_TEXT: tuple[tuple[str, int], ...] = (
    ("name", 160),
    ("tier", 32),
    ("category", 64),
    ("repo", 160),
    ("version", 64),
    ("license", 64),
    ("trust", 32),
    ("bridge_mode", 32),
    ("asset_type", 16),
    ("release_api_url", 2048),
    ("page_url", 2048),
)
_CATALOG_MOD_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "games",
        "stars",
        "sha256_asset_pattern",
        "pinned_sha256",
        "requires_manual_exec",
        "notes",
        *(name for name, _limit in _CATALOG_MOD_REQ_TEXT),
    }
)


def _check_optional_catalog_id(data: dict[str, Any]) -> None:
    if "id" not in data:
        return
    raw_id = strict_str(data["id"], field_name="id")
    if len(raw_id) > 64:
        raise ValueError("id exceeds maximum length of 64")
    if any(is_disallowed_text_char(ch) for ch in raw_id):
        raise ValueError("id contains disallowed control, bidi, separator, or surrogate characters")
    data["id"] = validate_catalog_id(raw_id, field_name="id") if raw_id.strip() else ""


def _check_game_optional_fields(data: dict[str, Any]) -> None:
    for key, limit in _CATALOG_GAME_OPT_TEXT:
        if key in data:
            validate_safe_text(
                data[key], field_name=key, min_len=1, max_len=limit, require_non_blank=True
            )
    check_present_bools(data, ("native_dualsense_usb", "native_dualsense_bt"))
    if "telemetry_source" in data:
        validate_safe_optional_text(
            data["telemetry_source"], field_name="telemetry_source", max_len=32
        )
    if "recommended_mods" in data:
        validate_str_list(
            data["recommended_mods"],
            field_name="recommended_mods",
            min_items=0,
            max_items=16,
            max_item_len=64,
        )
    check_present_ints(data, ("steam_app_id",), optional=True)
    if "notes" in data:
        validate_safe_text(data["notes"], field_name="notes", max_len=500)


def validate_catalog_game_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/catalog/games payloads before GameCatalogEntry."""
    reject_unknown_keys(data, _CATALOG_GAME_ALLOWED_KEYS, "game")
    _check_optional_catalog_id(data)
    validate_safe_text(
        data.get("title"), field_name="title", min_len=1, max_len=120, require_non_blank=True
    )
    validate_str_list(
        data.get("exe_names"), field_name="exe_names", min_items=1, max_items=16, max_item_len=132
    )
    _check_game_optional_fields(data)
    return data


def validate_catalog_mod_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/catalog/mods payloads before ModCatalogEntry."""
    reject_unknown_keys(data, _CATALOG_MOD_ALLOWED_KEYS, "mod")
    _check_optional_catalog_id(data)
    for key, limit in _CATALOG_MOD_REQ_TEXT:
        validate_safe_text(
            data.get(key), field_name=key, min_len=1, max_len=limit, require_non_blank=True
        )
    strict_int(data.get("stars"), field_name="stars")
    if "games" in data:
        validate_str_list(
            data["games"], field_name="games", min_items=0, max_items=128, max_item_len=64
        )
    for key, limit in (("sha256_asset_pattern", 128), ("pinned_sha256", 64)):
        if key in data:
            validate_safe_optional_text(
                data[key], field_name=key, require_non_blank=True, max_len=limit
            )
    check_present_bools(data, ("requires_manual_exec",))
    if "notes" in data:
        validate_safe_text(data["notes"], field_name="notes", max_len=1000)
    return data


async def _handle_catalog_status(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        status = await asyncio.to_thread(manager.get_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status})


async def _handle_catalog_sync(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        status = await manager.sync_from_github()
    except TimeoutError:
        return error_json("Upstream catalog sync timed out", status=504)
    except (aiohttp.ClientError, UnicodeDecodeError, ValidationError, ValueError):
        return error_json("Upstream catalog sync failed", status=502)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    out = dict(status)
    out.setdefault("persisted", True)
    out.setdefault("discarded_by_reset", False)
    out.setdefault("skipped_stale", False)
    out.setdefault("reason", "ok")
    return strict_json_response({"ok": True, "data": out})


async def _handle_catalog_reset(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        status = await asyncio.to_thread(manager.reset_synced)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status})


def _upsert_game_and_status(
    manager: CatalogManager, body: dict[str, object]
) -> dict[str, object]:
    saved = manager.upsert_user_game(body)
    return {"game": saved, "status": manager.get_status()}


async def _handle_user_game_upsert(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        body = validate_catalog_game_dict_strict(await parse_json_object(request))
        data = await asyncio.to_thread(_upsert_game_and_status, manager, body)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})


async def _handle_user_game_delete(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    raw_id = request.match_info.get("game_id", "")
    try:
        game_id = validate_catalog_id(raw_id, field_name="game_id")
        status = await asyncio.to_thread(manager.delete_user_game, game_id)
    except KeyError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status})


def _upsert_mod_and_status(
    manager: CatalogManager, body: dict[str, object]
) -> dict[str, object]:
    saved = manager.upsert_user_mod(body)
    return {"mod": saved, "status": manager.get_status()}


async def _handle_user_mod_upsert(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        body = validate_catalog_mod_dict_strict(await parse_json_object(request))
        data = await asyncio.to_thread(_upsert_mod_and_status, manager, body)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})


async def _handle_user_mod_delete(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    raw_id = request.match_info.get("mod_id", "")
    try:
        mod_id = validate_catalog_id(raw_id, field_name="mod_id")
        status = await asyncio.to_thread(manager.delete_user_mod, mod_id)
    except KeyError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status})


_PROFILE_OPT_INTS: tuple[str, ...] = (
    "speaker_volume", "headphone_volume", "mic_volume", "audio_control",
    "audio_control2", "led_brightness", "motor_power_reduction",
)
_PROFILE_KEYS: frozenset[str] = frozenset({
    "id", "name", "description", "left_trigger", "right_trigger", "lightbar_rgb",
    "preserve_audio_haptics", "haptics_dsp", "reactive_triggers", "trigger_detents",
    "led_mode", "player_leds", "mute_led", *_PROFILE_OPT_INTS,
})


def _val_clone_id(value: Any) -> str:
    return sanitize_profile_id(
        validate_safe_text(
            value, field_name="new_id", min_len=1, max_len=48, require_non_blank=True
        )
    )


def _val_clone_name(value: Any) -> str | None:
    return validate_safe_optional_text(
        value, field_name="name", require_non_blank=True, max_len=80
    )


class ProfileCloneRequest(BaseModel):
    """Strict request schema for POST /api/profiles/{id}/clone."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    new_id: Annotated[str, BeforeValidator(_val_clone_id)]
    name: Annotated[str | None, BeforeValidator(_val_clone_name)] = None

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


def validate_profile_dict_strict(body: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate profile save payloads before ProfileConfigModel."""
    reject_unknown_keys(body, _PROFILE_KEYS, "profile")
    validate_safe_text(
        body.get("id"), field_name="id", min_len=1, max_len=48, require_non_blank=True
    )
    validate_safe_text(
        body.get("name"), field_name="name", min_len=1, max_len=80, require_non_blank=True
    )
    if "description" in body:
        validate_safe_text(body["description"], field_name="description", max_len=240)
    for k in ("left_trigger", "right_trigger"):
        if k in body:
            if body[k] is None:
                raise ValueError(f"{k} must not be null")
            validate_trigger_dict_strict(body[k])
    if "lightbar_rgb" in body:
        if body["lightbar_rgb"] is None:
            raise ValueError("lightbar_rgb must not be null")
        validate_rgb_strict(body["lightbar_rgb"])
    check_present_bools(body, ("preserve_audio_haptics",))
    check_present_ints(body, ("player_leds", "mute_led"), optional=False)
    check_present_ints(body, _PROFILE_OPT_INTS, optional=True)
    return body


async def _handle_profile_save_by_id(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        path_id = sanitize_profile_id(request.match_info.get("id", ""))
        raw = await parse_json_object(request)
        if "id" in raw and raw["id"] != path_id:
            raise ValueError("Profile id in body does not match URL path")
        body = validate_profile_dict_strict({**raw, "id": path_id})
        prof = ProfileConfigModel.model_validate(body)
        saved = await asyncio.to_thread(engine.save_custom_profile, prof)
        origin = await asyncio.to_thread(engine.profile_origin, saved.id)
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": {**saved.model_dump(), "origin": origin}})


async def _handle_profile_delete(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        pid = sanitize_profile_id(request.match_info.get("id", ""))
        await asyncio.to_thread(engine.delete_custom_profile, pid)
    except KeyError as exc:
        return error_response_for(exc, status=404, error_code="PROFILE_NOT_FOUND")
    except PermissionError as exc:
        return error_json(
            sanitize_error_message(exc), status=409, error_code="PROFILE_BUILTIN_PROTECTED"
        )
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(deleted=pid)


async def _handle_profile_reset(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        pid = sanitize_profile_id(request.match_info.get("id", ""))
        await require_empty_json_object(request)
        prof = await asyncio.to_thread(engine.reset_builtin_profile, pid)
    except KeyError as exc:
        return error_response_for(exc, status=404, error_code="PROFILE_NOT_FOUND")
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(profile=prof.model_dump(), origin="builtin")


async def _handle_profile_clone(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        src_id = sanitize_profile_id(request.match_info.get("id", ""))
        req = ProfileCloneRequest.model_validate(await parse_json_object(request))
        cloned = await asyncio.to_thread(
            engine.clone_profile, src_id, req.new_id, name=req.name
        )
    except KeyError as exc:
        return error_response_for(exc, status=404, error_code="PROFILE_NOT_FOUND")
    except FileExistsError as exc:
        return error_json(
            sanitize_error_message(exc), status=409, error_code="PROFILE_ALREADY_EXISTS"
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(profile=cloned.model_dump(), origin="custom")


async def _handle_running_candidates(request: web.Request) -> web.Response:
    if request.query:
        return error_json("Unexpected query parameter", status=400)
    try:
        cands = await asyncio.to_thread(list_running_process_candidates)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(candidates=cands)


class MockModeRequest(BaseModel):
    """Strict request for unified Simple/Pro/Overlay Demo-Mock mode toggle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictBool


class BridgePauseRequest(BaseModel):
    """Strict request for manual Bridge HID pause (disarms triggers & pauses haptics)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    paused: StrictBool


class FeelPlaygroundRequest(BaseModel):
    """Strict request for POST /api/easy/feel-playground (official opcodes only, 6s TTL)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sensation: Annotated[PlaygroundSensation, BeforeValidator(strict_str)]


def _toggle_mock_mode(engine: Any, enabled: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    with MOCK_STATE_LOCK:
        res = engine.set_explicit_mock(enabled)
        if not enabled and engine.is_mock:
            with contextlib.suppress(RuntimeError):
                engine.set_mock_input(
                    l2=0, r2=0, lx=128, ly=128, rx=128, ry=128,
                    buttons_0=0, buttons_1=0, dpad=8, battery_percent=90,
                )
        return res, engine.get_snapshot()


async def _handle_mock_mode(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = MockModeRequest.model_validate(await parse_json_object(request))
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    if not engine.is_mock:
        return error_json(
            "Mock mode toggle is unavailable while physical hardware is connected",
            status=409,
            error_code="MOCK_MODE_CONFLICT",
        )
    try:
        res, snap = await asyncio.to_thread(_toggle_mock_mode, engine, req.enabled)
    except RuntimeError as exc:
        return error_response_for(exc, status=409, error_code="MOCK_MODE_CONFLICT")
    except OSError as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(
        is_mock=bool(res.get("is_mock", True)),
        explicit_mock=bool(res.get("explicit_mock", req.enabled)),
        snapshot=snap,
    )


async def _handle_bridge_pause(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = BridgePauseRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(engine.set_manual_pause, req.paused)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(
        manual_pause=bool(res.get("manual_pause", req.paused)),
        yield_active=bool(res.get("yield_active", False)),
        yield_reason=str(res.get("yield_reason", "")),
    )


async def _handle_easy_feel_playground(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = FeelPlaygroundRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(
            engine.get_easy_controller().run_feel_playground, req.sensation
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**res)


async def _handle_easy_ignored_app_delete(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    raw_exe = request.match_info.get("exe", "").strip()
    try:
        remaining = await asyncio.to_thread(
            engine.get_easy_prefs_store().remove_ignored_exe, raw_exe
        )
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    from dualsense_bridge.web.routes_live import APP_UNKNOWN_TRACKER_KEY

    tracker = request.app.get(APP_UNKNOWN_TRACKER_KEY)
    if tracker is not None and callable(unignore := getattr(tracker, "unignore", None)):
        unignore(raw_exe)
    return compat_ok_json(ignored_exes=list(remaining))


_SCAN_CACHE_ENV_VARS: tuple[str, ...] = (
    "DUALSENSE_DATA_DIR", "SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)",
    "ProgramW6432", "ProgramData", "APPDATA", "USERPROFILE", "LOCALAPPDATA",
)
_ORIG_MGR_LIST_SCAN_DIRS = CatalogManager.list_user_scan_dirs
_ORIG_LOAD_USER_SCAN_DIRS = _sp.load_user_scan_dirs
_ORIG_VAL_SAFE_SCAN_DIR = _sp.validate_safe_scan_dir
_ORIG_GS_IS_SYMLINK = _gs.is_symlink_or_reparse


@dataclasses.dataclass
class _ScanDirsCache:
    lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)
    mgr_id: int = -1
    file_sig: tuple[int, int, int] | None = None
    env_sig: tuple[str, ...] = ()
    dirs: tuple[str, ...] = ()


APP_SCAN_DIRS_CACHE_KEY: web.AppKey[_ScanDirsCache] = web.AppKey(
    "easy_scan_dirs_cache", _ScanDirsCache
)


def _cached_dirs_still_valid(dirs: tuple[str, ...]) -> bool:
    checked_ancestors: set[pathlib.Path] = set()
    for raw_dir in dirs:
        try:
            p = pathlib.Path(raw_dir)
            st = os.lstat(p)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode) or _stat_is_symlink_or_reparse(st):
            return False
        for anc in p.parents:
            if anc == anc.parent or anc in checked_ancestors:
                break
            try:
                ast = os.lstat(anc)
            except OSError:
                return False
            if (
                not stat.S_ISDIR(ast.st_mode)
                or _stat_is_symlink_or_reparse(ast)
                or is_symlink_or_reparse(anc)
            ):
                return False
            checked_ancestors.add(anc)
    return True


def _scan_dirs_file_sig(scan_root: pathlib.Path) -> tuple[bool, tuple[int, int, int] | None]:
    if is_symlink_or_reparse(scan_root) or has_symlink_or_mount_ancestor(scan_root):
        return False, None
    try:
        st = os.lstat(scan_root / _USER_SCAN_DIRS_FILE)
    except FileNotFoundError:
        return True, None
    except OSError:
        return False, None
    if _stat_is_symlink_or_reparse(st) or not stat.S_ISREG(st.st_mode):
        return False, None
    return True, (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))


def _can_use_scan_dirs_cache(app: web.Application, mgr: CatalogManager) -> pathlib.Path | None:
    if (
        type(mgr) is not CatalogManager
        or "list_user_scan_dirs" in vars(mgr)
        or CatalogManager.list_user_scan_dirs is not _ORIG_MGR_LIST_SCAN_DIRS
        or _sp.load_user_scan_dirs is not _ORIG_LOAD_USER_SCAN_DIRS
        or _sp.validate_safe_scan_dir is not _ORIG_VAL_SAFE_SCAN_DIR
        or _gs.is_symlink_or_reparse is not _ORIG_GS_IS_SYMLINK
        or APP_SCAN_DIRS_CACHE_KEY not in app
    ):
        return None
    scan_root = getattr(mgr, "_dir", None)
    return scan_root if isinstance(scan_root, pathlib.Path) else None


def get_cached_user_scan_dirs(app: web.Application, mgr: CatalogManager) -> list[str]:
    """Return validated user scan dirs with lstat+mtime cache invalidated on any disk/env change."""
    scan_root = _can_use_scan_dirs_cache(app, mgr)
    if scan_root is None:
        return mgr.list_user_scan_dirs()
    sig_ok, file_sig = _scan_dirs_file_sig(scan_root)
    if not sig_ok:
        return mgr.list_user_scan_dirs()
    env_sig = tuple(os.environ.get(var, "") for var in _SCAN_CACHE_ENV_VARS)
    cache = app[APP_SCAN_DIRS_CACHE_KEY]
    with cache.lock:
        if (
            cache.mgr_id == id(mgr)
            and cache.file_sig == file_sig
            and cache.env_sig == env_sig
            and _cached_dirs_still_valid(cache.dirs)
        ):
            return list(cache.dirs)
    dirs = mgr.list_user_scan_dirs()
    with cache.lock:
        cache.mgr_id, cache.file_sig = id(mgr), file_sig
        cache.env_sig, cache.dirs = env_sig, tuple(dirs)
    return dirs


def invalidate_scan_dirs_cache(app: web.Application) -> None:
    """Clear cached scan dirs after POST/DELETE mutations."""
    cache = app.get(APP_SCAN_DIRS_CACHE_KEY)
    if cache is None:
        return
    with cache.lock:
        cache.mgr_id, cache.file_sig, cache.env_sig, cache.dirs = -1, None, (), ()


def register_catalog_routes(app: web.Application, manager: CatalogManager) -> None:
    """Attach catalog sync, user CRUD, profile lifecycle, running procs & Mock/Pause/Easy routes."""
    app[APP_CATALOG_MANAGER_KEY] = manager
    app[APP_SCAN_DIRS_CACHE_KEY] = _ScanDirsCache()
    app.router.add_get("/api/catalog/status", _handle_catalog_status)
    app.router.add_post("/api/catalog/sync", _handle_catalog_sync)
    app.router.add_post("/api/catalog/reset", _handle_catalog_reset)
    app.router.add_post("/api/catalog/games", _handle_user_game_upsert)
    app.router.add_delete("/api/catalog/games/{game_id}", _handle_user_game_delete)
    app.router.add_post("/api/catalog/mods", _handle_user_mod_upsert)
    app.router.add_delete("/api/catalog/mods/{mod_id}", _handle_user_mod_delete)
    app.router.add_get("/api/games/running-candidates", _handle_running_candidates)
    app.router.add_get("/api/games/running-processes", _handle_running_candidates)
    app.router.add_post("/api/profiles/{id}/reset", _handle_profile_reset)
    app.router.add_post("/api/profiles/{id}/clone", _handle_profile_clone)
    app.router.add_post("/api/profiles/{id}", _handle_profile_save_by_id)
    app.router.add_delete("/api/profiles/{id}", _handle_profile_delete)
    app.router.add_post("/api/mock/mode", _handle_mock_mode)
    app.router.add_post("/api/easy/mode", _handle_mock_mode)
    app.router.add_post("/api/bridge/pause", _handle_bridge_pause)
    app.router.add_post("/api/easy/pause", _handle_bridge_pause)
    app.router.add_post("/api/easy/feel-playground", _handle_easy_feel_playground)
    app.router.add_delete("/api/easy/ignored-apps/{exe}", _handle_easy_ignored_app_delete)
