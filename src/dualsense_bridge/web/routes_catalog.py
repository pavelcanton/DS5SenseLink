"""Web REST routes for GitHub catalog sync and custom user games/mods CRUD (Layer 4)."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
from aiohttp import web
from pydantic import ValidationError

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.web.http_utils import (
    check_present_bools,
    check_present_ints,
    error_json,
    error_response_for,
    is_disallowed_text_char,
    parse_json_object,
    reject_unknown_keys,
    require_empty_json_object,
    sanitize_error_message,
    strict_int,
    strict_str,
    validate_catalog_id,
    validate_safe_optional_text,
    validate_safe_text,
    validate_str_list,
)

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
    return web.json_response({"ok": True, "data": status})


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
    return web.json_response({"ok": True, "data": status})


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
    return web.json_response({"ok": True, "data": status})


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
    return web.json_response({"ok": True, "data": data})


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
    return web.json_response({"ok": True, "data": status})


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
    return web.json_response({"ok": True, "data": data})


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
    return web.json_response({"ok": True, "data": status})


def register_catalog_routes(app: web.Application, manager: CatalogManager) -> None:
    """Attach catalog sync and custom user game/mod CRUD routes to the aiohttp app."""
    app[APP_CATALOG_MANAGER_KEY] = manager
    app.router.add_get("/api/catalog/status", _handle_catalog_status)
    app.router.add_post("/api/catalog/sync", _handle_catalog_sync)
    app.router.add_post("/api/catalog/reset", _handle_catalog_reset)
    app.router.add_post("/api/catalog/games", _handle_user_game_upsert)
    app.router.add_delete("/api/catalog/games/{game_id}", _handle_user_game_delete)
    app.router.add_post("/api/catalog/mods", _handle_user_mod_upsert)
    app.router.add_delete("/api/catalog/mods/{mod_id}", _handle_user_mod_delete)
