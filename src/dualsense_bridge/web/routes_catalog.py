"""Web REST routes for GitHub catalog sync and custom user games/mods CRUD (Layer 4)."""

from __future__ import annotations

import asyncio

import aiohttp
from aiohttp import web
from pydantic import ValidationError

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.web.http_utils import (
    error_json,
    error_response_for,
    parse_json_object,
    sanitize_error_message,
)

APP_CATALOG_MANAGER_KEY: web.AppKey[CatalogManager] = web.AppKey("catalog_manager", CatalogManager)


async def _handle_catalog_status(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    return web.json_response({"ok": True, "data": manager.get_status()})


async def _handle_catalog_sync(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        status = await manager.sync_from_github()
    except aiohttp.ClientError as exc:
        return error_json(sanitize_error_message(exc), status=502)
    except (ValidationError, ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": status})


async def _handle_catalog_reset(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        status = await asyncio.to_thread(manager.reset_synced)
    except OSError as exc:
        return error_response_for(exc, status=500)
    return web.json_response({"ok": True, "data": status})


async def _handle_user_game_upsert(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        body = await parse_json_object(request)
        saved = await asyncio.to_thread(manager.upsert_user_game, body)
    except (ValidationError, ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": {"game": saved, "status": manager.get_status()}})


async def _handle_user_game_delete(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    game_id = request.match_info.get("game_id", "")
    try:
        status = await asyncio.to_thread(manager.delete_user_game, game_id)
    except KeyError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": status})


async def _handle_user_mod_upsert(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        body = await parse_json_object(request)
        saved = await asyncio.to_thread(manager.upsert_user_mod, body)
    except (ValidationError, ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": {"mod": saved, "status": manager.get_status()}})


async def _handle_user_mod_delete(request: web.Request) -> web.Response:
    manager = request.app[APP_CATALOG_MANAGER_KEY]
    mod_id = request.match_info.get("mod_id", "")
    try:
        status = await asyncio.to_thread(manager.delete_user_mod, mod_id)
    except KeyError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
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
