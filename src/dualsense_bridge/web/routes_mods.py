"""Web REST routes for Mod Hub, read-only Installed Game Scanner & Buyer's Guide (Layer 4)."""

from __future__ import annotations

import asyncio
import pathlib
import zipfile

import aiohttp
from aiohttp import web
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from dualsense_bridge.core.game_scanner import scan_installed_games
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModTier
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import MAX_ZIP_UPLOAD_BYTES, ModInstaller
from dualsense_bridge.web.http_utils import (
    error_json,
    parse_json_object,
    sanitize_error_message,
)

APP_MOD_CATALOG_KEY: web.AppKey[ModCatalog] = web.AppKey("mod_catalog", ModCatalog)
APP_MOD_DOWNLOADER_KEY: web.AppKey[ModDownloader] = web.AppKey("mod_downloader", ModDownloader)
APP_MOD_INSTALLER_KEY: web.AppKey[ModInstaller] = web.AppKey("mod_installer", ModInstaller)

_MAX_MULTIPART_PARTS = 8
_MULTIPART_OVERHEAD_BYTES = 65_536


class ModDownloadRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    mod_ids: list[str] = Field(min_length=1, max_length=32)
    nexus_api_key: SecretStr | None = Field(default=None, max_length=256)


class ModInstallRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    mod_id: str = Field(min_length=1, max_length=64)
    target_dir: str = Field(min_length=1, max_length=512)


class ModUninstallRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    mod_id: str = Field(min_length=1, max_length=64)


async def _handle_mods_catalog(request: web.Request) -> web.Response:
    catalog = request.app[APP_MOD_CATALOG_KEY]
    downloader = request.app[APP_MOD_DOWNLOADER_KEY]
    installer = request.app[APP_MOD_INSTALLER_KEY]
    game_id = request.query.get("game_id") or None
    tier_raw = request.query.get("tier") or None
    tier: ModTier | None = (
        "github_release"
        if tier_raw == "github_release"
        else "nexusmods"
        if tier_raw == "nexusmods"
        else None
    )
    entries = [e.model_dump() for e in catalog.list_entries(game_id=game_id, tier=tier)]
    return web.json_response(
        {
            "ok": True,
            "data": {
                "mods": entries,
                "staged": downloader.list_staged(),
                "installed": installer.list_installed(),
            },
        }
    )


async def _handle_mods_download(request: web.Request) -> web.Response:
    downloader = request.app[APP_MOD_DOWNLOADER_KEY]
    try:
        req = ModDownloadRequest.model_validate(await parse_json_object(request))
        api_key = req.nexus_api_key.get_secret_value() if req.nexus_api_key is not None else None
        result = await downloader.download_batch(req.mod_ids, nexus_api_key=api_key)
    except (ValidationError, ValueError, OSError, aiohttp.ClientError) as exc:
        return error_json(sanitize_error_message(exc), status=400)
    return web.json_response({"ok": True, "data": result})


async def _read_bounded_part_text(part: aiohttp.BodyPartReader, max_bytes: int = 256) -> str:
    buf = bytearray()
    while True:
        chunk = await part.read_chunk(max_bytes + 1 - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("Multipart text field exceeds safety limit")
    return buf.decode("utf-8").strip()


async def _read_bounded_part_bytes(part: aiohttp.BodyPartReader, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = await part.read_chunk(65_536)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise ValueError("Uploaded ZIP exceeds maximum safety cap")
        buf.extend(chunk)
    return bytes(buf)


async def _read_multipart_zip(request: web.Request) -> tuple[str, str, bytes]:
    if not (request.content_type or "").lower().startswith("multipart/"):
        raise ValueError("Expected multipart/form-data Content-Type for ZIP upload")
    if (
        request.content_length is not None
        and request.content_length > MAX_ZIP_UPLOAD_BYTES + _MULTIPART_OVERHEAD_BYTES
    ):
        raise ValueError("Uploaded ZIP exceeds maximum safety cap")
    reader = await request.multipart()
    mod_id = ""
    filename = ""
    payload = b""
    seen_parts: set[str] = set()
    part_count = 0
    while True:
        part = await reader.next()
        if part is None:
            break
        part_count += 1
        if part_count > _MAX_MULTIPART_PARTS:
            raise ValueError("Too many multipart fields in ZIP upload")
        if not isinstance(part, aiohttp.BodyPartReader):
            raise ValueError("Nested multipart payloads are not supported")
        if part.name not in ("mod_id", "file"):
            raise ValueError("Unexpected multipart field in ZIP upload")
        if part.name in seen_parts:
            raise ValueError("Duplicate multipart field in ZIP upload")
        seen_parts.add(part.name)
        if part.name == "mod_id":
            mod_id = await _read_bounded_part_text(part, max_bytes=256)
        else:
            filename = part.filename or "mod.zip"
            payload = await _read_bounded_part_bytes(part, MAX_ZIP_UPLOAD_BYTES)
    return mod_id, filename, payload


async def _handle_mods_upload_zip(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    try:
        mod_id, filename, raw_bytes = await _read_multipart_zip(request)
        if not mod_id:
            raise ValueError("Missing mod_id field in ZIP upload")
        rec = await asyncio.to_thread(installer.stage_local_zip, mod_id, filename, raw_bytes)
    except (
        ValueError,
        UnicodeDecodeError,
        OSError,
        zipfile.BadZipFile,
        aiohttp.ClientError,
        AssertionError,
    ) as exc:
        return error_json(sanitize_error_message(exc), status=400)
    return web.json_response({"ok": True, "data": rec.to_dict()})


async def _handle_mods_install(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    try:
        req = ModInstallRequest.model_validate(await parse_json_object(request))
        rec = await asyncio.to_thread(
            installer.install_staged_zip, req.mod_id, pathlib.Path(req.target_dir)
        )
    except FileNotFoundError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (ValidationError, ValueError, OSError, zipfile.BadZipFile) as exc:
        return error_json(sanitize_error_message(exc), status=400)
    return web.json_response({"ok": True, "data": rec.to_dict()})


async def _handle_mods_uninstall(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    try:
        req = ModUninstallRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(installer.uninstall_mod, req.mod_id)
    except FileNotFoundError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (ValidationError, ValueError, OSError) as exc:
        return error_json(sanitize_error_message(exc), status=400)
    return web.json_response({"ok": True, "data": res})


async def _handle_games_scan(_request: web.Request) -> web.Response:
    installed = await asyncio.to_thread(scan_installed_games)
    return web.json_response(
        {"ok": True, "data": {"installed_games": [g.to_dict() for g in installed]}}
    )


async def _handle_buyers_guide(_request: web.Request) -> web.Response:
    guide = load_json_resource("buyers_guide.json")
    return web.json_response({"ok": True, "data": guide})


def register_mod_routes(
    app: web.Application,
    *,
    catalog: ModCatalog | None = None,
    downloader: ModDownloader | None = None,
    installer: ModInstaller | None = None,
) -> None:
    """Attach Mod Hub, Game Scanner, and Buyer's Guide routes to the aiohttp app."""
    cat = catalog or ModCatalog()
    dl = downloader or ModDownloader(cat)
    inst = installer or ModInstaller(staging_root=dl.staging_root)
    app[APP_MOD_CATALOG_KEY] = cat
    app[APP_MOD_DOWNLOADER_KEY] = dl
    app[APP_MOD_INSTALLER_KEY] = inst

    app.router.add_get("/api/mods/catalog", _handle_mods_catalog)
    app.router.add_post("/api/mods/download", _handle_mods_download)
    app.router.add_post("/api/mods/upload-zip", _handle_mods_upload_zip)
    app.router.add_post("/api/mods/install", _handle_mods_install)
    app.router.add_post("/api/mods/uninstall", _handle_mods_uninstall)
    app.router.add_get("/api/games/scan", _handle_games_scan)
    app.router.add_get("/api/buyers-guide", _handle_buyers_guide)
