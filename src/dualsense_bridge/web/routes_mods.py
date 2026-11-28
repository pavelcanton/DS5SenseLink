"""Web REST routes for Mod Hub, read-only Installed Game Scanner & Buyer's Guide (Layer 4)."""

from __future__ import annotations

import asyncio
import pathlib
import zipfile
from typing import Any

import aiohttp
from aiohttp import http_exceptions, web
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from dualsense_bridge.core.game_scanner import scan_installed_games
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModTier
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import MAX_ZIP_UPLOAD_BYTES, ModInstaller
from dualsense_bridge.web.http_utils import (
    error_json,
    error_response_for,
    parse_json_object,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY

APP_MOD_CATALOG_KEY: web.AppKey[ModCatalog] = web.AppKey("mod_catalog", ModCatalog)
APP_MOD_DOWNLOADER_KEY: web.AppKey[ModDownloader] = web.AppKey("mod_downloader", ModDownloader)
APP_MOD_INSTALLER_KEY: web.AppKey[ModInstaller] = web.AppKey("mod_installer", ModInstaller)

_MAX_MULTIPART_PARTS = 8
_MULTIPART_OVERHEAD_BYTES = 65_536
_MAX_MULTIPART_STREAM_BYTES = MAX_ZIP_UPLOAD_BYTES + _MULTIPART_OVERHEAD_BYTES


class _MultipartSizeLimitError(ValueError):
    """Raised when a multipart upload exceeds cumulative stream or overhead byte caps."""


class _BoundedMultipartStream:
    """StreamReader proxy enforcing cumulative total and non-body overhead byte caps."""

    def __init__(
        self,
        stream: aiohttp.StreamReader,
        *,
        max_total_bytes: int,
        max_overhead_bytes: int,
    ) -> None:
        self._stream = stream
        self._max_total_bytes = max_total_bytes
        self._max_overhead_bytes = max_overhead_bytes
        self.total_bytes = 0
        self.overhead_bytes = 0
        self.in_part_body = False

    def _account(self, n: int) -> None:
        self.total_bytes += n
        if not self.in_part_body:
            self.overhead_bytes += n
            if self.overhead_bytes > self._max_overhead_bytes:
                raise _MultipartSizeLimitError("Uploaded ZIP exceeds maximum safety cap")
        if self.total_bytes > self._max_total_bytes:
            raise _MultipartSizeLimitError("Uploaded ZIP exceeds maximum safety cap")

    async def readline(self, *args: Any, **kwargs: Any) -> bytes:
        data = await self._stream.readline(*args, **kwargs)
        self._account(len(data))
        return data

    async def read(self, n: int = -1) -> bytes:
        data = await self._stream.read(n)
        self._account(len(data))
        return data

    async def readany(self) -> bytes:
        data = await self._stream.readany()
        self._account(len(data))
        return data

    async def readexactly(self, n: int) -> bytes:
        data = await self._stream.readexactly(n)
        self._account(len(data))
        return data

    async def readchunk(self) -> tuple[bytes, bool]:
        data, end_of_chunk = await self._stream.readchunk()
        self._account(len(data))
        return data, end_of_chunk

    def unread_data(self, data: bytes) -> None:
        n = len(data)
        self.total_bytes = max(0, self.total_bytes - n)
        if not self.in_part_body:
            self.overhead_bytes = max(0, self.overhead_bytes - n)
        self._stream.unread_data(data)

    def at_eof(self) -> bool:
        return self._stream.at_eof()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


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
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    game_id = request.query.get("game_id") or None
    tier_raw = request.query.get("tier") or None
    tier: ModTier | None = (
        "github_release"
        if tier_raw == "github_release"
        else "nexusmods"
        if tier_raw == "nexusmods"
        else None
    )
    source_map = (
        {str(m["id"]): m["source"] for m in manager.list_mods_dicts()}
        if manager is not None
        else {}
    )
    entries = [
        {**e.model_dump(), "source": source_map.get(e.id, "bundled")}
        for e in catalog.list_entries(game_id=game_id, tier=tier)
    ]
    data: dict[str, Any] = {
        "mods": entries,
        "staged": downloader.list_staged(),
        "installed": installer.list_installed(),
    }
    if manager is not None:
        data["catalog_status"] = manager.get_status()
    return web.json_response({"ok": True, "data": data})


async def _handle_mods_download(request: web.Request) -> web.Response:
    downloader = request.app[APP_MOD_DOWNLOADER_KEY]
    try:
        req = ModDownloadRequest.model_validate(await parse_json_object(request))
        api_key = req.nexus_api_key.get_secret_value() if req.nexus_api_key is not None else None
        result = await downloader.download_batch(req.mod_ids, nexus_api_key=api_key)
    except (ValidationError, ValueError, OSError, aiohttp.ClientError) as exc:
        return error_response_for(exc, status=400)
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
            raise _MultipartSizeLimitError("Uploaded ZIP exceeds maximum safety cap")
        buf.extend(chunk)
    return bytes(buf)


async def _consume_multipart_part(
    part: Any,
    seen_parts: set[str],
    bounded: _BoundedMultipartStream | None,
) -> tuple[str, str, bytes]:
    if not isinstance(part, aiohttp.BodyPartReader):
        raise ValueError("Nested multipart payloads are not supported")
    if part.name not in ("mod_id", "file"):
        raise ValueError("Unexpected multipart field in ZIP upload")
    if part.name in seen_parts:
        raise ValueError("Duplicate multipart field in ZIP upload")
    seen_parts.add(part.name)
    if bounded is not None:
        bounded.in_part_body = True
    try:
        if part.name == "mod_id":
            return "mod_id", await _read_bounded_part_text(part, max_bytes=256), b""
        return "file", part.filename or "mod.zip", await _read_bounded_part_bytes(
            part, MAX_ZIP_UPLOAD_BYTES
        )
    finally:
        if bounded is not None:
            bounded.in_part_body = False


async def _read_multipart_zip(request: web.Request) -> tuple[str, str, bytes]:
    if not (request.content_type or "").lower().startswith("multipart/"):
        raise ValueError("Expected multipart/form-data Content-Type for ZIP upload")
    if request.content_length is not None and request.content_length > _MAX_MULTIPART_STREAM_BYTES:
        raise _MultipartSizeLimitError("Uploaded ZIP exceeds maximum safety cap")
    try:
        reader = await request.multipart()
        bounded: _BoundedMultipartStream | None = None
        if isinstance(reader, aiohttp.MultipartReader):
            bounded = _BoundedMultipartStream(
                reader._content,
                max_total_bytes=_MAX_MULTIPART_STREAM_BYTES,
                max_overhead_bytes=_MULTIPART_OVERHEAD_BYTES,
            )
            reader._content = bounded  # type: ignore[assignment]
        mod_id, filename, payload = "", "", b""
        seen_parts: set[str] = set()
        part_count = 0
        while True:
            part = await reader.next()
            if part is None:
                break
            part_count += 1
            if part_count > _MAX_MULTIPART_PARTS:
                raise ValueError("Too many multipart fields in ZIP upload")
            kind, text_val, raw_val = await _consume_multipart_part(part, seen_parts, bounded)
            if kind == "mod_id":
                mod_id = text_val
            else:
                filename, payload = text_val, raw_val
    except http_exceptions.HttpProcessingError as exc:
        raise ValueError("Invalid multipart upload") from exc
    return mod_id, filename, payload


async def _handle_mods_upload_zip(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    try:
        mod_id, filename, raw_bytes = await _read_multipart_zip(request)
        if not mod_id:
            raise ValueError("Missing mod_id field in ZIP upload")
        rec = await asyncio.to_thread(installer.stage_local_zip, mod_id, filename, raw_bytes)
    except _MultipartSizeLimitError as exc:
        return error_json(sanitize_error_message(exc), status=413)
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
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": rec.to_dict()})


async def _handle_mods_uninstall(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    try:
        req = ModUninstallRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(installer.uninstall_mod, req.mod_id)
    except FileNotFoundError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (ValidationError, ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": res})


async def _handle_games_scan(request: web.Request) -> web.Response:
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    if manager is not None:
        installed = await asyncio.to_thread(scan_installed_games, catalog=manager.games)
    else:
        installed = await asyncio.to_thread(scan_installed_games)
    return web.json_response(
        {"ok": True, "data": {"installed_games": [g.to_dict() for g in installed]}}
    )


async def _handle_buyers_guide(request: web.Request) -> web.Response:
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    guide = manager.buyers_guide if manager is not None else load_json_resource("buyers_guide.json")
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
