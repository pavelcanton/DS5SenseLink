"""Web REST routes for Mod Hub, read-only Installed Game Scanner & Buyer's Guide (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import pathlib
import zipfile
import zlib
from collections.abc import Mapping, Sequence
from typing import Any, cast

import aiohttp
from aiohttp import http_exceptions, web, web_protocol
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

import dualsense_bridge.mods.installer as _mi
import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_live as _rl
import dualsense_bridge.web.routes_ops as _ro
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.game_scanner import scan_installed_games
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry, ModTier
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import MAX_ZIP_UPLOAD_BYTES, ModInstaller
from dualsense_bridge.web.http_utils import StrictBool
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY

_LOGGER = logging.getLogger(__name__)
_extract_leaf_label, validate_safe_game_dir = _mi._extract_leaf_label, _mi.validate_safe_game_dir
APP_ENGINE_KEY, persist_direct_hid_yield_games = (
    _rl.APP_ENGINE_KEY, _ro.persist_direct_hid_yield_games,
)
UnsupportedMediaTypeError = _hu.UnsupportedMediaTypeError
error_json, error_response_for = _hu.error_json, _hu.error_response_for
is_disallowed_text_char, parse_json_object = _hu.is_disallowed_text_char, _hu.parse_json_object
sanitize_error_message, strict_json_response = _hu.sanitize_error_message, _hu.strict_json_response
validate_catalog_id, validate_str_list = _hu.validate_catalog_id, _hu.validate_str_list
validate_safe_optional_text, validate_safe_text = (
    _hu.validate_safe_optional_text, _hu.validate_safe_text,
)
APP_MOD_CATALOG_KEY: web.AppKey[ModCatalog] = web.AppKey("mod_catalog", ModCatalog)
APP_MOD_DOWNLOADER_KEY: web.AppKey[ModDownloader] = web.AppKey("mod_downloader", ModDownloader)
APP_MOD_INSTALLER_KEY: web.AppKey[ModInstaller] = web.AppKey("mod_installer", ModInstaller)
_MAX_MULTIPART_PARTS, _MULTIPART_OVERHEAD_BYTES = 8, 65_536
_MAX_MULTIPART_STREAM_BYTES = MAX_ZIP_UPLOAD_BYTES + _MULTIPART_OVERHEAD_BYTES
_MAX_UPLOAD_FILENAME_CHARS = 256
_MODS_CATALOG_QUERY_KEYS: frozenset[str] = frozenset({"game_id", "tier"})
_REDACTED_MOD_PATH_KEYS: frozenset[str] = frozenset({"staged_path", "target_dir", "backup_dir"})
_REDACTED_GAME_PATH_KEYS: frozenset[str] = frozenset({"install_dir"})


def _public_staged_record(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Return a client-safe staged mod record without host filesystem paths."""
    return {k: v for k, v in rec.items() if k not in _REDACTED_MOD_PATH_KEYS}
def _public_installed_record(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Return a client-safe installed mod record with target_label and file_count (Zero-PII)."""
    label = str(rec.get("target_label") or _extract_leaf_label(str(rec.get("target_dir", ""))))
    created, backed = rec.get("created_files"), rec.get("backed_up_files")
    raw_fc = rec.get("file_count")
    fc = (
        int(raw_fc) if isinstance(raw_fc, int) and not isinstance(raw_fc, bool)
        else (len(created) if isinstance(created, (list, tuple)) else 0)
        + (len(backed) if isinstance(backed, (list, tuple)) else 0)
    )
    out = {k: v for k, v in rec.items() if k not in _REDACTED_MOD_PATH_KEYS}
    out["target_label"], out["file_count"] = label, fc
    out.setdefault("game_id", "")
    out.setdefault("version", "")
    return out
def _public_installed_game(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Return a client-safe installed game record with leaf install_label (Zero-PII)."""
    label = str(rec.get("install_label") or _extract_leaf_label(str(rec.get("install_dir", ""))))
    out = {k: v for k, v in rec.items() if k not in _REDACTED_GAME_PATH_KEYS}
    return {**out, "install_label": label}
class _MultipartSizeLimitError(ValueError):
    """Raised when a multipart upload exceeds cumulative stream or overhead byte caps."""


class _BoundedMultipartStream:
    """StreamReader proxy enforcing cumulative total and non-body overhead byte caps."""
    def __init__(
        self, stream: aiohttp.StreamReader, *, max_total_bytes: int, max_overhead_bytes: int
    ) -> None:
        self._stream = stream
        self._max_total_bytes, self._max_overhead_bytes = max_total_bytes, max_overhead_bytes
        self.total_bytes = self.overhead_bytes = 0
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
    model_config = ConfigDict(frozen=True, extra="forbid")
    mod_ids: list[str] = Field(min_length=1, max_length=32)
    nexus_api_key: SecretStr | None = Field(default=None, max_length=256)
    @field_validator("mod_ids", mode="before")
    @classmethod
    def _val_mod_ids(cls, value: Any) -> list[str]:
        return validate_str_list(
            value, field_name="mod_ids", min_items=1, max_items=32, max_item_len=64
        )
    @field_validator("nexus_api_key", mode="before")
    @classmethod
    def _val_api_key(cls, value: Any) -> str | None:
        if value is None:
            return None
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if type(raw) is not str:
            raise ValueError("nexus_api_key must be a string")
        if any(is_disallowed_text_char(ch) for ch in raw):
            raise ValueError("nexus_api_key contains disallowed control or bidi characters")
        if len(raw) > 256:
            raise ValueError("nexus_api_key exceeds maximum length")
        return raw

class ModUninstallRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    mod_id: str = Field(min_length=1, max_length=64)
    @field_validator("mod_id", mode="before")
    @classmethod
    def _val_mod_id(cls, value: Any) -> str:
        return validate_safe_text(
            value, field_name="mod_id", min_len=1, max_len=64, require_non_blank=True
        )

def _build_mods_catalog_data(
    catalog: ModCatalog, downloader: ModDownloader, installer: ModInstaller,
    manager: CatalogManager | None, *, game_id: str | None, tier: ModTier | None,
) -> dict[str, Any]:
    smap = {str(m["id"]): m["source"] for m in manager.list_mods_dicts()} if manager else {}
    entries = [
        {**e.model_dump(), "source": smap.get(e.id, "bundled")}
        for e in catalog.list_entries(game_id=game_id, tier=tier)
    ]
    data: dict[str, Any] = {
        "mods": entries,
        "staged": [_public_staged_record(rec) for rec in downloader.list_staged()],
        "installed": [_public_installed_record(rec) for rec in installer.list_installed()],
    }
    if manager is not None:
        data["catalog_status"] = manager.get_status()
    return data

def _parse_mods_catalog_query(request: web.Request) -> tuple[str | None, ModTier | None]:
    unknown = sorted(set(request.query.keys()) - _MODS_CATALOG_QUERY_KEYS)
    if unknown:
        raise ValueError(f"Unexpected query parameter(s): {', '.join(unknown[:5])}")
    game_ids, tiers = request.query.getall("game_id", []), request.query.getall("tier", [])
    if len(game_ids) > 1:
        raise ValueError("Duplicate query parameter: game_id")
    if len(tiers) > 1:
        raise ValueError("Duplicate query parameter: tier")
    raw_gid = game_ids[0] if game_ids else None
    game_id = (
        validate_safe_optional_text(raw_gid, field_name="game_id", max_len=64) or None
        if raw_gid is not None else None
    )
    raw_tier, tier = (tiers[0] if tiers else None), None
    if raw_tier:
        cleaned_tier = validate_safe_text(raw_tier, field_name="tier", max_len=32)
        if cleaned_tier not in ("github_release", "nexusmods"):
            raise ValueError("tier must be 'github_release' or 'nexusmods'")
        tier = cast(ModTier, cleaned_tier)
    return game_id, tier

async def _handle_mods_catalog(request: web.Request) -> web.Response:
    cat, dl = request.app[APP_MOD_CATALOG_KEY], request.app[APP_MOD_DOWNLOADER_KEY]
    inst, mgr = request.app[APP_MOD_INSTALLER_KEY], request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        game_id, tier = _parse_mods_catalog_query(request)
    except ValueError as exc:
        return error_response_for(exc, status=400)
    try:
        data = await asyncio.to_thread(
            _build_mods_catalog_data, cat, dl, inst, mgr, game_id=game_id, tier=tier
        )
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})

async def _handle_mods_download(request: web.Request) -> web.Response:
    downloader = request.app[APP_MOD_DOWNLOADER_KEY]
    try:
        req = ModDownloadRequest.model_validate(await parse_json_object(request))
        api_key = req.nexus_api_key.get_secret_value() if req.nexus_api_key is not None else None
        result = await downloader.download_batch(req.mod_ids, nexus_api_key=api_key)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except aiohttp.ClientError as exc:
        return error_response_for(exc, status=502)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    staged = result.get("staged")
    if isinstance(staged, list):
        result = {
            **result,
            "staged": [_public_staged_record(r) if isinstance(r, Mapping) else r for r in staged],
        }
    return strict_json_response({"ok": True, "data": result})

async def _read_bounded_part_text(part: aiohttp.BodyPartReader, max_bytes: int = 256) -> str:
    buf, chunk_size = bytearray(), max(1024, max_bytes + 1)
    while chunk := await part.read_chunk(chunk_size):
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("Multipart text field exceeds safety limit")
    text = buf.decode("utf-8")
    if any(is_disallowed_text_char(ch) for ch in text):
        raise ValueError("Invalid mod_id in ZIP upload")
    return text.strip()

async def _read_bounded_part_bytes(part: aiohttp.BodyPartReader, max_bytes: int) -> bytes:
    buf = bytearray()
    while chunk := await part.read_chunk(65_536):
        if len(buf) + len(chunk) > max_bytes:
            raise _MultipartSizeLimitError("Uploaded ZIP exceeds maximum safety cap")
        buf.extend(chunk)
    return bytes(buf)

def _validate_upload_filename(raw_filename: str | None) -> str:
    if not raw_filename:
        return "mod.zip"
    if len(raw_filename) > _MAX_UPLOAD_FILENAME_CHARS or any(
        is_disallowed_text_char(ch) for ch in raw_filename
    ):
        raise ValueError("Invalid filename in ZIP upload")
    return raw_filename

async def _consume_multipart_part(
    part: Any, seen_parts: set[str], bounded: _BoundedMultipartStream | None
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
        safe_name = _validate_upload_filename(part.filename)
        return "file", safe_name, await _read_bounded_part_bytes(part, MAX_ZIP_UPLOAD_BYTES)
    finally:
        if bounded is not None:
            bounded.in_part_body = False

def _extract_multipart_boundary(raw_content_type: str) -> str:
    boundaries: list[str] = []
    for param in raw_content_type.split(";")[1:]:
        key, sep, val = param.partition("=")
        if sep and key.strip().lower() == "boundary":
            raw_val = val.strip()
            if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
                raw_val = raw_val[1:-1]
            boundaries.append(raw_val)
    if len(boundaries) != 1:
        raise ValueError("Invalid multipart upload")
    return boundaries[0]

def _validate_multipart_headers(request: web.Request) -> None:
    ct_values = request.headers.getall("Content-Type", [])
    if len(ct_values) != 1 or (request.content_type or "").lower() != "multipart/form-data":
        raise UnsupportedMediaTypeError("Expected multipart/form-data Content-Type for ZIP upload")
    bnd = _extract_multipart_boundary(ct_values[0])
    if (not bnd or not bnd.strip() or bnd != bnd.strip() or len(bnd) > 70
            or any(ch.isspace() or is_disallowed_text_char(ch) for ch in bnd)):
        raise ValueError("Invalid multipart upload")

async def _open_multipart_reader(
    request: web.Request,
) -> tuple[Any, _BoundedMultipartStream | None]:
    if "multipart" in vars(request):
        return await request.multipart(), None
    bounded = _BoundedMultipartStream(
        request.content, max_total_bytes=_MAX_MULTIPART_STREAM_BYTES,
        max_overhead_bytes=_MULTIPART_OVERHEAD_BYTES,
    )
    return aiohttp.MultipartReader(request.headers, cast(aiohttp.StreamReader, bounded)), bounded

async def _read_multipart_zip(request: web.Request) -> tuple[str, str, bytes]:
    _validate_multipart_headers(request)
    if request.content_length is not None and request.content_length > _MAX_MULTIPART_STREAM_BYTES:
        raise _MultipartSizeLimitError("Uploaded ZIP exceeds maximum safety cap")
    try:
        reader, bounded = await _open_multipart_reader(request)
        mod_id, filename, payload, seen_parts, part_count = "", "", b"", set[str](), 0
        while (part := await reader.next()) is not None:
            part_count += 1
            if part_count > _MAX_MULTIPART_PARTS:
                raise ValueError("Too many multipart fields in ZIP upload")
            kind, text_val, raw_val = await _consume_multipart_part(part, seen_parts, bounded)
            if kind == "mod_id":
                mod_id = text_val
            else:
                filename, payload = text_val, raw_val
    except (
        http_exceptions.HttpProcessingError, web_protocol.RequestPayloadError,
        aiohttp.ClientPayloadError, RuntimeError, LookupError,
    ) as exc:
        raise ValueError("Invalid multipart upload") from exc
    if "mod_id" not in seen_parts or not mod_id:
        raise ValueError("Missing mod_id field in ZIP upload")
    if "file" not in seen_parts:
        raise ValueError("Missing file field in ZIP upload")
    return mod_id, filename, payload


def _lookup_catalog_entry(
    catalog: ModCatalog | None, mod_id: str
) -> ModCatalogEntry | None:
    if catalog is None:
        return None
    try:
        return catalog.get(mod_id)
    except ValueError:
        return None
    except KeyError:
        folded = mod_id.strip().casefold()
        if not folded:
            return None
        return next(
            (entry for entry in catalog.list_entries() if entry.id.casefold() == folded),
            None,
        )


def _validate_catalog_zip_entry(
    catalog: ModCatalog | None, mod_id: str
) -> ModCatalogEntry | None:
    entry = _lookup_catalog_entry(catalog, mod_id)
    if entry is None:
        return None
    if (
        entry.bridge_mode == "hardware_dongle"
        or entry.requires_manual_exec
        or entry.asset_type.lower() != "zip"
    ):
        raise ValueError(f"Mod {entry.id} requires manual installation")
    if entry.id != mod_id.strip():
        raise ValueError(f"Case-colliding mod_id; use canonical catalog id {entry.id!r}")
    return entry


def _collect_installed_yield_games(
    installer: ModInstaller | None, catalog: ModCatalog | None
) -> set[str]:
    if installer is None or catalog is None:
        return set()
    seeds: set[str] = set()
    for rec in installer.list_installed():
        entry = _lookup_catalog_entry(catalog, str(rec.get("mod_id", "")))
        if entry is None or entry.bridge_mode != "direct_hid_yield":
            continue
        gid = str(rec.get("game_id", "")).strip()
        seeds.add(gid) if gid else seeds.update(entry.games)
    return seeds


def seed_direct_hid_yield_games(app: web.Application) -> None:
    """Auto-seed engine direct_hid_yield_games from persisted prefs and installed mods."""
    engine = app.get(APP_ENGINE_KEY)
    if engine is None:
        return
    try:
        seeds = _collect_installed_yield_games(
            app.get(APP_MOD_INSTALLER_KEY), app.get(APP_MOD_CATALOG_KEY)
        )
    except (OSError, ValueError, RuntimeError):
        seeds = set()
    get_chains = getattr(engine, "get_auto_chains", None)
    try:
        chains = get_chains() if callable(get_chains) else None
        getter = getattr(chains, "get_persisted_direct_hid_yield_games", None)
        if callable(getter):
            seeds.update(g.strip() for g in getter() if isinstance(g, str) and g.strip())
    except (OSError, ValueError, RuntimeError) as exc:
        _LOGGER.warning("Skipping persisted direct_hid_yield_games seed: %s", type(exc).__name__)
    toggle = getattr(engine, "toggle_direct_hid_yield_game", None)
    if not callable(toggle):
        return
    for gid in sorted(seeds):
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            toggle(gid, True)


def _capture_uninstall_yield_games(
    installer: ModInstaller, catalog: ModCatalog | None, mod_id: str
) -> set[str]:
    entry = _lookup_catalog_entry(catalog, mod_id)
    if entry is None or entry.bridge_mode != "direct_hid_yield":
        return set()
    clean_fold = mod_id.strip().casefold()
    rows: Sequence[Mapping[str, object]] = ()
    with contextlib.suppress(OSError, ValueError):
        rows = installer.list_installed()
    for rec in rows:
        if str(rec.get("mod_id", "")).strip().casefold() == clean_fold:
            gid = str(rec.get("game_id", "")).strip()
            if gid:
                return {gid}
    return set(entry.games)


def _clear_yield_after_uninstall(
    app: web.Application, installer: ModInstaller, catalog: ModCatalog | None,
    target_games: set[str],
) -> None:
    engine = app.get(APP_ENGINE_KEY)
    if not target_games or engine is None or catalog is None:
        return
    try:
        rem = {g.strip().casefold() for g in _collect_installed_yield_games(installer, catalog)}
    except (OSError, ValueError, RuntimeError):
        return
    to_clear = sorted(g for g in target_games if g.strip().casefold() not in rem)
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        _ro.clear_yield_games_atomic(engine, to_clear)


async def _handle_mods_upload_zip(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    catalog = request.app.get(APP_MOD_CATALOG_KEY)
    try:
        mod_id, filename, raw_bytes = await _read_multipart_zip(request)
        _validate_catalog_zip_entry(catalog, mod_id)
        rec = await asyncio.to_thread(installer.stage_local_zip, mod_id, filename, raw_bytes)
    except _MultipartSizeLimitError as exc:
        return error_json(sanitize_error_message(exc), status=413)
    except AssertionError:
        return error_json("Invalid multipart upload", status=400)
    except (zlib.error, NotImplementedError):
        return error_json("Invalid or corrupted ZIP archive", status=400)
    except (ValueError, UnicodeDecodeError, zipfile.BadZipFile, aiohttp.ClientError) as exc:
        return error_json(sanitize_error_message(exc), status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": _public_staged_record(rec.to_dict())})


def resolve_mod_target_dir(
    app: web.Application, *, game_id: str | None, target_dir: str | None
) -> pathlib.Path:
    """Resolve install target_dir from explicit path or server-side game_id scan (Zero-PII)."""
    if target_dir is not None:
        return pathlib.Path(target_dir)
    if not game_id:
        raise ValueError("Provide either game_id or target_dir")
    mgr = app.get(APP_CATALOG_MANAGER_KEY)
    installed = (
        scan_installed_games(catalog=mgr.games, user_scan_dirs=mgr.list_user_scan_dirs())
        if mgr is not None
        else scan_installed_games()
    )
    matched = next((g for g in installed if g.game_id == game_id), None)
    if matched is None:
        raise FileNotFoundError(f"Installed game not found: {game_id}")
    return pathlib.Path(matched.install_dir)


def _target_yield_games(entries: Sequence[ModCatalogEntry | None], game_id: str) -> list[str]:
    y_games: set[str] = set()
    for ent in entries:
        if ent is not None and ent.bridge_mode == "direct_hid_yield":
            y_games.update({game_id} if game_id else ent.games)
    return sorted(y_games)


def enable_yield_for_installed_mods(
    app: web.Application, entries: Sequence[ModCatalogEntry | None], game_id: str
) -> bool:
    """Enable & persist Direct-HID Yield atomically, reverting partial toggles on error."""
    engine = app.get(APP_ENGINE_KEY)
    if engine is None:
        return False
    targets = _target_yield_games(entries, game_id)
    if not targets:
        return False
    with _ro.get_policy_lock(engine):
        prior_folded = _ro.snapshot_engine_yield_folded(engine)
        added, snap = list[str](), None
        try:
            for gid in targets:
                snap = engine.toggle_direct_hid_yield_game(gid, True)
                if gid.strip().casefold() not in prior_folded:
                    added.append(gid)
            persist_direct_hid_yield_games(engine, snap)
        except BaseException:
            for gid in reversed(added):
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.toggle_direct_hid_yield_game(gid, False)
            raise
        return True


async def _handle_mods_uninstall(request: web.Request) -> web.Response:
    installer = request.app[APP_MOD_INSTALLER_KEY]
    catalog = request.app.get(APP_MOD_CATALOG_KEY)
    try:
        req = ModUninstallRequest.model_validate(await parse_json_object(request))
        target_games = await asyncio.to_thread(
            _capture_uninstall_yield_games, installer, catalog, req.mod_id
        )
        res = await asyncio.to_thread(installer.uninstall_mod, req.mod_id)
        if target_games:
            await asyncio.to_thread(
                _clear_yield_after_uninstall, request.app, installer, catalog, target_games
            )
    except FileNotFoundError as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": res})


async def _handle_games_scan(request: web.Request) -> web.Response:
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        if manager is not None:
            scan_dirs = await asyncio.to_thread(manager.list_user_scan_dirs)
            installed = await asyncio.to_thread(
                scan_installed_games, catalog=manager.games, user_scan_dirs=scan_dirs
            )
        else:
            installed = await asyncio.to_thread(scan_installed_games)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response(
        {
            "ok": True,
            "data": {"installed_games": [_public_installed_game(g.to_dict()) for g in installed]},
        }
    )


def _load_buyers_guide(manager: CatalogManager | None) -> Any:
    return manager.buyers_guide if manager is not None else load_json_resource("buyers_guide.json")
async def _handle_buyers_guide(request: web.Request) -> web.Response:
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        guide = await asyncio.to_thread(_load_buyers_guide, manager)
    except (OSError, RuntimeError, ValueError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": guide})


class ModInstallRequest(BaseModel):
    """Strict request for POST /api/mods/install and /api/mods/install-bundle."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    mod_id: str = Field(min_length=1, max_length=64)
    game_id: str | None = Field(default=None, min_length=1, max_length=64)
    target_dir: str | None = Field(default=None, min_length=1, max_length=512)
    include_dependencies: StrictBool = False
    @field_validator("mod_id", mode="before")
    @classmethod
    def _val_mod_id(cls, value: Any) -> str:
        return validate_safe_text(
            value, field_name="mod_id", min_len=1, max_len=64, require_non_blank=True
        )
    @field_validator("game_id", mode="before")
    @classmethod
    def _val_game_id(cls, value: Any) -> str | None:
        return None if value is None else validate_catalog_id(value, field_name="game_id")
    @field_validator("target_dir", mode="before")
    @classmethod
    def _val_target_dir(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="target_dir", require_non_blank=True, max_len=512
        )
    @model_validator(mode="after")
    def _require_target_or_game(self) -> ModInstallRequest:
        if self.game_id is None and self.target_dir is None:
            raise ValueError("Provide either game_id or target_dir")
        return self

async def _prepare_bundle_entries(
    app: web.Application, mod_id: str
) -> tuple[list[ModCatalogEntry], list[ModCatalogEntry]]:
    inst, cat = app[APP_MOD_INSTALLER_KEY], app.get(APP_MOD_CATALOG_KEY)
    dl = app.get(APP_MOD_DOWNLOADER_KEY)
    if cat is None:
        raise ValueError("Mod catalog unavailable for dependency planning")
    plan = await asyncio.to_thread(inst.build_install_plan, mod_id, cat)
    staged_rows = await asyncio.to_thread(dl.list_staged) if dl is not None else []
    staged_ids = {str(r.get("mod_id", "")) for r in staged_rows}
    todo: list[ModCatalogEntry] = []
    all_entries: list[ModCatalogEntry] = []
    for step in plan["ordered_steps"]:
        ent = _validate_catalog_zip_entry(cat, str(step["mod_id"]))
        if ent is None:
            continue
        all_entries.append(ent)
        if step.get("already_installed"):
            continue
        if ent.id not in staged_ids:
            if dl is None or ent.tier != "github_release":
                raise ValueError(f"Mod {ent.id} must be staged via .zip before installing")
            await dl.download_mod(ent.id)
        todo.append(ent)
    return todo, all_entries

async def _rollback_install_body(
    app: web.Application, inst: ModInstaller, entries: Sequence[ModCatalogEntry | None],
    gid: str, prior_yield: frozenset[str], installed_recs: list[Any],
    in_flight_install: asyncio.Future[Any] | None, in_flight_yield: asyncio.Future[bool] | None,
    yield_committed: bool,
) -> None:
    if in_flight_install is not None:
        with contextlib.suppress(Exception):
            rec = await in_flight_install
            if rec is not None:
                installed_recs.append(rec)
    if in_flight_yield is not None:
        with contextlib.suppress(Exception):
            yield_committed = yield_committed or bool(await in_flight_yield)
    engine = app.get(APP_ENGINE_KEY)
    if yield_committed and engine is not None:
        targets = _target_yield_games(entries, gid)
        with contextlib.suppress(Exception):
            await asyncio.to_thread(_ro.revert_yield_games_sync, engine, targets, prior_yield)
    for rec in reversed(installed_recs):
        with contextlib.suppress(Exception):
            await asyncio.to_thread(inst.uninstall_mod, rec.mod_id)
async def _drain_and_rollback_install(
    app: web.Application, inst: ModInstaller, entries: Sequence[ModCatalogEntry | None],
    gid: str, prior_yield: frozenset[str], installed_recs: list[Any],
    in_flight_install: asyncio.Future[Any] | None, in_flight_yield: asyncio.Future[bool] | None,
    yield_committed: bool,
) -> None:
    rb_task = asyncio.create_task(_rollback_install_body(
        app, inst, entries, gid, prior_yield, installed_recs,
        in_flight_install, in_flight_yield, yield_committed))
    await _ro.await_shielded_drain(rb_task)
async def _install_bundle_steps(
    app: web.Application, mod_id: str, target_path: pathlib.Path, *, game_id: str
) -> tuple[list[dict[str, Any]], bool]:
    inst, engine = app[APP_MOD_INSTALLER_KEY], app.get(APP_ENGINE_KEY)
    todo, all_entries = await _prepare_bundle_entries(app, mod_id)
    prior_y = _ro.snapshot_engine_yield_folded(engine) if engine is not None else frozenset()
    recs, if_inst, if_y, y_done = (
        list[Any](), cast(asyncio.Future[Any] | None, None),
        cast(asyncio.Future[bool] | None, None), False,
    )
    try:
        for ent in todo:
            if_inst = asyncio.ensure_future(asyncio.to_thread(
                inst.install_staged_zip, ent.id, target_path,
                game_id=game_id, expected_zip_sha256=ent.pinned_sha256))
            rec = await asyncio.shield(if_inst)
            if_inst = None
            recs.append(rec)
        if_y = asyncio.ensure_future(
            asyncio.to_thread(enable_yield_for_installed_mods, app, all_entries, game_id))
        y_on = await asyncio.shield(if_y)
        if_y, y_done = None, bool(y_on)
    except BaseException:
        await _drain_and_rollback_install(
            app, inst, all_entries, game_id, prior_y, recs, if_inst, if_y, y_done)
        raise
    return [_public_installed_record(r.to_dict()) for r in recs], y_on
async def _install_single_mod(
    app: web.Application, inst: ModInstaller, entry: ModCatalogEntry | None,
    mod_id: str, tpath: pathlib.Path, gid: str,
) -> tuple[dict[str, Any], bool]:
    sha, engine = (entry.pinned_sha256 if entry is not None else None), app.get(APP_ENGINE_KEY)
    prior_y = _ro.snapshot_engine_yield_folded(engine) if engine is not None else frozenset()
    recs, if_inst, if_y, y_done = (
        list[Any](), cast(asyncio.Future[Any] | None, None),
        cast(asyncio.Future[bool] | None, None), False,
    )
    try:
        if_inst = asyncio.ensure_future(asyncio.to_thread(
            inst.install_staged_zip, mod_id, tpath, game_id=gid, expected_zip_sha256=sha))
        rec = await asyncio.shield(if_inst)
        if_inst = None
        recs.append(rec)
        if_y = asyncio.ensure_future(
            asyncio.to_thread(enable_yield_for_installed_mods, app, [entry], gid))
        y_on = await asyncio.shield(if_y)
        if_y, y_done = None, bool(y_on)
    except BaseException:
        await _drain_and_rollback_install(
            app, inst, [entry], gid, prior_y, recs, if_inst, if_y, y_done)
        raise
    return _public_installed_record(rec.to_dict()), y_on
async def exec_mods_install(request: web.Request, *, force_bundle: bool = False) -> web.Response:
    inst, cat = request.app[APP_MOD_INSTALLER_KEY], request.app.get(APP_MOD_CATALOG_KEY)
    try:
        req = ModInstallRequest.model_validate(await parse_json_object(request))
        entry = _validate_catalog_zip_entry(cat, req.mod_id)
        if force_bundle and entry is None:
            raise KeyError(f"Unknown mod_id: {req.mod_id}")
        tpath = await asyncio.to_thread(
            resolve_mod_target_dir, request.app, game_id=req.game_id, target_dir=req.target_dir)
        if req.game_id and entry is not None and entry.games and req.game_id not in entry.games:
            raise ValueError(f"Mod {entry.id} does not target game {req.game_id}")
        gid = req.game_id or (entry.games[0] if entry is not None and len(entry.games) == 1 else "")
        if (force_bundle or req.include_dependencies) and entry is not None:
            tpath = await asyncio.to_thread(
                validate_safe_game_dir, tpath,
                extra_blocked_roots=(inst.staging_root, inst.backup_root))
            steps, y_on = await _install_bundle_steps(request.app, entry.id, tpath, game_id=gid)
            primary = next(
                (s for s in steps if s.get("mod_id") == entry.id),
                steps[-1] if steps else {
                    "mod_id": entry.id, "game_id": gid,
                    "target_label": _extract_leaf_label(str(tpath)),
                    "version": entry.version, "file_count": 0},
            )
            return strict_json_response({"ok": True, "data": {
                **primary, "installed_steps": steps, "direct_hid_yield_enabled": y_on}})
        pub, y_on = await _install_single_mod(request.app, inst, entry, req.mod_id, tpath, gid)
    except (FileNotFoundError, KeyError) as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (zlib.error, NotImplementedError):
        return error_json("Invalid or corrupted ZIP archive", status=400)
    except (ValidationError, ValueError, zipfile.BadZipFile) as exc:
        return error_response_for(exc, status=400)
    except TimeoutError:
        return error_json(
            "Upstream download request timed out", status=504, error_code="UPSTREAM_TIMEOUT")
    except aiohttp.ClientError as exc:
        return error_response_for(exc, status=502)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": {**pub, "direct_hid_yield_enabled": y_on}})
async def _handle_mods_install(request: web.Request) -> web.Response:
    return await exec_mods_install(request, force_bundle=False)
def register_mod_routes(
    app: web.Application, *, catalog: ModCatalog | None = None,
    downloader: ModDownloader | None = None, installer: ModInstaller | None = None,
) -> None:
    """Attach Mod Hub, Game Scanner, and Buyer's Guide routes to the aiohttp app."""
    cat = catalog or ModCatalog()
    dl = downloader or ModDownloader(cat)
    app[APP_MOD_CATALOG_KEY], app[APP_MOD_DOWNLOADER_KEY] = cat, dl
    app[APP_MOD_INSTALLER_KEY] = installer or ModInstaller(staging_root=dl.staging_root)
    for method, path, fn in (
        ("GET", "/api/mods/catalog", _handle_mods_catalog),
        ("POST", "/api/mods/download", _handle_mods_download),
        ("POST", "/api/mods/upload-zip", _handle_mods_upload_zip),
        ("POST", "/api/mods/install", _handle_mods_install),
        ("POST", "/api/mods/uninstall", _handle_mods_uninstall),
        ("GET", "/api/games/scan", _handle_games_scan),
        ("GET", "/api/buyers-guide", _handle_buyers_guide),
    ):
        app.router.add_route(method, path, fn)
    seed_direct_hid_yield_games(app)
