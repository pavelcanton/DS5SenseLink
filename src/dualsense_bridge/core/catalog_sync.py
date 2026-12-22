"""Dynamic 3-layer catalog manager: bundled baseline + GitHub sync + user games/mods (Layer 3)."""
from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import logging
import math
import pathlib
import re
import ssl
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

import aiohttp
import yarl
from aiohttp.abc import AbstractResolver
from pydantic import ValidationError

from dualsense_bridge import __version__
from dualsense_bridge.core import _scan_policy as _sp
from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core.game_detector import (
    GameCatalogEntry,
    GameMetadata,
    _has_disallowed_control_char,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods import _http_safe as _hs
from dualsense_bridge.mods.catalog import ModCatalogEntry, sanitize_mod_id, unwrap_revisioned_list
from dualsense_bridge.paths import default_catalogs_dir

_USER_SCAN_DIRS_FILE, MAX_USER_SCAN_DIRS = _sp._USER_SCAN_DIRS_FILE, _sp.MAX_USER_SCAN_DIRS
_resolve_scan_dirs_root, _scan_dir_dedup_key = _sp._resolve_scan_dirs_root, _sp._scan_dir_dedup_key
add_user_scan_dir, load_user_scan_dirs = _sp.add_user_scan_dir, _sp.load_user_scan_dirs
remove_user_scan_dir, save_user_scan_dirs = _sp.remove_user_scan_dir, _sp.save_user_scan_dirs
atomic_write_bytes, atomic_write_text = _fg.atomic_write_bytes, _fg.atomic_write_text
has_symlink_or_mount_ancestor, is_symlink_or_reparse = (
    _fg.has_symlink_or_mount_ancestor, _fg.is_symlink_or_reparse)
is_windows_reserved_name, loads_strict_json = _fg.is_windows_reserved_name, _fg.loads_strict_json
read_bounded_regular_bytes, refuse_symlink_or_reparse = (
    _fg.read_bounded_regular_bytes, _fg.refuse_symlink_or_reparse)
FORBIDDEN_HTTP_PORT = _hs.FORBIDDEN_HTTP_PORT
_check_literal_ip_target, _SafeIpResolver = _hs._check_literal_ip_target, _hs._SafeIpResolver
logger = logging.getLogger(__name__)
CatalogSource = Literal["bundled", "synced", "user"]
CatalogFetcher = Callable[[str, int], Awaitable[bytes]]
BUNDLED_CATALOG_REVISION = 700
DEFAULT_CATALOG_SYNC_BASE = (
    "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/src/dualsense_bridge/data")
ALLOWED_SYNC_HOST, ALLOWED_SYNC_PATH_PREFIX = (
    "raw.githubusercontent.com", "/pavelcanton/DS5SenseLink/")
MAX_CATALOG_JSON_BYTES, _MAX_CATALOG_JSON_DEPTH = 512 * 1024, 32
_SYNC_TIMEOUT_SECONDS, _MAX_USER_ENTRIES = 15.0, 256
_SLUG_RE, _SAFE_GAME_ID_RE = re.compile(r"[^a-z0-9]+"), re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_FORBIDDEN_URL_CHARS = frozenset("?#;%\\")
_SYNCED_GAMES_FILE, _SYNCED_MODS_FILE = "synced_games.json", "synced_mods.json"
_SYNCED_GUIDE_FILE, _SYNC_META_FILE = "synced_buyers_guide.json", "sync_meta.json"
_USER_GAMES_FILE, _USER_MODS_FILE = "user_games.json", "user_mods.json"
_DEPRECATED_SYNCED_MOD_IDS: frozenset[str] = frozenset({
    "nexus_cp2077_11463", "nexus_fh5_dsx_104", "josealissonbr_dualsenseat"})
_MERGED_MOD_OPTIONAL_FIELDS: tuple[str, ...] = (
    "summary_ru", "what_it_adds", "community_review", "connection_req",
    "pair_with", "requires", "prerequisites_ru", "story_only")
def _filter_deprecated_synced_mods(entries: Sequence[ModCatalogEntry]) -> list[ModCatalogEntry]:
    ban, out = _DEPRECATED_SYNCED_MOD_IDS, list[ModCatalogEntry]()
    for m in entries:
        if m.id.casefold() in ban:
            continue
        req = tuple(r for r in m.requires if r.casefold() not in ban)
        pair = tuple(p for p in m.pair_with if p.casefold() not in ban)
        out.append(
            m if (req == m.requires and pair == m.pair_with)
            else m.model_copy(update={"requires": req, "pair_with": pair}))
    return out
def _scrub_deprecated_game_mods(
    entries: Sequence[GameCatalogEntry],
    bundled_fold: dict[str, GameCatalogEntry] | None = None,
) -> list[GameCatalogEntry]:
    ban, out = _DEPRECATED_SYNCED_MOD_IDS, list[GameCatalogEntry]()
    for g in entries:
        recs = tuple(m for m in g.recommended_mods if m.casefold() not in ban)
        if (not recs and g.recommended_mods and bundled_fold is not None
                and (base := bundled_fold.get(g.id.casefold())) is not None):
            recs = tuple(m for m in base.recommended_mods if m.casefold() not in ban)
        out.append(
            g if recs == g.recommended_mods else g.model_copy(update={"recommended_mods": recs}))
    return out
_MISSING_FILE = _fg.MISSING_FILE_SENTINEL
_parse_positive_revision = _fg.parse_positive_int_field
_extract_strict_revision = _fg.extract_strict_positive_revision
_sanitize_extra_utf8 = _fg.sanitize_json_extra_utf8
_unwrap_revisioned_list = unwrap_revisioned_list
def _merge_synced_mod_with_bundled(
    bundled: ModCatalogEntry, synced: ModCatalogEntry
) -> ModCatalogEntry:
    updates: dict[str, Any] = {}
    if synced.role == "triggers_haptics" and bundled.role != "triggers_haptics":
        updates["role"] = bundled.role
    if not synced.recommended_label and bundled.recommended_label:
        updates["recommended_label"] = bundled.recommended_label
    if not synced.recommended and not synced.recommended_label and bundled.recommended:
        updates["recommended"] = True
    for fld in _MERGED_MOD_OPTIONAL_FIELDS:
        if not getattr(synced, fld) and getattr(bundled, fld):
            updates[fld] = getattr(bundled, fld)
    same = (
        synced.version == bundled.version and synced.asset_type == bundled.asset_type
        and synced.release_api_url == bundled.release_api_url)
    if not synced.pinned_sha256 and bundled.pinned_sha256 and same:
        updates["pinned_sha256"] = bundled.pinned_sha256
    return synced.model_copy(update=updates) if updates else synced
def _validate_sync_netloc(netloc: str) -> None:
    if not netloc:
        raise ValueError("Blocked empty host in catalog sync URL")
    host_part, sep, port_part = netloc.partition(":")
    if sep and port_part != "443":
        raise ValueError(f"Blocked invalid or non-standard HTTPS port in {netloc!r}")
    if host_part.lower() != ALLOWED_SYNC_HOST:
        raise ValueError(f"Blocked non-allowlisted catalog sync host: {host_part!r}")
def validate_catalog_sync_url(url: str) -> str:
    """Enforce strict HTTPS pin to the official GitHub raw catalog prefix (zero SSRF)."""
    if not isinstance(url, str) or not url or url != url.strip():
        raise ValueError("Blocked malformed catalog sync URL")
    if any(not (0x21 <= ord(ch) <= 0x7E) or ch in _FORBIDDEN_URL_CHARS for ch in url):
        raise ValueError("Blocked unsafe or non-ASCII characters in catalog sync URL")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Catalog sync requires HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked embedded credentials in catalog sync URL")
    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError("Blocked params/query/fragment in catalog sync URL")
    _validate_sync_netloc(parsed.netloc)
    segments = parsed.path.split("/")[1:]
    if not segments or any(seg in ("", ".", "..") for seg in segments):
        raise ValueError("Blocked traversal or empty path segment in catalog sync URL")
    canon_path = yarl.URL(url).raw_path
    prefixes = (ALLOWED_SYNC_PATH_PREFIX, "/pavelcanton/dualsense-bridge/")
    if not (parsed.path.startswith(prefixes) and canon_path.startswith(prefixes)):
        raise ValueError("Catalog sync path outside official repository prefix")
    if not parsed.path.endswith(".json") or not canon_path.endswith(".json"):
        raise ValueError("Catalog sync URL must target a .json file")
    return url
slugify_user_id, _resolve_user_entry_id = _sp.slugify_user_id, _sp.resolve_user_entry_id
_check_id_case_collision, _validate_user_mod_policy = (
    _sp.check_id_case_collision, _sp.validate_user_mod_policy)
_replace_or_append_user, _sanitize_merged_user_mod = (
    _sp.replace_or_append_user, _sp.sanitize_merged_user_mod)
def _encode_bounded_catalog_json(payload: Any) -> str:
    return _fg.encode_bounded_json(
        payload, max_bytes=MAX_CATALOG_JSON_BYTES, max_depth=_MAX_CATALOG_JSON_DEPTH,
        label="Catalog JSON payload", trailing_newline=True)
def _atomic_write_json(path: pathlib.Path, payload: Any) -> None:
    atomic_write_text(path, _encode_bounded_catalog_json(payload))
_EntryT = TypeVar("_EntryT", GameCatalogEntry, ModCatalogEntry)
def _validate_catalog_entry(
    item: Any, model_cls: type[_EntryT], *, kind: str, tolerant: bool
) -> tuple[_EntryT | None, dict[str, Any]]:
    extra: dict[str, Any] = {}
    candidate = item
    if tolerant and isinstance(item, dict):
        candidate, raw_extra = _fg.split_known_and_extra_fields(item, model_cls.model_fields)
        extra = _sanitize_extra_utf8(raw_extra)
    try:
        return model_cls.model_validate(candidate), extra
    except (ValidationError, ValueError) as exc:
        if not tolerant:
            raise
        logger.warning("Skipping corrupt user %s (%s)", kind, type(exc).__name__)
        return None, {}
def _parse_catalog_list(
    raw: Any, model_cls: type[_EntryT], *, kind: str, require_non_empty: bool,
    dedupe_exes: bool = False, tolerant: bool = False,
    extras_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[_EntryT], bool]:
    if not isinstance(raw, list):
        if tolerant:
            return [], True
        raise ValueError(f"{kind}s catalog payload must be a JSON array")
    entries, seen_ids, seen_exes, had_corrupt = list[_EntryT](), set[str](), set[str](), False
    for item in raw:
        entry, extra = _validate_catalog_entry(item, model_cls, kind=kind, tolerant=tolerant)
        if entry is None:
            had_corrupt = True
            continue
        folded = entry.id.casefold()
        exes = [e.lower() for e in entry.exe_names] if (
            dedupe_exes and isinstance(entry, GameCatalogEntry)) else []
        dup_exe = next((e for e in exes if e in seen_exes), None)
        if folded in seen_ids or dup_exe is not None:
            if not tolerant:
                raise ValueError(
                    f"Duplicate {kind} id in catalog: {entry.id!r}" if folded in seen_ids
                    else f"Duplicate executable in catalog: {dup_exe!r}")
            logger.warning("Skipping duplicate user %s %r", kind, entry.id)
            had_corrupt = True
            continue
        seen_ids.add(folded)
        seen_exes.update(exes)
        entries.append(entry)
        if extras_out is not None and extra:
            extras_out[entry.id] = extra
    if require_non_empty and not entries:
        raise ValueError(f"Synced {kind}s catalog must not be empty")
    return entries, had_corrupt
def _parse_games_list(raw: Any, *, require_non_empty: bool) -> list[GameCatalogEntry]:
    return _parse_catalog_list(
        raw, GameCatalogEntry, kind="game",
        require_non_empty=require_non_empty, dedupe_exes=True)[0]
def _parse_mods_list(raw: Any, *, require_non_empty: bool) -> list[ModCatalogEntry]:
    return _parse_catalog_list(
        raw, ModCatalogEntry, kind="mod", require_non_empty=require_non_empty)[0]
def _reject_ctrl_or_bidi_tree(obj: Any, *, depth: int = 0) -> None:
    if depth > 32:
        raise ValueError("buyers_guide exceeds maximum nesting depth")
    if isinstance(obj, str) and _has_disallowed_control_char(obj):
        raise ValueError("buyers_guide contains disallowed control or bidi characters")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and _has_disallowed_control_char(k):
                raise ValueError("buyers_guide contains disallowed control or bidi characters")
            _reject_ctrl_or_bidi_tree(v, depth=depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _reject_ctrl_or_bidi_tree(item, depth=depth + 1)
def _parse_buyers_guide(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("buyers_guide payload must be a JSON object")
    for field in ("revisions", "connection_plans"):
        val = raw.get(field)
        if not isinstance(val, list) or not val or not all(isinstance(i, dict) for i in val):
            raise ValueError(f"buyers_guide requires non-empty {field} list of objects")
    _reject_ctrl_or_bidi_tree(raw)
    try:
        json.dumps(raw, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("buyers_guide contains invalid Unicode surrogate characters") from exc
    return copy.deepcopy(raw)
async def _default_https_fetcher(
    url: str, max_bytes: int, *, resolver: AbstractResolver | None = None
) -> bytes:
    safe_url = validate_catalog_sync_url(url)
    parsed = urlparse(safe_url)
    if parsed.port == FORBIDDEN_HTTP_PORT:
        raise ValueError(f"Blocked forbidden port {FORBIDDEN_HTTP_PORT}")
    _check_literal_ip_target(parsed.hostname or "")
    timeout = aiohttp.ClientTimeout(total=_SYNC_TIMEOUT_SECONDS)
    headers = {
        "Accept": "application/json", "Accept-Encoding": "identity",
        "User-Agent": f"DS5SenseLink-CatalogSync/{__version__}"}
    safe_resolver = _SafeIpResolver(resolver)
    connector = aiohttp.TCPConnector(
        resolver=safe_resolver, ssl=ssl.create_default_context(), force_close=True, ttl_dns_cache=0)
    try:
        async with (
            aiohttp.ClientSession(
                connector=connector, timeout=timeout, headers=headers, trust_env=False) as session,
            session.get(safe_url, allow_redirects=False, auto_decompress=False) as resp,
        ):
            if resp.status != 200:
                name = pathlib.PurePosixPath(parsed.path).name
                raise ValueError(f"Catalog sync HTTP {resp.status} for {name}")
            if resp.content_length is not None and resp.content_length > max_bytes:
                raise ValueError("Remote catalog file exceeds 512 KiB safety cap")
            buf = bytearray()
            async for chunk in resp.content.iter_chunked(16_384):
                if len(buf) + len(chunk) > max_bytes:
                    raise ValueError("Remote catalog stream exceeds 512 KiB safety cap")
                buf.extend(chunk)
            return bytes(buf)
    finally:
        await safe_resolver.close()
def _read_local_json(path: pathlib.Path) -> Any | None:
    if not is_symlink_or_reparse(path) and not path.exists():
        return None
    try:
        raw_bytes = read_bounded_regular_bytes(path, max_bytes=MAX_CATALOG_JSON_BYTES)
        return loads_strict_json(raw_bytes.decode("utf-8-sig"), max_depth=_MAX_CATALOG_JSON_DEPTH)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        logger.warning("Ignoring unreadable local catalog %s (%s)", path.name, type(exc).__name__)
        return None
def _backup_corrupt_user_file(path: pathlib.Path) -> None:
    from dualsense_bridge.core._runtime._fs_guard import backup_corrupt_file
    backup_corrupt_file(path, max_bytes=MAX_CATALOG_JSON_BYTES * 2)
def _load_user_list_tolerant(
    path: pathlib.Path, model_cls: type[_EntryT], *, kind: str, dedupe_exes: bool = False,
    extras_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[_EntryT], bool]:
    if not is_symlink_or_reparse(path) and not path.exists():
        return [], False
    return _parse_catalog_list(
        _read_local_json(path), model_cls, kind=kind,
        require_non_empty=False, dedupe_exes=dedupe_exes, tolerant=True, extras_out=extras_out)
class CatalogManager:
    """Owns 3-layer games/mods/guide catalogs (bundled < synced < user) with live hot-reload."""
    def __init__(
        self, catalogs_dir: pathlib.Path | None = None, *,
        sync_base_url: str = DEFAULT_CATALOG_SYNC_BASE, fetcher: CatalogFetcher | None = None,
        on_games_changed: Callable[[tuple[GameMetadata, ...]], None] | None = None,
        on_mods_changed: Callable[[tuple[ModCatalogEntry, ...]], None] | None = None,
    ) -> None:
        self._dir = catalogs_dir or default_catalogs_dir()
        self._sync_base_url = sync_base_url.rstrip("/")
        self._fetcher: CatalogFetcher = fetcher or _default_https_fetcher
        self._on_games_changed, self._on_mods_changed = on_games_changed, on_mods_changed
        self._lock, self._notify_lock = threading.RLock(), threading.Lock()
        self._sync_lock, self._reset_epoch = _fg.CrossLoopAsyncGate(), 0
        self._bundled_games = tuple(
            _parse_games_list(load_json_resource("games_catalog.json"), require_non_empty=True))
        self._bundled_mods = tuple(
            _parse_mods_list(load_json_resource("mods_catalog.json"), require_non_empty=True))
        self._bundled_guide = _parse_buyers_guide(load_json_resource("buyers_guide.json"))
        self._synced_games: tuple[GameCatalogEntry, ...] = ()
        self._synced_mods: tuple[ModCatalogEntry, ...] = ()
        self._synced_guide: dict[str, Any] | None = None
        self._synced_revision: int | None = None
        self._user_games, self._user_mods = list[GameCatalogEntry](), list[ModCatalogEntry]()
        self._user_game_extras: dict[str, dict[str, Any]] = {}
        self._user_mod_extras: dict[str, dict[str, Any]] = {}
        self._user_games_corrupt = self._user_mods_corrupt = False
        self._last_sync_ts: float | None = None
        self._merged_games: tuple[GameMetadata, ...] = ()
        self._merged_mods: tuple[ModCatalogEntry, ...] = ()
        self._game_sources: dict[str, CatalogSource] = {}
        self._mod_sources: dict[str, CatalogSource] = {}
        self._load_disk_overlays()
        self._rebuild_merged()
    def _load_sync_meta(self) -> int | None:
        if not isinstance(meta_raw := _read_local_json(self._dir / _SYNC_META_FILE), dict):
            return None
        raw_ts = meta_raw.get("last_sync_ts")
        if not isinstance(raw_ts, bool) and isinstance(raw_ts, (int, float)):
            with contextlib.suppress(OverflowError):
                parsed_ts = float(raw_ts)
                if math.isfinite(parsed_ts):
                    self._last_sync_ts = parsed_ts
        if "catalog_revision" in meta_raw:
            try:
                return _extract_strict_revision(meta_raw, label=_SYNC_META_FILE)
            except ValueError:
                return -1
        return None
    def _load_disk_overlays(self) -> None:
        from dualsense_bridge.core._runtime._fs_guard import sweep_orphan_tmp_files
        if is_symlink_or_reparse(self._dir) or has_symlink_or_mount_ancestor(self._dir):
            logger.warning("Ignoring symlink/junction catalogs directory")
            return
        sweep_orphan_tmp_files(self._dir)
        self._user_game_extras.clear()
        self._user_mod_extras.clear()
        self._user_games, self._user_games_corrupt = _load_user_list_tolerant(
            self._dir / _USER_GAMES_FILE, GameCatalogEntry, kind="game", dedupe_exes=True,
            extras_out=self._user_game_extras)
        self._user_mods, self._user_mods_corrupt = _load_user_list_tolerant(
            self._dir / _USER_MODS_FILE, ModCatalogEntry, kind="mod",
            extras_out=self._user_mod_extras)
        meta_rev = self._load_sync_meta()
        if meta_rev is not None and meta_rev < BUNDLED_CATALOG_REVISION:
            logger.warning("Ignoring stale synced rev %d < %d", meta_rev, BUNDLED_CATALOG_REVISION)
            self._last_sync_ts = None
            return
        self._synced_revision = meta_rev
        synced_g = self._load_optional_list(_SYNCED_GAMES_FILE, _parse_games_list)
        if meta_rev is None and (not synced_g or len(synced_g) < len(self._bundled_games)):
            self._last_sync_ts = None
            return
        synced_m = self._load_optional_list(_SYNCED_MODS_FILE, _parse_mods_list)
        if meta_rev is None and synced_m and len(synced_m) < len(self._bundled_mods):
            self._last_sync_ts = None
            return
        bundled_fold = {g.id.casefold(): g for g in self._bundled_games}
        self._synced_games = tuple(_scrub_deprecated_game_mods(synced_g, bundled_fold))
        self._synced_mods = tuple(_filter_deprecated_synced_mods(synced_m))
        if (guide_raw := _read_local_json(self._dir / _SYNCED_GUIDE_FILE)) is not None:
            try:
                self._synced_guide = _parse_buyers_guide(guide_raw)
            except ValueError as exc:
                logger.warning("Ignoring invalid synced buyers guide (%s)", type(exc).__name__)
        if not (self._synced_games or self._synced_mods or self._synced_guide):
            self._synced_revision, self._last_sync_ts = None, None
    def _load_optional_list(
        self, filename: str, parser: Callable[..., list[_EntryT]]
    ) -> list[_EntryT]:
        if (raw := _read_local_json(self._dir / filename)) is None:
            return []
        try:
            return parser(raw, require_non_empty=False)
        except (ValidationError, ValueError) as exc:
            logger.warning("Ignoring invalid %s: %s", filename, type(exc).__name__)
            return []
    def _merge_mods_layer(self) -> tuple[dict[str, ModCatalogEntry], dict[str, CatalogSource]]:
        m_map, m_src, m_fold = (
            dict[str, ModCatalogEntry](), dict[str, CatalogSource](), dict[str, str]())
        bundled_fold = {m.id.casefold(): m for m in self._bundled_mods}
        prot_fold = frozenset(m.id.casefold() for m in (*self._bundled_mods, *self._synced_mods))
        ban = _DEPRECATED_SYNCED_MOD_IDS
        m_layers: tuple[tuple[CatalogSource, Sequence[ModCatalogEntry]], ...] = (
            ("bundled", self._bundled_mods), ("synced", self._synced_mods),
            ("user", self._user_mods))
        for src_name, bucket in m_layers:
            for m in bucket:
                folded = m.id.casefold()
                if src_name == "synced" and folded in ban:
                    continue
                if src_name == "user":
                    if (cleaned_u := _sanitize_merged_user_mod(m, prot_fold)) is None:
                        logger.warning("Ignoring user mod %r shadowing curated entry", m.id)
                        continue
                    m = cleaned_u
                base = bundled_fold.get(folded) if src_name == "synced" else None
                item = _merge_synced_mod_with_bundled(base, m) if base is not None else m
                clean_req = tuple(r for r in item.requires if r.casefold() not in ban)
                clean_pair = tuple(p for p in item.pair_with if p.casefold() not in ban)
                if clean_req != item.requires or clean_pair != item.pair_with:
                    item = item.model_copy(update={"requires": clean_req, "pair_with": clean_pair})
                if (prev := m_fold.pop(folded, None)) is not None:
                    m_map.pop(prev, None)
                    m_src.pop(prev, None)
                m_fold[folded], m_map[item.id], m_src[item.id] = item.id, item, src_name
        return m_map, m_src
    @staticmethod
    def _resolve_valid_recs(
        raw_recs: Sequence[str], valid_mod_fold: dict[str, str]
    ) -> tuple[str, ...]:
        out, seen = list[str](), set[str]()
        for mid in raw_recs:
            cf = mid.casefold()
            if cf in _DEPRECATED_SYNCED_MOD_IDS or cf in seen:
                continue
            if (canon := valid_mod_fold.get(cf)) is not None:
                seen.add(cf)
                out.append(canon)
        return tuple(out)
    def _merge_games_layer(
        self, valid_mod_fold: dict[str, str]
    ) -> tuple[dict[str, GameCatalogEntry], dict[str, CatalogSource]]:
        g_map: dict[str, GameCatalogEntry] = {}
        g_src, g_fold = dict[str, CatalogSource](), dict[str, str]()
        bundled_fold = {g.id.casefold(): g for g in self._bundled_games}
        g_layers: tuple[tuple[CatalogSource, Sequence[GameCatalogEntry]], ...] = (
            ("bundled", self._bundled_games), ("synced", self._synced_games),
            ("user", self._user_games))
        for src_name, bucket in g_layers:
            for g in bucket:
                folded = g.id.casefold()
                recs = self._resolve_valid_recs(g.recommended_mods, valid_mod_fold)
                if (src_name == "synced" and not recs and g.recommended_mods
                        and (base := bundled_fold.get(folded)) is not None):
                    recs = self._resolve_valid_recs(base.recommended_mods, valid_mod_fold)
                entry = (
                    g if recs == g.recommended_mods
                    else g.model_copy(update={"recommended_mods": recs}))
                if (prev := g_fold.pop(folded, None)) is not None:
                    g_map.pop(prev, None)
                    g_src.pop(prev, None)
                g_fold[folded], g_map[entry.id], g_src[entry.id] = entry.id, entry, src_name
        return g_map, g_src
    def _rebuild_merged(self) -> None:
        m_map, m_src = self._merge_mods_layer()
        g_map, g_src = self._merge_games_layer({mid.casefold(): mid for mid in m_map})
        self._merged_mods, self._mod_sources = tuple(m_map.values()), m_src
        self._merged_games = tuple(e.to_metadata() for e in g_map.values())
        self._game_sources = g_src
    def attach_listeners(
        self, *, on_games_changed: Callable[[tuple[GameMetadata, ...]], None] | None = None,
        on_mods_changed: Callable[[tuple[ModCatalogEntry, ...]], None] | None = None,
    ) -> None:
        with self._lock:
            if on_games_changed is not None:
                self._on_games_changed = on_games_changed
            if on_mods_changed is not None:
                self._on_mods_changed = on_mods_changed
    def _notify_listeners(self) -> None:
        with self._notify_lock:
            with self._lock:
                games, mods = self._merged_games, copy.deepcopy(self._merged_mods)
                cbs: tuple[tuple[str, Any, Any], ...] = (
                    ("on_games_changed", self._on_games_changed, games),
                    ("on_mods_changed", self._on_mods_changed, mods))
            for name, cb, arg in cbs:
                if cb is not None:
                    try:
                        cb(arg)
                    except Exception as exc:
                        logger.warning("Catalog %s listener failed: %s", name, type(exc).__name__)
    @property
    def games(self) -> tuple[GameMetadata, ...]:
        with self._lock:
            return self._merged_games
    @property
    def mods(self) -> tuple[ModCatalogEntry, ...]:
        with self._lock:
            return copy.deepcopy(self._merged_mods)
    @property
    def buyers_guide(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._synced_guide or self._bundled_guide)
    def list_games_dicts(self) -> list[dict[str, object]]:
        with self._lock:
            return [
                {**g.to_dict(), "source": self._game_sources.get(g.game_id, "bundled")}
                for g in self._merged_games]
    def list_mods_dicts(
        self, *, game_id: str | None = None, tier: str | None = None
    ) -> list[dict[str, object]]:
        with self._lock:
            return [
                {**m.model_dump(), "source": self._mod_sources.get(m.id, "bundled")}
                for m in self._merged_mods
                if (not game_id or game_id in m.games) and (not tier or m.tier == tier)]
    def get_status(self) -> dict[str, object]:
        with self._lock:
            has_overlay = bool(self._synced_games or self._synced_mods or self._synced_guide)
            return {
                "has_synced_overlay": has_overlay, "last_sync_ts": self._last_sync_ts,
                "catalog_revision": self._synced_revision or BUNDLED_CATALOG_REVISION,
                "games_total": len(self._merged_games), "games_bundled": len(self._bundled_games),
                "games_synced": len(self._synced_games), "games_user": len(self._user_games),
                "mods_total": len(self._merged_mods), "mods_bundled": len(self._bundled_mods),
                "mods_synced": len(self._synced_mods), "mods_user": len(self._user_mods)}
    def _snapshot_synced_files(self, paths: Sequence[pathlib.Path]) -> dict[pathlib.Path, object]:
        return _fg.snapshot_regular_files(paths, max_bytes=MAX_CATALOG_JSON_BYTES, label="synced")
    def _rollback_synced_files(
        self, written: Sequence[pathlib.Path], backups: dict[pathlib.Path, object]
    ) -> None:
        _fg.rollback_regular_files(written, backups, label="synced")
    def _check_sync_revision(
        self, remote_rev: int | None, games_count: int, *, any_unversioned: bool = False,
        mods_count: int | None = None,
    ) -> tuple[int | None, str]:
        floor_rev = max(BUNDLED_CATALOG_REVISION, self._synced_revision or 0)
        newer = (self._synced_revision or 0) > BUNDLED_CATALOG_REVISION
        if remote_rev is not None and any_unversioned:
            return None, "synced_newer" if newer else "bundled_newer"
        if remote_rev is not None:
            if remote_rev < floor_rev:
                return None, "synced_newer" if newer else "bundled_newer"
            return remote_rev, "ok"
        if games_count < len(self._bundled_games) or (
            mods_count is not None and mods_count < len(self._bundled_mods)
        ):
            return None, "bundled_newer"
        if newer:
            return None, "synced_newer"
        return BUNDLED_CATALOG_REVISION, "ok"
    def _persist_synced_locked(
        self, parsed_games: list[GameCatalogEntry], parsed_mods: list[ModCatalogEntry],
        parsed_guide: dict[str, Any], now: float, expected_epoch: int,
        remote_rev: int | None = None, *, any_unversioned: bool = False,
    ) -> tuple[bool, bool, str]:
        with self._lock:
            if self._reset_epoch != expected_epoch:
                return False, True, "reset_during_sync"
            effective_rev, reason = self._check_sync_revision(
                remote_rev, len(parsed_games), any_unversioned=any_unversioned,
                mods_count=len(parsed_mods))
            if effective_rev is None:
                return False, False, reason
            refuse_symlink_or_reparse(self._dir, label="catalogs directory")
            meta = {"last_sync_ts": now, "catalog_revision": effective_rev}
            writes: tuple[tuple[pathlib.Path, Any], ...] = (
                (self._dir / _SYNCED_GAMES_FILE, [g.model_dump() for g in parsed_games]),
                (self._dir / _SYNCED_MODS_FILE, [m.model_dump() for m in parsed_mods]),
                (self._dir / _SYNCED_GUIDE_FILE, parsed_guide),
                (self._dir / _SYNC_META_FILE, meta))
            for _path, payload in writes:
                _encode_bounded_catalog_json(payload)
            backups, written = self._snapshot_synced_files([p for p, _ in writes]), []
            try:
                for path, payload in writes:
                    _atomic_write_json(path, payload)
                    written.append(path)
            except BaseException:
                self._rollback_synced_files(written, backups)
                raise
            self._synced_games, self._synced_mods = tuple(parsed_games), tuple(parsed_mods)
            self._synced_guide, self._synced_revision = parsed_guide, effective_rev
            self._last_sync_ts = now
            self._rebuild_merged()
        self._notify_listeners()
        return True, False, "ok"
    async def sync_from_github(self) -> dict[str, object]:
        async with self._sync_lock:
            with self._lock:
                start_epoch = self._reset_epoch
            g_doc = await self._fetch_json("games_catalog.json")
            m_doc = await self._fetch_json("mods_catalog.json")
            guide_raw = await self._fetch_json("buyers_guide.json")
            g_rev = _extract_strict_revision(g_doc, label="games_catalog.json")
            m_rev = _extract_strict_revision(m_doc, label="mods_catalog.json")
            guide_rev = _extract_strict_revision(guide_raw, label="buyers_guide.json")
            games_raw, _ = _unwrap_revisioned_list(g_doc, "games")
            mods_raw, _ = _unwrap_revisioned_list(m_doc, "mods")
            bundled_fold = {g.id.casefold(): g for g in self._bundled_games}
            parsed_games = _scrub_deprecated_game_mods(
                _parse_games_list(games_raw, require_non_empty=True), bundled_fold)
            parsed_mods = _filter_deprecated_synced_mods(
                _parse_mods_list(mods_raw, require_non_empty=True))
            if not parsed_mods:
                raise ValueError("Synced mods catalog must not be empty")
            parsed_guide = _parse_buyers_guide(guide_raw)
            revs = [r for r in (g_rev, m_rev, guide_rev) if r is not None]
            any_unversioned = any(r is None for r in (g_rev, m_rev, guide_rev))
            persisted, discarded, reason = await asyncio.to_thread(
                self._persist_synced_locked, parsed_games, parsed_mods, parsed_guide,
                round(time.time(), 3), start_epoch, min(revs) if revs else None,
                any_unversioned=any_unversioned)
            return {
                **self.get_status(), "persisted": persisted, "discarded_by_reset": discarded,
                "skipped_stale": not persisted and not discarded, "reason": reason}
    async def _fetch_json(self, filename: str) -> Any:
        url = validate_catalog_sync_url(f"{self._sync_base_url}/{filename}")
        raw_bytes = await self._fetcher(url, MAX_CATALOG_JSON_BYTES)
        if len(raw_bytes) > MAX_CATALOG_JSON_BYTES:
            raise ValueError(f"Remote {filename} exceeds 512 KiB safety cap")
        return loads_strict_json(raw_bytes.decode("utf-8"), max_depth=_MAX_CATALOG_JSON_DEPTH)
    def reset_synced(self) -> dict[str, object]:
        with self._lock:
            refuse_symlink_or_reparse(self._dir, label="catalogs directory")
            targets = [self._dir / f for f in (
                _SYNCED_GAMES_FILE, _SYNCED_MODS_FILE, _SYNCED_GUIDE_FILE, _SYNC_META_FILE)]
            backups = self._snapshot_synced_files(targets)
            unlinked: list[pathlib.Path] = []
            try:
                for t in targets:
                    if backups.get(t) is not _MISSING_FILE:
                        _fg.unlink_with_retry(t, missing_ok=True)
                        unlinked.append(t)
            except BaseException:
                self._rollback_synced_files(unlinked, backups)
                raise
            self._reset_epoch += 1
            self._synced_games, self._synced_mods = (), ()
            self._synced_guide = self._last_sync_ts = self._synced_revision = None
            self._rebuild_merged()
        self._notify_listeners()
        return self.get_status()
    def _write_user_bucket(
        self, filename: str, is_corrupt: bool, items: Sequence[Any],
        extras: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        target = self._dir / filename
        if is_corrupt:
            _backup_corrupt_user_file(target)
        dumped = [
            _fg.merge_preserved_extra(item.model_dump(), extras.get(item.id) if extras else None)
            for item in items]
        _atomic_write_json(target, dumped)
    def upsert_user_game(self, payload: dict[str, Any]) -> dict[str, object]:
        data = dict(payload)
        with self._lock:
            buckets = (self._bundled_games, self._synced_games, self._user_games)
            existing_ids = frozenset(i.id.casefold() for b in buckets for i in b)
            user_labels = {g.id.casefold(): g.title.strip().casefold() for g in self._user_games}
            user_ids_fold = {g.id.casefold(): g.id for g in self._user_games}
            _resolve_user_entry_id(
                data, prefix="user_game", label_key="title", default_label="game",
                existing_folded_ids=existing_ids, existing_user_labels=user_labels,
                existing_user_ids_by_fold=user_ids_fold)
            entry = GameCatalogEntry.model_validate(data)
            _check_id_case_collision(entry.id, buckets, kind="game")
            new_exes = {e.lower() for e in entry.exe_names}
            for g in self._user_games:
                if g.id != entry.id and new_exes.intersection(e.lower() for e in g.exe_names):
                    raise ValueError(f"Executable already mapped by custom game {g.id!r}")
            updated = _replace_or_append_user(self._user_games, entry, kind="game")
            self._write_user_bucket(
                _USER_GAMES_FILE, self._user_games_corrupt, updated, self._user_game_extras)
            self._user_games_corrupt, self._user_games = False, updated
            self._rebuild_merged()
        self._notify_listeners()
        return {**entry.to_metadata().to_dict(), "source": "user"}
    def delete_user_game(self, game_id: str) -> dict[str, object]:
        if not isinstance(game_id, str) or _has_disallowed_control_char(game_id):
            raise ValueError(f"Invalid game id: {game_id!r}")
        cleaned = game_id.strip()
        if not _SAFE_GAME_ID_RE.match(cleaned) or is_windows_reserved_name(cleaned):
            raise ValueError(f"Invalid game id: {game_id!r}")
        with self._lock:
            updated = [g for g in self._user_games if g.id != cleaned]
            if len(updated) == len(self._user_games):
                raise KeyError(f"Custom game not found: {cleaned}")
            next_extras = {k: v for k, v in self._user_game_extras.items() if k != cleaned}
            self._write_user_bucket(
                _USER_GAMES_FILE, self._user_games_corrupt, updated, next_extras)
            self._user_game_extras = next_extras
            self._user_games_corrupt, self._user_games = False, updated
            self._rebuild_merged()
        self._notify_listeners()
        return self.get_status()
    def upsert_user_mod(self, payload: dict[str, Any]) -> dict[str, object]:
        data = dict(payload)
        with self._lock:
            buckets = (self._bundled_mods, self._synced_mods, self._user_mods)
            existing_ids = frozenset(i.id.casefold() for b in buckets for i in b)
            user_labels = {m.id.casefold(): m.name.strip().casefold() for m in self._user_mods}
            user_ids_fold = {m.id.casefold(): m.id for m in self._user_mods}
            _resolve_user_entry_id(
                data, prefix="user_mod", label_key="name", default_label="mod",
                existing_folded_ids=existing_ids, existing_user_labels=user_labels,
                existing_user_ids_by_fold=user_ids_fold)
            entry = ModCatalogEntry.model_validate(data)
            _validate_user_mod_policy(
                entry, (self._bundled_mods, self._synced_mods), self._user_mods)
            updated = _replace_or_append_user(self._user_mods, entry, kind="mod")
            self._write_user_bucket(
                _USER_MODS_FILE, self._user_mods_corrupt, updated, self._user_mod_extras)
            self._user_mods_corrupt, self._user_mods = False, updated
            self._rebuild_merged()
        self._notify_listeners()
        return {**entry.model_dump(), "source": "user"}
    def delete_user_mod(self, mod_id: str) -> dict[str, object]:
        safe_id = sanitize_mod_id(mod_id)
        with self._lock:
            updated = [m for m in self._user_mods if m.id != safe_id]
            if len(updated) == len(self._user_mods):
                raise KeyError(f"Custom mod not found: {safe_id}")
            next_extras = {k: v for k, v in self._user_mod_extras.items() if k != safe_id}
            self._write_user_bucket(_USER_MODS_FILE, self._user_mods_corrupt, updated, next_extras)
            self._user_mod_extras = next_extras
            self._user_mods_corrupt, self._user_mods = False, updated
            self._rebuild_merged()
        self._notify_listeners()
        return self.get_status()
    def list_user_games(self) -> list[GameCatalogEntry]:
        with self._lock:
            return list(self._user_games)
    def list_user_mods(self) -> list[ModCatalogEntry]:
        with self._lock:
            return list(self._user_mods)
    def _validate_import_locked(
        self, games: Sequence[GameCatalogEntry], mods: Sequence[ModCatalogEntry], *, replace: bool
    ) -> tuple[list[GameCatalogEntry], list[ModCatalogEntry], dict[str, Any], dict[str, Any]]:
        g_cur: list[GameCatalogEntry] = [] if replace else list(self._user_games)
        for e in games:
            _check_id_case_collision(
                e.id, (self._bundled_games, self._synced_games, g_cur), kind="game")
            exes = {x.lower() for x in e.exe_names}
            if any(g.id != e.id and any(x.lower() in exes for x in g.exe_names) for g in g_cur):
                raise ValueError(f"Executable conflict importing game {e.id!r}")
            g_cur = _replace_or_append_user(g_cur, e, kind="game")
        m_cur: list[ModCatalogEntry] = [] if replace else list(self._user_mods)
        for m in mods:
            _validate_user_mod_policy(m, (self._bundled_mods, self._synced_mods), m_cur)
            m_cur = _replace_or_append_user(m_cur, m, kind="mod")
        g_ext = {} if replace else dict(self._user_game_extras)
        m_ext = {} if replace else dict(self._user_mod_extras)
        for items, ext in ((g_cur, g_ext), (m_cur, m_ext)):
            _encode_bounded_catalog_json(
                [_fg.merge_preserved_extra(x.model_dump(), ext.get(x.id)) for x in items])
        return g_cur, m_cur, g_ext, m_ext
    def import_user_entries(
        self, games: Sequence[GameCatalogEntry], mods: Sequence[ModCatalogEntry],
        *, replace: bool, dry_run: bool = False,
    ) -> dict[str, object]:
        with self._lock:
            g_cur, m_cur, g_ext, m_ext = self._validate_import_locked(games, mods, replace=replace)
            if dry_run:
                return self.get_status()
            writes = ((_USER_GAMES_FILE, self._user_games_corrupt, g_cur, g_ext),
                      (_USER_MODS_FILE, self._user_mods_corrupt, m_cur, m_ext))
            backups, written = self._snapshot_synced_files([self._dir / w[0] for w in writes]), []
            try:
                for fname, corrupt, items, extras in writes:
                    self._write_user_bucket(fname, corrupt, items, extras)
                    written.append(self._dir / fname)
            except BaseException:
                self._rollback_synced_files(written, backups)
                raise
            self._user_games_corrupt = self._user_mods_corrupt = False
            self._user_game_extras, self._user_mod_extras = g_ext, m_ext
            self._user_games, self._user_mods = g_cur, m_cur
            self._rebuild_merged()
        self._notify_listeners()
        return self.get_status()
    def list_user_scan_dirs(self, *, include_offline: bool = False) -> list[str]:
        with self._lock:
            return load_user_scan_dirs(data_dir=self._dir, include_offline=include_offline)
    def set_user_scan_dirs(self, dirs: Sequence[str | pathlib.Path]) -> list[str]:
        with self._lock:
            return save_user_scan_dirs(dirs, data_dir=self._dir)
    def add_user_scan_dir(self, raw_dir: str | pathlib.Path) -> list[str]:
        with self._lock:
            return add_user_scan_dir(raw_dir, data_dir=self._dir)
    def remove_user_scan_dir(self, raw_dir: str | pathlib.Path) -> list[str]:
        with self._lock:
            return remove_user_scan_dir(raw_dir, data_dir=self._dir)
__all__ = [
    "ALLOWED_SYNC_HOST", "ALLOWED_SYNC_PATH_PREFIX", "BUNDLED_CATALOG_REVISION",
    "DEFAULT_CATALOG_SYNC_BASE", "MAX_CATALOG_JSON_BYTES", "MAX_USER_SCAN_DIRS",
    "_USER_SCAN_DIRS_FILE", "CatalogFetcher", "CatalogManager", "CatalogSource",
    "_resolve_scan_dirs_root", "_scan_dir_dedup_key", "add_user_scan_dir",
    "load_user_scan_dirs", "remove_user_scan_dir", "save_user_scan_dirs",
    "slugify_user_id", "validate_catalog_sync_url"]
