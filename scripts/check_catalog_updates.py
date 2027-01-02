"""Weekly GitHub Release updater & schema validator for bundled JSON catalogs."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import pathlib
import re
import ssl
import stat
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from dualsense_bridge.core.game_detector import GameCatalogEntry  # noqa: E402
from dualsense_bridge.doctor._scrub import scrub_pii_text  # noqa: E402
from dualsense_bridge.mods.catalog import ModCatalogEntry  # noqa: E402

DATA_DIR = SRC_DIR / "dualsense_bridge" / "data"
MODS_CATALOG_PATH = DATA_DIR / "mods_catalog.json"
GAMES_CATALOG_PATH = DATA_DIR / "games_catalog.json"
BUYERS_GUIDE_PATH = DATA_DIR / "buyers_guide.json"

RUST_DATA_DIR = REPO_ROOT / "ports" / "rust" / "assets" / "data"
RUST_MODS_CATALOG_PATH = RUST_DATA_DIR / "mods_catalog.json"
RUST_GAMES_CATALOG_PATH = RUST_DATA_DIR / "games_catalog.json"
RUST_BUYERS_GUIDE_PATH = RUST_DATA_DIR / "buyers_guide.json"

_NEXUS_NULL_URL_SENTINEL = "https://api.nexusmods.com/v1/games/placeholder/mods/1/files.json"
_PINNED_SHA256_HEX_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_PIN_UPDATE_FIELDS: tuple[str, ...] = (
    "version",
    "release_api_url",
    "page_url",
    "pinned_sha256",
)

_MAX_API_JSON_BYTES = 512 * 1024
_STREAM_CHUNK_BYTES = 65_536
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000
_TAG_URL_RE = re.compile(
    r"^https://api\.github\.com/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"/releases/tags/(?P<tag>.+)$"
)
_LATEST_API_PATH_RE = re.compile(
    r"^/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/releases/latest$"
)
_RELEASES_LIST_API_PATH_RE = re.compile(
    r"^/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/releases$"
)
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._/+-]{1,128}$")
_SHA256_RE = re.compile(r"^sha256:([a-fA-F0-9]{64})$")

_METADATA_ASSET_SUFFIXES = (".sha256", ".sigstore.json", ".spdx.json", ".sig", ".asc")
_AUX_ASSET_TOKENS = ("-symbols", "_symbols", "-source", "_source", ".pdb")
_X64_RE = re.compile(r"(?:^|[-_.])(x64|amd64|win64)(?:[-_.]|$)")
_X86_RE = re.compile(r"(?:^|[-_.])(x86|win32)(?:[-_.]|$)")
_EN_RE = re.compile(r"(?:^|[-_.])en(?:[-_.]|$)")
_CN_RE = re.compile(r"(?:^|[-_.])(?:cn|zh|chs)(?:[-_.]|$)")
_MD_ESCAPE_RE = re.compile(r"([\\`|\[\]()*_~])")
_BACKTICK_RUN_RE = re.compile(r"`+")

ReleasePayload = dict[str, Any] | list[dict[str, Any]] | None
ReleaseFetcher = Callable[[str], ReleasePayload]


class GitHubApiError(RuntimeError):
    """Raised on fatal GitHub API auth or rate-limit responses (HTTP 401/403/429)."""


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token!r}")


def _strict_json_loads(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_json_constant)


def _is_symlink_or_junction(path: pathlib.Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if bool(isjunction(path)):
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if stat.S_ISLNK(int(getattr(st, "st_mode", 0) or 0)):
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if reparse_tag != 0:
        return bool(reparse_tag & _IO_REPARSE_TAG_NAME_SURROGATE)
    return bool(int(getattr(st, "st_file_attributes", 0) or 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _has_symlink_or_junction_component(path: pathlib.Path) -> bool:
    normalized = pathlib.Path(os.path.abspath(path))
    if _is_symlink_or_junction(normalized):
        return True
    for parent in normalized.parents:
        if parent == parent.parent:
            break
        if _is_symlink_or_junction(parent):
            return True
    return False


@dataclass(frozen=True, slots=True)
class ModUpdateChange:
    """Single validated upstream release update discovered for mods_catalog.json."""

    mod_id: str
    name: str
    old_version: str
    new_version: str
    new_page_url: str
    new_sha256: str | None
    sha256_cleared: bool = False


def _has_control_or_backslash(text: str) -> bool:
    if "\\" in text or text != text.strip():
        return True
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text)


def _validate_github_api_url(url: str) -> str:
    """Strictly allowlist HTTPS GitHub Releases API URLs (latest or monorepo per_page=30)."""
    if not url or _has_control_or_backslash(url) or any(ch in url for ch in (";", "#")):
        raise ValueError(f"Blocked malformed GitHub API URL: {url!r}")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "api.github.com":
        raise ValueError(f"Blocked non-GitHub API URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked embedded credentials in GitHub API URL")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError(f"Blocked non-standard HTTPS port: {parsed.port}")
    if parsed.netloc.lower() not in ("api.github.com", "api.github.com:443"):
        raise ValueError(f"Blocked malformed GitHub API authority: {parsed.netloc!r}")
    if parsed.fragment or ".." in parsed.path.split("/"):
        raise ValueError(f"Blocked unsafe GitHub API path/query: {parsed.path!r}")
    match_latest = _LATEST_API_PATH_RE.match(parsed.path)
    match_list = _RELEASES_LIST_API_PATH_RE.match(parsed.path)
    if match_latest is not None:
        if "?" in url or parsed.query:
            raise ValueError(f"Blocked query on GitHub latest release URL: {url!r}")
        match = match_latest
    elif match_list is not None and url.count("?") == 1 and parsed.query == "per_page=30":
        match = match_list
    else:
        raise ValueError(f"Blocked unexpected GitHub API path/query: {parsed.path!r}")
    if match.group("owner") in (".", "..") or match.group("repo") in (".", ".."):
        raise ValueError(f"Blocked unexpected GitHub API path: {parsed.path!r}")
    return url


def _validate_release_tag(tag: str) -> str:
    """Validate an upstream release tag against path-traversal, URL, and Markdown injection."""
    cleaned = tag.strip()
    if (
        not cleaned
        or not _SAFE_TAG_RE.match(cleaned)
        or ".." in cleaned
        or "//" in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
    ):
        raise ValueError(f"Unsafe release tag rejected: {tag!r}")
    if any(seg in ("", ".", "..") for seg in cleaned.split("/")):
        raise ValueError(f"Unsafe release tag segment rejected: {tag!r}")
    return cleaned


def _quote_tag_path(tag: str) -> str:
    return "/".join(quote(seg, safe="._~-") for seg in tag.split("/"))


def _validate_release_page_url(
    raw_url: str, owner: str, repo: str, new_tag: str, quoted_tag: str
) -> str:
    """Validate that a GitHub release html_url strictly points to the expected repo tag."""
    canonical = f"https://github.com/{owner}/{repo}/releases/tag/{quoted_tag}"
    if not raw_url:
        return canonical
    if _has_control_or_backslash(raw_url) or any(ch in raw_url for ch in (";", "?", "#")):
        raise ValueError(f"Blocked malformed release html_url: {raw_url!r}")
    parsed = urlsplit(raw_url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
        raise ValueError(f"Blocked untrusted release html_url host: {raw_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked embedded credentials in release html_url")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError(f"Blocked non-standard port in release html_url: {parsed.port}")
    if parsed.netloc.lower() not in ("github.com", "github.com:443"):
        raise ValueError(f"Blocked malformed release html_url authority: {parsed.netloc!r}")
    if parsed.query or parsed.fragment or "//" in parsed.path or ".." in parsed.path.split("/"):
        raise ValueError(f"Blocked unsafe release html_url path: {raw_url!r}")
    prefix = f"/{owner}/{repo}/releases/tag/"
    if not parsed.path.lower().startswith(prefix.lower()):
        raise ValueError(f"Release html_url points outside {owner}/{repo}: {raw_url!r}")
    tag_tail = parsed.path[len(prefix) :]
    decoded_tail = unquote(tag_tail)
    if (
        not tag_tail
        or ".." in tag_tail
        or "//" in tag_tail
        or _has_control_or_backslash(decoded_tail)
        or ".." in decoded_tail
        or "//" in decoded_tail
        or (tag_tail not in (new_tag, quoted_tag) and decoded_tail != new_tag)
    ):
        raise ValueError(f"Release html_url tag mismatch: {raw_url!r}")
    return canonical


def _build_github_headers() -> dict[str, str]:
    from dualsense_bridge import __version__

    headers = {
        "Accept": "application/vnd.github+json",
        "Accept-Encoding": "identity",
        "User-Agent": f"DS5SenseLink-CatalogUpdater/{__version__}",
    }
    raw_token = os.environ.get("GITHUB_TOKEN", "")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_token):
        raise ValueError("GITHUB_TOKEN contains invalid control characters")
    token = raw_token.strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _make_safe_connector(
    resolver: AbstractResolver | None = None,
) -> tuple[Any, aiohttp.TCPConnector]:
    from dualsense_bridge.mods._http_safe import _SafeIpResolver

    safe_resolver = _SafeIpResolver(resolver)
    connector = aiohttp.TCPConnector(
        resolver=safe_resolver,
        ssl=ssl.create_default_context(),
        force_close=True,
        ttl_dns_cache=0,
    )
    return safe_resolver, connector


def _parse_github_json_body(raw: bytes, api_path: str) -> ReleasePayload:
    try:
        payload = _strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        print(
            f"[warn] Could not parse response for {api_path}: {type(exc).__name__}",
            file=sys.stderr,
        )
        return None
    if isinstance(payload, dict):
        return payload
    if isinstance(payload, list):
        return [item for item in payload[:30] if isinstance(item, dict)]
    return None


async def _read_bounded_response(content: Any, max_bytes: int) -> bytes | None:
    """Read an HTTP response body up to max_bytes, reassembling chunked StreamReader bodies."""
    iter_chunked = getattr(content, "iter_chunked", None)
    if callable(iter_chunked):
        chunks = bytearray()
        async for chunk in iter_chunked(_STREAM_CHUNK_BYTES):
            if len(chunks) + len(chunk) > max_bytes:
                return None
            chunks.extend(chunk)
        return bytes(chunks)
    raw: bytes = await content.read(max_bytes + 1)
    return None if len(raw) > max_bytes else raw


_TRANSIENT_HTTP_STATUSES: frozenset[int] = frozenset({500, 502, 503, 504})
_MAX_FETCH_ATTEMPTS: int = 3
_RETRY_BACKOFF_BASE_S: float = 0.05


async def _fetch_with_session(session: aiohttp.ClientSession, url: str) -> ReleasePayload:
    from dualsense_bridge.mods._http_safe import FORBIDDEN_HTTP_PORT

    safe_url = _validate_github_api_url(url)
    parsed = urlsplit(safe_url)
    if parsed.port == FORBIDDEN_HTTP_PORT:
        raise ValueError(f"Blocked forbidden port {FORBIDDEN_HTTP_PORT}")
    api_path = parsed.path
    for attempt in range(_MAX_FETCH_ATTEMPTS):
        try:
            async with session.get(
                safe_url, allow_redirects=False, auto_decompress=False
            ) as resp:
                if resp.status in (401, 403, 429):
                    msg = f"GitHub API auth/rate-limit error (HTTP {resp.status}) for {api_path}"
                    print(f"[error] {msg}", file=sys.stderr)
                    raise GitHubApiError(msg)
                if resp.status in _TRANSIENT_HTTP_STATUSES and attempt + 1 < _MAX_FETCH_ATTEMPTS:
                    print(
                        f"[warn] GitHub API transient HTTP {resp.status} for {api_path} "
                        f"(retry {attempt + 1}/{_MAX_FETCH_ATTEMPTS - 1})",
                        file=sys.stderr,
                    )
                    await asyncio.sleep(_RETRY_BACKOFF_BASE_S * (2**attempt))
                    continue
                if resp.status != 200:
                    print(
                        f"[warn] GitHub API returned HTTP {resp.status} for {api_path}",
                        file=sys.stderr,
                    )
                    return None
                if resp.content_length is not None and resp.content_length > _MAX_API_JSON_BYTES:
                    print(
                        f"[warn] GitHub API payload exceeded 512 KiB for {api_path}",
                        file=sys.stderr,
                    )
                    return None
                raw = await _read_bounded_response(resp.content, _MAX_API_JSON_BYTES)
                if raw is None:
                    print(
                        f"[warn] GitHub API stream exceeded 512 KiB for {api_path}",
                        file=sys.stderr,
                    )
                    return None
                return _parse_github_json_body(raw, api_path)
        except (
            aiohttp.ClientError,
            OSError,
            TimeoutError,
        ) as exc:
            if attempt + 1 < _MAX_FETCH_ATTEMPTS:
                print(
                    f"[warn] Transient error querying {api_path}: {type(exc).__name__} "
                    f"(retry {attempt + 1}/{_MAX_FETCH_ATTEMPTS - 1})",
                    file=sys.stderr,
                )
                await asyncio.sleep(_RETRY_BACKOFF_BASE_S * (2**attempt))
                continue
            print(f"[warn] Could not query {api_path}: {type(exc).__name__}", file=sys.stderr)
            return None
    return None


async def _fetch_releases_batch_async(
    urls: Sequence[str], *, resolver: AbstractResolver | None = None
) -> dict[str, ReleasePayload]:
    headers = _build_github_headers()
    timeout = aiohttp.ClientTimeout(total=15.0)
    results: dict[str, ReleasePayload] = {}
    safe_resolver, connector = _make_safe_connector(resolver)
    try:
        async with aiohttp.ClientSession(
            connector=connector, timeout=timeout, headers=headers, trust_env=False
        ) as session:
            for url in urls:
                results[url] = await _fetch_with_session(session, url)
        return results
    finally:
        await safe_resolver.close()


def _default_github_fetch(
    url: str, *, resolver: AbstractResolver | None = None
) -> ReleasePayload:
    safe_url = _validate_github_api_url(url)

    async def _single() -> ReleasePayload:
        headers = _build_github_headers()
        timeout = aiohttp.ClientTimeout(total=15.0)
        safe_resolver, connector = _make_safe_connector(resolver)
        try:
            async with aiohttp.ClientSession(
                connector=connector, timeout=timeout, headers=headers, trust_env=False
            ) as session:
                return await _fetch_with_session(session, safe_url)
        finally:
            await safe_resolver.close()

    return asyncio.run(_single())


_ORIG_DEFAULT_FETCH = _default_github_fetch


def _is_metadata_asset(name_lower: str) -> bool:
    return "sha256sums" in name_lower or name_lower.endswith(_METADATA_ASSET_SUFFIXES)


def _rank_primary_asset(indexed_asset: tuple[int, dict[str, Any]]) -> tuple[int, int, int, int]:
    idx, asset = indexed_asset
    name = str(asset.get("name", "")).lower()
    is_aux = 1 if any(tok in name for tok in _AUX_ASSET_TOKENS) else 0
    if _X64_RE.search(name):
        arch_rank = 0
    elif _X86_RE.search(name):
        arch_rank = 2
    else:
        arch_rank = 1
    if _EN_RE.search(name):
        lang_rank = 0
    elif _CN_RE.search(name):
        lang_rank = 2
    else:
        lang_rank = 1
    return (is_aux, arch_rank, lang_rank, idx)


def _select_primary_release_asset(
    assets: Sequence[Any], asset_type: str
) -> dict[str, Any] | None:
    """Mirror ModDownloader._select_github_assets primary asset filtering and ranking."""
    downloadable = [
        (idx, a)
        for idx, a in enumerate(assets)
        if isinstance(a, dict)
        and isinstance(a.get("name"), str)
        and a["name"].strip()
        and not _is_metadata_asset(a["name"].strip().lower())
    ]
    desired_ext = f".{asset_type.lower().lstrip('.')}"
    matching_ext = [
        pair for pair in downloadable if str(pair[1].get("name", "")).lower().endswith(desired_ext)
    ]
    candidates = matching_ext or downloadable
    if not candidates:
        return None
    return min(candidates, key=_rank_primary_asset)[1]


def _extract_asset_sha256(release: dict[str, Any], asset_type: str) -> str | None:
    assets = release.get("assets")
    if not isinstance(assets, list):
        return None
    primary = _select_primary_release_asset(assets, asset_type)
    if primary is None:
        return None
    digest = str(primary.get("digest", "")).strip()
    match = _SHA256_RE.match(digest)
    return match.group(1).lower() if match else None


_TAG_API_PATH_RE = re.compile(
    r"^/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/releases/tags/(?P<tag>.+)$"
)


def _is_matching_tag_namespace(current_tag: str, new_tag: str) -> bool:
    if "/" in current_tag:
        return "/" in new_tag and current_tag.rsplit("/", 1)[0] == new_tag.rsplit("/", 1)[0]
    return "/" not in new_tag


def _parse_pinned_tag_url(row: dict[str, Any]) -> tuple[str, str, str] | None:
    if row.get("tier") != "github_release":
        return None
    raw_url = str(row.get("release_api_url", "")).strip()
    if not raw_url or _has_control_or_backslash(raw_url):
        return None
    parsed = urlsplit(raw_url)
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
        or (parsed.port is not None and parsed.port != 443)
        or (parsed.hostname or "").lower() != "api.github.com"
        or parsed.netloc.lower() not in ("api.github.com", "api.github.com:443")
        or parsed.query
        or parsed.fragment
    ):
        return None
    match = _TAG_API_PATH_RE.match(parsed.path)
    if not match:
        return None
    owner, repo, current_tag = match.group("owner"), match.group("repo"), match.group("tag")
    decoded_tag = unquote(current_tag)
    if (
        owner in (".", "..")
        or repo in (".", "..")
        or any(tok in current_tag for tok in ("?", "#", "..", "\\"))
        or any(tok in decoded_tag for tok in ("?", "#", "..", "\\"))
        or _has_control_or_backslash(current_tag)
        or _has_control_or_backslash(decoded_tag)
    ):
        return None
    return owner, repo, current_tag


def _resolve_updated_release_tag(
    latest: dict[str, Any], current_tag: str
) -> tuple[str, str] | None:
    raw_tag_obj = latest.get("tag_name")
    if not isinstance(raw_tag_obj, str):
        return None
    raw_new_tag = raw_tag_obj.strip()
    if not raw_new_tag:
        return None
    new_tag = _validate_release_tag(raw_new_tag)
    quoted_tag = _quote_tag_path(new_tag)
    if new_tag == current_tag or unquote(current_tag) == new_tag or quoted_tag == current_tag:
        return None
    if not _is_matching_tag_namespace(unquote(current_tag), new_tag):
        return None
    return new_tag, quoted_tag


def _build_release_query_url(owner: str, repo: str, current_tag: str) -> str:
    if "/" in unquote(current_tag):
        return f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=30"
    return f"https://api.github.com/repos/{owner}/{repo}/releases/latest"


def _select_matching_release(
    payload: ReleasePayload, current_tag: str
) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
    is_list_payload = isinstance(payload, list)
    if isinstance(payload, dict):
        releases: list[dict[str, Any]] = [payload]
    elif isinstance(payload, list):
        releases = [r for r in payload if isinstance(r, dict)]
    else:
        return None, None
    decoded_cur = unquote(current_tag)
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        raw_tag_obj = rel.get("tag_name")
        if not isinstance(raw_tag_obj, str) or not raw_tag_obj.strip():
            continue
        candidate_tag = raw_tag_obj.strip()
        if is_list_payload and not _is_matching_tag_namespace(decoded_cur, candidate_tag):
            if "/" in decoded_cur and ".." in candidate_tag and candidate_tag.startswith(
                f"{decoded_cur.rsplit('/', 1)[0]}/"
            ):
                _validate_release_tag(candidate_tag)
            continue
        new_tag = _validate_release_tag(candidate_tag)
        if not _is_matching_tag_namespace(decoded_cur, new_tag):
            continue
        quoted_tag = _quote_tag_path(new_tag)
        if new_tag in (current_tag, decoded_cur) or quoted_tag == current_tag:
            return rel, None
        return rel, (new_tag, quoted_tag)
    return None, None


def _apply_sha256_backfill(
    row: dict[str, Any], matched: dict[str, Any], current_tag: str
) -> tuple[dict[str, Any], ModUpdateChange | None]:
    if row.get("pinned_sha256"):
        return row, None
    sha = _extract_asset_sha256(matched, str(row.get("asset_type", "zip")))
    if sha is None:
        return row, None
    candidate = {**row, "pinned_sha256": sha}
    ModCatalogEntry.model_validate(candidate)
    cur_ver = str(row.get("version", current_tag))
    change = ModUpdateChange(
        mod_id=str(row["id"]), name=str(row["name"]),
        old_version=cur_ver, new_version=cur_ver,
        new_page_url=str(row.get("page_url", "")), new_sha256=sha,
    )
    return candidate, change


def _check_single_mod(
    row: dict[str, Any], fetcher: ReleaseFetcher, *, verify_repo: bool = False
) -> tuple[dict[str, Any], ModUpdateChange | None]:
    parsed_ref = _parse_pinned_tag_url(row)
    if parsed_ref is None:
        return row, None
    owner, repo, current_tag = parsed_ref
    if verify_repo:
        raw_repo = row.get("repo")
        if raw_repo is not None and f"{owner}/{repo}".lower() != str(raw_repo).strip().lower():
            raise ValueError(f"Mismatched repo {raw_repo!r} vs release_api_url {owner}/{repo}")
    payload = fetcher(_build_release_query_url(owner, repo, current_tag))
    matched, resolved_tag = _select_matching_release(payload, current_tag)
    if matched is None:
        return row, None
    if resolved_tag is None:
        return _apply_sha256_backfill(row, matched, current_tag)
    new_tag, quoted_tag = resolved_tag
    assets = matched.get("assets")
    asset_type = str(row.get("asset_type", "zip"))
    primary_asset = (
        _select_primary_release_asset(assets, asset_type) if isinstance(assets, list) else None
    )
    if primary_asset is None:
        print(
            f"[warn] Skipping {scrub_pii_text(str(row.get('id', '?')))} {scrub_pii_text(new_tag)}: "
            "release has no downloadable primary asset",
            file=sys.stderr,
        )
        return row, None
    raw_html_obj = matched.get("html_url")
    if raw_html_obj is not None and not isinstance(raw_html_obj, str):
        raise ValueError(f"Non-string release html_url rejected: {type(raw_html_obj).__name__}")
    new_page = _validate_release_page_url(raw_html_obj or "", owner, repo, new_tag, quoted_tag)
    candidate = dict(row)
    candidate["version"] = new_tag
    candidate["release_api_url"] = (
        f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{quoted_tag}"
    )
    candidate["page_url"] = new_page
    had_sha = bool(row.get("pinned_sha256"))
    sha = _extract_asset_sha256(matched, asset_type)
    if sha is not None:
        candidate["pinned_sha256"] = sha
    elif "pinned_sha256" in candidate:
        candidate["pinned_sha256"] = None
    ModCatalogEntry.model_validate(candidate)
    change = ModUpdateChange(
        mod_id=str(row["id"]), name=str(row["name"]),
        old_version=str(row.get("version", current_tag)), new_version=new_tag,
        new_page_url=new_page, new_sha256=sha, sha256_cleared=had_sha and sha is None,
    )
    return candidate, change


def _validate_write_target(dest: pathlib.Path, *, label: str) -> None:
    from dualsense_bridge.core._runtime import _fs_guard as _fg

    raw = str(dest)
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"Refusing unsafe control characters in {label}: {dest.name!r}")
    if _fg._is_unc_or_device_path(dest):
        raise ValueError(f"Refusing UNC, device, or ADS {label}: {dest.name!r}")
    if _fg._has_dotdot_segment(dest):
        raise ValueError(f"Refusing parent traversal in {label}: {dest.name!r}")
    parts = dest.parts[1:] if dest.drive or dest.root else dest.parts
    if not parts or not dest.name:
        raise ValueError(f"Refusing empty filename in {label}")
    for comp in parts:
        if comp in ("", "."):
            continue
        if comp != comp.rstrip(" .") or _fg.is_windows_reserved_name(comp):
            raise ValueError(f"Refusing unsafe or reserved path component in {label}: {comp!r}")
    if _has_symlink_or_junction_component(dest):
        raise ValueError(f"Refusing symlink or junction {label}: {dest.name!r}")
    _fg.refuse_symlink_or_reparse(dest, label=label)


def _atomic_write_text(dest: pathlib.Path, content: str) -> None:
    """Atomically write UTF-8 text via shared fs_guard with WinError retry and path validation."""
    from dualsense_bridge.core._runtime import _fs_guard as _fg

    _validate_write_target(dest, label="write target")
    _fg.atomic_write_text(dest, content, replace_fn=os.replace)


def _validate_games_catalog(games_raw: Any) -> None:
    if not isinstance(games_raw, list) or not games_raw:
        raise ValueError("games_catalog.json must be a non-empty JSON array")
    seen_games: set[str] = set()
    seen_exes: dict[str, str] = {}
    for row in games_raw:
        game_entry = GameCatalogEntry.model_validate(row)
        game_key = game_entry.id.casefold()
        if game_key in seen_games:
            raise ValueError(f"Duplicate game id in games_catalog.json: {game_entry.id!r}")
        seen_games.add(game_key)
        for exe in game_entry.exe_names:
            exe_key = exe.lower()
            if exe_key in seen_exes:
                raise ValueError(
                    f"Duplicate exe_name {exe!r} in games_catalog.json "
                    f"({seen_exes[exe_key]!r} vs {game_entry.id!r})"
                )
            seen_exes[exe_key] = game_entry.id


_GITHUB_API_PATH_REPO_RE = re.compile(
    r"^/repos/(?P<owner>[A-Za-z0-9._-]+)/(?P<repo>[A-Za-z0-9._-]+)/releases/(?:latest|tags/.+)$"
)
_GITHUB_PAGE_PATH_REPO_RE = re.compile(
    r"^/(?P<owner>[A-Za-z0-9._-]+)/(?P<repo>[A-Za-z0-9._-]+)(?:/|$)"
)


def _extract_github_owner_repo(url: str, *, expected_host: str, is_api: bool) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        return ""
    if parsed.username is not None or parsed.password is not None:
        return ""
    if parsed.port is not None and parsed.port != 443:
        return ""
    host = (parsed.hostname or "").lower()
    if host != expected_host:
        return ""
    if parsed.netloc.lower() not in (expected_host, f"{expected_host}:443"):
        return ""
    pattern = _GITHUB_API_PATH_REPO_RE if is_api else _GITHUB_PAGE_PATH_REPO_RE
    m = pattern.match(parsed.path)
    if not m:
        return ""
    owner, repo = m.group("owner"), m.group("repo")
    if owner in (".", "..") or repo in (".", ".."):
        return ""
    return f"{owner}/{repo}".lower()


def _validate_mods_catalog(
    mods_raw: Any,
    *,
    allow_null_nexus_api_url: bool = False,
    require_pinned_sha256_on_github: bool = False,
) -> None:
    if not isinstance(mods_raw, list) or not mods_raw:
        raise ValueError("mods_catalog.json must be a non-empty JSON array")
    seen_mods: set[str] = set()
    for row in mods_raw:
        row_for_model = row
        if (
            allow_null_nexus_api_url
            and isinstance(row, dict)
            and row.get("tier") == "nexusmods"
            and row.get("release_api_url") is None
        ):
            row_for_model = {**row, "release_api_url": _NEXUS_NULL_URL_SENTINEL}
        mod_entry = ModCatalogEntry.model_validate(row_for_model)
        mod_key = mod_entry.id.casefold()
        if mod_key in seen_mods:
            raise ValueError(f"Duplicate mod id in mods_catalog.json: {mod_entry.id!r}")
        seen_mods.add(mod_key)
        if mod_entry.tier == "github_release":
            if require_pinned_sha256_on_github:
                pin = mod_entry.pinned_sha256
                if not isinstance(pin, str) or not _PINNED_SHA256_HEX_RE.match(pin):
                    raise ValueError(
                        f"Rust catalog github_release mod {mod_entry.id!r} "
                        "must declare a 64-hex pinned_sha256"
                    )
            if mod_entry.repo:
                declared_repo = mod_entry.repo.strip().lower()
                api_repo = _extract_github_owner_repo(
                    mod_entry.release_api_url, expected_host="api.github.com", is_api=True
                )
                if not api_repo or api_repo != declared_repo:
                    raise ValueError(
                        f"Mismatched repo {mod_entry.repo!r} vs release_api_url "
                        f"for {mod_entry.id!r}"
                    )
                if mod_entry.page_url:
                    page_repo = _extract_github_owner_repo(
                        mod_entry.page_url, expected_host="github.com", is_api=False
                    )
                    if not page_repo or page_repo != declared_repo:
                        raise ValueError(
                            f"Mismatched repo {mod_entry.repo!r} vs page_url for {mod_entry.id!r}"
                        )


def _validate_buyers_guide(guide_raw: Any) -> None:
    if not isinstance(guide_raw, dict):
        raise ValueError("Invalid buyers_guide.json structure")
    revisions = guide_raw.get("revisions")
    plans = guide_raw.get("connection_plans")
    if (
        not isinstance(revisions, list)
        or not revisions
        or not all(isinstance(entry, dict) for entry in revisions)
        or not isinstance(plans, list)
        or not plans
        or not all(isinstance(entry, dict) for entry in plans)
    ):
        raise ValueError("Invalid buyers_guide.json structure")


def _check_requires_acyclic(req_map: dict[str, list[str]]) -> None:
    state: dict[str, int] = {}

    def _dfs(node: str) -> None:
        state[node] = 1
        for dep in req_map.get(node, ()):
            dep_st = state.get(dep, 0)
            if dep_st == 1:
                raise ValueError(f"Cyclic mod requires dependency detected: {node!r} -> {dep!r}")
            if dep_st == 0:
                _dfs(dep)
        state[node] = 2

    for mid in sorted(req_map):
        if state.get(mid, 0) == 0:
            _dfs(mid)


def _validate_catalog_cross_refs(games_raw: Any, mods_raw: Any) -> None:
    from dualsense_bridge.core.profiles import BUILTIN_PROFILES

    builtin_profiles = frozenset(BUILTIN_PROFILES.keys())
    game_ids = {str(g["id"]) for g in games_raw if isinstance(g, dict) and "id" in g}
    mod_ids = {str(m["id"]) for m in mods_raw if isinstance(m, dict) and "id" in m}
    for g in games_raw:
        gid = str(g["id"])
        pid = str(g.get("profile_id", "default"))
        if pid not in builtin_profiles:
            raise ValueError(f"Game {gid!r} references unknown built-in profile_id {pid!r}")
        for rmid in g.get("recommended_mods") or ():
            if str(rmid) not in mod_ids:
                raise ValueError(f"Game {gid!r} references unknown recommended_mod {rmid!r}")
    req_map: dict[str, list[str]] = {}
    for m in mods_raw:
        mid = str(m["id"])
        for gid in m.get("games") or ():
            if str(gid) not in game_ids:
                raise ValueError(f"Mod {mid!r} references unknown game_id {gid!r}")
        reqs = [str(r) for r in (m.get("requires") or ())]
        for dep in reqs:
            if dep not in mod_ids:
                raise ValueError(f"Mod {mid!r} requires unknown mod_id {dep!r}")
        for pw in m.get("pair_with") or ():
            if str(pw) not in mod_ids:
                raise ValueError(f"Mod {mid!r} pair_with unknown mod_id {pw!r}")
        req_map[mid] = reqs
    _check_requires_acyclic(req_map)


def _validate_catalog_dir(
    data_dir: pathlib.Path,
    *,
    allow_null_nexus_api_url: bool = False,
    require_pinned_sha256_on_github: bool = False,
) -> None:
    games_raw = _strict_json_loads((data_dir / "games_catalog.json").read_text(encoding="utf-8"))
    mods_raw = _strict_json_loads((data_dir / "mods_catalog.json").read_text(encoding="utf-8"))
    guide_raw = _strict_json_loads((data_dir / "buyers_guide.json").read_text(encoding="utf-8"))
    _validate_games_catalog(games_raw)
    _validate_mods_catalog(
        mods_raw,
        allow_null_nexus_api_url=allow_null_nexus_api_url,
        require_pinned_sha256_on_github=require_pinned_sha256_on_github,
    )
    _validate_buyers_guide(guide_raw)
    _validate_catalog_cross_refs(games_raw, mods_raw)


def validate_rust_bundled_catalogs(data_dir: pathlib.Path = RUST_DATA_DIR) -> None:
    """Validate Rust bundled catalogs (ports/rust/assets/data) if the directory exists."""
    if not data_dir.is_dir():
        return
    _validate_catalog_dir(
        data_dir,
        allow_null_nexus_api_url=True,
        require_pinned_sha256_on_github=True,
    )


def validate_all_bundled_catalogs(
    data_dir: pathlib.Path | None = None,
    *,
    rust_data_dir: pathlib.Path | None = None,
) -> None:
    """Validate bundled Python and/or Rust JSON catalogs and cross-references."""
    if data_dir is not None:
        _validate_catalog_dir(data_dir)
        if rust_data_dir is not None:
            validate_rust_bundled_catalogs(rust_data_dir)
        return
    py_dir = DATA_DIR
    rs_dir = RUST_DATA_DIR if rust_data_dir is None else rust_data_dir
    validated_any = False
    if py_dir.is_dir():
        _validate_catalog_dir(py_dir)
        validated_any = True
    if rs_dir.is_dir():
        validate_rust_bundled_catalogs(rs_dir)
        validated_any = True
    if not validated_any:
        raise FileNotFoundError(
            f"Neither Python ({py_dir}) nor Rust ({rs_dir}) catalog directory exists"
        )


def _memoize_fetcher(fetcher: ReleaseFetcher) -> ReleaseFetcher:
    cache: dict[str, ReleasePayload] = {}

    def _cached(url: str) -> ReleasePayload:
        if url not in cache:
            cache[url] = fetcher(url)
        return cache[url]

    return _cached


def _apply_pin_fields_only(
    original_row: dict[str, Any], updated_row: dict[str, Any]
) -> dict[str, Any]:
    """Return a copy of original_row with ONLY the 4 GitHub release pin fields patched."""
    patched = dict(original_row)
    for field in _PIN_UPDATE_FIELDS:
        if field in updated_row:
            patched[field] = updated_row[field]
    return patched


def _load_mods_rows(path: pathlib.Path) -> list[Any]:
    raw_rows: Any = _strict_json_loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw_rows, list):
        raise ValueError(f"{path.name} must be a JSON array")
    return raw_rows


def _update_catalog_rows(
    raw_rows: Sequence[Any],
    fetch_fn: ReleaseFetcher,
    *,
    verify_repo: bool = False,
    require_pinned_sha256: bool = False,
) -> tuple[list[Any], list[ModUpdateChange]]:
    updated_rows: list[Any] = []
    changes: list[ModUpdateChange] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            print(f"[warn] Skipping non-dict catalog row: {type(row).__name__}", file=sys.stderr)
            updated_rows.append(row)
            continue
        if row.get("tier") != "github_release":
            updated_rows.append(row)
            continue
        try:
            new_row, change = _check_single_mod(row, fetch_fn, verify_repo=verify_repo)
        except GitHubApiError:
            raise
        except Exception as exc:
            safe_id = scrub_pii_text(str(row.get("id")))
            print(
                f"[warn] Skipping invalid update for {safe_id}: {scrub_pii_text(str(exc))}",
                file=sys.stderr,
            )
            new_row, change = row, None
        if change is not None:
            new_sha = new_row.get("pinned_sha256")
            if require_pinned_sha256 and (
                not isinstance(new_sha, str) or not _PINNED_SHA256_HEX_RE.match(new_sha)
            ):
                safe_id = scrub_pii_text(str(row.get("id")))
                print(
                    f"[warn] Skipping Rust catalog pin update for {safe_id}: "
                    "upstream release missing 64-hex pinned_sha256",
                    file=sys.stderr,
                )
                updated_rows.append(row)
                continue
            updated_rows.append(_apply_pin_fields_only(row, new_row))
            changes.append(change)
        else:
            updated_rows.append(row)
    return updated_rows, changes


def _build_batch_fetcher(
    raw_rows: Sequence[Any], *, verify_repo: bool = False
) -> ReleaseFetcher:
    unique_urls: list[str] = []
    seen: set[str] = set()
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        parsed_ref = _parse_pinned_tag_url(row)
        if parsed_ref is None:
            continue
        owner, repo, tag = parsed_ref
        if verify_repo:
            raw_repo = row.get("repo")
            if raw_repo is not None and f"{owner}/{repo}".lower() != str(raw_repo).strip().lower():
                raise ValueError(
                    f"Mismatched repo {raw_repo!r} vs release_api_url {owner}/{repo}"
                )
        url = _build_release_query_url(owner, repo, tag)
        if url not in seen:
            seen.add(url)
            unique_urls.append(url)
    if not unique_urls:
        return lambda _u: None
    results = asyncio.run(_fetch_releases_batch_async(unique_urls))
    if unique_urls and all(results.get(u) is None for u in unique_urls):
        raise GitHubApiError(
            f"All {len(unique_urls)} upstream GitHub release queries failed (100% outage)"
        )
    return results.get


def check_mods_updates(
    mods_path: pathlib.Path | None = None,
    *,
    fetcher: ReleaseFetcher | None = None,
    write: bool = False,
    verify_repo: bool = False,
    rust_mods_path: pathlib.Path | None = None,
) -> list[ModUpdateChange]:
    """Query GitHub API once and persist validated pin updates to Python/Rust catalogs."""
    effective_rust_path: pathlib.Path | None
    if mods_path is None:
        effective_py_path = MODS_CATALOG_PATH
        effective_rust_path = (
            RUST_MODS_CATALOG_PATH if rust_mods_path is None else rust_mods_path
        )
    else:
        effective_py_path = mods_path
        effective_rust_path = rust_mods_path

    py_rows: list[Any] | None = (
        _load_mods_rows(effective_py_path) if effective_py_path.is_file() else None
    )
    rust_rows: list[Any] | None = (
        _load_mods_rows(effective_rust_path)
        if effective_rust_path is not None and effective_rust_path.is_file()
        else None
    )
    if py_rows is None and rust_rows is None:
        raise FileNotFoundError(f"Catalog file not found: {effective_py_path}")

    combined_rows: list[Any] = [*(py_rows or ()), *(rust_rows or ())]
    if fetcher is not None:
        fetch_fn = _memoize_fetcher(fetcher)
    elif _default_github_fetch is _ORIG_DEFAULT_FETCH:
        fetch_fn = _build_batch_fetcher(combined_rows, verify_repo=verify_repo)
    else:
        fetch_fn = _memoize_fetcher(_default_github_fetch)

    py_changes: list[ModUpdateChange] = []
    if py_rows is not None:
        py_updated_rows, py_changes = _update_catalog_rows(
            py_rows, fetch_fn, verify_repo=verify_repo, require_pinned_sha256=False
        )
        if write and py_changes:
            _atomic_write_text(
                effective_py_path,
                json.dumps(py_updated_rows, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            )

    rust_changes: list[ModUpdateChange] = []
    if rust_rows is not None and effective_rust_path is not None:
        rust_updated_rows, rust_changes = _update_catalog_rows(
            rust_rows, fetch_fn, verify_repo=verify_repo, require_pinned_sha256=True
        )
        if write and rust_changes:
            _atomic_write_text(
                effective_rust_path,
                json.dumps(rust_updated_rows, indent=2, ensure_ascii=False, allow_nan=False)
                + "\n",
            )

    merged_changes: list[ModUpdateChange] = list(py_changes)
    seen_ids = {ch.mod_id.casefold() for ch in merged_changes}
    for ch in rust_changes:
        if ch.mod_id.casefold() not in seen_ids:
            seen_ids.add(ch.mod_id.casefold())
            merged_changes.append(ch)
    return merged_changes


def _escape_md(text: str) -> str:
    single_line = text.replace("\r", " ").replace("\n", " ")
    html_safe = (
        single_line.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
    return _MD_ESCAPE_RE.sub(r"\\\1", html_safe)


def _md_code_span(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("|", r"\|")
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(cleaned)), default=0)
    fence = "`" * (max_run + 1)
    if not cleaned or cleaned[0] in ("`", " ") or cleaned[-1] in ("`", " "):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _safe_md_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return "#"
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return "#"
    for src, dst in (
        (" ", "%20"),
        ("(", "%28"),
        (")", "%29"),
        ("[", "%5B"),
        ("]", "%5D"),
        ("|", "%7C"),
        ("<", "%3C"),
        (">", "%3E"),
        ('"', "%22"),
        ("`", "%60"),
        ("\\", "%5C"),
    ):
        cleaned = cleaned.replace(src, dst)
    return cleaned


def format_pr_summary(changes: Sequence[ModUpdateChange]) -> str:
    """Render a concise escaped Markdown summary suitable for an automated GitHub PR body."""
    if not changes:
        return "No upstream mod release updates found.\n"
    lines = [
        "## Automated Mod Hub Catalog Updates",
        "",
        "| Mod | Old Version | New Version | SHA-256 Digest | Release |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for ch in changes:
        if ch.new_sha256:
            sha_cell = _md_code_span(f"{ch.new_sha256[:12]}…")
        elif ch.sha256_cleared:
            sha_cell = "**CLEARED** (missing upstream digest)"
        else:
            sha_cell = "—"
        safe_name = _escape_md(ch.name)
        safe_id = _md_code_span(ch.mod_id)
        safe_old = _md_code_span(ch.old_version)
        safe_new = _md_code_span(ch.new_version)
        safe_url = _safe_md_url(ch.new_page_url)
        lines.append(
            f"| **{safe_name}** ({safe_id}) | {safe_old} | {safe_new} "
            f"| {sha_cell} | [Release]({safe_url}) |"
        )
    if any(ch.sha256_cleared for ch in changes):
        lines.append("")
        lines.append(
            "> **WARNING:** One or more updated releases no longer publish an upstream "
            "SHA-256 digest and had `pinned_sha256` cleared. Verify artifacts before merging."
        )
    lines.append("")
    lines.append(
        "All updated entries passed `ModCatalogEntry` HTTPS allowlist & schema validation."
    )
    return "\n".join(lines) + "\n"


def _write_github_output(has_updates: bool, count: int) -> None:
    raw_out = os.environ.get("GITHUB_OUTPUT", "")
    if "\x00" in raw_out:
        raise ValueError("GITHUB_OUTPUT path contains NUL byte")
    out_path = raw_out.strip()
    if not out_path:
        return
    target = pathlib.Path(out_path)
    _validate_write_target(target, label="GITHUB_OUTPUT target")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    try:
        fh = os.fdopen(fd, "a", encoding="utf-8", newline="\n")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        fh.write(f"has_updates={'true' if has_updates else 'false'}\n")
        fh.write(f"update_count={count}\n")


def _safe_print_stdout(text: str) -> None:
    """Print UTF-8 text without crashing on narrow Windows console codepages (cp866/ascii)."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))
        sys.stdout.flush()
    except UnicodeEncodeError:
        fallback = text.encode(enc, errors="replace").decode(enc, errors="replace")
        sys.stdout.write(fallback + ("\n" if not fallback.endswith("\n") else ""))
        sys.stdout.flush()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check GitHub releases for mods_catalog.json")
    parser.add_argument("--write", action="store_true", help="Write validated updates in place")
    parser.add_argument("--summary-out", type=pathlib.Path, help="Write Markdown PR summary file")
    args = parser.parse_args(argv)

    try:
        validate_all_bundled_catalogs()
        changes = check_mods_updates(write=bool(args.write), verify_repo=True)
        if args.write and changes:
            validate_all_bundled_catalogs()
        summary = format_pr_summary(changes)
        if args.summary_out is not None:
            _atomic_write_text(args.summary_out, summary)
        _write_github_output(bool(changes), len(changes))
        _safe_print_stdout(summary)
        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (GitHubApiError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Catalog update check failed: {scrub_pii_text(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
