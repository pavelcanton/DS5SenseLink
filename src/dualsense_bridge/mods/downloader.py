"""Secure HTTPS allowlisted Mod Hub downloader with SHA-256 verification & staging (Layer 3).

SECURITY INVARIANTS:
- Strict HTTPS-only allowlist validated on EVERY request and EVERY redirect hop.
- DNS-to-IP SSRF guard rejecting non-global resolved IPs on default fetcher.
- Hard byte-size cap enforced while streaming.
- Calculates SHA-256 on every staged file; verifies .sha256 / SHA256SUMS when provided.
- NEVER logs or persists user-supplied NexusMods Premium API keys.
- NEVER executes downloaded .exe / _Setup.exe / .msi binaries.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import pathlib
import re
import threading
import time
import weakref
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp

from dualsense_bridge import __version__
from dualsense_bridge.doctor._fs_primitives import (
    MAX_MANIFEST_BYTES,
    _is_symlink_or_junction,
    _make_writable,
    atomic_write_bytes,
    atomic_write_json,
    read_bounded_json_file,
    scrub_url_secrets,
    scrub_windows_paths,
    stage_artifact_commit_atomic,
)
from dualsense_bridge.mods._http_safe import (
    AiohttpSafeFetcher,
    AsyncHttpFetcher,
    HttpResponseData,
    _SafeIpResolver,
    _validate_positive_int,
    get_header_ci,
    is_global_ip_address,
    validate_redirect_location,
)
from dualsense_bridge.mods.catalog import (
    ModCatalog,
    ModCatalogEntry,
    is_windows_reserved_name,
    sanitize_mod_id,
    validate_download_url,
)
from dualsense_bridge.paths import default_mods_staging_dir

DEFAULT_MAX_DOWNLOAD_BYTES: int = 150 * 1024 * 1024  # 150 MiB safety cap
MAX_REDIRECT_HOPS: int = 5
USER_AGENT: str = f"DualSense-Bridge/{__version__}"
_LOGGER = logging.getLogger(__name__)
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_GNU_SHA_RE = re.compile(r"\A([a-fA-F0-9]{64})(?:[ \t]+\*?(.+))?\Z")
_OPENSSL_SHA_RE = re.compile(r"\ASHA256\s*\((.+?)\)\s*=\s*([a-fA-F0-9]{64})\Z", re.IGNORECASE)
_GITHUB_SHA256_DIGEST_RE = re.compile(r"\Asha256:([a-f0-9]{64})\Z")
_MANUAL_EXEC_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".msi",
        ".msp",
        ".msix",
        ".msixbundle",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".hta",
        ".scr",
        ".com",
        ".jar",
        ".rar",
        ".7z",
        ".uf2",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
    }
)
_NON_CHECKSUM_METADATA_SUFFIXES = (".sigstore.json", ".spdx.json", ".sig", ".asc")
_METADATA_ASSET_SUFFIXES = (".sha256", *_NON_CHECKSUM_METADATA_SUFFIXES)
_AUX_ASSET_TOKENS = ("-symbols", "_symbols", "-source", "_source", ".pdb")
_X64_RE = re.compile(r"(?:^|[-_.])(x64|amd64|win64)(?:[-_.]|$)")
_X86_RE = re.compile(r"(?:^|[-_.])(x86|win32)(?:[-_.]|$)")
_EN_RE = re.compile(r"(?:^|[-_.])en(?:[-_.]|$)")
_CN_RE = re.compile(r"(?:^|[-_.])(?:cn|zh|chs)(?:[-_.]|$)")
_HTTP_STATUS_ERR_RE = re.compile(r"\ADownload failed with HTTP \d{3}\Z")
_ARCHIVE_BINARY_EXTS: tuple[str, ...] = (
    ".zip",
    ".exe",
    ".7z",
    ".rar",
    ".msi",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".dll",
)
_RESERVED_MANIFEST_NAMES: frozenset[str] = frozenset(
    {"stage_manifest.json", "install_manifest.json"}
)


class _WeakRefLock:
    """Weak-referenceable lock wrapper preventing unbounded per-mod lock accumulation."""

    __slots__ = ("__weakref__", "_lock")

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def acquire(self, blocking: bool = True, timeout: float = -1.0) -> bool:
        return self._lock.acquire(blocking, timeout)

    def release(self) -> None:
        self._lock.release()

    def locked(self) -> bool:
        return self._lock.locked()

    def __enter__(self) -> bool:
        return self._lock.acquire()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> None:
        self._lock.release()


_STAGE_LOCKS_GUARD = threading.Lock()
_STAGE_LOCKS: weakref.WeakValueDictionary[str, _WeakRefLock] = weakref.WeakValueDictionary()


def get_mod_stage_lock(mod_id: str) -> _WeakRefLock:
    """Return shared case-insensitive per-mod lock coordinating downloader and installer writes."""
    safe_id = sanitize_mod_id(mod_id)
    lock_key = safe_id.casefold()
    with _STAGE_LOCKS_GUARD:
        lock = _STAGE_LOCKS.get(lock_key)
        if lock is None:
            lock = _WeakRefLock()
            _STAGE_LOCKS[lock_key] = lock
        return lock


def strip_url_query_and_fragment(url: str) -> str:
    """Strip userinfo, query parameters, and fragment before persisting URLs."""
    parsed = urlsplit(url)
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def _is_floating_latest_release_url(url: str) -> bool:
    """Return True when a GitHub release API URL targets mutable /releases/latest."""
    return urlsplit(url).path.rstrip("/").lower().endswith("/releases/latest")


@dataclass(frozen=True, slots=True)
class StagedModRecord:
    """Metadata of a securely downloaded & staged mod artifact."""

    mod_id: str
    filename: str
    staged_path: str
    size_bytes: int
    sha256: str
    sha256_verified: bool | None
    expected_sha256: str | None
    source_url: str
    requires_manual_exec: bool
    staged_at: float
    version: str = ""
    release_tag: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _clean_version_tag(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in raw):
        return None
    cleaned = raw.strip()
    return cleaned[:64] if cleaned else None


def sanitize_filename(name: str) -> str:
    """Sanitize a downloaded asset filename to a safe non-reserved Windows basename."""
    if not isinstance(name, str) or not name or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError(f"Unsafe or empty asset filename: {name!r}")
    raw_base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if not raw_base or raw_base in (".", "..") or raw_base.endswith((".", " ")):
        raise ValueError(f"Unsafe or empty asset filename: {name!r}")
    if is_windows_reserved_name(raw_base):
        raise ValueError(f"Reserved Windows device filename blocked: {name!r}")
    if raw_base.strip().lower() in _RESERVED_MANIFEST_NAMES:
        raise ValueError(f"Reserved internal manifest filename blocked: {name!r}")
    cleaned = _SAFE_FILENAME_RE.sub("_", raw_base.strip()).lstrip(".")
    if len(cleaned) > 128:
        dot_idx = cleaned.rfind(".")
        ext = cleaned[dot_idx:] if dot_idx > 0 else ""
        if ext and 1 < len(ext) <= 16:
            stem = cleaned[: 128 - len(ext)].rstrip(" .")
            cleaned = f"{stem}{ext}" if stem else cleaned[:128].rstrip(" .")
        else:
            cleaned = cleaned[:128].rstrip(" .")
    else:
        cleaned = cleaned.rstrip(" .")
    if (
        not cleaned
        or is_windows_reserved_name(cleaned)
        or cleaned.lower() in _RESERVED_MANIFEST_NAMES
    ):
        raise ValueError(f"Unsafe or reserved asset filename: {name!r}")
    return cleaned


def parse_sha256_manifest(
    manifest_text: str,
    target_filename: str | Sequence[str],
    *,
    allow_bare_hash: bool = True,
) -> str | None:
    """Extract expected SHA-256 hex digest from SHA256SUMS or single-file .sha256 text."""
    raw_targets = [target_filename] if isinstance(target_filename, str) else list(target_filename)
    targets = {pathlib.Path(t.replace("\\", "/")).name.lower() for t in raw_targets if t}
    lines = [
        ln.strip()
        for ln in manifest_text.lstrip("\ufeff").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    matched: set[str] = set()
    for line in lines:
        ossl = _OPENSSL_SHA_RE.match(line)
        if ossl:
            fname = pathlib.Path(ossl.group(1).strip().replace("\\", "/")).name.lower()
            if fname in targets:
                matched.add(ossl.group(2).lower())
            continue
        match = _GNU_SHA_RE.match(line)
        if not match:
            continue
        digest = match.group(1).lower()
        rest_raw = match.group(2)
        if rest_raw is not None:
            rest = rest_raw.strip().lstrip("*").strip()
            if rest and pathlib.Path(rest.replace("\\", "/")).name.lower() in targets:
                matched.add(digest)
        elif allow_bare_hash and len(lines) == 1:
            matched.add(digest)
    if len(matched) > 1:
        raise ValueError("Conflicting SHA-256 digests found in checksum manifest")
    return next(iter(matched), None)


def parse_github_asset_digest(digest: object) -> str | None:
    """Extract 64-hex SHA-256 from GitHub's native assets[].digest ('sha256:<hex>')."""
    if not isinstance(digest, str):
        return None
    match = _GITHUB_SHA256_DIGEST_RE.match(digest.strip())
    return match.group(1) if match else None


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


def _is_primary_sidecar_checksum(asset_name_lower: str, primary_lower: str) -> bool:
    if asset_name_lower.endswith(_NON_CHECKSUM_METADATA_SUFFIXES):
        return False
    return asset_name_lower == f"{primary_lower}.sha256" or asset_name_lower.startswith(
        f"{primary_lower}."
    )


def _is_multifile_checksum_manifest(asset_name_lower: str, pat: str) -> bool:
    if pat.startswith(".") or asset_name_lower.endswith(_NON_CHECKSUM_METADATA_SUFFIXES):
        return False
    if asset_name_lower == pat:
        return True
    if asset_name_lower.endswith(".sha256"):
        stem = asset_name_lower[: -len(".sha256")]
        if stem.endswith(_ARCHIVE_BINARY_EXTS):
            return False
        return "sha256sums" in stem or "checksums" in stem
    return "sha256sums" in asset_name_lower or "checksums" in asset_name_lower


def _select_github_checksum_asset(
    entry: ModCatalogEntry, assets: list[dict[str, Any]], primary: dict[str, Any]
) -> dict[str, Any] | None:
    if not entry.sha256_asset_pattern:
        return None
    pat = entry.sha256_asset_pattern.lower()
    primary_lower = str(primary.get("name", "")).lower()
    matching = [
        a
        for a in assets
        if isinstance(a, dict)
        and pat in str(a.get("name", "")).lower()
        and not str(a.get("name", "")).lower().endswith(_NON_CHECKSUM_METADATA_SUFFIXES)
    ]
    exact = next(
        (a for a in matching if str(a.get("name", "")).lower() == f"{primary_lower}.sha256"), None
    )
    if exact is not None:
        return exact
    sidecar = next(
        (
            a
            for a in matching
            if _is_primary_sidecar_checksum(str(a.get("name", "")).lower(), primary_lower)
        ),
        None,
    )
    if sidecar is not None:
        return sidecar
    multifile = next(
        (
            a
            for a in matching
            if _is_multifile_checksum_manifest(str(a.get("name", "")).lower(), pat)
        ),
        None,
    )
    if multifile is not None:
        return multifile
    raise ValueError(
        f"Expected checksum asset matching {entry.sha256_asset_pattern!r} "
        f"for {primary.get('name', '')!r} not found in release for {entry.repo}"
    )


def _select_github_assets(
    entry: ModCatalogEntry, assets: list[dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    downloadable = [
        (idx, a)
        for idx, a in enumerate(assets)
        if isinstance(a, dict) and not _is_metadata_asset(str(a.get("name", "")).lower())
    ]
    desired_ext = f".{entry.asset_type.lower()}"
    matching_ext = [
        pair for pair in downloadable if str(pair[1].get("name", "")).lower().endswith(desired_ext)
    ]
    candidates = matching_ext or downloadable
    if not candidates:
        raise ValueError(f"No downloadable release assets found for {entry.repo}")
    primary = min(candidates, key=_rank_primary_asset)[1]
    checksum_asset = _select_github_checksum_asset(entry, assets, primary)
    return primary, checksum_asset


def _parse_json_bytes(raw: bytes, label: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid {label} JSON payload") from exc


def _sanitize_batch_error(exc: Exception, *, nexus_api_key: str | None = None) -> str:
    """Sanitize batch download exceptions so paths, signed tokens & API keys never leak."""
    secrets = (nexus_api_key,) if isinstance(nexus_api_key, str) and nexus_api_key.strip() else ()
    scrubbed = scrub_url_secrets(str(exc), extra_secrets=secrets)
    if isinstance(exc, PermissionError):
        _LOGGER.warning("Mod staging permission error: %s", scrubbed)
        return "Local staging permission denied"
    if isinstance(exc, OSError):
        msg = str(exc)
        if exc.filename is None and exc.filename2 is None and _HTTP_STATUS_ERR_RE.match(msg):
            return msg
        _LOGGER.warning("Mod download/staging I/O error: %s", scrubbed)
        return "Download or local staging I/O error"
    if isinstance(exc, aiohttp.ClientError):
        _LOGGER.warning("Mod download HTTP client error: %s", scrubbed)
        return scrubbed or "Upstream download request failed"
    return scrubbed or "Mod download failed"


def _parse_nexus_file_id(chosen: dict[str, Any], mod_id: str) -> int:
    raw_id = chosen.get("file_id")
    if isinstance(raw_id, bool) or not isinstance(raw_id, (int, str)):
        raise ValueError(f"Invalid NexusMods file_id for {mod_id}")
    if isinstance(raw_id, str) and (not raw_id.isascii() or not raw_id.isdigit()):
        raise ValueError(f"Invalid NexusMods file_id for {mod_id}")
    file_id = int(raw_id)
    if file_id < 0:
        raise ValueError(f"Invalid NexusMods file_id for {mod_id}")
    return file_id


def _validate_nexus_api_key(entry: ModCatalogEntry, nexus_api_key: str | None) -> str:
    if nexus_api_key is None or (isinstance(nexus_api_key, str) and not nexus_api_key.strip()):
        raise ValueError(
            f"NexusMods mod '{entry.name}' requires manual download from {entry.page_url} "
            "(drop .zip into Mod Hub) or a user-supplied NexusMods Premium API key."
        )
    if not isinstance(nexus_api_key, str):
        raise ValueError("Invalid NexusMods API key format")
    cleaned = nexus_api_key.strip()
    if len(cleaned) > 256 or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in cleaned):
        raise ValueError("Invalid NexusMods API key format")
    return cleaned


def _build_nexus_download_link_url(release_api_url: str, file_id: int) -> str:
    parsed = urlsplit(release_api_url)
    if parsed.query or parsed.fragment or not parsed.path.endswith("/files.json"):
        raise ValueError("Invalid NexusMods release_api_url path")
    new_path = parsed.path[: -len("/files.json")] + f"/files/{file_id}/download_link.json"
    return urlunsplit((parsed.scheme, parsed.netloc, new_path, "", ""))


def _select_nexus_file_entry(files_json: Any, mod_id: str) -> dict[str, Any]:
    if not isinstance(files_json, dict):
        raise ValueError(f"Invalid NexusMods files payload for {mod_id}")
    raw_files = files_json.get("files", [])
    if not isinstance(raw_files, list):
        raise ValueError(f"Invalid NexusMods files payload for {mod_id}")
    files_list = [f for f in raw_files if isinstance(f, dict)]
    if not files_list:
        raise ValueError(f"No files returned by NexusMods API for {mod_id}")
    main_files = [f for f in files_list if f.get("category_name") == "MAIN"]
    return (main_files or files_list)[-1]


def _extract_catalog_nexus_num_id(entry: ModCatalogEntry) -> str | None:
    parts = urlsplit(entry.release_api_url).path.strip("/").split("/")
    if (
        len(parts) >= 6
        and parts[0] == "v1"
        and parts[1] == "games"
        and parts[3] == "mods"
        and parts[4].isascii()
        and parts[4].isdigit()
    ):
        return parts[4]
    page_parts = urlsplit(entry.page_url).path.strip("/").split("/")
    if (
        len(page_parts) >= 3
        and page_parts[1] == "mods"
        and page_parts[2].isascii()
        and page_parts[2].isdigit()
    ):
        return page_parts[2]
    return None


def _disambiguate_nexus_candidates(
    prefix_low: str, candidates: list[ModCatalogEntry]
) -> str | None:
    if len(candidates) == 1:
        return candidates[0].id
    matched: list[ModCatalogEntry] = []
    for entry in candidates:
        tokens = [
            tok
            for tok in re.split(r"[^a-z0-9]+", entry.name.lower())
            if len(tok) >= 4 and tok not in ("dualsense", "nexusmods", "triggers", "adaptive")
        ]
        game_slug = urlsplit(entry.page_url).path.strip("/").split("/")[0].lower()
        if (game_slug and game_slug in prefix_low) or any(t in prefix_low for t in tokens):
            matched.append(entry)
    return matched[0].id if len(matched) == 1 else None


def _has_unsafe_nexus_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if (
            cp < 0x20
            or cp == 0x7F
            or 0x80 <= cp <= 0x9F
            or 0xD800 <= cp <= 0xDFFF
            or cp in (0x2028, 0x2029, 0x200E, 0x200F, 0x061C)
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
        ):
            return True
    return False


def _is_nexus_tail_token(tok: str) -> bool:
    if not tok or len(tok) > 16 or not tok.isascii():
        return False
    if tok.isdigit():
        return True
    starts_ver = tok[0].isdigit() or (len(tok) >= 2 and tok[0] in ("v", "V") and tok[1].isdigit())
    if not starts_ver:
        return False
    return all(ch.isalnum() or ch in (".", "_") for ch in tok)


def match_nexus_mod_id_from_filename(filename: str, catalog: ModCatalog) -> str | None:
    """Match a NexusMods .zip archive filename (e.g. 'Name-660-1-2.zip') to a catalog mod_id."""
    if not isinstance(filename, str) or not filename or len(filename) > 512:
        return None
    if _has_unsafe_nexus_chars(filename):
        return None
    base = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not base.lower().endswith(".zip"):
        return None
    parts = [p.strip() for p in base[:-4].split("-")]
    if len(parts) < 2:
        return None
    tail_start = len(parts)
    while tail_start > 0 and _is_nexus_tail_token(parts[tail_start - 1]):
        tail_start -= 1
    if tail_start < 1 or tail_start >= len(parts):
        return None
    prefix = "-".join(parts[:tail_start]).strip()
    if not any(ch.isalnum() for ch in prefix):
        return None
    mod_num = parts[tail_start]
    if not (1 <= len(mod_num) <= 12 and mod_num.isascii() and mod_num.isdigit()):
        return None
    by_num: dict[str, list[ModCatalogEntry]] = {}
    for entry in catalog.list_entries(tier="nexusmods"):
        num_id = _extract_catalog_nexus_num_id(entry)
        if num_id is not None:
            by_num.setdefault(num_id, []).append(entry)
    if mod_num not in by_num:
        return None
    if any(tok != mod_num and tok in by_num for tok in parts[tail_start + 1 :]):
        return None
    return _disambiguate_nexus_candidates(prefix.lower(), by_num[mod_num])


class ModDownloader:
    """Secure allowlisted downloader staging mods into downloads/mods/<mod_id>/."""

    def __init__(
        self,
        catalog: ModCatalog | None = None,
        *,
        staging_root: pathlib.Path | None = None,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        fetcher: AsyncHttpFetcher | None = None,
    ) -> None:
        _validate_positive_int(max_bytes, "max_bytes")
        self._catalog = catalog or ModCatalog()
        self._root = (staging_root or default_mods_staging_dir()).resolve()
        self._max_bytes = max_bytes
        self._fetcher = fetcher or AiohttpSafeFetcher(block_private_ips=True)
        self._mod_locks_guard = threading.Lock()
        self._mod_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, weakref.WeakValueDictionary[str, asyncio.Lock]
        ] = weakref.WeakKeyDictionary()

    @property
    def catalog(self) -> ModCatalog:
        return self._catalog

    @property
    def staging_root(self) -> pathlib.Path:
        return self._root

    def _get_mod_lock(self, mod_id: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock_key = mod_id.casefold()
        with self._mod_locks_guard:
            loop_locks = self._mod_locks.get(loop)
            if loop_locks is None:
                loop_locks = weakref.WeakValueDictionary()
                self._mod_locks[loop] = loop_locks
            lock = loop_locks.get(lock_key)
            if lock is None:
                lock = asyncio.Lock()
                loop_locks[lock_key] = lock
            return lock

    async def _fetch_allowlisted(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_bytes: int,
        allow_github: bool = True,
        allow_nexus_api: bool = False,
        allow_nexus_cdn: bool = False,
    ) -> tuple[str, bytes]:
        has_apikey = any(k.lower() == "apikey" for k in headers)
        eff_gh = False if has_apikey else allow_github
        eff_nx_api = True if has_apikey else allow_nexus_api
        eff_nx_cdn = False if has_apikey else allow_nexus_cdn
        current = validate_download_url(
            url, allow_github=eff_gh, allow_nexus_api=eff_nx_api, allow_nexus_cdn=eff_nx_cdn
        )
        req_headers = dict(headers)
        for _ in range(MAX_REDIRECT_HOPS + 1):
            resp = await self._fetcher.get(current, headers=req_headers, max_bytes=max_bytes)
            if resp.status in (301, 302, 303, 307, 308):
                raw_loc = get_header_ci(resp.headers, "location")
                if raw_loc is None or raw_loc == "":
                    raise ValueError(f"HTTP {resp.status} redirect missing Location header")
                loc = validate_redirect_location(raw_loc)
                current = validate_download_url(
                    urljoin(current, loc),
                    allow_github=eff_gh,
                    allow_nexus_api=eff_nx_api,
                    allow_nexus_cdn=eff_nx_cdn,
                )
                req_headers = {"User-Agent": req_headers.get("User-Agent", USER_AGENT)}
                continue
            if resp.status != 200:
                raise OSError(f"Download failed with HTTP {resp.status}")
            return current, resp.body
        raise ValueError("Exceeded maximum safe redirect hops")

    async def _fetch_github_expected_sha(
        self,
        entry: ModCatalogEntry,
        primary: dict[str, Any],
        checksum_asset: dict[str, Any] | None,
        raw_name: str,
        filename: str,
    ) -> str | None:
        native_digest = parse_github_asset_digest(primary.get("digest"))
        if checksum_asset is None:
            return native_digest
        chk_name = str(checksum_asset.get("name") or "")
        _, chk_bytes = await self._fetch_allowlisted(
            str(checksum_asset.get("browser_download_url") or ""),
            headers={"User-Agent": USER_AGENT},
            max_bytes=512 * 1024,
        )
        try:
            chk_text = chk_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Checksum manifest '{chk_name}' is not valid UTF-8") from exc
        allow_bare = _is_primary_sidecar_checksum(chk_name.lower(), raw_name.lower())
        expected_sha = parse_sha256_manifest(
            chk_text, (raw_name, filename), allow_bare_hash=allow_bare
        )
        if expected_sha is None:
            raise ValueError(
                f"Checksum manifest '{chk_name}' did not contain "
                f"a SHA-256 entry for {raw_name!r}"
            )
        if native_digest is not None and not hmac.compare_digest(
            expected_sha.lower(), native_digest.lower()
        ):
            raise ValueError(
                f"Checksum manifest disagrees with GitHub asset digest for {entry.repo}"
            )
        return expected_sha

    async def _resolve_github_download(
        self, entry: ModCatalogEntry
    ) -> tuple[str, str, str | None, str | None]:
        gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
        _, meta_bytes = await self._fetch_allowlisted(
            entry.release_api_url, headers=gh_headers, max_bytes=2 * 1024 * 1024
        )
        release = _parse_json_bytes(meta_bytes, f"GitHub release for {entry.repo}")
        if not isinstance(release, dict) or not isinstance(release.get("assets", []), list):
            raise ValueError(f"Invalid GitHub release payload for {entry.repo}")
        primary, checksum_asset = _select_github_assets(entry, release.get("assets", []))
        raw_name = str(primary.get("name") or "")
        filename = sanitize_filename(raw_name)
        asset_url = str(primary.get("browser_download_url") or "")
        expected_sha = await self._fetch_github_expected_sha(
            entry, primary, checksum_asset, raw_name, filename
        )
        release_tag = _clean_version_tag(release.get("tag_name"))
        return filename, asset_url, expected_sha, release_tag

    async def _resolve_nexus_download(
        self, entry: ModCatalogEntry, nexus_api_key: str | None
    ) -> tuple[str, str, str | None, str | None]:
        clean_key = _validate_nexus_api_key(entry, nexus_api_key)
        # Never log or persist nexus_api_key anywhere!
        nx_headers = {"apikey": clean_key, "User-Agent": USER_AGENT}
        _, files_bytes = await self._fetch_allowlisted(
            entry.release_api_url,
            headers=nx_headers,
            max_bytes=2 * 1024 * 1024,
            allow_github=False,
            allow_nexus_api=True,
        )
        files_json = _parse_json_bytes(files_bytes, f"NexusMods files for {entry.id}")
        chosen = _select_nexus_file_entry(files_json, entry.id)
        file_id = _parse_nexus_file_id(chosen, entry.id)
        filename = sanitize_filename(str(chosen.get("file_name") or f"{entry.id}.zip"))
        release_tag = _clean_version_tag(chosen.get("version") or chosen.get("mod_version"))
        link_url = _build_nexus_download_link_url(entry.release_api_url, file_id)
        _, dl_bytes = await self._fetch_allowlisted(
            link_url,
            headers=nx_headers,
            max_bytes=256 * 1024,
            allow_github=False,
            allow_nexus_api=True,
        )
        links = _parse_json_bytes(dl_bytes, f"NexusMods download link for {entry.id}")
        if (
            not isinstance(links, list)
            or not links
            or not isinstance(links[0], dict)
            or "URI" not in links[0]
        ):
            raise ValueError("NexusMods API did not return a Premium download URI")
        return filename, str(links[0]["URI"]), None, release_tag

    async def download_mod(
        self, mod_id: str, *, nexus_api_key: str | None = None, allow_unverified: bool = False
    ) -> StagedModRecord:
        """Download, SHA-256 verify, and stage a single curated catalog mod (serialized)."""
        entry = self._catalog.get(mod_id)
        async with self._get_mod_lock(entry.id):
            return await self._download_mod_locked(
                entry, nexus_api_key=nexus_api_key, allow_unverified=allow_unverified
            )

    def _is_auto_dependency_entry(self, entry: ModCatalogEntry, ext: str) -> bool:
        if entry.tier != "github_release" or ext != ".zip" or entry.requires_manual_exec:
            return False
        if entry.role == "loader_dependency" or entry.bridge_mode == "mod_loader":
            return True
        target = entry.id.casefold()
        return any(
            target in {dep.casefold() for dep in other.requires}
            for other in self._catalog.list_entries()
        )

    def _enforce_floating_dependency_pin(
        self, entry: ModCatalogEntry, filename: str, *, allow_unverified: bool
    ) -> None:
        ext = pathlib.PurePosixPath(sanitize_filename(filename)).suffix.lower()
        if (
            self._is_auto_dependency_entry(entry, ext)
            and _is_floating_latest_release_url(entry.release_api_url)
            and entry.pinned_sha256 is None
            and not allow_unverified
        ):
            raise ValueError(
                f"Refusing unpinned floating /releases/latest auto-installable dependency "
                f"'{entry.id}': requires local pinned_sha256 or immutable tag URL"
            )

    async def _download_mod_locked(
        self, entry: ModCatalogEntry, *,
        nexus_api_key: str | None = None, allow_unverified: bool = False,
    ) -> StagedModRecord:
        if entry.tier == "github_release":
            filename, dl_url, expected_sha, release_tag = await self._resolve_github_download(entry)
            allow_cdn = False
        else:
            filename, dl_url, expected_sha, release_tag = await self._resolve_nexus_download(
                entry, nexus_api_key
            )
            allow_cdn = True
        self._enforce_floating_dependency_pin(
            entry, filename, allow_unverified=allow_unverified
        )
        if entry.pinned_sha256 is not None:
            pinned = entry.pinned_sha256.lower()
            if expected_sha is not None and not hmac.compare_digest(expected_sha.lower(), pinned):
                raise ValueError(
                    f"Upstream SHA-256 manifest disagrees with pinned digest for {entry.id}"
                )
            expected_sha = pinned
        final_url, content = await self._fetch_allowlisted(
            dl_url, headers={"User-Agent": USER_AGENT}, max_bytes=self._max_bytes,
            allow_github=not allow_cdn, allow_nexus_cdn=allow_cdn,
        )
        cancel_event = threading.Event()
        try:
            return await asyncio.to_thread(
                self._verify_and_stage_artifact,
                entry=entry, filename=filename, content=content, expected_sha=expected_sha,
                source_url=final_url, release_tag=release_tag, allow_unverified=allow_unverified,
                cancel_event=cancel_event,
            )
        except BaseException:
            cancel_event.set()
            raise

    def _verify_and_stage_artifact(
        self, *, entry: ModCatalogEntry, filename: str, content: bytes,
        expected_sha: str | None, source_url: str, release_tag: str | None = None,
        allow_unverified: bool = False, cancel_event: threading.Event | None = None,
    ) -> StagedModRecord:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError(f"Download for {entry.id} was cancelled before staging")
        if not content:
            raise ValueError(f"Downloaded empty 0-byte artifact for {filename}")
        self._enforce_floating_dependency_pin(
            entry, filename, allow_unverified=allow_unverified
        )
        ext = pathlib.PurePosixPath(sanitize_filename(filename)).suffix.lower()
        auto_gh_zip = (
            entry.tier == "github_release" and ext == ".zip" and not entry.requires_manual_exec
        )
        if expected_sha is None and auto_gh_zip and not allow_unverified:
            raise ValueError(
                f"Refusing to stage unverified auto-installable GitHub ZIP '{filename}' for "
                f"{entry.id}: missing SHA-256 digest"
            )
        digest = hashlib.sha256(content).hexdigest()
        sha_verified: bool | None = None
        if expected_sha is not None:
            if not hmac.compare_digest(digest, expected_sha.lower()):
                raise ValueError(
                    f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {digest}"
                )
            sha_verified = True
        return self._write_staged_artifact(
            entry=entry, filename=filename, content=content, digest=digest,
            expected_sha=expected_sha, sha_verified=sha_verified, source_url=source_url,
            release_tag=release_tag, cancel_event=cancel_event,
        )

    def _resolve_staging_paths(
        self, safe_id: str, safe_filename: str
    ) -> tuple[pathlib.Path, pathlib.Path]:
        raw_mod_dir = self._root / safe_id
        if _is_symlink_or_junction(raw_mod_dir):
            raise ValueError("Path traversal detected in staging directory")
        mod_dir = raw_mod_dir.resolve()
        if mod_dir.parent != self._root:
            raise ValueError("Path traversal detected in staging directory")
        mod_dir.mkdir(parents=True, exist_ok=True)
        raw_artifact = mod_dir / safe_filename
        if _is_symlink_or_junction(raw_artifact):
            raise ValueError("Path traversal detected in staged artifact path")
        artifact_path = raw_artifact.resolve()
        if artifact_path.parent != mod_dir:
            raise ValueError("Path traversal detected in staged artifact path")
        return mod_dir, artifact_path

    def _prune_superseded_staged_files(
        self, mod_dir: pathlib.Path, active_name: str
    ) -> None:
        keep = {active_name.casefold(), "stage_manifest.json"}
        with contextlib.suppress(OSError):
            for child in mod_dir.iterdir():
                if child.name.startswith(".") or child.name.casefold() in keep:
                    continue
                if _is_symlink_or_junction(child) or not child.is_file():
                    continue
                with contextlib.suppress(OSError):
                    _make_writable(child)
                    child.unlink()

    def _write_staged_artifact(
        self, *, entry: ModCatalogEntry, filename: str, content: bytes, digest: str,
        expected_sha: str | None, sha_verified: bool | None, source_url: str,
        release_tag: str | None = None, cancel_event: threading.Event | None = None,
    ) -> StagedModRecord:
        safe_id = sanitize_mod_id(entry.id)
        safe_filename = sanitize_filename(filename)
        clean_source_url = strip_url_query_and_fragment(source_url)
        resolved_version = release_tag or _clean_version_tag(entry.version) or ""
        with get_mod_stage_lock(safe_id):
            if cancel_event is not None and cancel_event.is_set():
                raise RuntimeError(f"Download for {entry.id} was cancelled before commit")
            mod_dir, artifact_path = self._resolve_staging_paths(safe_id, safe_filename)
            ext = artifact_path.suffix.lower()
            requires_manual = (
                entry.requires_manual_exec or ext in _MANUAL_EXEC_EXTENSIONS or ext != ".zip"
            )
            record = StagedModRecord(
                mod_id=entry.id, filename=artifact_path.name, staged_path=str(artifact_path),
                size_bytes=len(content), sha256=digest, sha256_verified=sha_verified,
                expected_sha256=expected_sha, source_url=clean_source_url,
                requires_manual_exec=requires_manual, staged_at=round(time.time(), 3),
                version=resolved_version, release_tag=release_tag,
            )
            stage_artifact_commit_atomic(
                mod_dir, artifact_path, content, record.to_dict(),
                is_sym=_is_symlink_or_junction, write_json=atomic_write_json,
            )
            if cancel_event is None or not cancel_event.is_set():
                self._prune_superseded_staged_files(mod_dir, artifact_path.name)
            return record

    async def download_batch(
        self,
        mod_ids: list[str],
        *,
        nexus_api_key: str | None = None,
        allow_unverified: bool = False,
    ) -> dict[str, Any]:
        """Batch-download checked mods, returning per-mod staged records and explicit errors."""
        staged: list[dict[str, object]] = []
        errors: list[dict[str, str]] = []
        for mid in mod_ids:
            try:
                if allow_unverified:
                    rec = await self.download_mod(
                        mid, nexus_api_key=nexus_api_key, allow_unverified=True
                    )
                else:
                    rec = await self.download_mod(mid, nexus_api_key=nexus_api_key)
                staged.append(rec.to_dict())
            except (KeyError, ValueError, OSError, aiohttp.ClientError, TimeoutError) as exc:
                err_msg = _sanitize_batch_error(exc, nexus_api_key=nexus_api_key)
                errors.append({"mod_id": mid, "error": err_msg})
        return {"staged": staged, "errors": errors}

    def list_staged(self) -> list[dict[str, object]]:
        """List all locally staged mod manifests under downloads/mods/."""
        if not self._root.is_dir():
            return []
        records: list[dict[str, object]] = []
        for manifest in sorted(self._root.glob("*/stage_manifest.json")):
            try:
                if _is_symlink_or_junction(manifest.parent) or _is_symlink_or_junction(manifest):
                    continue
                if manifest.resolve().parent.parent != self._root:
                    continue
                with get_mod_stage_lock(manifest.parent.name):
                    data = read_bounded_json_file(
                        manifest, max_bytes=MAX_MANIFEST_BYTES, label="stage manifest"
                    )
                if isinstance(data, dict):
                    records.append(data)
            except (OSError, ValueError, RecursionError) as exc:
                _LOGGER.warning(
                    "Skipping unreadable stage manifest %s: %s",
                    scrub_windows_paths(str(manifest)),
                    scrub_windows_paths(str(exc)),
                )
                continue
        return records


__all__ = [
    "DEFAULT_MAX_DOWNLOAD_BYTES",
    "MAX_REDIRECT_HOPS",
    "USER_AGENT",
    "AiohttpSafeFetcher",
    "AsyncHttpFetcher",
    "HttpResponseData",
    "ModDownloader",
    "StagedModRecord",
    "_SafeIpResolver",
    "atomic_write_bytes",
    "atomic_write_json",
    "get_mod_stage_lock",
    "is_global_ip_address",
    "match_nexus_mod_id_from_filename",
    "parse_github_asset_digest",
    "parse_sha256_manifest",
    "sanitize_filename",
    "scrub_windows_paths",
    "strip_url_query_and_fragment",
]
