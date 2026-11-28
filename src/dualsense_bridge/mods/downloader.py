"""Secure HTTPS allowlisted Mod Hub downloader with SHA-256 verification & staging (Layer 3).

SECURITY INVARIANTS:
- Strict HTTPS-only allowlist validated on EVERY request and EVERY redirect hop.
- Hard byte-size cap enforced while streaming.
- Calculates SHA-256 on every staged file; verifies .sha256 / SHA256SUMS when provided.
- NEVER logs or persists user-supplied NexusMods Premium API keys.
- NEVER executes downloaded .exe / _Setup.exe / .msi binaries.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import pathlib
import re
import threading
import time
import uuid
import weakref
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp

from dualsense_bridge import __version__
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
_GNU_SHA_RE = re.compile(r"^([a-fA-F0-9]{64})(?:[ \t]+\*?(.+))?$")
_GITHUB_SHA256_DIGEST_RE = re.compile(r"^sha256:([a-f0-9]{64})$")
_MANUAL_EXEC_EXTENSIONS = frozenset({".exe", ".msi", ".bat", ".cmd", ".ps1", ".rar", ".7z", ".uf2"})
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
    """Return shared per-mod lock coordinating downloader and installer writes."""
    safe_id = sanitize_mod_id(mod_id)
    with _STAGE_LOCKS_GUARD:
        lock = _STAGE_LOCKS.get(safe_id)
        if lock is None:
            lock = _WeakRefLock()
            _STAGE_LOCKS[safe_id] = lock
        return lock


def atomic_write_bytes(dest: pathlib.Path, data: bytes) -> None:
    """Atomically write bytes via a unique per-PID/UUID temporary sibling file."""
    tmp = dest.with_name(f".{dest.stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, dest)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def atomic_write_json(dest: pathlib.Path, payload: dict[str, object]) -> None:
    """Atomically write UTF-8 JSON via a unique per-PID/UUID temporary sibling file."""
    encoded = json.dumps(payload, indent=2).encode("utf-8")
    atomic_write_bytes(dest, encoded)


def strip_url_query_and_fragment(url: str) -> str:
    """Strip query parameters and fragment before persisting URLs (prevents token leakage)."""
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


@dataclass(frozen=True, slots=True)
class HttpResponseData:
    """Minimal HTTP response envelope for injectable fetcher testing."""

    status: int
    headers: dict[str, str]
    body: bytes


class AsyncHttpFetcher(Protocol):
    """Injectable async HTTP transport for deterministic offline testing."""

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData: ...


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

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def sanitize_filename(name: str) -> str:
    """Sanitize a downloaded asset filename to a safe non-reserved Windows basename."""
    if not name or "\x00" in name:
        raise ValueError(f"Unsafe or empty asset filename: {name!r}")
    raw_base = name.replace("\\", "/").rsplit("/", 1)[-1]
    if not raw_base or raw_base in (".", "..") or raw_base.endswith((".", " ")):
        raise ValueError(f"Unsafe or empty asset filename: {name!r}")
    if is_windows_reserved_name(raw_base):
        raise ValueError(f"Reserved Windows device filename blocked: {name!r}")
    cleaned = _SAFE_FILENAME_RE.sub("_", raw_base.strip()).lstrip(".")
    cleaned = cleaned[:128].rstrip(" .")
    if not cleaned or is_windows_reserved_name(cleaned):
        raise ValueError(f"Unsafe or reserved asset filename: {name!r}")
    return cleaned


_OPENSSL_SHA_RE = re.compile(r"^SHA256\s*\((.+?)\)\s*=\s*([a-fA-F0-9]{64})$", re.IGNORECASE)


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
    for line in lines:
        ossl = _OPENSSL_SHA_RE.match(line)
        if ossl:
            fname = pathlib.Path(ossl.group(1).strip().replace("\\", "/")).name.lower()
            if fname in targets:
                return ossl.group(2).lower()
            continue
        match = _GNU_SHA_RE.match(line)
        if not match:
            continue
        digest = match.group(1).lower()
        rest_raw = match.group(2)
        if rest_raw is not None:
            rest = rest_raw.strip().lstrip("*").strip()
            if rest and pathlib.Path(rest.replace("\\", "/")).name.lower() in targets:
                return digest
        elif allow_bare_hash and len(lines) == 1:
            return digest
    return None


def parse_github_asset_digest(digest: object) -> str | None:
    """Extract 64-hex SHA-256 from GitHub's native assets[].digest ('sha256:<hex>').

    NOTE: GitHub's native digest verifies CDN/transport integrity against the asset served
    by the release API. Because upstream GitHub releases can be mutable (immutable=false),
    entry.pinned_sha256 remains authoritative when configured and cross-checked against it.
    """
    if not isinstance(digest, str):
        return None
    match = _GITHUB_SHA256_DIGEST_RE.match(digest.strip())
    return match.group(1) if match else None


class AiohttpSafeFetcher:
    """Production aiohttp fetcher enforcing size cap and allowlisted redirect hops."""

    def __init__(self, *, timeout_seconds: float = 45.0) -> None:
        self._timeout = aiohttp.ClientTimeout(total=timeout_seconds)

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        async with (
            aiohttp.ClientSession(timeout=self._timeout) as session,
            session.get(url, headers=headers, allow_redirects=False) as resp,
        ):
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            if resp.status in (301, 302, 303, 307, 308):
                return HttpResponseData(status=resp.status, headers=resp_headers, body=b"")
            content_len = resp_headers.get("content-length")
            if (
                content_len
                and content_len.isascii()
                and content_len.isdigit()
                and int(content_len) > max_bytes
            ):
                raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.content.iter_chunked(65_536):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
                chunks.append(chunk)
            return HttpResponseData(
                status=resp.status, headers=resp_headers, body=b"".join(chunks)
            )


_METADATA_ASSET_SUFFIXES = (".sha256", ".sigstore.json", ".spdx.json", ".sig", ".asc")
_AUX_ASSET_TOKENS = ("-symbols", "_symbols", "-source", "_source", ".pdb")
_X64_RE = re.compile(r"(?:^|[-_.])(x64|amd64|win64)(?:[-_.]|$)")
_X86_RE = re.compile(r"(?:^|[-_.])(x86|win32)(?:[-_.]|$)")
_EN_RE = re.compile(r"(?:^|[-_.])en(?:[-_.]|$)")
_CN_RE = re.compile(r"(?:^|[-_.])(?:cn|zh|chs)(?:[-_.]|$)")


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
    return asset_name_lower == f"{primary_lower}.sha256" or asset_name_lower.startswith(
        f"{primary_lower}."
    )


def _is_multifile_checksum_manifest(asset_name_lower: str, pat: str) -> bool:
    if pat.startswith(".") or asset_name_lower.endswith(".sha256"):
        return False
    return (
        asset_name_lower == pat
        or "sha256sums" in asset_name_lower
        or "checksums" in asset_name_lower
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

    checksum_asset: dict[str, Any] | None = None
    if entry.sha256_asset_pattern:
        pat = entry.sha256_asset_pattern.lower()
        primary_lower = str(primary.get("name", "")).lower()
        matching_chk = [
            a for a in assets if isinstance(a, dict) and pat in str(a.get("name", "")).lower()
        ]
        for asset in matching_chk:
            aname = str(asset.get("name", "")).lower()
            if _is_primary_sidecar_checksum(aname, primary_lower):
                checksum_asset = asset
                break
        if checksum_asset is None:
            for asset in matching_chk:
                aname = str(asset.get("name", "")).lower()
                if _is_multifile_checksum_manifest(aname, pat):
                    checksum_asset = asset
                    break
        if checksum_asset is None:
            raise ValueError(
                f"Expected checksum asset matching {entry.sha256_asset_pattern!r} "
                f"for {primary.get('name', '')!r} not found in release for {entry.repo}"
            )
    return primary, checksum_asset


_HTTP_STATUS_ERR_RE = re.compile(r"^Download failed with HTTP \d{3}$")
_WIN_PATH_RE = re.compile(
    r"(?:\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|\\\\[^\\\r\n'\",;:|<>?*\s]+\\"
    r"|[A-Za-z]:\\"
    r"|(?<![A-Za-z])[A-Za-z]:/(?!/)"
    r"|(?<![A-Za-z])[A-Za-z]:[^\\\r\n'\",;:|<>?*\s/]+\\)"
    r"(?:(?![A-Za-z]:\\)[^\r\n'\",;:|<>?*])*"
)


def scrub_windows_paths(text: str, *, max_len: int = 280) -> str:
    """Scrub Windows drive, UNC, and device paths plus control newlines from error text."""
    cleaned = _WIN_PATH_RE.sub("<path>", text).replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _parse_json_bytes(raw: bytes, label: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid {label} JSON payload") from exc


def _sanitize_batch_error(exc: Exception) -> str:
    """Sanitize batch download exceptions so local Windows staging paths never leak via API."""
    if isinstance(exc, PermissionError):
        _LOGGER.warning("Mod staging permission error: %s", exc)
        return "Local staging permission denied"
    if isinstance(exc, OSError):
        msg = str(exc)
        if exc.filename is None and exc.filename2 is None and _HTTP_STATUS_ERR_RE.match(msg):
            return msg
        _LOGGER.warning("Mod download/staging I/O error: %s", exc)
        return "Download or local staging I/O error"
    if isinstance(exc, aiohttp.ClientError):
        _LOGGER.warning("Mod download HTTP client error: %s", exc)
        return scrub_windows_paths(str(exc)) or "Upstream download request failed"
    return scrub_windows_paths(str(exc)) or "Mod download failed"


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
        self._catalog = catalog or ModCatalog()
        self._root = (staging_root or default_mods_staging_dir()).resolve()
        self._max_bytes = max_bytes
        self._fetcher = fetcher or AiohttpSafeFetcher()
        self._mod_locks: dict[str, asyncio.Lock] = {}

    @property
    def staging_root(self) -> pathlib.Path:
        return self._root

    async def _fetch_allowlisted(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_bytes: int,
        allow_nexus_api: bool = False,
        allow_nexus_cdn: bool = False,
    ) -> tuple[str, bytes]:
        current = validate_download_url(
            url, allow_nexus_api=allow_nexus_api, allow_nexus_cdn=allow_nexus_cdn
        )
        for _ in range(MAX_REDIRECT_HOPS + 1):
            resp = await self._fetcher.get(current, headers=headers, max_bytes=max_bytes)
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    raise ValueError(f"HTTP {resp.status} redirect missing Location header")
                next_url = urljoin(current, loc)
                current = validate_download_url(
                    next_url, allow_nexus_api=allow_nexus_api, allow_nexus_cdn=allow_nexus_cdn
                )
                # Strip sensitive auth headers when following cross-host redirects to CDN/S3
                headers = {"User-Agent": headers.get("User-Agent", USER_AGENT)}
                continue
            if resp.status < 200 or resp.status >= 300:
                raise OSError(f"Download failed with HTTP {resp.status}")
            return current, resp.body
        raise ValueError("Exceeded maximum safe redirect hops")

    async def _resolve_github_download(
        self, entry: ModCatalogEntry
    ) -> tuple[str, str, str | None]:
        gh_headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
        }
        _, meta_bytes = await self._fetch_allowlisted(
            entry.release_api_url, headers=gh_headers, max_bytes=2 * 1024 * 1024
        )
        release = _parse_json_bytes(meta_bytes, f"GitHub release for {entry.repo}")
        if not isinstance(release, dict):
            raise ValueError(f"Invalid GitHub release payload for {entry.repo}")
        assets = release.get("assets", [])
        if not isinstance(assets, list):
            raise ValueError(f"Invalid GitHub release payload for {entry.repo}")
        primary, checksum_asset = _select_github_assets(entry, assets)
        raw_name = str(primary.get("name") or "")
        filename = sanitize_filename(raw_name)
        asset_url = str(primary.get("browser_download_url") or "")

        expected_sha: str | None = None
        if checksum_asset is not None:
            chk_name = str(checksum_asset.get("name") or "")
            _, chk_bytes = await self._fetch_allowlisted(
                str(checksum_asset.get("browser_download_url") or ""),
                headers={"User-Agent": USER_AGENT},
                max_bytes=512 * 1024,
            )
            allow_bare = _is_primary_sidecar_checksum(chk_name.lower(), raw_name.lower())
            expected_sha = parse_sha256_manifest(
                chk_bytes.decode("utf-8", errors="ignore"),
                (raw_name, filename),
                allow_bare_hash=allow_bare,
            )
            if expected_sha is None:
                raise ValueError(
                    f"Checksum manifest '{chk_name}' did not contain "
                    f"a SHA-256 entry for {raw_name!r}"
                )
        else:
            expected_sha = parse_github_asset_digest(primary.get("digest"))
        return filename, asset_url, expected_sha

    async def _resolve_nexus_download(
        self, entry: ModCatalogEntry, nexus_api_key: str | None
    ) -> tuple[str, str, str | None]:
        if not nexus_api_key or not nexus_api_key.strip():
            raise ValueError(
                f"NexusMods mod '{entry.name}' requires manual download from {entry.page_url} "
                "(drop .zip into Mod Hub) or a user-supplied NexusMods Premium API key."
            )
        # Never log or persist nexus_api_key anywhere!
        nx_headers = {"apikey": nexus_api_key.strip(), "User-Agent": USER_AGENT}
        _, files_bytes = await self._fetch_allowlisted(
            entry.release_api_url,
            headers=nx_headers,
            max_bytes=2 * 1024 * 1024,
            allow_nexus_api=True,
        )
        files_json = _parse_json_bytes(files_bytes, f"NexusMods files for {entry.id}")
        if not isinstance(files_json, dict):
            raise ValueError(f"Invalid NexusMods files payload for {entry.id}")
        raw_files = files_json.get("files", [])
        if not isinstance(raw_files, list):
            raise ValueError(f"Invalid NexusMods files payload for {entry.id}")
        files_list = [f for f in raw_files if isinstance(f, dict)]
        if not files_list:
            raise ValueError(f"No files returned by NexusMods API for {entry.id}")
        main_files = [f for f in files_list if f.get("category_name") == "MAIN"]
        chosen = (main_files or files_list)[-1]
        file_id = _parse_nexus_file_id(chosen, entry.id)
        filename = sanitize_filename(str(chosen.get("file_name") or f"{entry.id}.zip"))
        link_url = entry.release_api_url.replace(
            "/files.json", f"/files/{file_id}/download_link.json"
        )
        _, dl_bytes = await self._fetch_allowlisted(
            link_url,
            headers=nx_headers,
            max_bytes=256 * 1024,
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
        return filename, str(links[0]["URI"]), None

    async def download_mod(
        self, mod_id: str, *, nexus_api_key: str | None = None
    ) -> StagedModRecord:
        """Download, SHA-256 verify, and stage a single curated catalog mod (serialized)."""
        entry = self._catalog.get(mod_id)
        lock = self._mod_locks.setdefault(entry.id, asyncio.Lock())
        async with lock:
            return await self._download_mod_locked(entry, nexus_api_key=nexus_api_key)

    async def _download_mod_locked(
        self, entry: ModCatalogEntry, *, nexus_api_key: str | None = None
    ) -> StagedModRecord:
        if entry.tier == "github_release":
            filename, dl_url, expected_sha = await self._resolve_github_download(entry)
            allow_cdn = False
        else:
            filename, dl_url, expected_sha = await self._resolve_nexus_download(
                entry, nexus_api_key
            )
            allow_cdn = True

        if entry.pinned_sha256 is not None:
            pinned = entry.pinned_sha256.lower()
            if expected_sha is not None and expected_sha.lower() != pinned:
                raise ValueError(
                    f"Upstream SHA-256 manifest disagrees with pinned digest for {entry.id}"
                )
            expected_sha = pinned

        final_url, content = await self._fetch_allowlisted(
            dl_url,
            headers={"User-Agent": USER_AGENT},
            max_bytes=self._max_bytes,
            allow_nexus_cdn=allow_cdn,
        )
        digest = hashlib.sha256(content).hexdigest()
        sha_verified: bool | None = None
        if expected_sha is not None:
            if digest != expected_sha.lower():
                raise ValueError(
                    f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {digest}"
                )
            sha_verified = True

        return self._write_staged_artifact(
            entry=entry,
            filename=filename,
            content=content,
            digest=digest,
            expected_sha=expected_sha,
            sha_verified=sha_verified,
            source_url=final_url,
        )

    def _write_staged_artifact(
        self,
        *,
        entry: ModCatalogEntry,
        filename: str,
        content: bytes,
        digest: str,
        expected_sha: str | None,
        sha_verified: bool | None,
        source_url: str,
    ) -> StagedModRecord:
        safe_id = sanitize_mod_id(entry.id)
        safe_filename = sanitize_filename(filename)
        clean_source_url = strip_url_query_and_fragment(source_url)
        with get_mod_stage_lock(safe_id):
            mod_dir = (self._root / safe_id).resolve()
            if mod_dir.parent != self._root:
                raise ValueError("Path traversal detected in staging directory")
            mod_dir.mkdir(parents=True, exist_ok=True)
            artifact_path = (mod_dir / safe_filename).resolve()
            if artifact_path.parent != mod_dir:
                raise ValueError("Path traversal detected in staged artifact path")
            atomic_write_bytes(artifact_path, content)

            ext = artifact_path.suffix.lower()
            requires_manual = entry.requires_manual_exec or ext in _MANUAL_EXEC_EXTENSIONS
            record = StagedModRecord(
                mod_id=entry.id,
                filename=artifact_path.name,
                staged_path=str(artifact_path),
                size_bytes=len(content),
                sha256=digest,
                sha256_verified=sha_verified,
                expected_sha256=expected_sha,
                source_url=clean_source_url,
                requires_manual_exec=requires_manual,
                staged_at=round(time.time(), 3),
            )
            atomic_write_json(mod_dir / "stage_manifest.json", record.to_dict())
            return record

    async def download_batch(
        self, mod_ids: list[str], *, nexus_api_key: str | None = None
    ) -> dict[str, Any]:
        """Batch-download checked mods, returning per-mod staged records and explicit errors."""
        staged: list[dict[str, object]] = []
        errors: list[dict[str, str]] = []
        for mid in mod_ids:
            try:
                rec = await self.download_mod(mid, nexus_api_key=nexus_api_key)
                staged.append(rec.to_dict())
            except (KeyError, ValueError, OSError, aiohttp.ClientError, TimeoutError) as exc:
                errors.append({"mod_id": mid, "error": _sanitize_batch_error(exc)})
        return {"staged": staged, "errors": errors}

    def list_staged(self) -> list[dict[str, object]]:
        """List all locally staged mod manifests under downloads/mods/."""
        if not self._root.is_dir():
            return []
        records: list[dict[str, object]] = []
        for manifest in sorted(self._root.glob("*/stage_manifest.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    records.append(data)
            except (OSError, ValueError, RecursionError) as exc:
                _LOGGER.warning("Skipping unreadable stage manifest %s: %s", manifest, exc)
                continue
        return records
