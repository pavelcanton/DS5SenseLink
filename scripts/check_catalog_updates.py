"""Weekly GitHub Release updater & schema validator for bundled JSON catalogs."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import pathlib
import re
import sys
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import aiohttp

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from dualsense_bridge.core.game_detector import GameCatalogEntry  # noqa: E402
from dualsense_bridge.mods.catalog import ModCatalogEntry  # noqa: E402

DATA_DIR = SRC_DIR / "dualsense_bridge" / "data"
MODS_CATALOG_PATH = DATA_DIR / "mods_catalog.json"
GAMES_CATALOG_PATH = DATA_DIR / "games_catalog.json"
BUYERS_GUIDE_PATH = DATA_DIR / "buyers_guide.json"

_MAX_API_JSON_BYTES = 512 * 1024
_TAG_URL_RE = re.compile(
    r"^https://api\.github\.com/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"/releases/tags/(?P<tag>.+)$"
)
_LATEST_API_PATH_RE = re.compile(
    r"^/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/releases/latest$"
)
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._+/~-]{1,128}$")
_SHA256_RE = re.compile(r"^sha256:([a-fA-F0-9]{64})$")

_METADATA_ASSET_SUFFIXES = (".sha256", ".sigstore.json", ".spdx.json", ".sig", ".asc")
_AUX_ASSET_TOKENS = ("-symbols", "_symbols", "-source", "_source", ".pdb")
_X64_RE = re.compile(r"(?:^|[-_.])(x64|amd64|win64)(?:[-_.]|$)")
_X86_RE = re.compile(r"(?:^|[-_.])(x86|win32)(?:[-_.]|$)")
_EN_RE = re.compile(r"(?:^|[-_.])en(?:[-_.]|$)")
_CN_RE = re.compile(r"(?:^|[-_.])(?:cn|zh|chs)(?:[-_.]|$)")
_MD_ESCAPE_RE = re.compile(r"([\\`|\[\]()])")

ReleaseFetcher = Callable[[str], dict[str, Any] | None]


class GitHubApiError(RuntimeError):
    """Raised on fatal GitHub API auth or rate-limit responses (HTTP 401/403)."""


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
    """Strictly allowlist HTTPS GitHub Releases latest API URLs with zero traversal/SSRF."""
    if not url or _has_control_or_backslash(url) or ";" in url:
        raise ValueError(f"Blocked malformed GitHub API URL: {url!r}")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "api.github.com":
        raise ValueError(f"Blocked non-GitHub API URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked embedded credentials in GitHub API URL")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError(f"Blocked non-standard HTTPS port: {parsed.port}")
    if parsed.query or parsed.fragment or ".." in parsed.path.split("/"):
        raise ValueError(f"Blocked unsafe GitHub API path/query: {parsed.path!r}")
    match = _LATEST_API_PATH_RE.match(parsed.path)
    if not match or match.group("owner") in (".", "..") or match.group("repo") in (".", ".."):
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
    if _has_control_or_backslash(raw_url) or ";" in raw_url:
        raise ValueError(f"Blocked malformed release html_url: {raw_url!r}")
    parsed = urlsplit(raw_url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
        raise ValueError(f"Blocked untrusted release html_url host: {raw_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked embedded credentials in release html_url")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError(f"Blocked non-standard port in release html_url: {parsed.port}")
    if (
        parsed.query
        or parsed.fragment
        or "//" in parsed.path
        or ".." in parsed.path.split("/")
    ):
        raise ValueError(f"Blocked unsafe release html_url path: {raw_url!r}")
    prefix = f"/{owner}/{repo}/releases/tag/"
    if not parsed.path.lower().startswith(prefix.lower()):
        raise ValueError(f"Release html_url points outside {owner}/{repo}: {raw_url!r}")
    tag_tail = parsed.path[len(prefix) :]
    if tag_tail not in (new_tag, quoted_tag):
        raise ValueError(f"Release html_url tag mismatch: {raw_url!r}")
    return canonical


def _build_github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "DualSenseBridge-CatalogUpdater/0.4",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def _fetch_with_session(
    session: aiohttp.ClientSession, url: str
) -> dict[str, Any] | None:
    safe_url = _validate_github_api_url(url)
    api_path = urlsplit(safe_url).path
    try:
        async with session.get(safe_url, allow_redirects=False) as resp:
            if resp.status in (401, 403):
                msg = f"GitHub API auth/rate-limit error (HTTP {resp.status}) for {api_path}"
                print(f"[error] {msg}", file=sys.stderr)
                raise GitHubApiError(msg)
            if resp.status != 200:
                print(
                    f"[warn] GitHub API returned HTTP {resp.status} for {api_path}",
                    file=sys.stderr,
                )
                return None
            if resp.content_length is not None and resp.content_length > _MAX_API_JSON_BYTES:
                print(f"[warn] GitHub API payload exceeded 512 KiB for {api_path}", file=sys.stderr)
                return None
            raw = await resp.content.read(_MAX_API_JSON_BYTES + 1)
            if len(raw) > _MAX_API_JSON_BYTES:
                print(f"[warn] GitHub API stream exceeded 512 KiB for {api_path}", file=sys.stderr)
                return None
            payload = json.loads(raw.decode("utf-8"))
            return payload if isinstance(payload, dict) else None
    except (
        aiohttp.ClientError,
        OSError,
        TimeoutError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        RecursionError,
    ) as exc:
        print(f"[warn] Could not query {api_path}: {type(exc).__name__}", file=sys.stderr)
        return None


async def _fetch_releases_batch_async(urls: Sequence[str]) -> dict[str, dict[str, Any] | None]:
    headers = _build_github_headers()
    timeout = aiohttp.ClientTimeout(total=15.0)
    results: dict[str, dict[str, Any] | None] = {}
    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        for url in urls:
            results[url] = await _fetch_with_session(session, url)
    return results


def _default_github_fetch(url: str) -> dict[str, Any] | None:
    safe_url = _validate_github_api_url(url)

    async def _single() -> dict[str, Any] | None:
        headers = _build_github_headers()
        timeout = aiohttp.ClientTimeout(total=15.0)
        async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
            return await _fetch_with_session(session, safe_url)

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
        if isinstance(a, dict) and not _is_metadata_asset(str(a.get("name", "")).lower())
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


def _is_matching_tag_namespace(current_tag: str, new_tag: str) -> bool:
    if "/" in current_tag:
        prefix = current_tag.rsplit("/", 1)[0] + "/"
        return new_tag.startswith(prefix)
    return "/" not in new_tag


def _parse_pinned_tag_url(row: dict[str, Any]) -> tuple[str, str, str] | None:
    if row.get("tier") != "github_release":
        return None
    match = _TAG_URL_RE.match(str(row.get("release_api_url", "")))
    if not match:
        return None
    owner, repo, current_tag = match.group("owner"), match.group("repo"), match.group("tag")
    if owner in (".", "..") or repo in (".", ".."):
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


def _check_single_mod(
    row: dict[str, Any], fetcher: ReleaseFetcher
) -> tuple[dict[str, Any], ModUpdateChange | None]:
    parsed_ref = _parse_pinned_tag_url(row)
    if parsed_ref is None:
        return row, None
    owner, repo, current_tag = parsed_ref
    latest = fetcher(f"https://api.github.com/repos/{owner}/{repo}/releases/latest")
    if not latest or latest.get("draft") or latest.get("prerelease"):
        return row, None
    resolved_tag = _resolve_updated_release_tag(latest, current_tag)
    if resolved_tag is None:
        return row, None
    new_tag, quoted_tag = resolved_tag
    raw_html_obj = latest.get("html_url")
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
    sha = _extract_asset_sha256(latest, str(row.get("asset_type", "zip")))
    if sha is not None:
        candidate["pinned_sha256"] = sha
    elif "pinned_sha256" in candidate:
        candidate["pinned_sha256"] = None
    ModCatalogEntry.model_validate(candidate)
    change = ModUpdateChange(
        mod_id=str(row["id"]),
        name=str(row["name"]),
        old_version=str(row.get("version", current_tag)),
        new_version=new_tag,
        new_page_url=new_page,
        new_sha256=sha,
        sha256_cleared=had_sha and sha is None,
    )
    return candidate, change


def _atomic_write_text(dest: pathlib.Path, content: str) -> None:
    """Atomically write UTF-8 text via unique sibling temp file + os.replace."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def validate_all_bundled_catalogs(data_dir: pathlib.Path = DATA_DIR) -> None:
    """Validate games_catalog.json, mods_catalog.json, and buyers_guide.json schemas."""
    games_raw = json.loads((data_dir / "games_catalog.json").read_text(encoding="utf-8"))
    mods_raw = json.loads((data_dir / "mods_catalog.json").read_text(encoding="utf-8"))
    guide_raw = json.loads((data_dir / "buyers_guide.json").read_text(encoding="utf-8"))

    if not isinstance(games_raw, list) or not games_raw:
        raise ValueError("games_catalog.json must be a non-empty JSON array")
    seen_games: set[str] = set()
    for row in games_raw:
        game_entry = GameCatalogEntry.model_validate(row)
        if game_entry.id in seen_games:
            raise ValueError(f"Duplicate game id in games_catalog.json: {game_entry.id!r}")
        seen_games.add(game_entry.id)

    if not isinstance(mods_raw, list) or not mods_raw:
        raise ValueError("mods_catalog.json must be a non-empty JSON array")
    seen_mods: set[str] = set()
    for row in mods_raw:
        mod_entry = ModCatalogEntry.model_validate(row)
        if mod_entry.id in seen_mods:
            raise ValueError(f"Duplicate mod id in mods_catalog.json: {mod_entry.id!r}")
        seen_mods.add(mod_entry.id)

    if (
        not isinstance(guide_raw, dict)
        or not isinstance(guide_raw.get("revisions"), list)
        or not guide_raw["revisions"]
        or not isinstance(guide_raw.get("connection_plans"), list)
        or not guide_raw["connection_plans"]
    ):
        raise ValueError("Invalid buyers_guide.json structure")


def _build_batch_fetcher(raw_rows: Sequence[dict[str, Any]]) -> ReleaseFetcher:
    unique_urls: list[str] = []
    seen: set[str] = set()
    for row in raw_rows:
        parsed_ref = _parse_pinned_tag_url(row)
        if parsed_ref is None:
            continue
        owner, repo, _tag = parsed_ref
        url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        if url not in seen:
            seen.add(url)
            unique_urls.append(url)
    if not unique_urls:
        return lambda _u: None
    results = asyncio.run(_fetch_releases_batch_async(unique_urls))
    return results.get


def check_mods_updates(
    mods_path: pathlib.Path = MODS_CATALOG_PATH,
    *,
    fetcher: ReleaseFetcher | None = None,
    write: bool = False,
) -> list[ModUpdateChange]:
    """Query GitHub API for pinned mods and optionally persist validated updates."""
    raw_rows: Any = json.loads(mods_path.read_text(encoding="utf-8"))
    if not isinstance(raw_rows, list):
        raise ValueError("mods_catalog.json must be a JSON array")
    if fetcher is not None:
        fetch_fn = fetcher
    elif _default_github_fetch is _ORIG_DEFAULT_FETCH:
        fetch_fn = _build_batch_fetcher(raw_rows)
    else:
        fetch_fn = _default_github_fetch

    updated_rows: list[dict[str, Any]] = []
    changes: list[ModUpdateChange] = []
    for row in raw_rows:
        try:
            new_row, change = _check_single_mod(row, fetch_fn)
        except GitHubApiError:
            raise
        except Exception as exc:
            print(f"[warn] Skipping invalid update for {row.get('id')}: {exc}", file=sys.stderr)
            new_row, change = row, None
        updated_rows.append(new_row)
        if change is not None:
            changes.append(change)
    if write and changes:
        _atomic_write_text(
            mods_path,
            json.dumps(updated_rows, indent=2, ensure_ascii=False) + "\n",
        )
    return changes


def _escape_md(text: str) -> str:
    single_line = text.replace("\r", " ").replace("\n", " ")
    return _MD_ESCAPE_RE.sub(r"\\\1", single_line)


def _safe_md_url(url: str) -> str:
    cleaned = url.replace("\r", "").replace("\n", "").strip()
    return (
        cleaned.replace(" ", "%20")
        .replace("(", "%28")
        .replace(")", "%29")
        .replace("[", "%5B")
        .replace("]", "%5D")
        .replace("|", "%7C")
    )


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
            sha_cell = f"`{_escape_md(ch.new_sha256[:12])}…`"
        elif ch.sha256_cleared:
            sha_cell = "**CLEARED** (missing upstream digest)"
        else:
            sha_cell = "—"
        safe_name = _escape_md(ch.name)
        safe_id = _escape_md(ch.mod_id)
        safe_old = _escape_md(ch.old_version)
        safe_new = _escape_md(ch.new_version)
        safe_url = _safe_md_url(ch.new_page_url)
        lines.append(
            f"| **{safe_name}** (`{safe_id}`) | `{safe_old}` | `{safe_new}` "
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
    out_path = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not out_path:
        return
    with pathlib.Path(out_path).open("a", encoding="utf-8") as fh:
        fh.write(f"has_updates={'true' if has_updates else 'false'}\n")
        fh.write(f"update_count={count}\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check GitHub releases for mods_catalog.json")
    parser.add_argument("--write", action="store_true", help="Write validated updates in place")
    parser.add_argument("--summary-out", type=pathlib.Path, help="Write Markdown PR summary file")
    args = parser.parse_args(argv)

    try:
        validate_all_bundled_catalogs()
        changes = check_mods_updates(write=bool(args.write))
        if args.write and changes:
            validate_all_bundled_catalogs()
        summary = format_pr_summary(changes)
        print(summary)
        if args.summary_out is not None:
            _atomic_write_text(args.summary_out, summary)
        _write_github_output(bool(changes), len(changes))
        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (GitHubApiError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Catalog update check failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
