"""Weekly GitHub Release updater & schema validator for bundled JSON catalogs."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import pathlib
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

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

_TAG_URL_RE = re.compile(
    r"^https://api\.github\.com/repos/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"/releases/tags/(?P<tag>.+)$"
)
_SHA256_RE = re.compile(r"^sha256:([a-fA-F0-9]{64})$")
ReleaseFetcher = Callable[[str], dict[str, Any] | None]


@dataclass(frozen=True, slots=True)
class ModUpdateChange:
    """Single validated upstream release update discovered for mods_catalog.json."""

    mod_id: str
    name: str
    old_version: str
    new_version: str
    new_page_url: str
    new_sha256: str | None


async def _fetch_github_json_async(url: str, headers: dict[str, str]) -> dict[str, Any] | None:
    timeout = aiohttp.ClientTimeout(total=15.0)
    async with (
        aiohttp.ClientSession(timeout=timeout, headers=headers) as session,
        session.get(url, allow_redirects=False) as resp,
    ):
        if resp.status != 200:
            return None
        raw = await resp.content.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            return None
        payload = json.loads(raw.decode("utf-8"))
        return payload if isinstance(payload, dict) else None


def _default_github_fetch(url: str) -> dict[str, Any] | None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "api.github.com":
        raise ValueError(f"Blocked non-GitHub API URL: {url!r}")
    if not parsed.path.startswith("/repos/"):
        raise ValueError(f"Blocked unexpected GitHub API path: {parsed.path!r}")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "DualSenseBridge-CatalogUpdater/0.4",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        return asyncio.run(_fetch_github_json_async(url, headers))
    except (aiohttp.ClientError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[warn] Could not query {url}: {exc}", file=sys.stderr)
        return None


def _extract_asset_sha256(release: dict[str, Any], asset_type: str) -> str | None:
    assets = release.get("assets")
    if not isinstance(assets, list):
        return None
    suffix = f".{asset_type.lower().lstrip('.')}"
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", "")).lower()
        digest = str(asset.get("digest", "")).strip()
        match = _SHA256_RE.match(digest)
        if name.endswith(suffix) and match:
            return match.group(1).lower()
    return None


def _check_single_mod(
    row: dict[str, Any], fetcher: ReleaseFetcher
) -> tuple[dict[str, Any], ModUpdateChange | None]:
    if row.get("tier") != "github_release":
        return row, None
    match = _TAG_URL_RE.match(str(row.get("release_api_url", "")))
    if not match:
        return row, None
    owner, repo, current_tag = match.group("owner"), match.group("repo"), match.group("tag")
    latest = fetcher(f"https://api.github.com/repos/{owner}/{repo}/releases/latest")
    if not latest or latest.get("draft") or latest.get("prerelease"):
        return row, None
    new_tag = str(latest.get("tag_name", "")).strip()
    if not new_tag or new_tag == current_tag:
        return row, None
    new_page = str(latest.get("html_url") or f"https://github.com/{owner}/{repo}/releases/tag/{new_tag}")
    candidate = dict(row)
    candidate["version"] = new_tag
    candidate["release_api_url"] = (
        f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{new_tag}"
    )
    candidate["page_url"] = new_page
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
    )
    return candidate, change


def validate_all_bundled_catalogs(data_dir: pathlib.Path = DATA_DIR) -> None:
    """Validate games_catalog.json, mods_catalog.json, and buyers_guide.json schemas."""
    games_raw = json.loads((data_dir / "games_catalog.json").read_text(encoding="utf-8"))
    mods_raw = json.loads((data_dir / "mods_catalog.json").read_text(encoding="utf-8"))
    guide_raw = json.loads((data_dir / "buyers_guide.json").read_text(encoding="utf-8"))
    for row in games_raw:
        GameCatalogEntry.model_validate(row)
    for row in mods_raw:
        ModCatalogEntry.model_validate(row)
    if not isinstance(guide_raw, dict) or not isinstance(guide_raw.get("revisions"), list):
        raise ValueError("Invalid buyers_guide.json structure")


def check_mods_updates(
    mods_path: pathlib.Path = MODS_CATALOG_PATH,
    *,
    fetcher: ReleaseFetcher | None = None,
    write: bool = False,
) -> list[ModUpdateChange]:
    """Query GitHub API for pinned mods and optionally persist validated updates."""
    raw_rows: list[dict[str, Any]] = json.loads(mods_path.read_text(encoding="utf-8"))
    fetch_fn = fetcher or _default_github_fetch
    updated_rows: list[dict[str, Any]] = []
    changes: list[ModUpdateChange] = []
    for row in raw_rows:
        try:
            new_row, change = _check_single_mod(row, fetch_fn)
        except Exception as exc:
            print(f"[warn] Skipping invalid update for {row.get('id')}: {exc}", file=sys.stderr)
            new_row, change = row, None
        updated_rows.append(new_row)
        if change is not None:
            changes.append(change)
    if write and changes:
        mods_path.write_text(
            json.dumps(updated_rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return changes


def format_pr_summary(changes: Sequence[ModUpdateChange]) -> str:
    """Render a concise Markdown summary suitable for an automated GitHub PR body."""
    if not changes:
        return "No upstream mod release updates found.\n"
    lines = [
        "## Automated Mod Hub Catalog Updates",
        "",
        "| Mod | Old Version | New Version | SHA-256 Digest | Release |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for ch in changes:
        sha_cell = f"`{ch.new_sha256[:12]}…`" if ch.new_sha256 else "—"
        lines.append(
            f"| **{ch.name}** (`{ch.mod_id}`) | `{ch.old_version}` | `{ch.new_version}` "
            f"| {sha_cell} | [Release]({ch.new_page_url}) |"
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

    validate_all_bundled_catalogs()
    changes = check_mods_updates(write=bool(args.write))
    summary = format_pr_summary(changes)
    print(summary)
    if args.summary_out is not None:
        args.summary_out.write_text(summary, encoding="utf-8")
    _write_github_output(bool(changes), len(changes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
