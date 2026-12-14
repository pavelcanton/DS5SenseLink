"""Red-Team security, cryptographic, hostile-filesystem & scanner oracles.

Independent verification suites covering:
- Live JSON catalogs (`src/dualsense_bridge/data/{mods_catalog,games_catalog,buyers_guide}.json`)
- Catalog allowlist & schema hardening (`mods/catalog.py`)
- Cryptographic SHA-256 & network security (`mods/downloader.py`)
- Hostile ZIP archive, path-traversal, zip-bomb & atomic rollback (`mods/installer.py`)
- Read-only multi-launcher game scanner & zero-egress SMB oracle (`core/game_scanner.py`)
"""

from __future__ import annotations

import asyncio
import gc
import hashlib
import io
import json
import logging
import os
import pathlib
import re
import stat
import struct
import sys
import threading
import types
import zipfile
from typing import Any
from urllib.parse import urlparse

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__
from dualsense_bridge.core.game_detector import GAME_CATALOG
from dualsense_bridge.core.game_scanner import (
    InstalledGame,
    _discover_steam_roots,
    _find_matching_exe,
    _parse_steam_library_dirs,
    scan_epic_manifests,
    scan_installed_games,
    scan_rockstar_installs,
    scan_steam_libraries,
)
from dualsense_bridge.core.profiles import BUILTIN_PROFILES
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods import downloader as downloader_mod
from dualsense_bridge.mods import installer as installer_mod
from dualsense_bridge.mods.catalog import (
    ALLOWED_GITHUB_HOSTS,
    ModCatalog,
    ModCatalogEntry,
    is_windows_reserved_name,
    sanitize_mod_id,
    validate_download_url,
)
from dualsense_bridge.mods.downloader import (
    MAX_REDIRECT_HOPS,
    USER_AGENT,
    AiohttpSafeFetcher,
    HttpResponseData,
    ModDownloader,
    _select_github_assets,
    atomic_write_bytes,
    atomic_write_json,
    get_mod_stage_lock,
    parse_github_asset_digest,
    parse_sha256_manifest,
    sanitize_filename,
    scrub_windows_paths,
    strip_url_query_and_fragment,
)
from dualsense_bridge.mods.installer import (
    _BLOCKED_ZIP_EXTENSIONS,
    _IO_REPARSE_TAG_MOUNT_POINT,
    MAX_ZIP_FILES,
    MAX_ZIP_UNCOMPRESSED_BYTES,
    MAX_ZIP_UPLOAD_BYTES,
    ModInstaller,
    _is_junction_path,
    _prune_empty_parents,
    _resolve_within_root,
    _validate_zip_member_relpath,
    validate_safe_game_dir,
)

_DATA_DIR = pathlib.Path(__file__).resolve().parents[1] / "src" / "dualsense_bridge" / "data"
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_URL_SCHEME_RE = re.compile(
    r"\b(?:https?|ftp|file|javascript|data)://|\bjavascript:",
    re.IGNORECASE,
)
_PII_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+", re.IGNORECASE),
    re.compile(r"/Users/[^/\s\"']+", re.IGNORECASE),
    re.compile(r"/home/[^/\s\"']+", re.IGNORECASE),
    re.compile(r"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.$ -]+"),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
)


def _independent_sha256(data: bytes) -> str:
    """Independent cryptographic SHA-256 oracle."""
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def _flip_single_bit(data: bytes, byte_index: int | None = None, bit_index: int = 0) -> bytes:
    """Flip exactly one bit in a non-empty payload."""
    assert len(data) > 0
    idx = len(data) // 2 if byte_index is None else byte_index % len(data)
    mut = bytearray(data)
    mut[idx] ^= 1 << (bit_index % 8)
    return bytes(mut)


def _build_real_zip(
    entries: dict[str, bytes],
    *,
    compression: int = zipfile.ZIP_DEFLATED,
    symlink_entries: dict[str, bytes] | None = None,
    directory_entries: tuple[str, ...] = (),
) -> bytes:
    """Construct a real ZIP archive in memory (optionally with POSIX symlink modes)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for dname in directory_entries:
            zf.writestr(dname if dname.endswith("/") else f"{dname}/", b"")
        for name, content in entries.items():
            zf.writestr(name, content)
        if symlink_entries:
            for sname, target in symlink_entries.items():
                info = zipfile.ZipInfo(sname)
                info.external_attr = (0o120777 & 0xFFFF) << 16
                zf.writestr(info, target)
    return buf.getvalue()


def _mark_zip_encrypted(raw_zip: bytes) -> bytes:
    """Set the general-purpose bit-0 encryption flag on both Local & Central headers."""
    mut = bytearray(raw_zip)
    cd_off = mut.index(b"PK\x01\x02")
    mut[6] |= 0x01
    mut[cd_off + 8] |= 0x01
    return bytes(mut)


def _spoof_zip_uncompressed_size(raw_zip: bytes, member_name: str, fake_size: int) -> bytes:
    """Forge uncompressed size fields in Local File Header and Central Directory Header."""
    mut = bytearray(raw_zip)
    target = member_name.encode("utf-8")
    pos = 0
    while True:
        idx = mut.find(b"PK\x03\x04", pos)
        if idx == -1:
            break
        nlen = struct.unpack_from("<H", mut, idx + 26)[0]
        if mut[idx + 30 : idx + 30 + nlen] == target:
            struct.pack_into("<I", mut, idx + 22, fake_size)
            break
        pos = idx + 4
    pos = 0
    while True:
        idx = mut.find(b"PK\x01\x02", pos)
        if idx == -1:
            break
        nlen = struct.unpack_from("<H", mut, idx + 28)[0]
        if mut[idx + 46 : idx + 46 + nlen] == target:
            struct.pack_into("<I", mut, idx + 24, fake_size)
            break
        pos = idx + 4
    return bytes(mut)


def _corrupt_member_local_header(raw_zip: bytes, member_name: str) -> bytes:
    """Corrupt the Local File Header signature for one member so zf.open() raises BadZipFile."""
    mut = bytearray(raw_zip)
    target = member_name.encode("utf-8")
    pos = 0
    while True:
        idx = mut.find(b"PK\x03\x04", pos)
        if idx == -1:
            raise AssertionError(f"Member {member_name!r} local header not found")
        nlen = struct.unpack_from("<H", mut, idx + 26)[0]
        if mut[idx + 30 : idx + 30 + nlen] == target:
            mut[idx : idx + 4] = b"XXXX"
            return bytes(mut)
        pos = idx + 4


def _snapshot_tree(root: pathlib.Path) -> tuple[list[str], dict[str, bytes]]:
    """Capture exact sorted relative entries (dirs + files) and file contents under root."""
    rel_entries = sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))
    file_contents = {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }
    return rel_entries, file_contents


def _sample_entry_dict(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "oracle_mod",
        "name": "Oracle Test Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "owner/repo",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 120,
        "trust": "verified",
        "bridge_mode": "companion",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0",
        "page_url": "https://github.com/owner/repo/releases/tag/v1.0.0",
    }
    base.update(overrides)
    return base


def _gh_release_response(
    *assets: tuple[str, str] | tuple[str, str, str | None],
) -> HttpResponseData:
    items: list[dict[str, object]] = []
    for spec in assets:
        row: dict[str, object] = {"name": spec[0], "browser_download_url": spec[1]}
        if len(spec) == 3 and spec[2] is not None:
            row["digest"] = spec[2]
        items.append(row)
    return HttpResponseData(200, {}, json.dumps({"assets": items}).encode("utf-8"))


class _ScriptedFetcher:
    """Offline injectable AsyncHttpFetcher recording all requests and headers."""

    def __init__(self, responses: dict[str, HttpResponseData | Exception]) -> None:
        self._responses = responses
        self.requested_urls: list[str] = []
        self.seen_headers: list[dict[str, str]] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        self.requested_urls.append(url)
        self.seen_headers.append(dict(headers))
        outcome = self._responses.get(url)
        if outcome is None:
            return HttpResponseData(404, {}, b"not found")
        if isinstance(outcome, Exception):
            raise outcome
        if len(outcome.body) > max_bytes:
            raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
        return outcome


def _iter_strings(obj: object) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_iter_strings(item))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                found.append(k)
            found.extend(_iter_strings(v))
    return found


@pytest.mark.unit
class TestLiveCatalogIntegrityAudit:
    """Independent audit of bundled JSON catalogs and catalog allowlist rules."""

    def test_live_json_catalogs_unique_ids_https_sha256_crossrefs_and_zero_pii(self) -> None:
        mods_raw_text = (_DATA_DIR / "mods_catalog.json").read_text(encoding="utf-8")
        games_raw_text = (_DATA_DIR / "games_catalog.json").read_text(encoding="utf-8")
        guide_raw_text = (_DATA_DIR / "buyers_guide.json").read_text(encoding="utf-8")

        # 1. Zero PII / local machine paths / emails anywhere in any bundled JSON file
        for fname, text in (
            ("mods_catalog.json", mods_raw_text),
            ("games_catalog.json", games_raw_text),
            ("buyers_guide.json", guide_raw_text),
        ):
            for pat in _PII_PATH_PATTERNS:
                matches = pat.findall(text)
                assert not matches, f"PII or local path leaked in {fname}: {matches}"

        mods_raw: list[dict[str, Any]] = json.loads(mods_raw_text)
        games_raw: list[dict[str, Any]] = json.loads(games_raw_text)
        guide_raw: dict[str, Any] = json.loads(guide_raw_text)

        assert len(mods_raw) >= 20
        assert len(games_raw) >= 50

        # 2. Unique mod IDs, valid HTTPS-only URLs, valid SHA-256 hex where present
        mod_ids: list[str] = []
        for entry in mods_raw:
            mid = str(entry["id"])
            mod_ids.append(mid)
            assert sanitize_mod_id(mid) == mid
            for url_field in ("release_api_url", "page_url"):
                url = str(entry[url_field])
                parsed = urlparse(url)
                assert parsed.scheme == "https", f"Non-HTTPS {url_field} in {mid}: {url}"
                assert parsed.username is None and parsed.password is None
                assert parsed.port in (None, 443)
                assert parsed.hostname and "." in parsed.hostname
            validate_download_url(
                str(entry["release_api_url"]),
                allow_nexus_api=(entry["tier"] == "nexusmods"),
            )
            pinned = entry.get("pinned_sha256")
            if pinned is not None:
                assert isinstance(pinned, str) and _SHA256_HEX_RE.match(pinned), (
                    f"Invalid pinned_sha256 in {mid}: {pinned!r}"
                )
        assert len(mod_ids) == len(set(mod_ids)), "Duplicate mod IDs in mods_catalog.json"

        # 3. Every URL-like substring in all 3 JSONs must be strict https://
        for fname, payload in (
            ("mods_catalog.json", mods_raw),
            ("games_catalog.json", games_raw),
            ("buyers_guide.json", guide_raw),
        ):
            for s in _iter_strings(payload):
                for m in _URL_SCHEME_RE.finditer(s):
                    assert m.group(0).lower() == "https://", (
                        f"Forbidden non-HTTPS URL scheme {m.group(0)!r} in {fname}: {s!r}"
                    )

        # 4. Unique game IDs, unique exe names, valid profile_ids, strict bidirectional cross-refs
        game_ids: list[str] = []
        seen_exes: set[str] = set()
        for game in games_raw:
            gid = str(game["id"])
            game_ids.append(gid)
            assert game["profile_id"] in BUILTIN_PROFILES, (
                f"Dangling profile_id {game['profile_id']!r} in game {gid}"
            )
            exes = game["exe_names"]
            assert isinstance(exes, list) and len(exes) >= 1
            for exe in exes:
                low = str(exe).lower()
                assert low not in seen_exes, f"Duplicate exe {exe!r} in games_catalog.json"
                seen_exes.add(low)
        assert len(game_ids) == len(set(game_ids)), "Duplicate game IDs in games_catalog.json"

        game_id_set = set(game_ids)
        mod_id_set = set(mod_ids)
        for entry in mods_raw:
            dangling_games = set(entry["games"]) - game_id_set
            assert not dangling_games, f"Dangling game_ids in mod {entry['id']}: {dangling_games}"
        for game in games_raw:
            dangling_mods = set(game["recommended_mods"]) - mod_id_set
            assert not dangling_mods, f"Dangling mod_ids in game {game['id']}: {dangling_mods}"

        game_to_mod = {(str(g["id"]), str(m)) for g in games_raw for m in g["recommended_mods"]}
        mod_to_game = {(str(g), str(e["id"])) for e in mods_raw for g in e["games"]}
        assert game_to_mod <= mod_to_game, "Game recommends mod that does not list that game"
        required_by_game = {
            (str(g), str(req))
            for e in mods_raw
            for g in e["games"]
            for req in e.get("requires", ())
        }
        primary_or_req_mod_to_game = {
            (str(g), str(e["id"]))
            for e in mods_raw
            for g in e["games"]
            if e.get("role") != "loader_dependency"
            or e.get("recommended")
            or (str(g), str(e["id"])) in required_by_game
        }
        assert primary_or_req_mod_to_game <= game_to_mod, (
            "Asymmetric primary/required game <-> mod cross-references"
        )

        # 5. Buyers guide FCC IDs & revision integrity
        by_rev = {str(r["revision"]): str(r["fcc_id"]) for r in guide_raw["revisions"]}
        assert by_rev == {
            "BDM-060": "AK8CFIZCT2",
            "BDM-050": "AK8CFIZCT1B",
            "BDM-040": "AK8CFIZCT1B",
            "BDM-030": "AK8CFIZCT1A",
            "BDM-020": "AK8CFIZCT1A",
            "BDM-010": "AK8CFIZCT1",
            "DualSense Edge": "AK8CFIZCP1",
        }

        # 6. load_json_resource deepcopy isolation & missing-file rejection
        with pytest.raises(FileNotFoundError):
            load_json_resource("nonexistent_catalog_999.json")
        for fname in ("mods_catalog.json", "games_catalog.json", "buyers_guide.json"):
            c1 = load_json_resource(fname)
            if isinstance(c1, list):
                orig_n = len(c1)
                c1[0]["id"] = "POISONED"
                c1.clear()
                c2 = load_json_resource(fname)
                assert len(c2) == orig_n and c2[0]["id"] != "POISONED"
            else:
                orig_keys = set(c1.keys())
                c1.clear()
                assert set(load_json_resource(fname).keys()) == orig_keys

    def test_catalog_ssrf_allowlist_reserved_names_and_query_filters(self) -> None:
        # Allowed GitHub & Nexus hosts
        for gh_host in sorted(ALLOWED_GITHUB_HOSTS):
            u = f"https://{gh_host}/org/repo/releases/download/v1/mod.zip"
            assert validate_download_url(u) == u
            u443 = f"https://{gh_host}:443/org/repo"
            assert validate_download_url(u443) == u443
        assert validate_download_url("https://GITHUB.COM/Org/Repo") == "https://GITHUB.COM/Org/Repo"
        assert validate_download_url(
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
            allow_nexus_api=True,
        )
        for cdn in (
            "https://nexus-cdn.com/mod.zip",
            "https://cf-files.nexus-cdn.com/660/mod.zip",
            "https://edge.cf.nexus-cdn.com:443/a.zip",
        ):
            assert validate_download_url(cdn, allow_nexus_cdn=True) == cdn
            with pytest.raises(ValueError, match="non-allowlisted"):
                validate_download_url(cdn, allow_nexus_cdn=False)

        # SSRF, protocol downgrade, authority confusion, Unicode digits, bad RFC 1123 hostnames
        long_label = "a" * 64 + ".nexus-cdn.com"
        long_host = ".".join(["a" * 50] * 5) + ".nexus-cdn.com"
        hostile_urls = [
            "",
            "   ",
            "http://github.com/o/r/releases/download/v1/a.zip",
            "ftp://github.com/a.zip",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "data:text/plain;base64,QQ==",
            "  https://github.com/o/r",
            "https://github.com/o/r ",
            "https://github.com/o/r\n",
            "https://github.com/o/r\r\nX-Inject: 1",
            "https://github.com/o r",
            "https://github.com/o\x00r",
            "https://github.com/o\x1fr",
            "https://github.com/o\x7fr",
            "https://github.com\\evil",
            "https://evil.com%5c.nexus-cdn.com/x",
            "https://evil.com%5C.nexus-cdn.com/x",
            "https://user:pass@github.com/a",
            "https://github.com@evil.example/a",
            "https://@github.com/a",
            "https://127.0.0.1/a",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/a",
            "https://[::1]:443/a",
            "https://localhost/a",
            "https://github.com:80/a",
            "https://github.com:8443/a",
            "https://github.com:/a",
            "https://github.com:abc/a",
            "https://github.com:443:443/a",
            "https://github.com:\u0664\u0664\u0663/a",
            "https://github.com:\u2074\u2074\u00b3/a",
            "https:///missing-host",
            "https://.nexus-cdn.com/x",
            "https://a..nexus-cdn.com/x",
            "https://-bad.nexus-cdn.com/x",
            "https://bad-.nexus-cdn.com/x",
            "https://evil-nexus-cdn.com/x",
            "https://github.com.evil.com/x",
            "https://github.com./a",
            "https://gith\u00fcb.com/a",
            f"https://{long_label}/x",
            f"https://{long_host}/x",
        ]
        for bad in hostile_urls:
            with pytest.raises(ValueError):
                validate_download_url(bad, allow_nexus_api=True, allow_nexus_cdn=True)

        # Reserved Windows DOS device names & mod_id sanitization
        for res in (
            "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
            "con.txt", "Nul.zip.bak", "CON .txt", "PRN...txt",
            *(f"COM{i}" for i in range(10)),
            *(f"lpt{i}.dll" for i in range(10)),
            "COM\u00b9", "COM\u00b2.ini", "COM\u00b3 .cfg",
            "LPT\u00b9", "LPT\u00b2.dat", "LPT\u00b3 .zip",
        ):
            assert is_windows_reserved_name(res) is True
        for safe in ("", "   ", "CON1", "NULL", "COM10", "LPT10", "my_mod.zip"):
            assert is_windows_reserved_name(safe) is False

        assert sanitize_mod_id("  Valid_Mod-01  ") == "Valid_Mod-01"
        assert sanitize_mod_id("x" * 64) == "x" * 64
        for bad_id in (
            "", "   ", "x" * 65, "../escape", "a/b", "a\\b", "a.b", "a b",
            "a\x00b", "CON", "nul", "AUX", "PRN", "COM1", "lpt9",
        ):
            with pytest.raises(ValueError):
                sanitize_mod_id(bad_id)

        # ModCatalogEntry validation & ModCatalog filtering
        upper_sha = "  " + "AB" * 32 + "  "
        entry_ok = ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=upper_sha))
        assert entry_ok.pinned_sha256 == "ab" * 32
        none_entry = ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=None))
        assert none_entry.pinned_sha256 is None

        for bad_sha in ("", "a" * 63, "a" * 65, "z" * 64):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=bad_sha))
        for bad_page in ("http://github.com/o/r", "javascript:alert(1)", "https://127.0.0.1/x"):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(page_url=bad_page))
        for bad_api in (
            "http://api.github.com/repos/o/r/releases/latest",
            "https://evil.example/releases",
            "https://api.nexusmods.com/v1/games/rdr2/mods/1/files.json",
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(release_api_url=bad_api))
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(_sample_entry_dict(id="../bad"))
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(_sample_entry_dict(stars=-1))

        nx_ok = ModCatalogEntry.model_validate(
            _sample_entry_dict(
                tier="nexusmods",
                trust="nexus_compliant",
                release_api_url="https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
                page_url="https://www.nexusmods.com/reddeadredemption2/mods/660",
            )
        )
        assert nx_ok.tier == "nexusmods"

        catalog = ModCatalog()
        all_e = catalog.list_entries()
        gh_e = catalog.list_entries(tier="github_release")
        nx_e = catalog.list_entries(tier="nexusmods")
        assert len(gh_e) + len(nx_e) == len(all_e)
        assert len(catalog.list_entries(game_id="rdr2")) >= 4
        assert [e.id for e in catalog.list_entries(game_id="rdr2", tier="nexusmods")] == [
            "nexus_rdr2_ps_icons"
        ]
        assert catalog.list_entries(game_id="no_such_game") == []
        assert catalog.get("  awalol_ds5dongle  ").id == "awalol_ds5dongle"
        with pytest.raises(KeyError, match="Unknown mod_id"):
            catalog.get("valid_but_missing")


@pytest.mark.unit
class TestDownloaderCryptographicAndNetworkOracle:
    """Cryptographic SHA-256 single-bit-flip, redirect downgrade, SSRF & streaming cap oracles."""

    def test_sha256_oracle_github_digest_manifest_pinned_and_1bit_flip_zero_partial_files(
        self, tmp_path: pathlib.Path
    ) -> None:
        payload = _build_real_zip({"mod.ini": b"key=value\n", "sub/data.bin": bytes(range(256))})
        expected_sha = _independent_sha256(payload)
        corrupted_1bit = _flip_single_bit(payload, byte_index=17, bit_index=3)
        assert len(corrupted_1bit) == len(payload)
        assert _independent_sha256(corrupted_1bit) != expected_sha

        api_url = "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0"
        dl_url = "https://objects.githubusercontent.com/bucket/mod.zip?sig=EPHEMERAL_TOKEN#frag"
        chk_url = "https://objects.githubusercontent.com/bucket/mod.zip.sha256"
        sums_url = "https://objects.githubusercontent.com/bucket/SHA256SUMS"

        # Independent check of parse_github_asset_digest & parse_sha256_manifest
        assert parse_github_asset_digest(f"sha256:{expected_sha}") == expected_sha
        assert parse_github_asset_digest(f"  sha256:{expected_sha}  ") == expected_sha
        bad_digests: tuple[object, ...] = (
            None,
            42,
            "",
            "sha512:" + "a" * 128,
            "sha256:short",
            f"sha256:{expected_sha.upper()}",
        )
        for bad_dig in bad_digests:
            assert parse_github_asset_digest(bad_dig) is None

        # Manifest parser: GNU, GNU binary, OpenSSL, BSD, BOM, comments, paths, non-match, bare hash
        h = expected_sha
        assert parse_sha256_manifest(f"{h}  mod.zip\n", "mod.zip") == h
        assert parse_sha256_manifest(f"{h}  other.zip\n{h}  mod.zip\n", "mod.zip") == h
        assert parse_sha256_manifest(f"{h.upper()} *./dist/mod.zip\n", "mod.zip") == h
        assert parse_sha256_manifest(f"{h}  dist\\mod.zip\n", "mod.zip") == h
        assert parse_sha256_manifest(f"SHA256(mod.zip)= {h.upper()}\n", "mod.zip") == h
        assert parse_sha256_manifest(f"SHA256 (./mod.zip) = {h}\n", "mod.zip") == h
        assert parse_sha256_manifest(f"SHA256 (other.zip) = {h}\n", "mod.zip") is None
        commented = f"\ufeff# {'0' * 64}  mod.zip\n\nMD5 (mod.zip) = deadbeef\n{h}  mod.zip\n"
        assert parse_sha256_manifest(commented, "mod.zip") == h
        bare_ok = parse_sha256_manifest(
            f"# comment\n{h.upper()}\n", "any.zip", allow_bare_hash=True
        )
        assert bare_ok == h
        assert parse_sha256_manifest(f"{h}\n", "any.zip", allow_bare_hash=False) is None
        assert parse_sha256_manifest(f"{h}\n{'f' * 64}\n", "any.zip", allow_bare_hash=True) is None
        assert parse_sha256_manifest("", "mod.zip") is None

        async def _run() -> None:
            # 1. GitHub assets[].digest exact match succeeds + strips query/fragment from manifest
            entry_plain = ModCatalogEntry.model_validate(_sample_entry_dict())
            gh_meta_digest = _gh_release_response(("mod.zip", dl_url, f"sha256:{expected_sha}"))
            fetcher_gh_ok = _ScriptedFetcher(
                {api_url: gh_meta_digest, dl_url: HttpResponseData(200, {}, payload)}
            )
            stage_ok = tmp_path / "stage_gh_ok"
            dl_ok = ModDownloader(
                ModCatalog((entry_plain,)), staging_root=stage_ok, fetcher=fetcher_gh_ok
            )
            rec = await dl_ok.download_mod("oracle_mod")
            assert rec.sha256 == expected_sha
            assert rec.sha256_verified is True
            assert rec.expected_sha256 == expected_sha
            assert rec.source_url == "https://objects.githubusercontent.com/bucket/mod.zip"
            assert "EPHEMERAL_TOKEN" not in (
                stage_ok / "oracle_mod" / "stage_manifest.json"
            ).read_text(encoding="utf-8")
            assert all(hdr.get("User-Agent") == USER_AGENT for hdr in fetcher_gh_ok.seen_headers)
            assert f"DualSense-Bridge/{__version__}" == USER_AGENT

            # 1b. Flip 1 SINGLE BIT -> MUST fail closed and leave ZERO partial files on disk!
            stage_1bit_gh = tmp_path / "stage_1bit_gh"
            dl_1bit_gh = ModDownloader(
                ModCatalog((entry_plain,)),
                staging_root=stage_1bit_gh,
                fetcher=_ScriptedFetcher(
                    {api_url: gh_meta_digest, dl_url: HttpResponseData(200, {}, corrupted_1bit)}
                ),
            )
            with pytest.raises(ValueError, match="SHA-256 mismatch"):
                await dl_1bit_gh.download_mod("oracle_mod")
            assert not stage_1bit_gh.exists() or list(stage_1bit_gh.rglob("*")) == []

            # 2. Sidecar .sha256 manifest: exact match ok, 1-bit flip -> fail closed & ZERO files
            entry_sidecar = ModCatalogEntry.model_validate(
                _sample_entry_dict(sha256_asset_pattern=".sha256")
            )
            gh_meta_sidecar = _gh_release_response(
                ("mod.zip", dl_url), ("mod.zip.sha256", chk_url)
            )
            stage_sidecar_ok = tmp_path / "stage_sidecar_ok"
            dl_sidecar_ok = ModDownloader(
                ModCatalog((entry_sidecar,)),
                staging_root=stage_sidecar_ok,
                fetcher=_ScriptedFetcher(
                    {
                        api_url: gh_meta_sidecar,
                        chk_url: HttpResponseData(200, {}, f"{expected_sha}\n".encode()),
                        dl_url: HttpResponseData(200, {}, payload),
                    }
                ),
            )
            assert (await dl_sidecar_ok.download_mod("oracle_mod")).sha256_verified is True

            stage_sidecar_bad = tmp_path / "stage_sidecar_bad"
            dl_sidecar_bad = ModDownloader(
                ModCatalog((entry_sidecar,)),
                staging_root=stage_sidecar_bad,
                fetcher=_ScriptedFetcher(
                    {
                        api_url: gh_meta_sidecar,
                        chk_url: HttpResponseData(200, {}, f"{expected_sha}  mod.zip\n".encode()),
                        dl_url: HttpResponseData(200, {}, corrupted_1bit),
                    }
                ),
            )
            with pytest.raises(ValueError, match="SHA-256 mismatch"):
                await dl_sidecar_bad.download_mod("oracle_mod")
            assert not stage_sidecar_bad.exists() or list(stage_sidecar_bad.rglob("*")) == []

            # 3. Multifile SHA256SUMS rejects bare hash & catches pinned disagreement
            entry_pinned = ModCatalogEntry.model_validate(
                _sample_entry_dict(sha256_asset_pattern="SHA256SUMS", pinned_sha256=expected_sha)
            )
            gh_meta_sums = _gh_release_response(("mod.zip", dl_url), ("SHA256SUMS", sums_url))
            stage_bare = tmp_path / "stage_bare"
            dl_bare = ModDownloader(
                ModCatalog((entry_pinned,)),
                staging_root=stage_bare,
                fetcher=_ScriptedFetcher(
                    {
                        api_url: gh_meta_sums,
                        sums_url: HttpResponseData(200, {}, f"{expected_sha}\n".encode()),
                    }
                ),
            )
            with pytest.raises(ValueError, match="did not contain a SHA-256 entry"):
                await dl_bare.download_mod("oracle_mod")
            assert not stage_bare.exists()

            stage_disagree = tmp_path / "stage_disagree"
            dl_disagree = ModDownloader(
                ModCatalog((entry_pinned,)),
                staging_root=stage_disagree,
                fetcher=_ScriptedFetcher(
                    {
                        api_url: gh_meta_sums,
                        sums_url: HttpResponseData(200, {}, f"{'f' * 64}  mod.zip\n".encode()),
                    }
                ),
            )
            with pytest.raises(ValueError, match="disagrees with pinned digest"):
                await dl_disagree.download_mod("oracle_mod")
            assert not stage_disagree.exists()

            # 4. Catalog pinned_sha256 without upstream digest: 1-bit flip fails with ZERO files
            entry_pin_only = ModCatalogEntry.model_validate(
                _sample_entry_dict(pinned_sha256=expected_sha)
            )
            stage_pin_bad = tmp_path / "stage_pin_bad"
            dl_pin_bad = ModDownloader(
                ModCatalog((entry_pin_only,)),
                staging_root=stage_pin_bad,
                fetcher=_ScriptedFetcher(
                    {
                        api_url: _gh_release_response(("mod.zip", dl_url)),
                        dl_url: HttpResponseData(200, {}, corrupted_1bit),
                    }
                ),
            )
            with pytest.raises(ValueError, match="SHA-256 mismatch"):
                await dl_pin_bad.download_mod("oracle_mod")
            assert not stage_pin_bad.exists() or list(stage_pin_bad.rglob("*")) == []

            # 5. SEC-010: Malformed digest fails closed by default; explicit allow_unverified=True
            #    leaves sha256_verified=None
            stage_unver = tmp_path / "stage_unver"
            dl_unver = ModDownloader(
                ModCatalog((entry_plain,)),
                staging_root=stage_unver,
                fetcher=_ScriptedFetcher(
                    {
                        api_url: _gh_release_response(("mod.zip", dl_url, "bogus-digest")),
                        dl_url: HttpResponseData(200, {}, payload),
                    }
                ),
            )
            with pytest.raises(ValueError, match="SHA-256"):
                await dl_unver.download_mod("oracle_mod")
            assert (
                await dl_unver.download_mod("oracle_mod", allow_unverified=True)
            ).sha256_verified is None

        asyncio.run(_run())

    def test_redirect_http_downgrade_ssrf_hop_limits_and_apikey_hygiene(
        self, tmp_path: pathlib.Path
    ) -> None:
        payload = _build_real_zip({"cfg.ini": b"ok=1"})
        api_url = "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0"
        start_url = "https://github.com/owner/repo/releases/download/v1.0.0/mod.zip"
        entry = ModCatalogEntry.model_validate(_sample_entry_dict())

        async def _run() -> None:
            # 1. Redirect-to-HTTP downgrade & SSRF targets MUST fail closed with ZERO files
            evil_redirects = (
                "http://github.com/owner/repo/mod.zip",
                "http://objects.githubusercontent.com/mod.zip",
                "https://evil.example/trojan.zip",
                "https://127.0.0.1/internal.zip",
                "https://169.254.169.254/latest/meta-data/",
                "https://github.com:8443/mod.zip",
                "https://user:pass@objects.githubusercontent.com/mod.zip",
            )
            for idx, bad_loc in enumerate(evil_redirects):
                sroot = tmp_path / f"redir_bad_{idx}"
                dl = ModDownloader(
                    ModCatalog((entry,)),
                    staging_root=sroot,
                    fetcher=_ScriptedFetcher(
                        {
                            api_url: _gh_release_response(("mod.zip", start_url)),
                            start_url: HttpResponseData(302, {"location": bad_loc}, b""),
                        }
                    ),
                )
                with pytest.raises(ValueError):
                    await dl.download_mod("oracle_mod")
                assert not sroot.exists()

            # 2. Missing Location header & HTTP errors (401/403/404/429/500)
            dl_noloc = ModDownloader(
                ModCatalog((entry,)),
                staging_root=tmp_path / "noloc",
                fetcher=_ScriptedFetcher(
                    {
                        api_url: _gh_release_response(("mod.zip", start_url)),
                        start_url: HttpResponseData(302, {}, b""),
                    }
                ),
            )
            with pytest.raises(ValueError, match="missing Location header"):
                await dl_noloc.download_mod("oracle_mod")

            for code in (401, 403, 404, 429, 500):
                dl_err = ModDownloader(
                    ModCatalog((entry,)),
                    staging_root=tmp_path / f"err_{code}",
                    fetcher=_ScriptedFetcher(
                        {
                            api_url: _gh_release_response(("mod.zip", start_url)),
                            start_url: HttpResponseData(code, {}, b"err"),
                        }
                    ),
                )
                with pytest.raises(OSError, match=f"Download failed with HTTP {code}"):
                    await dl_err.download_mod("oracle_mod")

            # 3. Exact MAX_REDIRECT_HOPS (5) succeeds; 6th hop fails closed
            payload_digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
            hops = [f"https://github.com/hop/{i}" for i in range(MAX_REDIRECT_HOPS + 1)]
            hop_resps: dict[str, HttpResponseData | Exception] = {
                api_url: _gh_release_response(("mod.zip", hops[0], payload_digest))
            }
            for i in range(MAX_REDIRECT_HOPS):
                hop_resps[hops[i]] = HttpResponseData(302, {"location": hops[i + 1]}, b"")
            hop_resps[hops[MAX_REDIRECT_HOPS]] = HttpResponseData(200, {}, payload)
            dl_hops = ModDownloader(
                ModCatalog((entry,)),
                staging_root=tmp_path / "hops_ok",
                fetcher=_ScriptedFetcher(hop_resps),
            )
            assert dl_hops.staging_root == (tmp_path / "hops_ok").resolve()
            rec_hop = await dl_hops.download_mod("oracle_mod")
            assert rec_hop.source_url == hops[MAX_REDIRECT_HOPS]

            hop_resps[hops[MAX_REDIRECT_HOPS]] = HttpResponseData(
                302, {"location": "https://github.com/hop/6"}, b""
            )
            with pytest.raises(ValueError, match="Exceeded maximum safe redirect hops"):
                await dl_hops.download_mod("oracle_mod")

            # 4. NexusMods API key stripped on redirect & NEVER persisted to manifest
            nx_ent = ModCatalog().get("nexus_rdr2_ps_icons")
            dl_nx_no_key = ModDownloader(
                ModCatalog(), staging_root=tmp_path / "nx_nokey", fetcher=_ScriptedFetcher({})
            )
            with pytest.raises(ValueError, match="nexusmods.com/reddeadredemption2/mods/660"):
                await dl_nx_no_key.download_mod("nexus_rdr2_ps_icons")

            nx_v2_url = (
                "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files_v2.json"
            )
            nx_dl_url = (
                "https://api.nexusmods.com/v1/games/reddeadredemption2/"
                "mods/660/files/99/download_link.json"
            )
            nx_cdn_url = "https://cf-files.nexus-cdn.com/99/ps.zip?k=1"
            nx_files_json = json.dumps(
                {
                    "files": [
                        {"file_id": 11, "category_name": "OPTIONAL"},
                        {"file_id": 99, "category_name": "MAIN", "file_name": "ps.zip"},
                    ]
                }
            ).encode()
            nx_fetcher = _ScriptedFetcher(
                {
                    nx_ent.release_api_url: HttpResponseData(
                        307,
                        {"location": "/v1/games/reddeadredemption2/mods/660/files_v2.json"},
                        b"",
                    ),
                    nx_v2_url: HttpResponseData(200, {}, nx_files_json),
                    nx_dl_url: HttpResponseData(
                        200, {}, json.dumps([{"URI": nx_cdn_url}]).encode()
                    ),
                    nx_cdn_url: HttpResponseData(200, {}, payload),
                }
            )
            nx_stage = tmp_path / "nx_ok"
            ephemeral_key = "nx-ephemeral-" + "7" * 16
            dl_nx = ModDownloader(ModCatalog(), staging_root=nx_stage, fetcher=nx_fetcher)
            rec_nx = await dl_nx.download_mod("nexus_rdr2_ps_icons", nexus_api_key=ephemeral_key)
            assert rec_nx.filename == "ps.zip"
            assert "apikey" in nx_fetcher.seen_headers[0]
            assert "apikey" not in nx_fetcher.seen_headers[1]
            mf_txt = (nx_stage / "nexus_rdr2_ps_icons" / "stage_manifest.json").read_text(
                encoding="utf-8"
            )
            assert ephemeral_key not in mf_txt and "?k=1" not in mf_txt

        asyncio.run(_run())

    def test_live_aiohttp_safe_fetcher_content_length_streaming_cap_redirects_and_timeout(
        self,
    ) -> None:
        async def _run() -> None:
            async def _ok(_req: web.Request) -> web.Response:
                return web.Response(body=b"verified-payload")

            async def _redir(_req: web.Request) -> web.StreamResponse:
                raise web.HTTPFound("/ok")

            async def _big_cl(_req: web.Request) -> web.Response:
                return web.Response(body=b"A" * 4096)

            async def _big_chunked(req: web.Request) -> web.StreamResponse:
                resp = web.StreamResponse(status=200)
                resp.enable_chunked_encoding()
                await resp.prepare(req)
                for _ in range(8):
                    await resp.write(b"B" * 256)
                await resp.write_eof()
                return resp

            async def _slow(req: web.Request) -> web.StreamResponse:
                resp = web.StreamResponse(status=200)
                await resp.prepare(req)
                await asyncio.sleep(2.0)
                await resp.write(b"late")
                await resp.write_eof()
                return resp

            app = web.Application()
            app.router.add_get("/ok", _ok)
            app.router.add_get("/redir", _redir)
            app.router.add_get("/big_cl", _big_cl)
            app.router.add_get("/big_chunked", _big_chunked)
            app.router.add_get("/slow", _slow)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                port = int(runner.addresses[0][1])
                base = f"http://127.0.0.1:{port}"
                # Default AiohttpSafeFetcher blocks loopback & port 3240 (FIX-08)
                with pytest.raises(ValueError, match="Blocked non-global"):
                    await AiohttpSafeFetcher(timeout_seconds=5.0).get(
                        f"{base}/ok", headers={"User-Agent": USER_AGENT}, max_bytes=1024
                    )
                with pytest.raises(ValueError, match="3240"):
                    await AiohttpSafeFetcher(
                        timeout_seconds=5.0, block_private_ips=False
                    ).get(
                        "http://127.0.0.1:3240/ok", headers={}, max_bytes=1024
                    )
                fetcher = AiohttpSafeFetcher(timeout_seconds=10.0, block_private_ips=False)

                r_ok = await fetcher.get(
                    f"{base}/ok", headers={"User-Agent": USER_AGENT}, max_bytes=1024
                )
                assert r_ok.status == 200 and r_ok.body == b"verified-payload"

                r_red = await fetcher.get(
                    f"{base}/redir", headers={"User-Agent": USER_AGENT}, max_bytes=1024
                )
                assert r_red.status == 302 and r_red.headers.get("location") == "/ok"

                with pytest.raises(ValueError, match="exceeded safety limit"):
                    await fetcher.get(
                        f"{base}/big_cl", headers={"User-Agent": USER_AGENT}, max_bytes=512
                    )

                with pytest.raises(ValueError, match="exceeded safety limit"):
                    await fetcher.get(
                        f"{base}/big_chunked", headers={"User-Agent": USER_AGENT}, max_bytes=512
                    )

                fast_timeout_fetcher = AiohttpSafeFetcher(
                    timeout_seconds=0.15, block_private_ips=False
                )
                with pytest.raises(TimeoutError):
                    await fast_timeout_fetcher.get(
                        f"{base}/slow", headers={"User-Agent": USER_AGENT}, max_bytes=1024
                    )
            finally:
                await runner.cleanup()

        asyncio.run(_run())

    @allow_mock("WAIVER-030")
    def test_asset_selection_malformed_payloads_batch_sanitization_locks_and_list_staged(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. _select_github_assets ranking & checksum rules
        base_zip = ModCatalogEntry.model_validate(_sample_entry_dict(asset_type="zip"))
        with pytest.raises(ValueError, match="No downloadable release assets"):
            _select_github_assets(
                base_zip,
                [
                    {"name": "SHA256SUMS"},
                    {"name": "m.zip.sha256"},
                    {"name": "m.sigstore.json"},
                    {"name": "m.spdx.json"},
                    {"name": "m.sig"},
                    {"name": "m.asc"},
                ],
            )
        p, chk = _select_github_assets(
            base_zip,
            [
                {"name": "mod-x64.pdb"},
                {"name": "mod-x64-symbols.zip"},
                {"name": "mod-source.zip"},
                {"name": "mod-x86-EN.zip"},
                {"name": "mod-neutral.zip"},
                {"name": "mod-win64-CN.zip"},
                {"name": "mod-amd64-EN.zip"},
            ],
        )
        assert p["name"] == "mod-amd64-EN.zip" and chk is None

        ent_side = ModCatalogEntry.model_validate(
            _sample_entry_dict(asset_type="exe", sha256_asset_pattern=".sha256")
        )
        p_exe, c_exe = _select_github_assets(
            ent_side,
            [
                {"name": "tool-linux"},
                {"name": "tool-win.exe"},
                {"name": "tool-win.exe.sha256"},
            ],
        )
        assert p_exe["name"] == "tool-win.exe"
        assert c_exe is not None and c_exe["name"] == "tool-win.exe.sha256"
        with pytest.raises(ValueError, match="Expected checksum asset"):
            _select_github_assets(
                ent_side,
                [{"name": "tool-win.exe"}, {"name": "tool-linux.sha256"}],
            )

        ent_mf = ModCatalogEntry.model_validate(
            _sample_entry_dict(sha256_asset_pattern="checksums.txt")
        )
        _, mf_asset = _select_github_assets(
            ent_mf, [{"name": "mod.zip"}, {"name": "checksums.txt"}]
        )
        assert mf_asset is not None and mf_asset["name"] == "checksums.txt"

        # 2. sanitize_filename, strip_url_query_and_fragment, scrub_windows_paths, atomic cleanup
        for bad_fn in ("", "a\x00b", "dir/", ".", "..", "foo.", "foo ", "CON.zip", ".NUL"):
            with pytest.raises(ValueError):
                sanitize_filename(bad_fn)
        assert sanitize_filename("C:\\evil\\..\\My Mod (1).zip") == "My_Mod_1_.zip"
        assert len(sanitize_filename("a" * 200)) == 128
        assert (
            strip_url_query_and_fragment("https://objects.githubusercontent.com/a.zip?x=1#y")
            == "https://objects.githubusercontent.com/a.zip"
        )

        scrubbed_multi = scrub_windows_paths(
            r"Error C:\Users\Alice\a.zip;D:\Users\Bob\b.zip and \\corp\share\Alice\c.zip"
        )
        assert "Alice" not in scrubbed_multi and "Bob" not in scrubbed_multi
        assert len(scrub_windows_paths("x" * 400, max_len=100)) == 100

        dest = tmp_path / "atomic_fail.bin"
        monkeypatch.setattr(
            os, "replace", lambda *_a: (_ for _ in ()).throw(OSError("replace failed"))
        )
        with pytest.raises(OSError, match="replace failed"):
            atomic_write_bytes(dest, b"data")
        assert list(tmp_path.glob("*.tmp")) == [] and not dest.exists()
        monkeypatch.undo()

        # 3. Malformed GitHub & Nexus payloads + download_batch sanitization + list_staged
        nx_ent = ModCatalog().get("nexus_rdr2_ps_icons")
        gh_ent = ModCatalog().get("osyka_inputnext")
        valid_zip = _build_real_zip({"ok.ini": b"1"})

        @allow_mock("WAIVER-030")
        async def _run_malformed() -> None:
            for gh_body in (b"[]", b'{"assets": "not-list"}', (b"[" * 3000) + (b"]" * 3000)):
                dl_m = ModDownloader(
                    ModCatalog(),
                    staging_root=tmp_path / "m_gh",
                    fetcher=_ScriptedFetcher(
                        {gh_ent.release_api_url: HttpResponseData(200, {}, gh_body)}
                    ),
                )
                with pytest.raises(ValueError, match="Invalid GitHub release"):
                    await dl_m.download_mod("osyka_inputnext")

            for nx_body, match in (
                (b"[]", "Invalid NexusMods files payload"),
                (b'{"files": null}', "Invalid NexusMods files payload"),
                (b'{"files": []}', "No files returned"),
                (b'{"files": [{"file_id": null}]}', "Invalid NexusMods file_id"),
                (b'{"files": [{"file_id": true}]}', "Invalid NexusMods file_id"),
                (b'{"files": [{"file_id": -1}]}', "Invalid NexusMods file_id"),
                (b'{"files": [{"file_id": "abc"}]}', "Invalid NexusMods file_id"),
            ):
                dl_nm = ModDownloader(
                    ModCatalog(),
                    staging_root=tmp_path / "m_nx",
                    fetcher=_ScriptedFetcher(
                        {nx_ent.release_api_url: HttpResponseData(200, {}, nx_body)}
                    ),
                )
                with pytest.raises(ValueError, match=match):
                    await dl_nm.download_mod("nexus_rdr2_ps_icons", nexus_api_key="K")

            link_url = (
                "https://api.nexusmods.com/v1/games/reddeadredemption2/"
                "mods/660/files/7/download_link.json"
            )
            for bad_link in (b"{}", b"[]", b"[{}]"):
                dl_nl = ModDownloader(
                    ModCatalog(),
                    staging_root=tmp_path / "m_nxl",
                    fetcher=_ScriptedFetcher(
                        {
                            nx_ent.release_api_url: HttpResponseData(
                                200, {}, json.dumps({"files": [{"file_id": 7}]}).encode()
                            ),
                            link_url: HttpResponseData(200, {}, bad_link),
                        }
                    ),
                )
                with pytest.raises(ValueError, match="did not return a Premium download URI"):
                    await dl_nl.download_mod("nexus_rdr2_ps_icons", nexus_api_key="K")

            # Batch mixed success + error sanitization
            valid_digest = f"sha256:{hashlib.sha256(valid_zip).hexdigest()}"
            ent_ok = ModCatalogEntry.model_validate(_sample_entry_dict(id="batch_ok"))
            dl_ok_batch = ModDownloader(
                ModCatalog((ent_ok,)),
                staging_root=tmp_path / "batch_ok_s",
                fetcher=_ScriptedFetcher(
                    {
                        ent_ok.release_api_url: _gh_release_response(
                            ("ok.zip", "https://objects.githubusercontent.com/ok.zip", valid_digest)
                        ),
                        "https://objects.githubusercontent.com/ok.zip": HttpResponseData(
                            200, {}, valid_zip
                        ),
                    }
                ),
            )
            b_ok = await dl_ok_batch.download_batch(["batch_ok", "missing_id"])
            assert len(b_ok["staged"]) == 1 and len(b_ok["errors"]) == 1

            dl_b = ModDownloader(
                ModCatalog(),
                staging_root=tmp_path / "batch_s",
                fetcher=_ScriptedFetcher(
                    {gh_ent.release_api_url: aiohttp.ServerDisconnectedError("reset")}
                ),
            )
            b_net = await dl_b.download_batch(["osyka_inputnext"])
            assert b_net["staged"] == [] and len(b_net["errors"]) == 1

            async def _fault_injector(mid: str, *, nexus_api_key: str | None = None) -> object:
                del nexus_api_key
                if mid == "osyka_inputnext":
                    raise PermissionError(13, "Denied", r"C:\Users\Alice\mods\x.tmp")
                if mid == "lemonui":
                    raise OSError(28, "Disk full", r"C:\Users\Alice\mods\y.tmp")
                if mid == "ultimate_asi_loader":
                    raise OSError("Download failed with HTTP 503")
                if mid == "adudumax_gamepad_assist":
                    raise aiohttp.ClientPayloadError(r"bad read C:\Users\Alice\a.zip")
                if mid == "scripthookvdotnet":
                    raise TimeoutError("timed out")
                raise ValueError(r"Invalid file C:\Users\Alice\bad.zip")

            monkeypatch.setattr(dl_b, "download_mod", _fault_injector)
            b_res = await dl_b.download_batch(
                [
                    "osyka_inputnext",
                    "lemonui",
                    "ultimate_asi_loader",
                    "adudumax_gamepad_assist",
                    "scripthookvdotnet",
                    "tpetsas_control",
                ]
            )
            by_err = {e["mod_id"]: e["error"] for e in b_res["errors"]}
            for k in (
                "osyka_inputnext",
                "lemonui",
                "adudumax_gamepad_assist",
                "tpetsas_control",
            ):
                assert "Alice" not in by_err[k] and "C:\\" not in by_err[k]
            assert by_err["ultimate_asi_loader"] == "Download failed with HTTP 503"
            assert by_err["scripthookvdotnet"] == "Download or local staging I/O error"
            monkeypatch.undo()

            # list_staged skips missing root, corrupt JSON & non-dict JSON
            missing_dl = ModDownloader(ModCatalog(), staging_root=tmp_path / "missing_root")
            assert missing_dl.list_staged() == []
            stage_ls = tmp_path / "stage_ls"
            (stage_ls / "good").mkdir(parents=True)
            atomic_write_json(stage_ls / "good" / "stage_manifest.json", {"mod_id": "good"})
            (stage_ls / "bad").mkdir(parents=True)
            (stage_ls / "bad" / "stage_manifest.json").write_text("{broken", encoding="utf-8")
            (stage_ls / "list").mkdir(parents=True)
            (stage_ls / "list" / "stage_manifest.json").write_text("[]", encoding="utf-8")
            listed = ModDownloader(ModCatalog(), staging_root=stage_ls).list_staged()
            assert [r["mod_id"] for r in listed] == ["good"]

        asyncio.run(_run_malformed())

        # 4. Per-mod weakref lock reclamation & concurrent staging
        assert get_mod_stage_lock("lock_a") is get_mod_stage_lock("  lock_a  ")
        assert get_mod_stage_lock("lock_a") is not get_mod_stage_lock("lock_b")
        for i in range(60):
            lk = get_mod_stage_lock(f"ephemeral_{i}")
            assert lk.acquire(blocking=False) is True and lk.locked() is True
            lk.release()
        del lk
        gc.collect()
        assert len(downloader_mod._STAGE_LOCKS) == 0

        # Multi-threaded atomic_write_json stress
        t_dest = tmp_path / "conc_manifest.json"
        errs: list[Exception] = []

        def _write_loop(tid: int) -> None:
            try:
                for i in range(12):
                    with get_mod_stage_lock("conc_mod"):
                        atomic_write_json(t_dest, {"tid": tid, "i": i})
            except Exception as exc:
                errs.append(exc)

        threads = [threading.Thread(target=_write_loop, args=(t,)) for t in range(5)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert errs == []
        assert list(tmp_path.glob("*.tmp")) == []

        # Windows staging junction escape blocked
        if sys.platform == "win32":
            import _winapi

            outside = tmp_path / "outside_dl_stage"
            stage_j = tmp_path / "junc_dl_stage"
            outside.mkdir()
            stage_j.mkdir()
            _winapi.CreateJunction(str(outside), str(stage_j / "oracle_mod"))
            ent_j = ModCatalogEntry.model_validate(_sample_entry_dict())
            api_j = ent_j.release_api_url
            dl_j = ModDownloader(
                ModCatalog((ent_j,)),
                staging_root=stage_j,
                fetcher=_ScriptedFetcher(
                    {
                        api_j: _gh_release_response(
                            (
                                "a.zip",
                                "https://objects.githubusercontent.com/a.zip",
                                f"sha256:{hashlib.sha256(valid_zip).hexdigest()}",
                            )
                        ),
                        "https://objects.githubusercontent.com/a.zip": HttpResponseData(
                            200, {}, valid_zip
                        ),
                    }
                ),
            )
            with pytest.raises(ValueError, match="Path traversal detected in staging directory"):
                asyncio.run(dl_j.download_mod("oracle_mod"))


@pytest.mark.unit
class TestHostileZipAndInstallerOracle:
    """Hostile real-ZIP archive, path-traversal, zip-bomb & atomic rollback torture."""

    def test_hostile_zip_traversals_ads_reserved_names_symlinks_and_encrypted_fail_closed(
        self, tmp_path: pathlib.Path
    ) -> None:
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "GameTarget"
        game_dir.mkdir()
        inst = ModInstaller(staging_root=staging, backup_root=backups)

        hostile_paths = [
            "../escape.dll",
            "..\\escape.dll",
            "a/../../escape.dll",
            "C:\\Windows\\System32\\evil.dll",
            "C:/Windows/System32/evil.dll",
            "\\?\\C:\\Windows\\evil.dll",
            "\\\\?\\C:\\Windows\\evil.dll",
            "\\\\.\\C:\\Windows\\evil.dll",
            "\\\\attacker\\share\\evil.dll",
            "C:evil.dll",
            "mod.dll:evil",
            "mod.dll:Zone.Identifier",
            "CON",
            "NUL",
            "AUX",
            "PRN",
            "COM1",
            "COM0",
            "LPT1",
            "LPT9",
            "CONIN$.ini",
            "CONOUT$.ini",
            "CLOCK$.ini",
            "COM\u00b9.ini",
            "LPT\u00b3.dll",
            "CON .txt",
            "sub/NUL.dll",
            "file.ini.",
            "file.ini ",
            "dir./a.ini",
            "dir /a.ini",
            "mod\n.ini",
            "mod\t.ini",
            "mod\x7f.ini",
            "a<b.ini",
            "a>b.ini",
            "a|b.ini",
            "a?b.ini",
            "a*b.ini",
            'a"b.ini',
            "/etc/passwd",
        ]
        with pytest.raises(ValueError, match="Control character"):
            _validate_zip_member_relpath("mod\x00.dll", game_dir.resolve())

        for idx, member in enumerate(hostile_paths):
            raw_zip = _build_real_zip({member: b"HOSTILE"})
            with pytest.raises(ValueError):
                inst.stage_local_zip(f"hostile_{idx}", "hostile.zip", raw_zip)
            direct_dir = staging / f"direct_{idx}"
            direct_dir.mkdir(parents=True)
            (direct_dir / "hostile.zip").write_bytes(raw_zip)
            with pytest.raises(ValueError):
                inst.install_staged_zip(f"direct_{idx}", game_dir)

        sym_zip = _build_real_zip(
            {"ok.ini": b"ok"}, symlink_entries={"scripts/evil_link": b"C:\\Windows\\System32"}
        )
        with pytest.raises(ValueError, match="Symlink"):
            inst.stage_local_zip("sym_mod", "sym.zip", sym_zip)

        enc_zip = _mark_zip_encrypted(_build_real_zip({"mod.ini": b"secret"}))
        with pytest.raises(ValueError, match="Encrypted ZIP"):
            inst.stage_local_zip("enc_mod", "enc.zip", enc_zip)

        with pytest.raises(zipfile.BadZipFile):
            inst.stage_local_zip("corrupt_mod", "c.zip", b"PK\x03\x04truncated")
        with pytest.raises(ValueError, match="no extractable files"):
            inst.stage_local_zip("empty_zip", "e.zip", _build_real_zip({}))
        with pytest.raises(ValueError, match="no extractable files"):
            inst.stage_local_zip(
                "dirs_only", "d.zip", _build_real_zip({}, directory_entries=("a/", "b/"))
            )
        too_many_zip = _build_real_zip(
            {"leaf.ini": b"ok"}, directory_entries=tuple(f"d{i}/" for i in range(MAX_ZIP_FILES))
        )
        with pytest.raises(ValueError, match="max file count"):
            inst.stage_local_zip("too_many", "m.zip", too_many_zip)

        assert list(game_dir.rglob("*")) == []
        assert not (tmp_path / "escape.dll").exists()

    @allow_mock("WAIVER-030")
    def test_zip_bomb_high_ratio_and_spoofed_header_rejected_before_filling_disk(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "GameBomb"
        game_dir.mkdir()
        (game_dir / "original.ini").write_bytes(b"KEEP_ME")

        # 1. Real high-compression-ratio zip-bomb (256 MiB zeros > 250 MiB cap, <1 MiB on wire)
        chunk_16m = b"\x00" * (16 * 1024 * 1024)
        bomb_entries = {f"zeros_{i:02d}.dat": chunk_16m for i in range(16)}
        high_ratio_bomb = _build_real_zip(bomb_entries)
        assert len(high_ratio_bomb) < 1024 * 1024
        assert 16 * len(chunk_16m) > MAX_ZIP_UNCOMPRESSED_BYTES

        inst_default = ModInstaller(staging_root=staging, backup_root=backups)
        with pytest.raises(ValueError, match="decompressed size cap"):
            inst_default.stage_local_zip("real_bomb", "bomb.zip", high_ratio_bomb)
        assert not (staging / "real_bomb").exists()

        # 2. Spoofed-header zip-bomb (lies file_size=4, streams 512 KiB vs 4 KiB cap)
        inst_small = ModInstaller(
            staging_root=staging, backup_root=backups, max_uncompressed_bytes=4096
        )
        spoof_raw = _spoof_zip_uncompressed_size(
            _build_real_zip({"original.ini": b"MOD", "sub/bomb.dat": b"\x00" * (512 * 1024)}),
            "sub/bomb.dat",
            fake_size=4,
        )
        with pytest.raises((ValueError, zipfile.BadZipFile)):
            inst_small.stage_local_zip("spoof_bomb", "spoof.zip", spoof_raw)
        assert not (staging / "spoof_bomb").exists()
        # Pre-placed spoofed staged ZIP still rolls back cleanly on install_staged_zip
        (staging / "spoof_bomb").mkdir(parents=True)
        (staging / "spoof_bomb" / "spoof.zip").write_bytes(spoof_raw)
        with pytest.raises((ValueError, zipfile.BadZipFile)):
            inst_small.install_staged_zip("spoof_bomb", game_dir)
        assert _snapshot_tree(game_dir) == (["original.ini"], {"original.ini": b"KEEP_ME"})
        assert not (backups / "spoof_bomb").exists()

        # 3. Streaming cap breach inside _write_member_bounded rolls back cleanly
        real_over = _build_real_zip({"original.ini": b"MOD", "sub/over.dat": b"X" * 8192})
        (staging / "stream_over").mkdir(parents=True)
        (staging / "stream_over" / "over.zip").write_bytes(real_over)
        orig_inspect = installer_mod.inspect_zip_members
        monkeypatch.setattr(
            installer_mod,
            "inspect_zip_members",
            lambda zf, root, *, max_uncompressed_bytes=0: orig_inspect(
                zf, root, max_uncompressed_bytes=1_000_000
            ),
        )
        with pytest.raises(ValueError, match="actual decompressed size cap"):
            inst_small.install_staged_zip("stream_over", game_dir)
        monkeypatch.undo()
        assert _snapshot_tree(game_dir) == (["original.ini"], {"original.ini": b"KEEP_ME"})
        assert not (backups / "stream_over").exists()

    def test_file_vs_directory_collisions_inside_archive_and_target_dir(
        self, tmp_path: pathlib.Path
    ) -> None:
        inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")

        for bad_map in (
            {"scripts": b"file", "scripts/mod.ini": b"nested"},
            {"scripts/mod.ini": b"nested", "scripts": b"file"},
            {"SCRIPTS": b"file", "scripts/mod.ini": b"nested"},
            {"dinput8.dll": b"v1", "DINPUT8.DLL": b"v2"},
        ):
            with pytest.raises(ValueError, match="collision|Duplicate"):
                inst.stage_local_zip("col_zip", "col.zip", _build_real_zip(bad_map))

        # Target dir has DIRECTORY `scripts/keep.txt`; archive tries to extract FILE `scripts`
        game_dir_a = tmp_path / "GameColA"
        (game_dir_a / "scripts").mkdir(parents=True)
        (game_dir_a / "scripts" / "keep.txt").write_bytes(b"KEEP_DIR")
        before_a = _snapshot_tree(game_dir_a)

        inst.stage_local_zip(
            "col_target_a", "a.zip", _build_real_zip({"first.ini": b"1", "scripts": b"FILE"})
        )
        with pytest.raises((OSError, ValueError)):
            inst.install_staged_zip("col_target_a", game_dir_a)
        assert _snapshot_tree(game_dir_a) == before_a

        # Target dir has FILE `scripts`; archive tries to extract `scripts/nested.ini`
        game_dir_b = tmp_path / "GameColB"
        game_dir_b.mkdir()
        (game_dir_b / "scripts").write_bytes(b"KEEP_FILE")
        before_b = _snapshot_tree(game_dir_b)

        inst.stage_local_zip(
            "col_target_b",
            "b.zip",
            _build_real_zip({"first.ini": b"1", "scripts/nested.ini": b"2"}),
        )
        with pytest.raises((OSError, ValueError)):
            inst.install_staged_zip("col_target_b", game_dir_b)
        assert _snapshot_tree(game_dir_b) == before_b

    @allow_mock("WAIVER-030")
    def test_blocked_dangerous_extensions_and_sensitive_target_directories(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        staging.mkdir()
        backups.mkdir()
        inst = ModInstaller(staging_root=staging, backup_root=backups)

        must_block = {
            ".pth", ".py", ".pyw", ".reg", ".bat", ".ps1", ".psm1", ".psd1",
            ".vbs", ".vbe", ".cmd", ".scr", ".msi", ".exe", ".js", ".jse",
            ".wsf", ".wsh", ".lnk", ".com", ".hta", ".pif", ".msc", ".cpl",
            ".sct", ".url", ".scf", ".chm", ".jar", ".library-ms",
        }
        assert must_block.issubset(_BLOCKED_ZIP_EXTENSIONS)
        for ext in sorted(_BLOCKED_ZIP_EXTENSIONS):
            for variant in (ext, ext.upper()):
                with pytest.raises(ValueError, match="Dangerous executable"):
                    inst.stage_local_zip(
                        "bad_ext", "bad.zip", _build_real_zip({f"payload{variant}": b"X"})
                    )

        ok_zip = _build_real_zip(
            {"dinput8.dll": b"DLL", "scripts/mod.asi": b"ASI", "cfg.ini": b"a=1"}
        )
        assert inst.stage_local_zip("safe_mod", "safe.zip", ok_zip).mod_id == "safe_mod"

        blocked_targets: list[pathlib.Path] = [
            pathlib.Path("C:\\"),
            pathlib.Path("C:\\Windows"),
            pathlib.Path("C:\\Windows\\System32"),
            pathlib.Path("\\\\?\\C:\\Windows"),
            pathlib.Path("\\\\.\\C:\\Windows"),
            pathlib.Path("\\\\evil-server\\share\\Game"),
            pathlib.Path("//evil-server/share/Game"),
            pathlib.Path("\\\\?\\UNC\\localhost\\C$\\Windows"),
            pathlib.Path("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\Windows"),
            pathlib.Path("C:\\Program Files\\RuDesktop"),
            pathlib.Path(__file__).resolve().parents[1] / "src" / "dualsense_bridge",
            pathlib.Path.cwd(),
            staging,
            backups,
        ]
        env_keys = (
            "SystemRoot", "WINDIR", "ProgramData", "APPDATA", "LOCALAPPDATA", "USERPROFILE"
        )
        for env_key in env_keys:
            if os.environ.get(env_key):
                blocked_targets.append(pathlib.Path(os.environ[env_key]))
        if os.environ.get("LOCALAPPDATA"):
            la = pathlib.Path(os.environ["LOCALAPPDATA"])
            blocked_targets.extend([la / "Programs", la / "Microsoft", la / "Packages"])
        if os.environ.get("USERPROFILE"):
            up = pathlib.Path(os.environ["USERPROFILE"])
            blocked_targets.extend(
                [up / ".ssh", up / "Desktop", up / "Documents", up / "Downloads"]
            )

        for target in blocked_targets:
            with pytest.raises(ValueError):
                validate_safe_game_dir(target, extra_blocked_roots=(staging, backups))

        with pytest.raises(ValueError, match="Invalid target"):
            validate_safe_game_dir(pathlib.Path("C:\\Games\\bad\x00dir"))
        with pytest.raises(ValueError, match="does not exist"):
            validate_safe_game_dir(tmp_path / "does_not_exist")
        reg_file = tmp_path / "plain.txt"
        reg_file.write_text("hi", encoding="utf-8")
        with pytest.raises(ValueError, match="does not exist"):
            validate_safe_game_dir(reg_file)

        game_dir = tmp_path / "ValidGame"
        game_dir.mkdir()
        orig_resolve = pathlib.Path.resolve
        monkeypatch.setattr(
            pathlib.Path,
            "resolve",
            lambda self, strict=False: (
                pathlib.Path(r"\\evil-server\share\Game")
                if self == game_dir
                else orig_resolve(self, strict=strict)
            ),
        )
        with pytest.raises(ValueError, match="UNC or Windows device"):
            validate_safe_game_dir(game_dir)
        monkeypatch.undo()

        # Program Files game-library allowlist vs non-game subtrees
        monkeypatch.setattr(pathlib.Path, "is_dir", lambda _self: True)
        for allowed_pf in (
            r"C:\Program Files (x86)\Steam\steamapps\common\Red Dead Redemption 2",
            r"C:\Program Files\Rockstar Games\Red Dead Redemption 2",
            r"C:\Program Files\Epic Games\AlanWake2",
            r"C:\Program Files (x86)\GOG Galaxy\Games\Cyberpunk 2077",
            r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games\ACShadows",
            r"C:\Program Files\EA Games\Dead Space",
        ):
            expected_pf = pathlib.Path(allowed_pf).resolve()
            assert validate_safe_game_dir(pathlib.Path(allowed_pf)) == expected_pf
        for blocked_pf in (
            r"C:\Program Files",
            r"C:\Program Files\OtherApp",
            r"C:\Program Files (x86)\Steam",
            r"C:\Program Files (x86)\Steam\steamapps\common",
            r"C:\Program Files\Rockstar Games",
            r"C:\Program Files (x86)\Steam\steamapps\common\..\..\..\OtherApp",
        ):
            with pytest.raises(ValueError):
                validate_safe_game_dir(pathlib.Path(blocked_pf))
        monkeypatch.undo()

        for key in (
            "SystemRoot", "WINDIR", "ProgramData", "ProgramFiles",
            "ProgramFiles(x86)", "APPDATA", "LOCALAPPDATA", "USERPROFILE",
        ):
            monkeypatch.delenv(key, raising=False)
        for root in (r"C:\Windows", r"C:\ProgramData", r"C:\Program Files\RuDesktop"):
            with pytest.raises(ValueError, match="protected"):
                validate_safe_game_dir(pathlib.Path(root))
        assert validate_safe_game_dir(game_dir) == game_dir.resolve()
        monkeypatch.undo()

        if sys.platform == "win32":
            import _winapi

            outside = tmp_path / "outside_target"
            j_game = tmp_path / "GameJunction"
            real_sub = j_game / "real_sub"
            outside.mkdir()
            real_sub.mkdir(parents=True)
            _winapi.CreateJunction(str(outside), str(j_game / "escape"))
            _winapi.CreateJunction(str(real_sub), str(j_game / "scripts"))
            inst.stage_local_zip("j_out", "j.zip", _build_real_zip({"escape/a.ini": b"1"}))
            with pytest.raises(ValueError, match="escape|symlink/junction"):
                inst.install_staged_zip("j_out", j_game)
            assert not (outside / "a.ini").exists()
            inst.stage_local_zip("j_in", "j.zip", _build_real_zip({"scripts/a.ini": b"1"}))
            with pytest.raises(ValueError, match="symlink/junction"):
                inst.install_staged_zip("j_in", j_game)

    def test_blocked_extension_only_dotfiles_in_zip_must_fail_closed(
        self, tmp_path: pathlib.Path
    ) -> None:
        """REAL SECURITY ORACLE: extension-only dotfiles (.pth/.bat/.py/.reg/.exe) must be blocked.

        Python's Path('.pth').suffix is '', bypassing _BLOCKED_ZIP_EXTENSIONS check, even though
        Python site.py executes '.pth' and Windows executes '.bat'/'.exe'.
        """
        inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
        for dot_payload in (".pth", ".py", ".bat", ".ps1", ".reg", ".exe", "sub/.pth", "sub/.bat"):
            with pytest.raises(ValueError, match="Dangerous executable"):
                inst.stage_local_zip(
                    "dot_ext", "dot.zip", _build_real_zip({dot_payload: b"import os\n"})
                )

    @allow_mock("WAIVER-030")
    def test_atomic_rollback_invariant_five_file_archive_on_file4_write_error(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "GameRollback"
        (game_dir / "nested").mkdir(parents=True)
        (game_dir / "existing_a.ini").write_bytes(b"ORIG_A")
        (game_dir / "nested" / "existing_b.ini").write_bytes(b"ORIG_B")
        before = _snapshot_tree(game_dir)

        five_files = _build_real_zip(
            {
                "existing_a.ini": b"MOD_A",
                "nested/existing_b.ini": b"MOD_B",
                "new_c.ini": b"NEW_C",
                "deep/sub/file4.ini": b"FAIL_HERE",
                "file5.ini": b"NEVER_REACHED",
            }
        )
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        inst.stage_local_zip("five_mod", "five.zip", five_files)

        orig_write = installer_mod._write_member_bounded
        calls = 0

        def _fail_on_4th(
            zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: pathlib.Path, rem: int
        ) -> int:
            nonlocal calls
            calls += 1
            if calls == 4:
                dest.write_bytes(b"PARTIAL_GARBAGE")
                raise OSError("disk full on file #4")
            return orig_write(zf, info, dest, rem)

        monkeypatch.setattr(installer_mod, "_write_member_bounded", _fail_on_4th)
        with pytest.raises(OSError, match="disk full on file #4"):
            inst.install_staged_zip("five_mod", game_dir)
        assert _snapshot_tree(game_dir) == before
        assert not (backups / "five_mod").exists()

        # Rollback failure itself is logged while propagating the primary error
        calls = 0
        monkeypatch.setattr(
            installer_mod,
            "_rollback_changes",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("rollback boom")),
        )
        with (
            caplog.at_level(logging.ERROR),
            pytest.raises(OSError, match="disk full on file #4"),
        ):
            inst.install_staged_zip("five_mod", game_dir)
        assert "Rollback failed" in caplog.text
        monkeypatch.undo()

    def test_atomic_rollback_invariant_zero_orphan_dirs_when_file4_fails_before_open(
        self, tmp_path: pathlib.Path
    ) -> None:
        """REAL ROLLBACK ORACLE: file #4 failing before dest.open() must leave zero orphan dirs."""
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "GameOrphan"
        game_dir.mkdir()
        (game_dir / "base.ini").write_bytes(b"BASE")
        before = _snapshot_tree(game_dir)

        good_zip = _build_real_zip(
            {
                "base.ini": b"OVERWRITTEN",
                "f2.ini": b"2",
                "f3.ini": b"3",
                "deep_orphan/sub/file4.ini": b"4",
                "f5.ini": b"5",
            }
        )
        corrupted_file4_zip = _corrupt_member_local_header(good_zip, "deep_orphan/sub/file4.ini")
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        with pytest.raises(zipfile.BadZipFile):
            inst.stage_local_zip("orphan_mod", "orphan.zip", corrupted_file4_zip)
        # Pre-place corrupted archive to verify install_staged_zip atomic rollback
        (staging / "orphan_mod").mkdir(parents=True)
        (staging / "orphan_mod" / "orphan.zip").write_bytes(corrupted_file4_zip)

        with pytest.raises(zipfile.BadZipFile):
            inst.install_staged_zip("orphan_mod", game_dir)

        assert _snapshot_tree(game_dir) == before

    def test_readonly_file_backup_cleanup_must_remove_backup_dir_and_allow_reinstall(
        self, tmp_path: pathlib.Path
    ) -> None:
        """REAL WINDOWS BUG ORACLE: uninstall/rollback must delete read-only backup copies.

        shutil.copy2 copies the Windows READONLY attribute onto backups/<mod>/files/<file>.
        shutil.rmtree(backup_dir, ignore_errors=True) then silently fails on Windows, leaking
        the backup dir and causing PermissionError on subsequent reinstalls!
        """
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "GameReadOnly"
        game_dir.mkdir()
        ro_cfg = game_dir / "readonly.ini"
        ro_cfg.write_text("ro_orig=1", encoding="utf-8")
        ro_cfg.chmod(stat.S_IREAD)
        try:
            inst = ModInstaller(staging_root=staging, backup_root=backups)
            inst.stage_local_zip("ro_mod", "ro.zip", _build_real_zip({"readonly.ini": b"mod=2"}))
            inst.install_staged_zip("ro_mod", game_dir)
            assert ro_cfg.read_text(encoding="utf-8") == "mod=2"
            inst.uninstall_mod("ro_mod")
            assert ro_cfg.read_text(encoding="utf-8") == "ro_orig=1"
            assert not (backups / "ro_mod").exists(), (
                "Stale read-only backup directory was leaked after uninstall_mod()"
            )
            # Reinstalling the same mod must succeed cleanly without PermissionError on backup!
            inst.install_staged_zip("ro_mod", game_dir)
            inst.uninstall_mod("ro_mod")
        finally:
            for p in [ro_cfg, *backups.rglob("*")]:
                if p.is_file():
                    p.chmod(stat.S_IWRITE | stat.S_IREAD)

    @allow_mock("WAIVER-030")
    def test_full_install_manifest_clean_uninstall_backup_restore_and_edge_cases(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "GameRoundTrip"
        game_dir.mkdir()
        orig_cfg = game_dir / "settings.ini"
        orig_cfg.write_text("original=1", encoding="utf-8")

        inst = ModInstaller(staging_root=staging, backup_root=backups)
        mod_zip = _build_real_zip(
            {
                "settings.ini": b"modded=2",
                "scripts/sub/ds5_mod.asi": b"ASI_BINARY",
            }
        )
        staged = inst.stage_local_zip("roundtrip_mod", "rt.zip", mod_zip)
        assert staged.sha256 == _independent_sha256(mod_zip)

        installed = inst.install_staged_zip("roundtrip_mod", game_dir)
        assert installed.created_files == ("scripts/sub/ds5_mod.asi",)
        assert installed.backed_up_files == ("settings.ini",)
        assert orig_cfg.read_text(encoding="utf-8") == "modded=2"
        assert (game_dir / "scripts" / "sub" / "ds5_mod.asi").read_bytes() == b"ASI_BINARY"

        with pytest.raises(ValueError, match="already installed"):
            inst.install_staged_zip("roundtrip_mod", game_dir)

        (backups / "corrupt_mf").mkdir(parents=True)
        (backups / "corrupt_mf" / "install_manifest.json").write_text("{bad", encoding="utf-8")
        (backups / "list_mf").mkdir(parents=True)
        (backups / "list_mf" / "install_manifest.json").write_text("[]", encoding="utf-8")
        assert [m["mod_id"] for m in inst.list_installed()] == ["roundtrip_mod"]
        no_bkp_inst = ModInstaller(staging_root=staging, backup_root=tmp_path / "no_bkp")
        assert no_bkp_inst.list_installed() == []

        rolled = inst.uninstall_mod("roundtrip_mod")
        assert rolled == {
            "mod_id": "roundtrip_mod",
            "removed_files": 1,
            "restored_files": 1,
        }
        assert orig_cfg.read_text(encoding="utf-8") == "original=1"
        assert not (game_dir / "scripts").exists()
        assert not (backups / "roundtrip_mod").exists()

        # _find_staged_zip edge cases: recursion, non-dict, non-zip, glob fallback, missing
        for bad_id, txt in (("mf_rec", "[" * 3000 + "]" * 3000), ("mf_list", "[]")):
            d = staging / bad_id
            d.mkdir(parents=True)
            (d / "stage_manifest.json").write_text(txt, encoding="utf-8")
            with pytest.raises(ValueError, match="Corrupt stage manifest"):
                inst.install_staged_zip(bad_id, game_dir)

        exe_d = staging / "exe_only"
        exe_d.mkdir(parents=True)
        (exe_d / "setup.exe").write_bytes(b"MZ")
        atomic_write_json(exe_d / "stage_manifest.json", {"staged_path": str(exe_d / "setup.exe")})
        with pytest.raises(ValueError, match="not a .zip archive"):
            inst.install_staged_zip("exe_only", game_dir)

        glob_d = staging / "glob_fb"
        glob_d.mkdir(parents=True)
        atomic_write_json(
            glob_d / "stage_manifest.json", {"staged_path": str(tmp_path / "nope.zip")}
        )
        (glob_d / "fb.zip").write_bytes(_build_real_zip({"fb.ini": b"1"}))
        assert inst.install_staged_zip("glob_fb", game_dir).created_files == ("fb.ini",)
        (game_dir / "fb.ini").unlink()
        assert inst.uninstall_mod("glob_fb")["removed_files"] == 0

        inst.stage_local_zip("miss_bkp", "b.zip", _build_real_zip({"settings.ini": b"2"}))
        inst.install_staged_zip("miss_bkp", game_dir)
        (backups / "miss_bkp" / "files" / "settings.ini").unlink()
        with pytest.raises(FileNotFoundError, match="Missing backup file"):
            inst.uninstall_mod("miss_bkp")
        assert (backups / "miss_bkp").is_dir()
        assert (game_dir / "settings.ini").read_bytes() == b"2"

        with pytest.raises(FileNotFoundError, match="No staged .zip"):
            inst.install_staged_zip("missing_mod", game_dir)

        # uninstall_mod corrupt / tampered / recursion / bad-list manifests
        with pytest.raises(FileNotFoundError, match="No install manifest"):
            inst.uninstall_mod("never_installed")
        with pytest.raises(ValueError, match="Corrupt install manifest"):
            inst.uninstall_mod("list_mf")
        rec_bkp = backups / "rec_mf"
        rec_bkp.mkdir(parents=True)
        (rec_bkp / "install_manifest.json").write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
        with pytest.raises(ValueError, match="Corrupt install manifest"):
            inst.uninstall_mod("rec_mf")
        bad_lists = backups / "bad_lists"
        bad_lists.mkdir(parents=True)
        atomic_write_json(
            bad_lists / "install_manifest.json",
            {"target_dir": str(game_dir), "created_files": "oops", "backed_up_files": []},
        )
        with pytest.raises(ValueError, match="Corrupt install manifest file lists"):
            inst.uninstall_mod("bad_lists")
        tampered = backups / "tampered"
        tampered.mkdir(parents=True)
        atomic_write_json(
            tampered / "install_manifest.json",
            {"target_dir": r"C:\Windows", "created_files": ["x.ini"], "backed_up_files": []},
        )
        with pytest.raises(ValueError, match="protected"):
            inst.uninstall_mod("tampered")

        with pytest.raises(ValueError, match="empty or exceeds size cap"):
            inst.stage_local_zip("empty_b", "a.zip", b"")
        with pytest.raises(ValueError, match="Only .zip archives"):
            inst.stage_local_zip("rar_b", "a.rar", _build_real_zip({"a.ini": b"1"}))
        assert MAX_ZIP_UPLOAD_BYTES == 100 * 1024 * 1024
        monkeypatch.setattr(installer_mod, "MAX_ZIP_UPLOAD_BYTES", 8)
        with pytest.raises(ValueError, match="empty or exceeds size cap"):
            inst.stage_local_zip("big_b", "a.zip", b"Z" * 9)
        monkeypatch.undo()

        # _is_junction_path lstat fallback, _resolve_within_root escape, _prune_empty_parents
        class _PlainPathLike:
            def __init__(self, p: pathlib.Path) -> None:
                self._p = p

            def __fspath__(self) -> str:
                return str(self._p)

        plain_dir = tmp_path / "plain_j"
        plain_dir.mkdir()
        assert _is_junction_path(_PlainPathLike(plain_dir)) is False  # type: ignore[arg-type]
        assert _is_junction_path(
            _PlainPathLike(tmp_path / "no_p")  # type: ignore[arg-type]
        ) is False
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(st_reparse_tag=_IO_REPARSE_TAG_MOUNT_POINT),
        )
        assert _is_junction_path(_PlainPathLike(plain_dir)) is True  # type: ignore[arg-type]
        monkeypatch.undo()

        with pytest.raises(ValueError, match="escaped root directory"):
            _resolve_within_root(plain_dir.resolve(), pathlib.Path("../outside.ini"), "Oracle")
        keep = plain_dir / "keep"
        deep = keep / "empty_sub"
        deep.mkdir(parents=True)
        (keep / "stay.ini").write_text("stay", encoding="utf-8")
        _prune_empty_parents(deep / "gone.ini", plain_dir)
        assert not deep.exists() and keep.exists()


@pytest.mark.unit
class TestGameScannerHostileTreesAndZeroSmbEgress:
    """Multi-launcher mock trees, zero-egress SMB UNC rejection & symlink-loop safety."""

    @allow_mock("WAIVER-030")
    def test_multi_launcher_mock_trees_dedup_nested_layouts_and_readonly_invariant(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _find_matching_exe(tmp_path / "absent", ("game.exe",)) is None
        file_as_dir = tmp_path / "file_as_dir"
        file_as_dir.write_bytes(b"MZ")
        assert _find_matching_exe(file_as_dir, ("game.exe",)) is None
        fake_exe_dir = tmp_path / "FakeExeDir"
        (fake_exe_dir / "sub" / "game.exe").mkdir(parents=True)
        assert _find_matching_exe(fake_exe_dir, ("game.exe",)) is None

        for idx, rel in enumerate(
            (
                "game.exe",
                "x64/game.exe",
                "bin/x64/game.exe",
                "Bin/Win64/game.exe",
                "SHProto/Binaries/Win64/game.exe",
                "Engine/Sub/Win64/game.exe",
            )
        ):
            root = tmp_path / f"layout_{idx}"
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_bytes(b"MZ")
            assert _find_matching_exe(root, ("game.exe",)) == "game.exe"

        steam_main = tmp_path / "SteamMain"
        lib2 = tmp_path / "SteamLib2"
        lib_no_apps = tmp_path / "SteamNoApps"
        lib_no_apps.mkdir()
        (steam_main / "steamapps" / "common").mkdir(parents=True)
        cp_bin = lib2 / "steamapps" / "common" / "Cyberpunk 2077" / "bin" / "x64"
        cp_bin.mkdir(parents=True)
        (cp_bin / "Cyberpunk2077.exe").write_bytes(b"MZ")
        rdr2_steam = lib2 / "steamapps" / "common" / "RDR2"
        rdr2_steam.mkdir(parents=True)
        (rdr2_steam / "RDR2.exe").write_bytes(b"MZ")
        outside_dir = tmp_path / "OutsideSteam"
        outside_dir.mkdir()

        lib2_esc = str(lib2).replace("\\", "\\\\")
        noapps_esc = str(lib_no_apps).replace("\\", "\\\\")
        (steam_main / "steamapps" / "libraryfolders.vdf").write_text(
            '"libraryfolders"\n{\n'
            f'  "0" {{ "label" "NVMe \\"Games\\"" "path" "{lib2_esc}" }}\n'
            f'  "1" {{ "path" "{noapps_esc}" }}\n'
            '  "2" { "path" "Z:\\\\NoSuchDrive\\\\Steam" }\n'
            '  "3" { "path" "Z:\\\\BOOM_EXISTS" }\n'
            "}\n",
            encoding="utf-8",
        )
        cp_acf = (
            '"AppState" { "appid" "1091500" '
            '"name" "Cyberpunk \\"2077\\"" "installdir" "Cyberpunk 2077" }'
        )
        (lib2 / "steamapps" / "appmanifest_1091500.acf").write_text(cp_acf, encoding="utf-8")
        (lib2 / "steamapps" / "appmanifest_1174180.acf").write_text(
            '"AppState" { "appid" "1174180" "installdir" "RDR2" }',
            encoding="utf-8",
        )
        (lib2 / "steamapps" / "appmanifest_1888930.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "../../OutsideSteam" }',
            encoding="utf-8",
        )
        (lib2 / "steamapps" / "appmanifest_2531310.acf").write_text(
            '"AppState" { "appid" "2531310" "installdir" "bad\x00dir" }',
            encoding="utf-8",
        )
        (lib2 / "steamapps" / "appmanifest_bad.acf").write_text(
            '"AppState" { "appid" "notint" "installdir" "RDR2" }', encoding="utf-8"
        )
        (lib2 / "steamapps" / "appmanifest_999999.acf").write_text(
            '"AppState" { "appid" "999999" "installdir" "RDR2" }', encoding="utf-8"
        )
        (lib2 / "steamapps" / "appmanifest_dot.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "." }', encoding="utf-8"
        )

        # Epic manifests (scan fallback, LaunchExecutable, corrupt, null, dup, oversized)
        epic_dir = tmp_path / "EpicManifests"
        epic_dir.mkdir()
        aw2_dir = tmp_path / "Games" / "AlanWake2"
        aw2_dir.mkdir(parents=True)
        (aw2_dir / "AlanWake2.exe").write_bytes(b"MZ")
        rdr2_epic = tmp_path / "Games" / "RDR2Epic"
        rdr2_epic.mkdir(parents=True)
        (rdr2_epic / "RDR2.exe").write_bytes(b"MZ")
        unknown_dir = tmp_path / "Games" / "Unknown"
        unknown_dir.mkdir(parents=True)

        (epic_dir / "01_aw2_scan.item").write_text(
            json.dumps({"InstallLocation": str(aw2_dir), "LaunchExecutable": None}),
            encoding="utf-8",
        )
        (epic_dir / "02_aw2_dup.item").write_text(
            json.dumps({"InstallLocation": str(aw2_dir), "LaunchExecutable": "AlanWake2.exe"}),
            encoding="utf-8",
        )
        (epic_dir / "03_rdr2.item").write_text(
            json.dumps({"InstallLocation": str(rdr2_epic), "LaunchExecutable": "RDR2.exe"}),
            encoding="utf-8",
        )
        (epic_dir / "04_corrupt.item").write_text("{broken", encoding="utf-8")
        (epic_dir / "05_list.item").write_text("[]", encoding="utf-8")
        (epic_dir / "06_null.item").write_text('{"InstallLocation": null}', encoding="utf-8")
        (epic_dir / "07_int.item").write_text('{"InstallLocation": 123}', encoding="utf-8")
        (epic_dir / "08_unknown.item").write_text(
            json.dumps({"InstallLocation": str(unknown_dir), "LaunchExecutable": "Nope.exe"}),
            encoding="utf-8",
        )
        (epic_dir / "09_deep.item").write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
        (epic_dir / "10_huge.item").write_text(" " * (4 * 1024 * 1024 + 64), encoding="utf-8")
        (epic_dir / "11_empty_loc.item").write_text('{"InstallLocation": "  "}', encoding="utf-8")

        gta_dir = tmp_path / "Games" / "GTA5"
        gta_dir.mkdir(parents=True)
        (gta_dir / "GTA5.exe").write_bytes(b"MZ")

        orig_exists = pathlib.Path.exists
        monkeypatch.setattr(
            pathlib.Path,
            "exists",
            lambda self, **kw: (
                (_ for _ in ()).throw(OSError("drive offline"))
                if "BOOM_EXISTS" in str(self)
                else orig_exists(self, **kw)
            ),
        )
        before_tree = _snapshot_tree(tmp_path)
        found = scan_installed_games(
            steam_roots=[steam_main],
            epic_manifests_dir=epic_dir,
            rockstar_folders={
                "rdr2": rdr2_epic,
                "gta5_legacy": gta_dir,
                "unknown_game": gta_dir,
                "gta5_enhanced": tmp_path / "missing_gta",
            },
        )
        monkeypatch.undo()
        assert _snapshot_tree(tmp_path) == before_tree

        by_id = {g.game_id: g for g in found}
        assert set(by_id) == {"cyberpunk_2077", "rdr2", "alan_wake_2", "gta5_legacy"}
        assert by_id["rdr2"].launcher == "steam"
        assert by_id["cyberpunk_2077"].exe_found == "Cyberpunk2077.exe"
        assert by_id["alan_wake_2"].launcher == "epic"
        assert by_id["gta5_legacy"].launcher == "rockstar"
        assert isinstance(InstalledGame("x", "X", "steam", "d").to_dict()["recommended_mods"], list)

        bare = tmp_path / "BareSteam"
        bare.mkdir()
        assert _parse_steam_library_dirs(bare) == [bare]
        assert scan_epic_manifests(manifests_dir=tmp_path / "no_epic") == []

        orig_read_text = pathlib.Path.read_text
        monkeypatch.setattr(
            pathlib.Path,
            "read_text",
            lambda self, *a, **kw: (
                (_ for _ in ()).throw(OSError("denied"))
                if self.name == "libraryfolders.vdf"
                else orig_read_text(self, *a, **kw)
            ),
        )
        assert _parse_steam_library_dirs(steam_main) == [steam_main]
        monkeypatch.undo()

        monkeypatch.setattr(sys, "platform", "linux")
        assert isinstance(_discover_steam_roots(), list)
        assert scan_rockstar_installs() == []
        monkeypatch.undo()

        if sys.platform == "win32":
            class _RegKey:
                def __init__(self, val: str) -> None:
                    self._val = val

                def __enter__(self) -> _RegKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            def _open_key(hive: int, subkey: str) -> _RegKey:
                if hive == 1:
                    return _RegKey(str(steam_main))
                if subkey.endswith("Grand Theft Auto V"):
                    return _RegKey(str(gta_dir))
                raise OSError("missing")

            fake_winreg = types.SimpleNamespace(
                HKEY_CURRENT_USER=1,
                HKEY_LOCAL_MACHINE=2,
                OpenKey=_open_key,
                QueryValueEx=lambda k, _v: (k._val, 1),
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
            assert steam_main in _discover_steam_roots()
            assert [g.game_id for g in scan_rockstar_installs()] == ["gta5_legacy"]
            monkeypatch.undo()

    @allow_mock("WAIVER-030")
    def test_vdf_and_epic_unc_smb_paths_rejected_with_zero_stat_egress(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        probed: list[str] = []
        orig_exists = pathlib.Path.exists
        orig_is_dir = pathlib.Path.is_dir
        orig_resolve = pathlib.Path.resolve

        def _guard_exists(self: pathlib.Path, **kw: Any) -> bool:
            probed.append(str(self))
            return orig_exists(self, **kw)

        def _guard_is_dir(self: pathlib.Path) -> bool:
            probed.append(str(self))
            return orig_is_dir(self)

        def _guard_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            probed.append(str(self))
            return orig_resolve(self, strict=strict)

        steam_root = tmp_path / "SteamUnc"
        (steam_root / "steamapps").mkdir(parents=True)
        (steam_root / "steamapps" / "libraryfolders.vdf").write_text(
            '"libraryfolders" {\n'
            '  "0" { "path" "\\\\\\\\evil.local\\\\share\\\\game" }\n'
            '  "1" { "path" "\\\\\\\\?\\\\UNC\\\\evil.local\\\\share\\\\game" }\n'
            '  "2" { "path" "//evil.local/share/game" }\n'
            '  "3" { "path" "..\\\\..\\\\Windows" }\n'
            "}\n",
            encoding="utf-8",
        )
        epic_dir = tmp_path / "EpicUnc"
        epic_dir.mkdir()
        for idx, loc in enumerate(
            (
                r"\\evil.local\share\game",
                r"\\?\UNC\evil.local\share\game",
                "//evil.local/share/game",
                r"..\..\Windows",
            )
        ):
            (epic_dir / f"unc_{idx}.item").write_text(
                json.dumps({"InstallLocation": loc, "LaunchExecutable": "AlanWake2.exe"}),
                encoding="utf-8",
            )

        monkeypatch.setattr(pathlib.Path, "exists", _guard_exists)
        monkeypatch.setattr(pathlib.Path, "is_dir", _guard_is_dir)
        monkeypatch.setattr(pathlib.Path, "resolve", _guard_resolve)
        assert _parse_steam_library_dirs(steam_root) == [steam_root]
        assert scan_epic_manifests(manifests_dir=epic_dir) == []
        monkeypatch.undo()

        smb_hits = [p for p in probed if "evil.local" in p.lower()]
        assert smb_hits == [], f"SMB egress attempted on UNC paths: {smb_hits}"

    @allow_mock("WAIVER-030")
    def test_steam_acf_installdir_unc_smb_rejected_with_zero_stat_egress(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REAL SECURITY ORACLE: Steam ACF installdir UNC path must not trigger OS stat egress."""
        probed: list[str] = []
        orig_resolve = pathlib.Path.resolve
        orig_is_dir = pathlib.Path.is_dir
        orig_exists = pathlib.Path.exists

        def _spy_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            s = str(self)
            probed.append(s)
            if "evil.local" in s.lower():
                raise AssertionError(f"SMB/UNC egress attempted via Path.resolve({s!r})")
            return orig_resolve(self, strict=strict)

        def _spy_is_dir(self: pathlib.Path) -> bool:
            s = str(self)
            probed.append(s)
            if "evil.local" in s.lower():
                raise AssertionError(f"SMB/UNC egress attempted via Path.is_dir({s!r})")
            return orig_is_dir(self)

        def _spy_exists(self: pathlib.Path, **kw: Any) -> bool:
            s = str(self)
            probed.append(s)
            if "evil.local" in s.lower():
                raise AssertionError(f"SMB/UNC egress attempted via Path.exists({s!r})")
            return orig_exists(self, **kw)

        steam_root = tmp_path / "SteamAcfUnc"
        steamapps = steam_root / "steamapps"
        (steamapps / "common").mkdir(parents=True)
        (steamapps / "appmanifest_1888930.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "\\\\\\\\evil.local\\\\share\\\\game" }',
            encoding="utf-8",
        )

        monkeypatch.setattr(pathlib.Path, "resolve", _spy_resolve)
        monkeypatch.setattr(pathlib.Path, "is_dir", _spy_is_dir)
        monkeypatch.setattr(pathlib.Path, "exists", _spy_exists)
        found = scan_steam_libraries(steam_roots=[steam_root])
        monkeypatch.undo()

        assert found == []
        assert not [p for p in probed if "evil.local" in p.lower()]

    @allow_mock("WAIVER-030")
    def test_rockstar_and_registry_unc_smb_rejected_with_zero_stat_egress(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REAL SECURITY ORACLE: UNC paths in Rockstar folders or registry must not stat/egress."""
        del tmp_path
        orig_is_dir = pathlib.Path.is_dir
        orig_exists = pathlib.Path.exists

        def _forbid_unc_is_dir(self: pathlib.Path) -> bool:
            if "evil.local" in str(self).lower():
                raise AssertionError(f"SMB/UNC egress attempted via Path.is_dir({str(self)!r})")
            return orig_is_dir(self)

        def _forbid_unc_exists(self: pathlib.Path, **kw: Any) -> bool:
            if "evil.local" in str(self).lower():
                raise AssertionError(f"SMB/UNC egress attempted via Path.exists({str(self)!r})")
            return orig_exists(self, **kw)

        monkeypatch.setattr(pathlib.Path, "is_dir", _forbid_unc_is_dir)
        monkeypatch.setattr(pathlib.Path, "exists", _forbid_unc_exists)

        unc_path = pathlib.Path(r"\\evil.local\share\game")
        assert scan_rockstar_installs(override_folders={"rdr2": unc_path}) == []

        if sys.platform == "win32":
            class _UncKey:
                def __enter__(self) -> _UncKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            fake_winreg = types.SimpleNamespace(
                HKEY_CURRENT_USER=1,
                HKEY_LOCAL_MACHINE=2,
                OpenKey=lambda _h, _s: _UncKey(),
                QueryValueEx=lambda _k, _v: (r"\\evil.local\share\game", 1),
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
            assert unc_path not in _discover_steam_roots()
            assert scan_rockstar_installs() == []
        monkeypatch.undo()

    def test_game_scanner_symlink_and_junction_loop_safety(self, tmp_path: pathlib.Path) -> None:
        game_dir = tmp_path / "LoopGame"
        (game_dir / "bin").mkdir(parents=True)
        if sys.platform == "win32":
            import _winapi

            _winapi.CreateJunction(str(game_dir), str(game_dir / "loop"))
            _winapi.CreateJunction(str(game_dir), str(game_dir / "bin" / "loop"))
        else:
            os.symlink(game_dir, game_dir / "loop")
            os.symlink(game_dir, game_dir / "bin" / "loop")

        assert _find_matching_exe(game_dir, ("RDR2.exe",)) is None
        (game_dir / "RDR2.exe").write_bytes(b"MZ")
        assert _find_matching_exe(game_dir, ("RDR2.exe",)) == "RDR2.exe"
        found = scan_installed_games(
            steam_roots=[],
            epic_manifests_dir=tmp_path / "none",
            rockstar_folders={"rdr2": game_dir},
        )
        assert len(found) == 1 and found[0].exe_found == "RDR2.exe"
        assert len(GAME_CATALOG) >= 50
