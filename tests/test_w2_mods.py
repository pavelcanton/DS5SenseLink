"""Wave 2 comprehensive hard-oracle security & reliability tests for src/dualsense_bridge/mods/."""

from __future__ import annotations

import asyncio
import gc
import gzip
import hashlib
import io
import json
import os
import pathlib
import socket
import stat
import sys
import threading
import zipfile
from typing import Any

import pytest
from aiohttp import web
from aiohttp.abc import AbstractResolver, ResolveResult
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.mods import installer as installer_mod
from dualsense_bridge.mods._fs_safe import MAX_MANIFEST_BYTES
from dualsense_bridge.mods._http_safe import _SafeIpResolver, is_global_ip_address
from dualsense_bridge.mods._installer_paths import _is_allowed_pf_game_subdir, _safe_rmtree
from dualsense_bridge.mods.catalog import (
    ModCatalog,
    ModCatalogEntry,
    is_windows_reserved_name,
    sanitize_mod_id,
    validate_download_url,
)
from dualsense_bridge.mods.downloader import (
    USER_AGENT,
    AiohttpSafeFetcher,
    HttpResponseData,
    ModDownloader,
    _build_nexus_download_link_url,
    _select_github_assets,
    atomic_write_bytes,
    atomic_write_json,
    parse_sha256_manifest,
    sanitize_filename,
    scrub_windows_paths,
)
from dualsense_bridge.mods.installer import (
    _BLOCKED_ZIP_EXTENSIONS,
    MAX_ZIP_FILES,
    ModInstaller,
    _rollback_changes,
    inspect_zip_members,
    validate_safe_game_dir,
)


def _sample_entry(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "w2_oracle_mod",
        "name": "Wave 2 Oracle Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "owner/repo",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 42,
        "trust": "verified",
        "bridge_mode": "companion",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0",
        "page_url": "https://github.com/owner/repo/releases/tag/v1.0.0",
    }
    base.update(overrides)
    return base


def _sample_nexus_entry(**overrides: object) -> dict[str, object]:
    defaults: dict[str, object] = {
        "id": "w2_nexus_mod",
        "tier": "nexusmods",
        "trust": "nexus_compliant",
        "release_api_url": "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
        "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/660",
    }
    defaults.update(overrides)
    return _sample_entry(**defaults)


def _build_zip(
    entries: dict[str, bytes],
    *,
    raw_infos: list[tuple[zipfile.ZipInfo, bytes]] = (),  # type: ignore[assignment]
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        for info, data in raw_infos:
            zf.writestr(info, data)
    return buf.getvalue()


def _create_link_or_junction(target: pathlib.Path, link: pathlib.Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link)


class _ScriptedFetcher:
    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self._responses = responses
        self.calls: list[tuple[str, dict[str, str]]] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        self.calls.append((url, dict(headers)))
        resp = self._responses.get(url)
        if resp is None:
            return HttpResponseData(404, {}, b"")
        if len(resp.body) > max_bytes:
            raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
        return resp


class _MockResolver(AbstractResolver):
    def __init__(self, ip_list: list[str]) -> None:
        self._ips = ip_list

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_UNSPEC
    ) -> list[ResolveResult]:
        return [
            {
                "hostname": host,
                "host": ip,
                "port": port,
                "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for ip in self._ips
        ]

    async def close(self) -> None:
        return None


# =============================================================================
# A. CATALOG HARDENING ORACLES (A1..A6)
# =============================================================================


@pytest.mark.unit
class TestCatalogW2Oracles:
    def test_a1_tier_exclusive_release_api_url_blocks_nexus_apikey_exfil(self) -> None:
        # allow_github=False excludes GitHub hosts while permitting Nexus API
        assert (
            validate_download_url(
                "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
                allow_github=False,
                allow_nexus_api=True,
            )
            == "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json"
        )
        for gh in (
            "https://github.com/attacker/r/files.json",
            "https://api.github.com/repos/attacker/r/releases/latest",
            "https://objects.githubusercontent.com/attacker/files.json",
        ):
            with pytest.raises(ValueError, match="non-allowlisted"):
                validate_download_url(gh, allow_github=False, allow_nexus_api=True)

        # Tier=nexusmods MUST reject GitHub URLs, queries, fragments, traversal, wrong path
        for bad_nx_api in (
            "https://objects.githubusercontent.com/attacker/files.json",
            "https://github.com/attacker/r/files.json",
            "https://api.github.com/repos/o/r/releases/latest",
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json?x=1",
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json#frag",
            "https://api.nexusmods.com/v1/games/../mods/660/files.json",
            "https://api.nexusmods.com/v1/games/rdr2/mods/abc/files.json",
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/other.json",
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_nexus_entry(release_api_url=bad_nx_api))

        # Tier=github_release MUST target api.github.com with /repos/ and no query/frag/..
        for bad_gh_api in (
            "https://github.com/owner/repo/releases/latest",
            "https://objects.githubusercontent.com/repos/owner/repo",
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
            "https://api.github.com/users/owner",
            "https://api.github.com/repos/owner/repo/releases?per_page=1",
            "https://api.github.com/repos/owner/repo/releases#top",
            "https://api.github.com/repos/owner/../evil/releases",
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(release_api_url=bad_gh_api))

    def test_a2_a3_immutable_games_and_strict_schema_bounds(self) -> None:
        entry = ModCatalogEntry.model_validate(_sample_entry())
        assert isinstance(entry.games, tuple)
        assert entry.games == ("rdr2",)
        with pytest.raises(AttributeError):
            entry.games.append("evil")  # type: ignore[attr-defined]

        # Reject bad games inputs (str, >128, invalid chars)
        too_many_games = [f"g{i}" for i in range(129)]
        for bad_games in ("rdr2", ["bad game"], ["../x"], ["a" * 65], too_many_games):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(games=bad_games))

        # extra="forbid", bool stars, non-bool requires_manual_exec, bounds & control chars
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(_sample_entry(extra_evil=123))
        for bad_stars in (True, False, "10", -1, 10_000_001):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(stars=bad_stars))
        for bad_manual in (1, 0, "true", None):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(requires_manual_exec=bad_manual))
        for field, bad_val in (
            ("name", "   "),
            ("name", "x" * 161),
            ("name", "bad\x00name"),
            ("category", ""),
            ("category", "c" * 65),
            ("repo", ""),
            ("repo", "r" * 161),
            ("version", ""),
            ("version", "v" * 65),
            ("license", ""),
            ("license", "l" * 65),
            ("asset_type", ""),
            ("asset_type", "tar.gz"),
            ("asset_type", "a" * 17),
            ("sha256_asset_pattern", ""),
            ("sha256_asset_pattern", "../SHA256SUMS"),
            ("sha256_asset_pattern", "a/b.sha256"),
            ("sha256_asset_pattern", "a\\b.sha256"),
            ("sha256_asset_pattern", "x" * 129),
            ("notes", "x" * 1001),
            ("notes", "line1\nline2"),
            ("notes", "bad\x7fnote"),
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(**{field: bad_val}))

    def test_a4_a5_strict_https_host_tier_page_url_and_ads_reserved_names(self) -> None:
        # A4: hex/mixed IPv4, leading-zero port, uppercase scheme, C1/Unicode whitespace, >2048
        for bad_url in (
            "https://0x7f.0x00.0x00.0x01/a",
            "https://127.0.0.0x1/a",
            "https://github.com:0443/o/r",
            "HTTPS://github.com/o/r",
            "https://github.com/o\u0085r",
            "https://github.com/o\u00a0r",
            "https://github.com/" + "a" * 2040,
            12345,
        ):
            with pytest.raises(ValueError):
                validate_download_url(bad_url)  # type: ignore[arg-type]

        # Uppercase host with lowercase https:// remains allowed
        assert validate_download_url("https://GITHUB.COM/Org/Repo") == "https://GITHUB.COM/Org/Repo"

        # Tier-constrained page_url
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(_sample_entry(page_url="https://phishing.example/mod"))
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(
                _sample_entry(page_url="https://www.nexusmods.com/rdr2/mods/660")
            )
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(
                _sample_nexus_entry(page_url="https://github.com/owner/repo")
            )
        assert (
            ModCatalogEntry.model_validate(
                _sample_nexus_entry(page_url="https://nexusmods.com/rdr2/mods/660")
            ).tier
            == "nexusmods"
        )

        # A5: NTFS ADS reserved names + non-str guards
        for ads_name in ("CON:foo", "NUL:$DATA", "PRN.txt:Zone.Identifier", "COM1 :stream"):
            assert is_windows_reserved_name(ads_name) is True
        assert is_windows_reserved_name(123) is False
        assert is_windows_reserved_name(None) is False
        with pytest.raises(ValueError, match="must be a string"):
            sanitize_mod_id(123)  # type: ignore[arg-type]

    def test_a6_mod_catalog_immutability_dedup_atomic_reload_and_thread_safety(self) -> None:
        e1 = ModCatalogEntry.model_validate(_sample_entry(id="mod_one"))
        e2 = ModCatalogEntry.model_validate(_sample_entry(id="mod_two"))

        # Mutating caller list cannot desync catalog
        src_list = [e1]
        cat = ModCatalog(src_list)
        src_list.clear()
        assert len(cat.list_entries()) == 1 and cat.get("mod_one").id == "mod_one"

        # Duplicate IDs and non-ModCatalogEntry rejected
        with pytest.raises(ValueError, match="Duplicate mod_id"):
            ModCatalog([e1, e1])
        with pytest.raises(ValueError, match="Expected ModCatalogEntry"):
            ModCatalog(["not-an-entry"])  # type: ignore[list-item]

        # Atomic rollback on failed update_entries
        with pytest.raises(ValueError, match="Duplicate mod_id"):
            cat.update_entries([e2, e2])
        assert [e.id for e in cat.list_entries()] == ["mod_one"]

        # reload_from_raw: corrupt retains previous state; valid swaps atomically
        assert cat.reload_from_raw({"not": "a list"}) is False
        assert cat.reload_from_raw([_sample_entry(id="CON")]) is False
        assert cat.reload_from_raw([_sample_entry(id="dup"), _sample_entry(id="dup")]) is False
        assert [e.id for e in cat.list_entries()] == ["mod_one"]

        assert cat.reload_from_raw([_sample_entry(id="reloaded_mod")]) is True
        assert [e.id for e in cat.list_entries()] == ["reloaded_mod"]

        # Concurrent reader/writer thread safety
        errs: list[Exception] = []

        def _reader() -> None:
            try:
                for _ in range(50):
                    entries = cat.list_entries()
                    assert len(entries) == 1
            except Exception as exc:
                errs.append(exc)

        def _writer() -> None:
            try:
                for i in range(50):
                    cat.update_entries((ModCatalogEntry.model_validate(_sample_entry(id=f"m_{i}")),))
            except Exception as exc:
                errs.append(exc)

        threads = [
            threading.Thread(target=_writer),
            *(threading.Thread(target=_reader) for _ in range(3)),
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert errs == []


# =============================================================================
# B. DOWNLOADER HARDENING ORACLES (B3, B4, B6, B7, B8, B11..B14, B17, B18)
# =============================================================================


@pytest.mark.unit
class TestDownloaderW2Oracles:
    def test_b3_b8_dns_ssrf_guard_private_ips_non2xx_and_no_auto_decompress(self) -> None:
        # Global IP classifier rejects every SSRF / transition / private / CGNAT range
        for bad_ip in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fe80::1%eth0",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:f5ff:fffe",
            "not-an-ip",
        ):
            assert is_global_ip_address(bad_ip) is False, f"Should block {bad_ip}"
        assert is_global_ip_address("93.184.216.34") is True
        assert is_global_ip_address("2606:2800:220:1:248:1893:25c8:1946") is True

        async def _run() -> None:
            # _SafeIpResolver pins public IPs and rejects private/mixed responses
            good_res = _SafeIpResolver(_MockResolver(["93.184.216.34"]))
            resolved = await good_res.resolve("example.com", 443)
            assert resolved[0]["host"] == "93.184.216.34"

            for evil_ips in (["127.0.0.1"], ["93.184.216.34", "10.0.0.5"], ["100.64.0.1"], []):
                bad_res = _SafeIpResolver(_MockResolver(evil_ips))
                with pytest.raises(ValueError, match="Blocked non-global|no addresses"):
                    await bad_res.resolve("rebound.nexus-cdn.com", 443)

            # Live local HTTP server checks: block_private_ips=True vs None, non-2xx, gzip
            seen_accept_enc: list[str] = []

            async def _gzip_ep(req: web.Request) -> web.Response:
                seen_accept_enc.append(req.headers.get("Accept-Encoding", ""))
                gz = gzip.compress(b"A" * 2048)
                return web.Response(body=gz, headers={"Content-Encoding": "gzip"})

            async def _err500(_req: web.Request) -> web.Response:
                return web.Response(status=500, body=b"E" * 4096)

            app = web.Application()
            app.router.add_get("/gz", _gzip_ep)
            app.router.add_get("/err500", _err500)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                port = int(runner.addresses[0][1])
                # block_private_ips=True blocks literal 127.0.0.1 (ModDownloader default!)
                strict_fetcher = AiohttpSafeFetcher(timeout_seconds=5.0, block_private_ips=True)
                with pytest.raises(ValueError, match="Blocked non-global"):
                    await strict_fetcher.get(
                        f"http://127.0.0.1:{port}/gz", headers={}, max_bytes=1024
                    )

                # Default block_private_ips=True blocks loopback, private, DNS->loopback & port 3240
                default_fetcher = AiohttpSafeFetcher(
                    timeout_seconds=5.0, resolver=_MockResolver(["127.0.0.1"])
                )
                with pytest.raises(ValueError, match="Blocked non-global"):
                    await default_fetcher.get("https://127.0.0.1/a", headers={}, max_bytes=1024)
                with pytest.raises(ValueError, match="Blocked non-global"):
                    await default_fetcher.get(
                        f"http://127.0.0.1:{port}/gz", headers={}, max_bytes=1024
                    )
                with pytest.raises(ValueError, match="Blocked non-global"):
                    await default_fetcher.get("http://169.254.169.254/", headers={}, max_bytes=1024)
                with pytest.raises(ValueError, match="Blocked non-global"):
                    await default_fetcher.get("http://rebound.local/a", headers={}, max_bytes=1024)
                with pytest.raises(ValueError, match="3240"):
                    await default_fetcher.get(
                        "http://127.0.0.1:3240/a", headers={}, max_bytes=1024
                    )

                # Explicit block_private_ips=False allows local test server and keeps raw gzip bytes
                local_fetcher = AiohttpSafeFetcher(
                    timeout_seconds=5.0,
                    block_private_ips=False,
                    resolver=_MockResolver(["127.0.0.1"]),
                )
                with pytest.raises(ValueError, match="3240"):
                    await local_fetcher.get(
                        "http://127.0.0.1:3240/a", headers={}, max_bytes=1024
                    )
                r_gz = await local_fetcher.get(
                    f"http://127.0.0.1:{port}/gz", headers={"User-Agent": USER_AGENT}, max_bytes=512
                )
                assert r_gz.status == 200
                assert seen_accept_enc[-1] == "identity"
                assert r_gz.body[:2] == b"\x1f\x8b"  # NOT transparently decompressed!

                # Non-2xx returns empty body immediately without reading 4096 bytes vs max_bytes=64
                r_500 = await local_fetcher.get(
                    f"http://127.0.0.1:{port}/err500", headers={}, max_bytes=64
                )
                assert r_500.status == 500 and r_500.body == b""
            finally:
                await runner.cleanup()

            # Parameter validation
            for bad_t in (0.0, -1.0, float("nan"), float("inf"), True):
                with pytest.raises(ValueError):
                    AiohttpSafeFetcher(timeout_seconds=bad_t)
            for bad_mb in (0, -10, True):
                with pytest.raises(ValueError):
                    await AiohttpSafeFetcher().get(
                        "http://127.0.0.1/a", headers={}, max_bytes=bad_mb
                    )
                with pytest.raises(ValueError):
                    ModDownloader(max_bytes=bad_mb)

            # ModDownloader default fetcher enforces block_private_ips=True
            dl_default = ModDownloader()
            assert isinstance(dl_default._fetcher, AiohttpSafeFetcher)
            assert dl_default._fetcher._block_private_ips is True

        asyncio.run(_run())

    def test_b4_b12_nexus_apikey_host_pin_validation_and_link_url_builder(
        self, tmp_path: pathlib.Path
    ) -> None:
        dl = ModDownloader(
            ModCatalog(), staging_root=tmp_path / "stage", fetcher=_ScriptedFetcher({})
        )

        # B4: _fetch_allowlisted rejects sending apikey to any GitHub host
        async def _run_b4() -> None:
            for non_nx in (
                "https://github.com/o/r/files.json",
                "https://api.github.com/repos/o/r/files.json",
                "https://objects.githubusercontent.com/files.json",
            ):
                with pytest.raises(ValueError, match="non-allowlisted"):
                    await dl._fetch_allowlisted(
                        non_nx,
                        headers={"ApiKey": "SECRET_KEY_123"},
                        max_bytes=1024,
                        allow_github=True,
                        allow_nexus_api=True,
                    )

            # B12: invalid nexus_api_key characters never echoed in error message
            for bad_key in ("key\u2603secret", "key\r\nX-Inject: 1", "k" * 257):
                with pytest.raises(ValueError, match="Invalid NexusMods API key") as exc_info:
                    await dl.download_mod("nexus_rdr2_ps_icons", nexus_api_key=bad_key)
                assert bad_key not in str(exc_info.value)

        asyncio.run(_run_b4())

        # B12: _build_nexus_download_link_url replaces only trailing /files.json
        assert (
            _build_nexus_download_link_url(
                "https://api.nexusmods.com/v1/games/files.json_game/mods/9/files.json", 42
            )
            == "https://api.nexusmods.com/v1/games/files.json_game/mods/9/files/42/download_link.json"
        )
        for bad_u in (
            "https://api.nexusmods.com/v1/games/rdr2/mods/9/files.json?a=1",
            "https://api.nexusmods.com/v1/games/rdr2/mods/9/files.json#x",
            "https://api.nexusmods.com/v1/games/rdr2/mods/9/other.json",
        ):
            with pytest.raises(ValueError, match="Invalid NexusMods release_api_url"):
                _build_nexus_download_link_url(bad_u, 42)

    @allow_mock("WAIVER-089")
    def test_b6_b7_b8_b14_atomic_write_readonly_ext_preserve_offload_and_weakref(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # B6: atomic_write_bytes overwrites read-only file, cleans .tmp on BaseException, caps stem
        long_dest = tmp_path / ("s" * 100 + ".bin")
        long_dest.write_bytes(b"old")
        long_dest.chmod(stat.S_IREAD)
        try:
            atomic_write_bytes(long_dest, b"new-content")
            assert long_dest.read_bytes() == b"new-content"
        finally:
            long_dest.chmod(stat.S_IWRITE | stat.S_IREAD)

        monkeypatch.setattr(
            os, "replace", lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt("abort"))
        )
        with pytest.raises(KeyboardInterrupt):
            atomic_write_bytes(tmp_path / "ki.bin", b"abc")
        monkeypatch.undo()
        assert list(tmp_path.glob("*.tmp")) == []

        # B7: sanitize_filename preserves extension when truncating >128 chars
        long_exe = sanitize_filename("a" * 130 + ".exe")
        assert len(long_exe) == 128 and long_exe.endswith(".exe")
        long_zip = sanitize_filename("b" * 140 + ".zip")
        assert len(long_zip) == 128 and long_zip.endswith(".zip")
        assert len(sanitize_filename("c" * 200)) == 128

        # B7 + B8 + B14: non-.zip asset sets requires_manual_exec=True, runs off event loop, weakref
        entry = ModCatalogEntry.model_validate(_sample_entry(asset_type="bin"))
        dl_url = "https://objects.githubusercontent.com/bucket/" + "x" * 130 + ".scr"
        payload = b"PAYLOAD_BYTES"
        sha = hashlib.sha256(payload).hexdigest()
        fetcher = _ScriptedFetcher(
            {
                entry.release_api_url: HttpResponseData(
                    200,
                    {},
                    json.dumps(
                        {
                            "assets": [
                                {
                                    "name": "x" * 130 + ".scr",
                                    "browser_download_url": dl_url,
                                    "digest": f"sha256:{sha}",
                                }
                            ]
                        }
                    ).encode(),
                ),
                dl_url: HttpResponseData(200, {}, payload),
            }
        )
        dl = ModDownloader(ModCatalog((entry,)), staging_root=tmp_path / "st", fetcher=fetcher)
        main_tid = threading.get_ident()
        stage_tids: list[int] = []
        orig_write = dl._write_staged_artifact

        def _spy_write(**kwargs: Any) -> Any:
            stage_tids.append(threading.get_ident())
            return orig_write(**kwargs)

        monkeypatch.setattr(dl, "_write_staged_artifact", _spy_write)
        rec = asyncio.run(dl.download_mod(entry.id))
        assert rec.filename.endswith(".scr") and rec.requires_manual_exec is True
        assert stage_tids and stage_tids[0] != main_tid

        # WeakValueDictionary reclaims idle lock
        gc.collect()
        assert len(dl._mod_locks) == 0

    def test_b11_b13_b17_b18_manifest_conflict_utf8_sidecar_list_staged_and_scrub(
        self, tmp_path: pathlib.Path
    ) -> None:
        h1 = "a" * 64
        h2 = "b" * 64

        # B11: Conflicting digests for same basename raise ValueError
        with pytest.raises(ValueError, match="Conflicting SHA-256"):
            parse_sha256_manifest(f"{h1}  x86/mod.zip\n{h2}  x64/mod.zip\n", "mod.zip")
        # Identical duplicate digests are fine
        assert parse_sha256_manifest(f"{h1}  x86/mod.zip\n{h1}  x64/mod.zip\n", "mod.zip") == h1

        # B11: Invalid UTF-8 bytes in checksum sidecar rejected (no errors="ignore" splicing!)
        entry = ModCatalogEntry.model_validate(_sample_entry(sha256_asset_pattern=".sha256"))
        bad_chk_url = "https://objects.githubusercontent.com/mod.zip.sha256"
        dl_url = "https://objects.githubusercontent.com/mod.zip"
        bad_utf8 = b"a" * 32 + b"\x80" + b"a" * 32 + b"  mod.zip\n"
        dl_bad_utf8 = ModDownloader(
            ModCatalog((entry,)),
            staging_root=tmp_path / "u8",
            fetcher=_ScriptedFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "assets": [
                                    {"name": "mod.zip", "browser_download_url": dl_url},
                                    {"name": "mod.zip.sha256", "browser_download_url": bad_chk_url},
                                ]
                            }
                        ).encode(),
                    ),
                    bad_chk_url: HttpResponseData(200, {}, bad_utf8),
                }
            ),
        )
        with pytest.raises(ValueError, match="not valid UTF-8"):
            asyncio.run(dl_bad_utf8.download_mod(entry.id))

        # B17: Exact .sha256 preferred over .sig/.asc/other sidecars + native digest cross-check
        _, chosen_chk = _select_github_assets(
            entry,
            [
                {"name": "mod.zip"},
                {"name": "mod.zip.sha256.sig"},
                {"name": "mod.zip.sha256.txt"},
                {"name": "mod.zip.sha256"},
            ],
        )
        assert chosen_chk is not None and chosen_chk["name"] == "mod.zip.sha256"

        dl_disagree = ModDownloader(
            ModCatalog((entry,)),
            staging_root=tmp_path / "dis",
            fetcher=_ScriptedFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "assets": [
                                    {
                                        "name": "mod.zip",
                                        "browser_download_url": dl_url,
                                        "digest": f"sha256:{h1}",
                                    },
                                    {"name": "mod.zip.sha256", "browser_download_url": bad_chk_url},
                                ]
                            }
                        ).encode(),
                    ),
                    bad_chk_url: HttpResponseData(200, {}, f"{h2}  mod.zip\n".encode()),
                }
            ),
        )
        with pytest.raises(ValueError, match="disagrees with GitHub asset digest"):
            asyncio.run(dl_disagree.download_mod(entry.id))

        # B13: list_staged skips oversized (>256 KiB) & junction/symlink manifests
        stage = tmp_path / "list_stage"
        (stage / "good").mkdir(parents=True)
        atomic_write_json(stage / "good" / "stage_manifest.json", {"mod_id": "good"})
        (stage / "huge").mkdir(parents=True)
        (stage / "huge" / "stage_manifest.json").write_text(
            '{"mod_id":"huge","pad":"' + "x" * (MAX_MANIFEST_BYTES + 10) + '"}', encoding="utf-8"
        )
        outside = tmp_path / "outside_manifest"
        outside.mkdir()
        atomic_write_json(outside / "stage_manifest.json", {"mod_id": "escaped"})
        _create_link_or_junction(outside, stage / "escaped_link")
        listed = ModDownloader(ModCatalog(), staging_root=stage).list_staged()
        assert [r["mod_id"] for r in listed] == ["good"]

        # B18: scrub_windows_paths forward-slash UNC, C1/Unicode line breaks, max_len < 3
        scrubbed = scrub_windows_paths("See //corp-srv/share/secret.txt and https://github.com/a/b")
        assert "corp-srv" not in scrubbed and "<path>" in scrubbed
        assert "https://github.com/a/b" in scrubbed
        assert scrub_windows_paths("a\x85\u2028\u2029b") == "a b"
        assert scrub_windows_paths("abcdef", max_len=2) == "ab"
        assert scrub_windows_paths("abcdef", max_len=3) == "abc"
        assert scrub_windows_paths("abcdef", max_len=0) == ""


# =============================================================================
# C. INSTALLER HARDENING ORACLES (B1, B2, B5, B9, B10, B13, B15, B16, B19)
# =============================================================================


@pytest.mark.unit
class TestInstallerW2Oracles:
    @allow_mock("WAIVER-089")
    def test_b1_nt_namespace_drive_relative_and_python_roots_blocked(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Zero SMB egress on \??\UNC\...
        orig_resolve = pathlib.Path.resolve

        def _guard_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            if "evil.local" in str(self).lower():
                raise AssertionError(f"SMB egress attempted: {self}")
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(pathlib.Path, "resolve", _guard_resolve)
        for bad in (
            pathlib.Path(r"\??\C:\Windows"),
            pathlib.Path("/??/C:/Windows"),
            pathlib.Path(r"\??\UNC\evil.local\share"),
            pathlib.Path("C:Windows"),
            pathlib.Path("C:foo"),
            pathlib.Path(str(tmp_path) + "\x1f"),
            pathlib.Path(sys.prefix),
            pathlib.Path(sys.base_prefix),
            pathlib.Path(sys.executable).resolve().parent,
        ):
            with pytest.raises(ValueError):
                validate_safe_game_dir(bad)
        monkeypatch.undo()

    def test_b2_staging_and_backup_junction_escapes_blocked(self, tmp_path: pathlib.Path) -> None:
        staging = tmp_path / "stage"
        backups = tmp_path / "bkp"
        game = tmp_path / "Game"
        outside_stage = tmp_path / "outside_stage"
        outside_bkp = tmp_path / "outside_bkp"
        for d in (staging, backups, game, outside_stage, outside_bkp):
            d.mkdir()
        sentinel = outside_bkp / "important.txt"
        sentinel.write_text("DO_NOT_DELETE", encoding="utf-8")

        _create_link_or_junction(outside_stage, staging / "esc_stage")
        _create_link_or_junction(outside_bkp, backups / "esc_bkp")

        inst = ModInstaller(staging_root=staging, backup_root=backups)
        good_zip = _build_zip({"mod.ini": b"ok=1"})

        with pytest.raises(ValueError, match="symlink/junction"):
            inst.stage_local_zip("esc_stage", "a.zip", good_zip)
        assert list(outside_stage.iterdir()) == []

        inst.stage_local_zip("esc_bkp", "a.zip", good_zip)
        with pytest.raises(ValueError, match="symlink/junction"):
            inst.install_staged_zip("esc_bkp", game)
        assert sentinel.read_text(encoding="utf-8") == "DO_NOT_DELETE"

        with pytest.raises(ValueError, match="symlink/junction"):
            _safe_rmtree(backups / "esc_bkp")
        assert sentinel.exists()

        # backup/<id>/files junction escape blocked during rollback
        bkp_files_j = backups / "j_files"
        bkp_files_j.mkdir()
        _create_link_or_junction(outside_bkp, bkp_files_j / "files")
        with pytest.raises(ValueError, match="symlink/junction"):
            _rollback_changes(game.resolve(), bkp_files_j / "files", [], ["important.txt"])

    @allow_mock("WAIVER-089")
    def test_b5_post_extract_manifest_failure_baseexception_and_stale_backup_cleanup(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        staging = tmp_path / "stage"
        backups = tmp_path / "bkp"
        game = tmp_path / "Game"
        game.mkdir()
        (game / "orig.ini").write_bytes(b"ORIG")

        inst = ModInstaller(staging_root=staging, backup_root=backups)
        inst.stage_local_zip("m5", "m5.zip", _build_zip({"orig.ini": b"NEW", "sub/a.ini": b"A"}))

        # BUG-013: Unattributed orphaned backup files (not in ZIP, no pending_install.json)
        # must be rejected to prevent cross-game contamination; empty/stale non-backup dirs clear.
        stale_file = backups / "m5" / "files" / "stale.ini"
        stale_file.parent.mkdir(parents=True)
        stale_file.write_bytes(b"STALE")
        stale_file.chmod(stat.S_IREAD)
        with pytest.raises(ValueError, match="Orphaned backup"):
            inst.install_staged_zip("m5", game)
        stale_file.chmod(stat.S_IWRITE)
        stale_file.unlink()
        stale_marker = backups / "m5" / "stale.tmp"
        stale_marker.write_bytes(b"STALE")
        stale_marker.chmod(stat.S_IREAD)

        # Post-extraction install_manifest.json write fails with KeyboardInterrupt -> full rollback!
        orig_write_json = installer_mod.atomic_write_json

        def _abort_on_install_manifest(path: pathlib.Path, data: dict[str, object]) -> None:
            if path.name == "install_manifest.json":
                raise KeyboardInterrupt("disk abort")
            orig_write_json(path, data)

        monkeypatch.setattr(installer_mod, "atomic_write_json", _abort_on_install_manifest)
        with pytest.raises(KeyboardInterrupt):
            inst.install_staged_zip("m5", game)
        monkeypatch.undo()

        assert (game / "orig.ini").read_bytes() == b"ORIG"
        assert not (game / "sub").exists()
        assert not (backups / "m5").exists()
        assert list(game.rglob("*.tmp")) == []

    def test_b9_b15_b16_zip_reparse_posix_modes_dir_validation_depth_ext_and_unicode(
        self, tmp_path: pathlib.Path
    ) -> None:
        inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
        target = (tmp_path / "Game").resolve()
        target.mkdir()

        # Invalid max_uncompressed_bytes rejected
        for bad_cap in (0, -1, True):
            with pytest.raises(ValueError, match="max_uncompressed_bytes"):
                ModInstaller(max_uncompressed_bytes=bad_cap)
            with (
                zipfile.ZipFile(io.BytesIO(_build_zip({"a.ini": b"1"})), "r") as zf,
                pytest.raises(ValueError, match="max_uncompressed_bytes"),
            ):
                inspect_zip_members(zf, target, max_uncompressed_bytes=bad_cap)

        # Windows reparse point (0x0400), POSIX FIFO, POSIX S_IFDIR on file, bad dir entry
        rp_info = zipfile.ZipInfo("rp.ini")
        rp_info.external_attr = 0x0400
        fifo_info = zipfile.ZipInfo("pipe.ini")
        fifo_info.external_attr = (stat.S_IFIFO | 0o644) << 16
        dir_as_file = zipfile.ZipInfo("fake_dir")
        dir_as_file.external_attr = (stat.S_IFDIR | 0o755) << 16
        bad_dir = zipfile.ZipInfo("../escape_dir/")
        nonempty_dir = zipfile.ZipInfo("sub/")

        for raw_infos in (
            [(rp_info, b"x")],
            [(fifo_info, b"x")],
            [(dir_as_file, b"x")],
            [(bad_dir, b""), (zipfile.ZipInfo("ok.ini"), b"1")],
            [(nonempty_dir, b"DIR_DATA"), (zipfile.ZipInfo("ok.ini"), b"1")],
        ):
            raw = _build_zip({}, raw_infos=raw_infos)
            with pytest.raises(ValueError):
                inst.stage_local_zip("bad_info", "b.zip", raw)

        # Path depth > 32, component > 128, relpath > 200
        deep_path = "/".join(f"d{i}" for i in range(33)) + "/a.ini"
        long_comp = "a" * 129 + ".ini"
        long_rel = "/".join(["a" * 40] * 5) + "/x.ini"
        for bad_path in (deep_path, long_comp, long_rel):
            with pytest.raises(ValueError, match="max depth|max length"):
                inst.stage_local_zip("bad_len", "b.zip", _build_zip({bad_path: b"1"}))

        # B15: Expanded dangerous extensions blocked while .dll and .asi stay allowed
        for new_ext in (
            ".msp", ".mst", ".msix", ".msixbundle", ".appx", ".ps1xml", ".inf",
            ".ocx", ".sys", ".drv", ".pyc", ".pyd", ".vhd", ".vhdx", ".iso", ".img", ".xbap",
        ):
            assert new_ext in _BLOCKED_ZIP_EXTENSIONS
            with pytest.raises(ValueError, match="Dangerous executable"):
                inst.stage_local_zip("ext_mod", "e.zip", _build_zip({f"x{new_ext}": b"X"}))
        assert inst.stage_local_zip("ok_dll", "ok.zip", _build_zip({"d.dll": b"D", "m.asi": b"A"}))

        # B16: Unicode NFC/NFD and casefold collisions blocked
        for col_map in (
            {"s.ini": b"1", "\u017f.ini": b"2"},
            {"strasse.ini": b"1", "stra\u00dfe.ini": b"2"},
            {"caf\u00e9.ini": b"1", "cafe\u0301.ini": b"2"},
        ):
            with pytest.raises(ValueError, match="Duplicate or case-colliding"):
                inst.stage_local_zip("uni_col", "u.zip", _build_zip(col_map))

    @allow_mock("WAIVER-089")
    def test_b10_b13_b19_prevalidate_uninstall_zero_smb_sha_verify_list_and_collisions(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        staging = tmp_path / "st"
        backups = tmp_path / "bk"
        game = tmp_path / "Game"
        game.mkdir()
        keep = game / "good.ini"
        keep.write_bytes(b"KEEP_ME")
        inst = ModInstaller(staging_root=staging, backup_root=backups)

        # B10: Tampered uninstall manifest MUST fail BEFORE deleting good.ini
        t_dir = backups / "tampered_preval"
        t_dir.mkdir(parents=True)
        atomic_write_json(
            t_dir / "install_manifest.json",
            {
                "target_dir": str(game),
                "created_files": ["../escape.ini", "good.ini"],
                "backed_up_files": [],
            },
        )
        with pytest.raises(ValueError, match="Zip-Slip"):
            inst.uninstall_mod("tampered_preval")
        assert keep.read_bytes() == b"KEEP_ME"  # NOT deleted!

        # Non-string entries & >MAX_ZIP_FILES rejected
        atomic_write_json(
            t_dir / "install_manifest.json",
            {"target_dir": str(game), "created_files": [123], "backed_up_files": []},
        )
        with pytest.raises(ValueError, match="Corrupt install manifest file lists"):
            inst.uninstall_mod("tampered_preval")

        atomic_write_json(
            t_dir / "install_manifest.json",
            {
                "target_dir": str(game),
                "created_files": [f"f{i}.ini" for i in range(MAX_ZIP_FILES + 1)],
                "backed_up_files": [],
            },
        )
        with pytest.raises(ValueError, match="max file count"):
            inst.uninstall_mod("tampered_preval")

        # B10: _find_staged_zip blocks UNC staged_path with ZERO SMB egress
        unc_dir = staging / "unc_mod"
        unc_dir.mkdir(parents=True)
        atomic_write_json(
            unc_dir / "stage_manifest.json",
            {"staged_path": r"\\evil.local\share\mod.zip"},
        )
        orig_resolve = pathlib.Path.resolve
        monkeypatch.setattr(
            pathlib.Path,
            "resolve",
            lambda self, strict=False: (
                (_ for _ in ()).throw(AssertionError(f"SMB egress on {self}"))
                if "evil.local" in str(self).lower()
                else orig_resolve(self, strict=strict)
            ),
        )
        with pytest.raises(ValueError, match="UNC or device"):
            inst.install_staged_zip("unc_mod", game)
        monkeypatch.undo()

        # B10: Blocks glob("*.zip") fallback when requires_manual_exec=True or non-zip staged_path
        man_dir = staging / "manual_mod"
        man_dir.mkdir(parents=True)
        (man_dir / "stray.zip").write_bytes(_build_zip({"a.ini": b"1"}))
        atomic_write_json(
            man_dir / "stage_manifest.json",
            {"requires_manual_exec": True, "staged_path": str(man_dir / "stray.zip")},
        )
        with pytest.raises(ValueError, match="requires manual installation"):
            inst.install_staged_zip("manual_mod", game)

        nonzip_dir = staging / "nonzip_missing"
        nonzip_dir.mkdir(parents=True)
        (nonzip_dir / "stray.zip").write_bytes(_build_zip({"a.ini": b"1"}))
        atomic_write_json(
            nonzip_dir / "stage_manifest.json",
            {"requires_manual_exec": False, "staged_path": str(nonzip_dir / "missing.exe")},
        )
        with pytest.raises(ValueError, match="not a .zip archive"):
            inst.install_staged_zip("nonzip_missing", game)

        # B10: Staged ZIP SHA-256 verification catches post-staging tampering
        inst.stage_local_zip("tamper_zip", "ok.zip", _build_zip({"ok.ini": b"1"}))
        (staging / "tamper_zip" / "ok.zip").write_bytes(_build_zip({"ok.ini": b"TAMPERED"}))
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            inst.install_staged_zip("tamper_zip", game)

        # B13: list_installed skips oversized (>256 KiB) & junction manifests
        (backups / "huge_inst").mkdir(parents=True)
        (backups / "huge_inst" / "install_manifest.json").write_text(
            '{"mod_id":"huge","pad":"' + "x" * (MAX_MANIFEST_BYTES + 10) + '"}', encoding="utf-8"
        )
        outside = tmp_path / "out_inst"
        outside.mkdir()
        atomic_write_json(outside / "install_manifest.json", {"mod_id": "escaped"})
        _create_link_or_junction(outside, backups / "esc_inst")
        assert all(m.get("mod_id") not in ("huge", "escaped") for m in inst.list_installed())

        # B19: Explicit ValueError on file/dir collision & POSIX case-insensitive PF check
        col_game = tmp_path / "ColGame"
        (col_game / "dir_slot").mkdir(parents=True)
        (col_game / "file_slot").write_bytes(b"F")
        inst.stage_local_zip("col_dir", "c1.zip", _build_zip({"dir_slot": b"FILE"}))
        with pytest.raises(ValueError, match="target is a directory"):
            inst.install_staged_zip("col_dir", col_game)
        inst.stage_local_zip("col_file", "c2.zip", _build_zip({"file_slot/sub.ini": b"FILE"}))
        with pytest.raises(ValueError, match="ancestor path is a file"):
            inst.install_staged_zip("col_file", col_game)

        assert (
            _is_allowed_pf_game_subdir(
                os.sep.join(["c:", "program files (x86)", "Steam", "SteamApps", "Common", "RDR2"]),
                os.sep.join(["c:", "program files (x86)"]),
            )
            is True
        )

    @allow_mock("WAIVER-089")
    def test_r3_step3_debate_regressions_catalog_http_fs_and_installer(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # R3-A5: Lone UTF-16 surrogates rejected in ModCatalogEntry; \r/\n rejected on id/sha256
        for field, val in (
            ("notes", "ok\ud800bad"),
            ("name", "ok\udfffbad"),
            ("id", "\nedge_mod\r"),
            ("pinned_sha256", "\n" + "a" * 64 + "\r"),
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(**{field: val}))
        with pytest.raises(ValueError, match="control or surrogate"):
            sanitize_mod_id("\nmod_x\r")

        # R3-A6: Bare trailing ?/#, ;, %252e, //, and non-release /repos/ GitHub paths rejected
        for bad_nx in (
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json?",
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json#",
            "https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json;x=1",
            "https://api.nexusmods.com/v1/games/rdr2//mods/660/files.json",
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_nexus_entry(release_api_url=bad_nx))
        for bad_gh in (
            "https://api.github.com/repos/",
            "https://api.github.com/repos/owner/repo/contents/evil.json",
            "https://api.github.com/repos/owner/repo/releases/latest?",
            "https://api.github.com/repos/owner/repo/releases/latest#",
            "https://api.github.com/repos/owner/repo/releases/tags/%252e%252e",
            "https://api.github.com/repos/owner/repo//releases/latest",
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry(release_api_url=bad_gh))

        # R3-B2: IPv6 Site-Local fec0::/10 and ORCHIDv2 2001:20::/28 blocked
        assert is_global_ip_address("fec0::1") is False
        assert is_global_ip_address("2001:20::1") is False

        # R3-B3: Invalid headers fail BEFORE _build_connector (no leaked TCPConnector)
        fetcher = AiohttpSafeFetcher(timeout_seconds=5.0, block_private_ips=True)
        built = {"count": 0}
        orig_build = fetcher._build_connector

        def _spy_build(url: str, block_private: bool) -> Any:
            built["count"] += 1
            return orig_build(url, block_private)

        monkeypatch.setattr(fetcher, "_build_connector", _spy_build)
        bad_headers: Any = None
        with pytest.raises(TypeError):
            asyncio.run(fetcher.get("https://github.com/a", headers=bad_headers, max_bytes=128))
        assert built["count"] == 0
        monkeypatch.undo()

        # R3-B5: Forward-slash UNC with spaces scrubbed while preserving trailing https:// URL
        unc_sp = scrub_windows_paths("Error at //corp/share/my folder/secret.txt")
        assert unc_sp == "Error at <path>"
        unc_url = scrub_windows_paths("See //corp/share/my folder/a.txt and https://github.com/a")
        assert "corp" not in unc_url and "my folder" not in unc_url
        assert "https://github.com/a" in unc_url

        # R3-B1: Rollback failure preserves backup_dir/files/orig.ini and keeps primary error
        st = tmp_path / "r3_st"
        bk = tmp_path / "r3_bk"
        game = tmp_path / "r3_game"
        game.mkdir()
        (game / "orig.ini").write_bytes(b"ORIGINAL_DATA")
        inst = ModInstaller(staging_root=st, backup_root=bk)
        inst.stage_local_zip("r3_mod", "r3.zip", _build_zip({"orig.ini": b"MODDED_DATA"}))

        orig_write_json = installer_mod.atomic_write_json

        def _fail_install_manifest_disk_full(path: pathlib.Path, data: dict[str, object]) -> None:
            if path.name == "install_manifest.json":
                raise OSError("manifest disk full")
            orig_write_json(path, data)

        monkeypatch.setattr(installer_mod, "atomic_write_json", _fail_install_manifest_disk_full)
        monkeypatch.setattr(
            installer_mod,
            "_rollback_changes",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("AV locked orig.ini")),
        )
        with pytest.raises(OSError, match="manifest disk full"):
            inst.install_staged_zip("r3_mod", game)
        monkeypatch.undo()
        assert (bk / "r3_mod" / "files" / "orig.ini").read_bytes() == b"ORIGINAL_DATA"

        # Cleanup error after successful rollback never masks primary exception
        game2 = tmp_path / "r3_game2"
        game2.mkdir()
        (game2 / "orig.ini").write_bytes(b"ORIG2")
        inst.stage_local_zip("r3_mod2", "r3.zip", _build_zip({"orig.ini": b"MOD2"}))

        def _fail_install_manifest_primary(path: pathlib.Path, data: dict[str, object]) -> None:
            if path.name == "install_manifest.json":
                raise OSError("primary manifest fail")
            orig_write_json(path, data)

        monkeypatch.setattr(installer_mod, "atomic_write_json", _fail_install_manifest_primary)
        monkeypatch.setattr(
            installer_mod,
            "_safe_rmtree",
            lambda *_a: (_ for _ in ()).throw(OSError("cleanup permission denied")),
        )
        with pytest.raises(OSError, match="primary manifest fail"):
            inst.install_staged_zip("r3_mod2", game2)
        monkeypatch.undo()
        assert (game2 / "orig.ini").read_bytes() == b"ORIG2"

        # R3-B4: Pre-validate target.is_dir() on backed_up_files before deleting created_files
        game3 = tmp_path / "r3_game3"
        game3.mkdir()
        (game3 / "created.ini").write_bytes(b"CREATED_KEEP")
        (game3 / "orig.ini").mkdir()  # Replaced original file slot with a directory!
        bkp3 = bk / "r3_uninstall_dir"
        (bkp3 / "files").mkdir(parents=True)
        (bkp3 / "files" / "orig.ini").write_bytes(b"BKP")
        atomic_write_json(
            bkp3 / "install_manifest.json",
            {
                "target_dir": str(game3),
                "created_files": ["created.ini"],
                "backed_up_files": ["orig.ini"],
            },
        )
        with pytest.raises(ValueError, match="target is a directory"):
            inst.uninstall_mod("r3_uninstall_dir")
        assert (game3 / "created.ini").read_bytes() == b"CREATED_KEEP"
