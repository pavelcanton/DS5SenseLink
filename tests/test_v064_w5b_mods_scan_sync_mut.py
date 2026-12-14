"""Wave 5B Track 2 regression tests (F2-06..F4-09) & AST mutation-killing unit suite.

Covers:
- F2-06: Custom folder scanner <GameDir>/Content & Content/Binaries/Win64 + mixed-dir deep subpaths.
- F2-07: /api/easy/autostart 503 error mapping, smart-install fresh status + atomic_update game_id,
         atomic_reinstall_staged_zip token cleanup on tx_cleanup_ok=False, .com domain doc fix.
- F2-08: GET /api/doctor/export?format=json vs ?format=markdown payload distinction.
- F3-07: ctl overlay-url allowlist sync with overlay.js (strip/glass/minimal/25/100/85/115).
- F3-09: web/client.py _safe_write Unicode fallback & get_doctor 404-only fallback.
- F4-09: Canonical target_label in /api/mods/preview & documented top-level junction policy.
- AST Mutation Killers:
  - Group 1: ALL 12 REAL_TEST_GAP mutants in mods/installer.py + siblings.
  - Group 4: ALL 11 REAL_TEST_GAP mutants in core/catalog_sync.py.
  - Group 5: ALL 12 REAL_TEST_GAP mutants in core/game_scanner.py + siblings.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import pathlib
import sys
import zipfile
from collections.abc import AsyncIterator, Coroutine
from typing import Any, TypeVar
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core import catalog_sync as cs
from dualsense_bridge.core import game_scanner as gs
from dualsense_bridge.core._launcher_scanners import (
    InstalledGame,
    _extract_epic_launch_exe,
    _iter_vdf_tokens,
    _parse_xml_tag_attrs,
    _read_vdf_quoted,
    _resolve_steam_game_dir,
)
from dualsense_bridge.core._runtime import _easy_prefs
from dualsense_bridge.core._scan_policy import (
    _is_protected_env_root,
    _list_safe_child_dirs,
    validate_safe_scan_dir,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameMetadata
from dualsense_bridge.mods import _installer_health as ih
from dualsense_bridge.mods import _installer_paths as ip
from dualsense_bridge.mods import _installer_update_tx as utx
from dualsense_bridge.mods import installer as inst_mod
from dualsense_bridge.mods._fs_safe import atomic_write_json
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import HttpResponseData, ModDownloader
from dualsense_bridge.mods.installer import MAX_ZIP_FILES, ModInstaller, validate_safe_game_dir
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import client as wc
from dualsense_bridge.web import routes_easy
from dualsense_bridge.web.server import create_web_app

_T = TypeVar("_T")


def _run(coro: Coroutine[Any, Any, _T]) -> _T:
    return asyncio.run(coro)


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _create_dir_link(target: pathlib.Path, link_path: pathlib.Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link_path))
    else:
        link_path.symlink_to(target, target_is_directory=True)


def _sample_game_meta(game_id: str, exe_name: str, title: str | None = None) -> GameMetadata:
    return GameMetadata(
        game_id=game_id,
        title=title or game_id,
        exe_names=(exe_name,),
        profile_id="default",
        passthrough_mode="profile",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="test",
        category="Action",
    )


def _sample_mod_entry(
    mod_id: str = "demo_mod",
    *,
    version: str = "1.0.0",
    asset_type: str = "zip",
    release_api_url: str = "https://api.github.com/repos/owner/demo/releases/tags/v1.0.0",
    pinned_sha256: str | None = None,
    games: tuple[str, ...] = ("rdr2",),
) -> ModCatalogEntry:
    return ModCatalogEntry(
        id=mod_id,
        name=f"Mod {mod_id}",
        category="game_mod",
        repo="owner/demo",
        license="MIT",
        stars=10,
        trust="community",
        games=games,
        tier="github_release",
        bridge_mode="direct_hid_yield",
        version=version,
        asset_type=asset_type,
        release_api_url=release_api_url,
        page_url="https://github.com/owner/demo/releases/tag/v1.0.0",
        pinned_sha256=pinned_sha256,
    )


class _StaticModFetcher:
    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        self.calls.append(url)
        if url not in self.responses:
            raise AssertionError(f"Unexpected mod fetch URL: {url}")
        return self.responses[url]


@allow_mock("WAIVER-076")
def _make_isolated_web_app(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    catalog_entries: list[ModCatalogEntry] | None = None,
    fetcher: _StaticModFetcher | None = None,
) -> tuple[DualSenseWorkbenchEngine, aiohttp.web.Application, ModDownloader, ModInstaller]:
    data_dir = tmp_path / "data"
    cat_dir = data_dir / "catalogs"
    cat_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(data_dir))
    monkeypatch.setattr(_easy_prefs, "default_catalogs_dir", lambda: cat_dir)
    tx = MockDualSenseTransport()
    tx.open()
    engine = DualSenseWorkbenchEngine(
        tx,
        profile_dir=data_dir / "profiles",
        explicit_mock=True,
    )
    engine.get_auto_chains()._prefs_path = data_dir / "easy_prefs.json"
    mgr = cs.CatalogManager(catalogs_dir=cat_dir)
    cat = ModCatalog(catalog_entries) if catalog_entries is not None else ModCatalog(mgr.mods)
    staging = data_dir / "mods_staging"
    backups = data_dir / "mods_backups"
    staging.mkdir(parents=True, exist_ok=True)
    backups.mkdir(parents=True, exist_ok=True)
    dl = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
    inst = ModInstaller(staging_root=staging, backup_root=backups)
    app = create_web_app(
        engine,
        catalog_manager=mgr,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
    )
    if catalog_entries is not None:
        cat.update_entries(catalog_entries)
    return engine, app, dl, inst


async def _csrf_headers(
    client: TestClient[aiohttp.web.Request, aiohttp.web.Application],
) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    token = (await resp.json())["data"]["csrf_token"]
    return {"X-CSRF-Token": str(token), "Sec-Fetch-Site": "same-origin"}


# ===========================================================================
# 1. Regression Tests for Mandatory Fixes F2-06 .. F4-09
# ===========================================================================


@pytest.mark.unit
def test_f2_06_custom_scanner_content_layouts_and_mixed_dir_subpaths(
    tmp_path: pathlib.Path,
) -> None:
    """F2-06: Discover <Game>/Content/<exe>, <Game>/Content/Binaries/Win64/<exe>, & mixed d1/d2."""
    scan_root = tmp_path / "CustomGames"
    # Xbox/GamePass-style Content/<game>.exe & Content/Binaries/Win64/<game>.exe
    g_content = scan_root / "HaloGame" / "Content"
    g_content.mkdir(parents=True)
    (g_content / "HaloGame.exe").write_bytes(b"MZ")

    g_content_ue = scan_root / "StarUE" / "Content" / "Binaries" / "Win64"
    g_content_ue.mkdir(parents=True)
    (g_content_ue / "StarUE.exe").write_bytes(b"MZ")

    # Mixed d1 folder containing BOTH a direct .exe AND nested d2 games + a blocked junction
    pack_dir = scan_root / "MixedPack"
    pack_dir.mkdir(parents=True)
    (pack_dir / "DirectPack.exe").write_bytes(b"MZ")

    nested_a = pack_dir / "NestedContentGame" / "Content"
    nested_a.mkdir(parents=True)
    (nested_a / "NestedA.exe").write_bytes(b"MZ")

    (pack_dir / "NestedUEGame" / "Engine").mkdir(parents=True)
    nested_b = pack_dir / "NestedUEGame" / "GameProj" / "Binaries" / "Win64"
    nested_b.mkdir(parents=True)
    (nested_b / "NestedB.exe").write_bytes(b"MZ")

    outside = tmp_path / "OutsideJunc"
    outside.mkdir(parents=True)
    (outside / "JuncGame.exe").write_bytes(b"MZ")
    _create_dir_link(outside, pack_dir / "JuncSub")

    catalog = (
        _sample_game_meta("halo_content", "HaloGame.exe"),
        _sample_game_meta("star_ue", "StarUE.exe"),
        _sample_game_meta("direct_pack", "DirectPack.exe"),
        _sample_game_meta("nested_a", "NestedA.exe"),
        _sample_game_meta("nested_b", "NestedB.exe"),
        _sample_game_meta("junc_game", "JuncGame.exe"),
    )
    found = gs.scan_custom_dirs([scan_root], catalog=catalog)
    by_id = {g.game_id: g for g in found}

    assert "halo_content" in by_id
    assert pathlib.Path(by_id["halo_content"].install_dir) == (scan_root / "HaloGame").resolve()

    assert "star_ue" in by_id
    assert pathlib.Path(by_id["star_ue"].install_dir) == (scan_root / "StarUE").resolve()

    assert {"direct_pack", "nested_a", "nested_b"}.issubset(by_id.keys())
    assert pathlib.Path(by_id["nested_a"].install_dir) == (
        pack_dir / "NestedContentGame"
    ).resolve()
    assert pathlib.Path(by_id["nested_b"].install_dir) == (pack_dir / "NestedUEGame").resolve()
    assert "junc_game" not in by_id


@allow_mock("WAIVER-076")
@pytest.mark.integration
def test_f2_07_autostart_503_and_smart_install_status_and_game_id(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2-07a/b: autostart OSError/RuntimeError -> 503; smart-install status & game_id pass."""
    game_dir = tmp_path / "Games" / "RDR2"
    game_dir.mkdir(parents=True)
    (game_dir / "RDR2.exe").write_bytes(b"MZ")

    rel_url = "https://api.github.com/repos/owner/rdr2-ds/releases/tags/v1.0.0"
    dl_url_v1 = "https://github.com/owner/rdr2-ds/releases/download/v1.0.0/mod.zip"
    dl_url_v2 = "https://github.com/owner/rdr2-ds/releases/download/v2.0.0/mod.zip"
    zip_v1 = _make_zip_bytes({"DualSense.asi": b"v1"})
    zip_v2 = _make_zip_bytes({"DualSense.asi": b"v2"})

    entry = _sample_mod_entry(
        "rdr2_gh_mod", version="1.0.0", release_api_url=rel_url, games=("rdr2",)
    )
    fetcher = _StaticModFetcher(
        {
            rel_url: HttpResponseData(
                status=200,
                headers={},
                body=json.dumps(
                    {
                        "tag_name": "v1.0.0",
                        "assets": [{
                            "name": "mod.zip",
                            "browser_download_url": dl_url_v1,
                            "digest": f"sha256:{hashlib.sha256(zip_v1).hexdigest()}",
                        }],
                    }
                ).encode("utf-8"),
            ),
            dl_url_v1: HttpResponseData(status=200, headers={}, body=zip_v1),
        }
    )

    @allow_mock("WAIVER-076")
    async def _scenario() -> None:
        _eng, app, _dl, inst = _make_isolated_web_app(
            tmp_path, monkeypatch, catalog_entries=[entry], fetcher=fetcher
        )
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)

            # F2-07a: OSError & RuntimeError on /api/easy/autostart -> 503 SERVICE_UNAVAILABLE
            for exc in (OSError("registry locked"), RuntimeError("startup write failed")):
                with patch.object(routes_easy, "set_autostart_enabled", side_effect=exc):
                    r_auto = await client.post(
                        "/api/easy/autostart", json={"enabled": True}, headers=hdrs
                    )
                    assert r_auto.status == 503
                    body = await r_auto.json()
                    assert body["ok"] is False
                    assert body["error_code"] == "SERVICE_UNAVAILABLE"

            fake_games = [
                InstalledGame(
                    game_id="rdr2",
                    title="Red Dead Redemption 2",
                    launcher="custom",
                    install_dir=str(game_dir),
                    exe_found="RDR2.exe",
                )
            ]
            with patch.object(routes_easy, "scan_installed_games", return_value=fake_games):
                # F2-07b-1: Fresh install requested with update=True -> status MUST be "installed"
                r_fresh = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "rdr2_gh_mod", "update": True},
                    headers=hdrs,
                )
                assert r_fresh.status == 200
                fresh_data = (await r_fresh.json())["data"]
                assert fresh_data["status"] == "installed"
                assert fresh_data["game_id"] == "rdr2"

                # Simulate pre-existing install with empty game_id (e.g. installed from Pro tab)
                inst.uninstall_mod("rdr2_gh_mod")
                inst.install_staged_zip("rdr2_gh_mod", game_dir, game_id="")
                assert inst.list_installed()[0]["game_id"] == ""

                # F2-07b-2: Smart-install update=True on already-installed github_release mod
                # MUST pass game_id="rdr2" explicitly into atomic_update_mod and return "updated"
                fetcher.responses[rel_url] = HttpResponseData(
                    status=200,
                    headers={},
                    body=json.dumps(
                        {
                            "tag_name": "v2.0.0",
                            "assets": [{
                                "name": "mod.zip",
                                "browser_download_url": dl_url_v2,
                                "digest": f"sha256:{hashlib.sha256(zip_v2).hexdigest()}",
                            }],
                        }
                    ).encode("utf-8"),
                )
                fetcher.responses[dl_url_v2] = HttpResponseData(
                    status=200, headers={}, body=zip_v2
                )
                r_upd = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "rdr2_gh_mod", "update": True},
                    headers=hdrs,
                )
                assert r_upd.status == 200
                upd_data = (await r_upd.json())["data"]
                assert upd_data["status"] == "updated"
                assert upd_data["game_id"] == "rdr2"
                assert inst.list_installed()[0]["game_id"] == "rdr2"
                assert (game_dir / "DualSense.asi").read_bytes() == b"v2"

    _run(_scenario())


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_f2_07_atomic_reinstall_clears_active_token_when_tx_cleanup_fails(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2-07c: execute_atomic_reinstall_staged_zip always clears active token in finally:."""
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "GameDir"
    staging.mkdir()
    backups.mkdir()
    game_dir.mkdir()

    inst = ModInstaller(staging_root=staging, backup_root=backups)
    inst.stage_local_zip("reinst_m", "v1.zip", _make_zip_bytes({"mod.ini": b"v1"}))
    inst.install_staged_zip("reinst_m", game_dir, game_id="rdr2")

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise OSError("disk full")

    async def _fail_restore(*_a: Any, **_kw: Any) -> bool:
        return False

    monkeypatch.setattr(inst, "install_staged_zip", _boom)
    monkeypatch.setattr(inst, "_shielded_restore_update", _fail_restore)

    with pytest.raises(OSError, match="disk full"):
        _run(inst.atomic_reinstall_staged_zip("reinst_m", game_dir, game_id="rdr2"))

    # Token MUST be cleared even though tx_cleanup_ok was False!
    assert "reinst_m" not in inst._active_update_tokens
    # Orphan tx dir preserved on disk and recoverable because token is no longer stuck
    assert list(backups.glob(".update_tx_reinst_m_*"))
    recovered = inst.recover_orphaned_updates()
    assert recovered == ["reinst_m"]


@pytest.mark.unit
def test_f2_07_blocked_zip_extension_allows_domain_docs_blocks_executables(
    tmp_path: pathlib.Path,
) -> None:
    """F2-07d: Allow .com domain segment before benign doc/config ext; block .com & double exts."""
    allowed_paths = (
        "readme.github.com.txt",
        "docs/nexusmods.com.md",
        "config.example.com.json",
        "settings.site.com.ini",
        "my.domain.com.cfg",
        "notes.example.com.yaml",
        "trace.example.com.log",
    )
    for rel_str in allowed_paths:
        assert ip._has_blocked_zip_extension(pathlib.Path(rel_str)) is False, rel_str

    blocked_paths = (
        "payload.com",
        "readme.github.com",
        "PAYLOAD.COM",
        ".com",
        "mod.exe.txt",
        "script.bat.txt",
        "payload.ps1.bak",
        "evil.exe.com.txt",
        "suspicious.com.bak",
        "suspicious.com.bin",
        "desktop.ini",
        ".pth",
        "sub/.bat",
    )
    for rel_str in blocked_paths:
        assert ip._has_blocked_zip_extension(pathlib.Path(rel_str)) is True, rel_str

    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    ok_zip = _make_zip_bytes({"readme.github.com.txt": b"docs", "dinput8.dll": b"DLL"})
    rec = inst.stage_local_zip("doc_ok", "ok.zip", ok_zip)
    assert rec.mod_id == "doc_ok"

    for bad_name in ("payload.com", "mod.exe.txt", "evil.exe.com.txt", "suspicious.com.bak"):
        with pytest.raises(ValueError, match="Dangerous executable"):
            inst.stage_local_zip("bad_m", "bad.zip", _make_zip_bytes({bad_name: b"X"}))


@allow_mock("WAIVER-076")
@pytest.mark.integration
def test_f2_08_doctor_export_format_honored(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2-08: GET /api/doctor/export?format=json vs ?format=markdown return distinct payloads."""

    async def _scenario() -> None:
        _eng, app, _dl, _inst = _make_isolated_web_app(tmp_path, monkeypatch)
        async with TestClient(TestServer(app)) as client:
            r_def = await client.get("/api/doctor/export")
            assert r_def.status == 200
            d_def = (await r_def.json())["data"]
            assert d_def["format"] == "json"
            assert isinstance(d_def["json"], dict)
            assert isinstance(d_def["markdown"], str)

            r_json = await client.get("/api/doctor/export?format=json")
            assert r_json.status == 200
            d_json = (await r_json.json())["data"]
            assert d_json["format"] == "json"
            assert isinstance(d_json["json"], dict)
            assert isinstance(d_json["markdown"], str)

            r_md = await client.get("/api/doctor/export?format=markdown")
            assert r_md.status == 200
            d_md = (await r_md.json())["data"]
            assert d_md["format"] == "markdown"
            assert isinstance(d_md["markdown"], str) and "# DS5SenseLink" in d_md["markdown"]
            assert "json" not in d_md
            assert isinstance(d_md["generated_at"], float)
            assert isinstance(d_md["app_version"], str)

    _run(_scenario())


@pytest.mark.unit
def test_f3_07_overlay_url_allowlist_synced_with_overlay_js(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """F3-07: strip/glass/minimal/25/100/85/115 accepted by build_overlay_url & ctl overlay-url."""
    url1 = wc.build_overlay_url(
        "127.0.0.1",
        8765,
        layout="strip",
        theme="glass",
        opacity="25",
        scale="85",
    )
    assert all(tok in url1 for tok in ("layout=strip", "theme=glass", "opacity=25", "scale=85"))

    url2 = wc.build_overlay_url(
        "127.0.0.1",
        8765,
        layout="strip",
        theme="minimal",
        opacity="100",
        scale="115",
    )
    assert all(
        tok in url2 for tok in ("layout=strip", "theme=minimal", "opacity=100", "scale=115")
    )

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    wc.register_ctl_subparser(sub)
    args = parser.parse_args(
        [
            "ctl",
            "overlay-url",
            "--layout",
            "strip",
            "--theme",
            "glass",
            "--opacity",
            "25",
            "--scale",
            "115",
        ]
    )
    assert wc.run_ctl_command(args) == 0
    out = capsys.readouterr().out
    assert all(tok in out for tok in ("layout=strip", "theme=glass", "opacity=25", "scale=115"))

    with pytest.raises(wc.ClientValidationError):
        wc.build_overlay_url("127.0.0.1", 8765, layout="invalid_layout")
    with pytest.raises(wc.ClientValidationError):
        wc.build_overlay_url("127.0.0.1", 8765, scale="999")


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_f3_09_safe_write_unicode_fallback_and_get_doctor_404_only() -> None:
    """F3-09: _safe_write handles UnicodeEncodeError; get_doctor falls back strictly on HTTP 404."""

    class _AsciiOnlyStream:
        encoding = "ascii"
        closed = False

        def __init__(self) -> None:
            self.chunks: list[str] = []

        def write(self, data: str) -> int:
            data.encode("ascii")  # Raises UnicodeEncodeError on non-ASCII
            self.chunks.append(data)
            return len(data)

        def flush(self) -> None:
            pass

    stream = _AsciiOnlyStream()
    wc._safe_write("Привет 🎮 DualSense", file=stream, flush=True)
    rendered = "".join(stream.chunks)
    assert "DualSense" in rendered
    assert "?" in rendered

    # get_doctor fallback tests
    client = wc.BridgeLocalClient("127.0.0.1", 8765)

    # 1. Server unreachable (ClientTransportError, NOT ClientHttpError) -> NO fallback probe!
    calls_unreach: list[str] = []

    def _get_unreach(path: str) -> dict[str, Any]:
        calls_unreach.append(path)
        raise wc.ClientTransportError("ConnectionRefusedError")

    with (
        patch.object(client, "get", side_effect=_get_unreach),
        pytest.raises(wc.ClientTransportError),
    ):
        client.get_doctor()
    assert calls_unreach == ["/api/doctor/export?format=json"]

    # 2. HTTP 503 (ClientHttpError status=503) -> NO fallback probe!
    calls_503: list[str] = []

    def _get_503(path: str) -> dict[str, Any]:
        calls_503.append(path)
        raise wc.ClientHttpError("GET failed (503)", status=503)

    with patch.object(client, "get", side_effect=_get_503):
        with pytest.raises(wc.ClientHttpError) as exc_info:
            client.get_doctor(markdown=True)
        assert exc_info.value.status == 503
    assert calls_503 == ["/api/doctor/export?format=markdown"]

    # 3. HTTP 404 (ClientHttpError status=404) -> falls back to /api/doctor!
    calls_404: list[str] = []

    def _get_404(path: str) -> dict[str, Any]:
        calls_404.append(path)
        if path.startswith("/api/doctor/export"):
            raise wc.ClientHttpError("Not Found", status=404)
        return {"ok": True, "data": {"legacy_doctor": True}}

    with patch.object(client, "get", side_effect=_get_404):
        res = client.get_doctor()
    assert res == {"legacy_doctor": True}
    assert calls_404 == ["/api/doctor/export?format=json", "/api/doctor"]


@allow_mock("WAIVER-076")
@pytest.mark.integration
def test_f4_09_canonical_target_label_on_preview_and_documented_policy(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F4-09: /api/mods/preview computes target_label from canonical resolved path."""
    real_game = tmp_path / "CanonicalGameDir"
    real_game.mkdir(parents=True)
    junc_game = tmp_path / "JunctionAlias"
    _create_dir_link(real_game, junc_game)

    assert validate_safe_game_dir(junc_game) == real_game.resolve()
    doc = validate_safe_game_dir.__doc__ or ""
    assert "junction" in doc.lower() and "nested" in doc.lower()

    async def _scenario() -> None:
        _eng, app, _dl, inst = _make_isolated_web_app(tmp_path, monkeypatch)
        inst.stage_local_zip("prev_mod", "p.zip", _make_zip_bytes({"mod.ini": b"1"}))
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            resp = await client.post(
                "/api/mods/preview",
                json={"mod_id": "prev_mod", "target_dir": str(junc_game)},
                headers=hdrs,
            )
            assert resp.status == 200
            data = (await resp.json())["data"]
            assert data["target_label"] == "CanonicalGameDir"

    _run(_scenario())


# ===========================================================================
# 2. Group 1 AST Mutation Killers: mods/installer.py + siblings (12/12)
# ===========================================================================


@pytest.mark.unit
def test_mut_g1_health_manifest_exact_512_boundaries() -> None:
    """Kill _installer_health.py:155,156 (len(created_raw)/len(backed_up_raw) > MAX_ZIP_FILES)."""
    exact_created = [f"c{i}.ini" for i in range(MAX_ZIP_FILES)]
    res_c = ih._parse_health_manifest_fields(
        {
            "mod_id": "m512",
            "target_dir": "C:/Games/Demo",
            "created_files": exact_created,
            "backed_up_files": [],
        },
        "m512",
    )
    assert res_c is not None and len(res_c[1]) == MAX_ZIP_FILES
    assert (
        ih._parse_health_manifest_fields(
            {
                "mod_id": "m512",
                "target_dir": "C:/Games/Demo",
                "created_files": [*exact_created, "overflow.ini"],
                "backed_up_files": [],
            },
            "m512",
        )
        is None
    )

    exact_backed = [f"b{i}.ini" for i in range(MAX_ZIP_FILES)]
    res_b = ih._parse_health_manifest_fields(
        {
            "mod_id": "m512b",
            "target_dir": "C:/Games/Demo",
            "created_files": [],
            "backed_up_files": exact_backed,
        },
        "m512b",
    )
    assert res_b is not None and len(res_b[2]) == MAX_ZIP_FILES
    assert (
        ih._parse_health_manifest_fields(
            {
                "mod_id": "m512b",
                "target_dir": "C:/Games/Demo",
                "created_files": [],
                "backed_up_files": [*exact_backed, "overflow.ini"],
            },
            "m512b",
        )
        is None
    )


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_mut_g1_health_can_auto_repair_and_symlink_manifest(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill _installer_health.py:214 (missing > 0) & :227 (not is_sym and is_file)."""
    staging = tmp_path / "st"
    backups = tmp_path / "bk"
    game_dir = tmp_path / "Game"
    staging.mkdir()
    backups.mkdir()
    game_dir.mkdir()

    inst = ModInstaller(staging_root=staging, backup_root=backups)
    inst.stage_local_zip("h_mod", "h.zip", _make_zip_bytes({"a.ini": b"1"}))
    inst.install_staged_zip("h_mod", game_dir, game_id="rdr2")

    # Line 214: healthy mod (missing == 0) MUST have can_auto_repair is False
    healthy = inst.verify_installed_health("h_mod")[0]
    assert healthy.healthy is True
    assert healthy.missing_files_count == 0
    assert healthy.backup_intact is True
    assert healthy.can_auto_repair is False

    # Missing file -> can_auto_repair is True
    (game_dir / "a.ini").unlink()
    degraded = inst.verify_installed_health("h_mod")[0]
    assert degraded.missing_files_count == 1
    assert degraded.can_auto_repair is True

    # Line 227: collect_health_targets with missing manifest AND symlinked manifest
    missing_bkp = backups / "no_manifest_mod"
    missing_bkp.mkdir()
    assert ih.collect_health_targets(backups, "no_manifest_mod") == []

    orig_sym = inst_mod._is_symlink_or_junction
    mf_path = backups / "h_mod" / "install_manifest.json"
    monkeypatch.setattr(
        inst_mod,
        "_is_symlink_or_junction",
        lambda p: True if pathlib.Path(p) == mf_path else orig_sym(p),
    )
    assert ih.collect_health_targets(backups, "h_mod") == []


@pytest.mark.unit
def test_mut_g1_zip_space_char_and_nested_junction_canonicalization(
    tmp_path: pathlib.Path,
) -> None:
    """Kill _installer_paths.py:337 (code < 0x20) & :373 (is_relative_to(target_root))."""
    # Line 337: ASCII space (0x20) MUST be allowed in ZIP member paths; 0x1F blocked
    assert ip._has_unsafe_zip_chars("My Mod/config file.ini") is False
    assert ip._has_unsafe_zip_chars("My\x1fMod/config.ini") is True

    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    game_dir = tmp_path / "GameSpace"
    game_dir.mkdir()
    spaced_zip = _make_zip_bytes({"My Mod/config file.ini": b"ok=1"})
    inst.stage_local_zip("space_mod", "space.zip", spaced_zip)
    rec = inst.install_staged_zip("space_mod", game_dir)
    assert (game_dir / "My Mod" / "config file.ini").read_bytes() == b"ok=1"
    assert rec.created_files == ("My Mod/config file.ini",)

    # Line 373: Direct unit call to _validate_zip_member_relpath with pre-existing nested junction
    outside = tmp_path / "OutsideEscape"
    outside.mkdir()
    target_root = (tmp_path / "GameJunc").resolve()
    target_root.mkdir()
    _create_dir_link(outside, target_root / "sub_junc")
    with pytest.raises(ValueError, match="canonicalization escape"):
        ip._validate_zip_member_relpath("sub_junc/escape.ini", target_root)


@pytest.mark.unit
def test_mut_g1_update_tx_staging_restore_subdirs_and_512_boundaries(
    tmp_path: pathlib.Path,
) -> None:
    """Kill _installer_update_tx.py:56,117,334,465."""
    staging = tmp_path / "st"
    backups = tmp_path / "bk"
    game_dir = tmp_path / "GameTx"
    staging.mkdir()
    backups.mkdir()
    game_dir.mkdir()
    inst = ModInstaller(staging_root=staging, backup_root=backups)

    # Line 56: _restore_staging_only_locked asymmetric cases (had_staging vs old_staging)
    tx_a = backups / ".update_tx_asym_1"
    (tx_a / "old_staging").mkdir(parents=True)
    (tx_a / "old_staging" / "old.zip").write_bytes(b"old")
    utx._restore_staging_only_locked(inst, "asym_a", tx_a, had_staging=False)
    assert not (staging / "asym_a").exists()

    tx_b = backups / ".update_tx_asym_2"
    tx_b.mkdir(parents=True)
    utx._restore_staging_only_locked(inst, "asym_b", tx_b, had_staging=True)
    assert not (staging / "asym_b").exists()

    # Line 117: _assert_tx_subdirs_safe rejects missing dir AND junction dir
    with pytest.raises(ValueError, match="symlink/junction or missing"):
        utx._assert_tx_subdirs_safe(backups / ".update_tx_missing_999")

    real_outside_tx = tmp_path / "OutsideTx"
    real_outside_tx.mkdir()
    junc_tx = backups / ".update_tx_junc_999"
    _create_dir_link(real_outside_tx, junc_tx)
    with pytest.raises(ValueError, match="symlink/junction or missing"):
        utx._assert_tx_subdirs_safe(junc_tx)

    # Line 334: _recover_single_orphan_tx accepts exact MAX_ZIP_FILES (512), rejects 513
    tx_512 = backups / ".update_tx_m512_ok"
    (tx_512 / "old_backup").mkdir(parents=True)
    atomic_write_json(
        tx_512 / "old_backup" / "install_manifest.json",
        {
            "mod_id": "m512",
            "target_dir": str(game_dir),
            "created_files": [f"f{i}.ini" for i in range(MAX_ZIP_FILES)],
            "backed_up_files": [],
        },
    )
    assert utx._recover_single_orphan_tx(inst, tx_512) == "m512"
    assert (backups / "m512" / "install_manifest.json").is_file()

    tx_513 = backups / ".update_tx_m513_bad"
    (tx_513 / "old_backup").mkdir(parents=True)
    atomic_write_json(
        tx_513 / "old_backup" / "install_manifest.json",
        {
            "mod_id": "m513",
            "target_dir": str(game_dir),
            "created_files": [f"f{i}.ini" for i in range(MAX_ZIP_FILES + 1)],
            "backed_up_files": [],
        },
    )
    assert utx._recover_single_orphan_tx(inst, tx_513) is None

    # Line 465: validate_update_manifest_locked accepts exact 512 created_files, rejects 513
    _bdir, _troot, created_512, _bkp, _gid = utx.validate_update_manifest_locked(
        inst, "m512", game_dir
    )
    assert len(created_512) == MAX_ZIP_FILES

    b513 = backups / "m513_upd"
    b513.mkdir(parents=True)
    atomic_write_json(
        b513 / "install_manifest.json",
        {
            "mod_id": "m513_upd",
            "target_dir": str(game_dir),
            "created_files": [f"f{i}.ini" for i in range(MAX_ZIP_FILES + 1)],
            "backed_up_files": [],
        },
    )
    with pytest.raises(ValueError, match="Corrupt install manifest"):
        utx.validate_update_manifest_locked(inst, "m513_upd", game_dir)


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_mut_g1_staged_version_fallback_and_dangling_symlink_uninstall(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill installer.py:204 (_read_staged_version or->and) & :293 (dangling symlink uninstall)."""
    staging = tmp_path / "st"
    backups = tmp_path / "bk"
    staging.mkdir()
    backups.mkdir()
    inst = ModInstaller(staging_root=staging, backup_root=backups)

    # Line 204: empty version falls back to release_tag; non-empty version without release_tag works
    (staging / "ver_a").mkdir()
    atomic_write_json(
        staging / "ver_a" / "stage_manifest.json",
        {"version": "", "release_tag": "v3.2.1"},
    )
    assert inst._read_staged_version("ver_a") == "v3.2.1"

    (staging / "ver_b").mkdir()
    atomic_write_json(
        staging / "ver_b" / "stage_manifest.json",
        {"version": "v1.2.0", "release_tag": ""},
    )
    assert inst._read_staged_version("ver_b") == "v1.2.0"

    # Line 293: dangling symlink manifest_path (is_sym=True, is_file=False) MUST raise ValueError
    (backups / "dang_mod").mkdir()
    monkeypatch.setattr(
        inst_mod,
        "_is_symlink_or_junction",
        lambda p: pathlib.Path(p).name == "install_manifest.json",
    )
    with pytest.raises(ValueError, match="symlink/junction"):
        inst.uninstall_mod("dang_mod")


# ===========================================================================
# 3. Group 4 AST Mutation Killers: core/catalog_sync.py (11/11)
# ===========================================================================


@pytest.mark.unit
def test_mut_g4_catalog_sync_revision_merge_and_case_collision() -> None:
    """Kill catalog_sync.py:97, 123, 329."""
    # Line 97: _parse_positive_revision rejects 0 (val > 0 vs val >= 0)
    assert cs._parse_positive_revision(0) is None
    assert cs._parse_positive_revision(-5) is None
    assert cs._parse_positive_revision(True) is None
    assert cs._parse_positive_revision(1) == 1

    # Line 123: _merge_synced_mod_with_bundled checks release_api_url == bundled.release_api_url
    sha = hashlib.sha256(b"pinned").hexdigest()
    bundled = _sample_mod_entry(
        "m_pin",
        version="1.0.0",
        release_api_url="https://api.github.com/repos/owner/demo/releases/tags/v1.0.0",
        pinned_sha256=sha,
    )
    synced_same = _sample_mod_entry(
        "m_pin",
        version="1.0.0",
        release_api_url="https://api.github.com/repos/owner/demo/releases/tags/v1.0.0",
        pinned_sha256=None,
    )
    synced_diff = _sample_mod_entry(
        "m_pin",
        version="1.0.0",
        release_api_url="https://api.github.com/repos/owner/demo/releases/tags/v1.0.1",
        pinned_sha256=None,
    )
    assert cs._merge_synced_mod_with_bundled(bundled, synced_same).pinned_sha256 == sha
    assert cs._merge_synced_mod_with_bundled(bundled, synced_diff).pinned_sha256 is None

    # Line 329: _check_id_case_collision rejects case-colliding IDs
    with pytest.raises(ValueError, match="Case-colliding"):
        cs._check_id_case_collision("M_PIN", ([bundled],), kind="mod")
    # Exact same ID is allowed (update in place)
    cs._check_id_case_collision("m_pin", ([bundled],), kind="mod")


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_mut_g4_default_https_fetcher_caps_and_return(monkeypatch: pytest.MonkeyPatch) -> None:
    """Kill catalog_sync.py:270, 274, 277 (_default_https_fetcher caps & return bytes)."""
    valid_url = f"{cs.DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json"

    class _FakeContent:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks

        async def iter_chunked(self, _size: int) -> AsyncIterator[bytes]:
            for chunk in self._chunks:
                yield chunk

    class _FakeResp:
        def __init__(
            self, status: int, content_length: int | None, chunks: list[bytes]
        ) -> None:
            self.status = status
            self.content_length = content_length
            self.content = _FakeContent(chunks)

        async def __aenter__(self) -> _FakeResp:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

    class _FakeSession:
        next_resp: _FakeResp

        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

        def get(self, _url: str, **_kw: Any) -> _FakeResp:
            return self.next_resp

    monkeypatch.setattr(aiohttp, "ClientSession", _FakeSession)

    # Line 270: content_length > max_bytes rejected BEFORE reading empty stream
    _FakeSession.next_resp = _FakeResp(status=200, content_length=1025, chunks=[])
    with pytest.raises(ValueError, match="exceeds 512 KiB safety cap"):
        _run(cs._default_https_fetcher(valid_url, 1024))

    # Line 274: streaming byte cap enforced even when content_length is None
    _FakeSession.next_resp = _FakeResp(
        status=200, content_length=None, chunks=[b"a" * 600, b"b" * 500]
    )
    with pytest.raises(ValueError, match="stream exceeds 512 KiB safety cap"):
        _run(cs._default_https_fetcher(valid_url, 1024))

    # Line 277: valid bounded payload returned verbatim as bytes
    _FakeSession.next_resp = _FakeResp(
        status=200, content_length=11, chunks=[b'{"ok":', b"true}"]
    )
    data = _run(cs._default_https_fetcher(valid_url, 1024))
    assert data == b'{"ok":true}'

    # Non-200 status rejected
    _FakeSession.next_resp = _FakeResp(status=404, content_length=0, chunks=[])
    with pytest.raises(ValueError, match="HTTP 404"):
        _run(cs._default_https_fetcher(valid_url, 1024))


@pytest.mark.unit
def test_mut_g4_catalog_manager_symlink_revision_and_delete_guards(
    tmp_path: pathlib.Path,
) -> None:
    """Kill catalog_sync.py:399, 409, 598, 734, 741."""
    # Line 399: both direct junction dir AND real subdir under junction ancestor MUST be ignored
    real_root = tmp_path / "real_root"
    real_cat = real_root / "catalogs"
    real_cat.mkdir(parents=True)
    mgr_seed = cs.CatalogManager(catalogs_dir=real_cat)
    mgr_seed.upsert_user_game(
        {"id": "custom_one", "title": "Custom One", "exe_names": ["CustomOne.exe"]}
    )
    junc_cat = tmp_path / "junc_catalogs"
    _create_dir_link(real_cat, junc_cat)
    mgr_junc = cs.CatalogManager(catalogs_dir=junc_cat)
    assert mgr_junc.get_status()["games_user"] == 0
    assert mgr_junc._user_games_corrupt is False
    assert mgr_junc._user_mods_corrupt is False

    junc_parent = tmp_path / "junc_parent"
    _create_dir_link(real_root, junc_parent)
    mgr_junc_anc = cs.CatalogManager(catalogs_dir=junc_parent / "catalogs")
    assert mgr_junc_anc.get_status()["games_user"] == 0
    assert mgr_junc_anc._user_games_corrupt is False
    assert mgr_junc_anc._user_mods_corrupt is False

    # Line 409: reloading synced overlay at exact BUNDLED_CATALOG_REVISION is accepted (< vs <=)
    eq_dir = tmp_path / "eq_rev_catalogs"
    eq_dir.mkdir()
    (eq_dir / cs._SYNC_META_FILE).write_text(
        json.dumps(
            {"last_sync_ts": 1700000123.0, "catalog_revision": cs.BUNDLED_CATALOG_REVISION}
        ),
        encoding="utf-8",
    )
    (eq_dir / cs._SYNCED_GAMES_FILE).write_text(
        json.dumps(
            [
                {
                    "id": "synced_eq_game",
                    "title": "Synced Eq Game",
                    "exe_names": ["SyncedEq.exe"],
                }
            ]
        ),
        encoding="utf-8",
    )
    mgr_eq = cs.CatalogManager(catalogs_dir=eq_dir)
    st_eq = mgr_eq.get_status()
    assert st_eq["has_synced_overlay"] is True
    assert st_eq["games_synced"] == 1
    assert st_eq["last_sync_ts"] == 1700000123.0

    # Line 598: _check_sync_revision at exact floor_rev is accepted (< vs <=)
    assert mgr_eq._check_sync_revision(cs.BUNDLED_CATALOG_REVISION, 1) == (
        cs.BUNDLED_CATALOG_REVISION,
        "ok",
    )
    assert mgr_eq._check_sync_revision(cs.BUNDLED_CATALOG_REVISION - 1, 1) == (
        None,
        "bundled_newer",
    )

    # Line 734: delete_user_game raises ValueError (not KeyError) on invalid or reserved IDs
    for bad_gid in ("../escape", "CON", "bad/id", ""):
        with pytest.raises(ValueError, match="Invalid game id"):
            mgr_eq.delete_user_game(bad_gid)

    # Line 741: delete_user_game resets _user_games_corrupt to False after clean rewrite
    corrupt_dir = tmp_path / "corrupt_user_games"
    corrupt_dir.mkdir()
    (corrupt_dir / cs._USER_GAMES_FILE).write_text(
        json.dumps(
            [
                {"id": "good_del", "title": "Good Del", "exe_names": ["GoodDel.exe"]},
                {"id": 12345, "broken": True},
            ]
        ),
        encoding="utf-8",
    )
    mgr_corrupt = cs.CatalogManager(catalogs_dir=corrupt_dir)
    assert mgr_corrupt._user_games_corrupt is True
    mgr_corrupt.delete_user_game("good_del")
    assert mgr_corrupt._user_games_corrupt is False


# ===========================================================================
# 4. Group 5 AST Mutation Killers: core/game_scanner.py + siblings (12/12)
# ===========================================================================


@pytest.mark.unit
def test_mut_g5_vdf_epic_and_xml_eof_and_traversal_guards(tmp_path: pathlib.Path) -> None:
    """Kill _launcher_scanners.py:222, 244, 327, 450, 563, 572, 578."""
    # Line 222: trailing backslash at EOF in _read_vdf_quoted must return (None, n) cleanly
    assert _read_vdf_quoted('"abc\\', 0) == (None, 5)

    # Line 244: trailing single '/' at EOF in _iter_vdf_tokens must not raise IndexError
    assert list(_iter_vdf_tokens('"k" "v" /')) == [("str", "k"), ("str", "v")]

    # Line 327: _resolve_steam_game_dir direct unit test (real subdir vs junction)
    common_root = (tmp_path / "steamapps" / "common").resolve()
    real_game = common_root / "RealGame"
    real_game.mkdir(parents=True)
    outside = tmp_path / "OutsideSteam"
    outside.mkdir()
    _create_dir_link(outside, common_root / "JuncGame")
    assert _resolve_steam_game_dir(common_root, pathlib.Path("RealGame")) == real_game.resolve()
    assert _resolve_steam_game_dir(common_root, pathlib.Path("JuncGame")) is None

    # Line 450: _extract_epic_launch_exe returns (False, "") on '..' traversal
    assert _extract_epic_launch_exe("../Evil/Game.exe") == (False, "")
    assert _extract_epic_launch_exe(r"bin\..\Game.exe") == (False, "")
    assert _extract_epic_launch_exe("Binaries/Win64/Game.exe") == (True, "game.exe")

    # Lines 563, 572, 578: _parse_xml_tag_attrs EOF bounds (tag-only, key-at-EOF, key=-at-EOF)
    class _StrictEofStr(str):
        def __getitem__(self, key: Any) -> str:
            if isinstance(key, slice) and key.start is not None and key.start >= len(self):
                raise AssertionError(f"Post-EOF loop slice at index {key.start} >= {len(self)}")
            return super().__getitem__(key)

    assert _parse_xml_tag_attrs(_StrictEofStr("Executable")) == {}
    assert _parse_xml_tag_attrs("Executable Name") == {}
    assert _parse_xml_tag_attrs("Executable Name=") == {}
    assert _parse_xml_tag_attrs('Executable Name="Game.exe"') == {"name": "Game.exe"}


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_mut_g5_scan_policy_env_root_and_child_dir_limit(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill _scan_policy.py:233 (_is_protected_env_root or->and) & :352 (len >= limit)."""
    # Line 233: APPDATA subtree and ancestor MUST both be protected
    fake_appdata = tmp_path / "IsolatedAppData" / "Roaming"
    sub_appdata = fake_appdata / "SomeSub"
    sub_appdata.mkdir(parents=True)
    monkeypatch.setenv("APPDATA", str(fake_appdata))

    assert _is_protected_env_root(fake_appdata.resolve()) is True
    assert _is_protected_env_root(sub_appdata.resolve()) is True
    assert _is_protected_env_root(fake_appdata.parent.resolve()) is True
    with pytest.raises(ValueError, match="protected"):
        validate_safe_scan_dir(sub_appdata)

    # Line 352: _list_safe_child_dirs strictly enforces exact limit (not limit + 1)
    parent = tmp_path / "ManyChildren"
    parent.mkdir()
    for idx in range(5):
        (parent / f"child_{idx}").mkdir()
    capped = _list_safe_child_dirs(parent, "*", limit=2)
    assert len(capped) == 2


@allow_mock("WAIVER-076")
@pytest.mark.unit
def test_mut_g5_custom_install_root_and_budget_exhaustion(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kill game_scanner.py:120 (depth-0), :122 (3-part UE root), & :180 (budget <= 0)."""
    # Line 120: depth-0 exe directly in scan_root returns scan_root (never None)
    depth0_root = (tmp_path / "DepthZeroGame").resolve()
    depth0_root.mkdir()
    (depth0_root / "DepthZero.exe").write_bytes(b"MZ")
    assert gs._resolve_custom_install_root(depth0_root, depth0_root) == depth0_root
    found_d0 = gs.scan_custom_dirs(
        [depth0_root], catalog=(_sample_game_meta("d0_game", "DepthZero.exe"),)
    )
    assert len(found_d0) == 1
    assert pathlib.Path(found_d0[0].install_dir) == depth0_root

    # Line 122: 3-part <Proj>/Binaries/Win64 with Engine/ dir under scan_root resolves to scan_root
    ue_root = (tmp_path / "UnrealTitle").resolve()
    (ue_root / "Engine").mkdir(parents=True)
    ue_leaf = ue_root / "Proj" / "Binaries" / "Win64"
    ue_leaf.mkdir(parents=True)
    assert gs._resolve_custom_install_root(ue_root, ue_leaf) == ue_root

    # Line 180: _probe_custom_root_subpaths stops at budget == 0 (not budget < 0)
    budget_root = (tmp_path / "BudgetRoot").resolve()
    (budget_root / "a_first" / "sub_one").mkdir(parents=True)
    (budget_root / "b_second").mkdir(parents=True)
    (budget_root / "b_second" / "BudgetGame.exe").write_bytes(b"MZ")
    monkeypatch.setattr(gs, "_MAX_CUSTOM_SCAN_DIRS", 2)
    by_exe = {"budgetgame.exe": _sample_game_meta("budget_game", "BudgetGame.exe")}
    probed = gs._probe_custom_root_subpaths(budget_root, by_exe, set())
    assert probed == []
