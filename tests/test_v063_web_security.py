"""v0.6.3 Track B regression & security test suite (REST hardening, atomic reinstall & catalog)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import pathlib
import re
import zipfile
from collections.abc import AsyncIterator, Collection
from typing import Any
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__
from dualsense_bridge.core.catalog_sync import (
    DEFAULT_CATALOG_SYNC_BASE,
    MAX_CATALOG_JSON_BYTES,
    CatalogManager,
    _default_https_fetcher,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import InstalledGame
from dualsense_bridge.core.profiles import HapticsDspOverrideModel
from dualsense_bridge.mods._http_safe import HttpResponseData
from dualsense_bridge.mods._installer_paths import validate_safe_game_dir
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.paths import APP_DATA_DIR_NAME, ENV_DATA_DIR
from dualsense_bridge.transport._win32_enum import DongleProbeStatus
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models, routes_easy, routes_mods
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY
from dualsense_bridge.web.server import create_web_app

DONGLE_REAL_SHA256 = "f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441"
DONGLE_REAL_UF2 = "ds5-bridge-v0.8.0.uf2"
DONGLE_REAL_URL = "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0"


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _corrupt_staged_zip(staged_path: str, staging_root: pathlib.Path, mod_id: str) -> None:
    bad_bytes = b"NOT_A_VALID_ZIP_PAYLOAD"
    pathlib.Path(staged_path).write_bytes(bad_bytes)
    mf = staging_root / mod_id / "stage_manifest.json"
    mf_data = json.loads(mf.read_text(encoding="utf-8"))
    mf_data["sha256"] = hashlib.sha256(bad_bytes).hexdigest()
    mf.write_text(json.dumps(mf_data), encoding="utf-8")


def _assert_zero_pii(payload: Any, *forbidden: str) -> None:
    dumped = json.dumps(payload, ensure_ascii=False)
    assert not re.search(r"(?i)[A-Z]:\\Users\\", dumped), f"Host user path leaked: {dumped}"
    for key in ("install_dir", "target_dir", "staged_path", "backup_dir"):
        assert f'"{key}"' not in dumped, f"Forbidden key {key!r} leaked"
    for item in forbidden:
        if item:
            assert item not in dumped, f"Forbidden substring leaked: {item!r}"


class _StaticFetcher:
    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self._responses = responses
        self.calls: list[str] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        self.calls.append(url)
        return self._responses.get(url, HttpResponseData(status=404, headers={}, body=b"404"))


@contextlib.asynccontextmanager
async def _open_app(
    tmp_path: pathlib.Path,
    *,
    fetcher: Any = None,
    mod_entries: list[ModCatalogEntry] | None = None,
    preinstalled_installer: ModInstaller | None = None,
    persisted_yield_games: frozenset[str] | None = None,
    persist_sink: list[frozenset[str]] | None = None,
) -> AsyncIterator[
    tuple[
        TestClient[Any, Any],
        web.Application,
        DualSenseWorkbenchEngine,
        CatalogManager,
        ModDownloader,
        ModInstaller,
    ]
]:
    mock = MockDualSenseTransport()
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "profiles", explicit_mock=True)
    chains = engine.get_auto_chains()
    chains._prefs_path = tmp_path / "easy_prefs.json"
    chains_any: Any = chains
    if persisted_yield_games is not None:
        chains_any.get_persisted_direct_hid_yield_games = lambda: persisted_yield_games
    if persist_sink is not None:
        def _record_persist(games: Collection[str]) -> None:
            persist_sink.append(frozenset(games))

        chains_any.persist_direct_hid_yield_games = _record_persist
    cat = ModCatalog(mod_entries) if mod_entries is not None else ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "staging", fetcher=fetcher)
    inst = preinstalled_installer or ModInstaller(
        staging_root=tmp_path / "staging", backup_root=tmp_path / "backups"
    )
    mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    app = create_web_app(
        engine,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
        catalog_manager=mgr,
    )
    if mod_entries is not None:
        cat.update_entries(mod_entries)
    client = TestClient(TestServer(app))
    await client.start_server()
    try:
        yield client, app, engine, mgr, dl, inst
    finally:
        await client.close()
        await engine.stop()


async def _auth_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    token = str((await resp.json())["data"]["csrf_token"])
    return {CSRF_TOKEN_HEADER: token, "Origin": f"http://127.0.0.1:{client.server.port}"}


# ---------------------------------------------------------------------------
# Spec #1: Unfreeze _resolve_status_conflicts when not engine.is_mock
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_v063_spec01_status_conflicts_unfrozen_and_clears_after_fix(
    tmp_path: pathlib.Path,
) -> None:
    @allow_mock("WAIVER-066")
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, engine, _mgr, _dl, _inst):
            chains = engine.get_auto_chains()
            # Pre-populate non-zero cached counts (previously froze _resolve_status_conflicts!)
            chains._cached_conflicts = {"ready": True, "ok_count": 4, "warn_count": 0, "items": []}
            sequence: list[dict[str, object]] = [
                {
                    "ready": False,
                    "ok_count": 3,
                    "warn_count": 1,
                    "items": [
                        {
                            "code": "AUDIO_DEFAULT_HIJACK",
                            "level": "warn",
                            "title": "Hijack",
                            "summary": "DualSense took default audio",
                        }
                    ],
                },
                {"ready": True, "ok_count": 4, "warn_count": 0, "items": []},
            ]
            with (
                patch.object(
                    type(engine), "is_mock", new_callable=lambda: property(lambda _: False)
                ),
                patch.object(
                    chains, "evaluate_debounced_conflicts", side_effect=sequence
                ) as mock_eval,
            ):
                r1 = await client.get("/api/easy/status")
                assert r1.status == 200
                c1 = (await r1.json())["data"]["conflicts"]
                assert c1["ready"] is False
                assert c1["items"][0]["code"] == "AUDIO_DEFAULT_HIJACK"
                assert c1["items"][0]["action_uri"] == "ms-settings:sound"

                r2 = await client.get("/api/easy/status")
                assert r2.status == 200
                c2 = (await r2.json())["data"]["conflicts"]
                assert c2["ready"] is True and c2["items"] == []
                assert mock_eval.call_count == 2

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #4: Auto-seed, persist, clear on uninstall & honest manual .exe notes
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_v063_spec04_direct_hid_yield_seed_persist_clear_and_catalog_notes(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Bundled catalog manual .exe mods honestly direct user to Pro Tab 1 (0 English jargon)
    bundled = ModCatalog()
    for mid in ("tpetsas_control", "tpetsas_dead_space", "tpetsas_doom2016"):
        entry = bundled.get(mid)
        assert "уступку геймпада моду" in entry.community_review
        assert "Pro-режиме (Вкладка 1 «Обзор»)" in entry.community_review
        assert "Direct-HID Yield" not in entry.community_review
        assert "автоматически уступит" not in entry.community_review
        assert "сам уступит" not in entry.community_review

    # 2. Pre-install a direct_hid_yield mod BEFORE app startup + provide persisted pref
    pre_inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
    game_dir = tmp_path / "Games" / "RDR2"
    game_dir.mkdir(parents=True)
    (game_dir / "RDR2.exe").write_bytes(b"MZ")
    pre_inst.stage_local_zip(
        "oldkrab_rdr2_dualsense", "oldkrab.zip", _make_zip_bytes({"oldkrab.asi": b"v1"})
    )
    pre_inst.install_staged_zip("oldkrab_rdr2_dualsense", game_dir, game_id="rdr2")

    persisted_calls: list[frozenset[str]] = []

    @allow_mock("WAIVER-066")
    async def _run() -> None:
        async with _open_app(
            tmp_path,
            preinstalled_installer=pre_inst,
            persisted_yield_games=frozenset({"control"}),
            persist_sink=persisted_calls,
        ) as (client, app, engine, mgr, _dl, inst):
            hdrs = await _auth_headers(client)
            # Both persisted ("control") and installed direct_hid_yield mod ("rdr2") auto-seeded!
            seeded = set(engine.get_snapshot()["arbitration"]["direct_hid_yield_games"])
            assert {"control", "rdr2"}.issubset(seeded)

            # Add a second direct_hid_yield mod for rdr2 -> uninstalling first MUST keep rdr2!
            second_mod = ModCatalogEntry(
                id="second_rdr2_hid",
                name="Second RDR2 HID Mod",
                tier="github_release",
                category="Game Mod",
                games=("rdr2",),
                repo="Test/second-hid",
                version="v1.0.0",
                license="MIT",
                stars=1,
                trust="community",
                bridge_mode="direct_hid_yield",
                asset_type="zip",
                release_api_url="https://api.github.com/repos/Test/second-hid/releases/tags/v1.0.0",
                page_url="https://github.com/Test/second-hid/releases/tag/v1.0.0",
                requires_manual_exec=False,
            )
            cat = app[routes_mods.APP_MOD_CATALOG_KEY]
            cat.update_entries([*cat.list_entries(), second_mod])
            inst.stage_local_zip(
                "second_rdr2_hid", "second.zip", _make_zip_bytes({"second.asi": b"v1"})
            )
            fake_rdr2 = [
                InstalledGame(
                    game_id="rdr2",
                    title="Red Dead Redemption 2",
                    launcher="custom",
                    install_dir=str(game_dir),
                    exe_found="RDR2.exe",
                    profile_id="rdr2_western",
                )
            ]
            with patch.object(routes_easy, "scan_installed_games", return_value=fake_rdr2):
                r_si = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "second_rdr2_hid"},
                    headers=hdrs,
                )
                assert r_si.status == 200
                assert persisted_calls and "rdr2" in persisted_calls[-1]

            # Uninstall first mod -> second_rdr2_hid still installed -> rdr2 MUST stay enabled!
            r_u1 = await client.post(
                "/api/mods/uninstall",
                json={"mod_id": "oldkrab_rdr2_dualsense"},
                headers=hdrs,
            )
            assert r_u1.status == 200
            assert "rdr2" in engine.get_snapshot()["arbitration"]["direct_hid_yield_games"]

            # Uninstall last direct_hid_yield mod for rdr2 -> rdr2 cleared & persisted!
            persisted_calls.clear()
            r_u2 = await client.post(
                "/api/mods/uninstall",
                json={"mod_id": "second_rdr2_hid"},
                headers=hdrs,
            )
            assert r_u2.status == 200
            after_clear = set(engine.get_snapshot()["arbitration"]["direct_hid_yield_games"])
            assert "rdr2" not in after_clear
            assert "control" in after_clear
            assert persisted_calls == [frozenset({"control"})]

            # Failed uninstall (404) must never touch yield state
            r_u404 = await client.post(
                "/api/mods/uninstall",
                json={"mod_id": "oldkrab_rdr2_dualsense"},
                headers=hdrs,
            )
            assert r_u404.status == 404
            assert "control" in engine.get_snapshot()["arbitration"]["direct_hid_yield_games"]

            # Standalone register_easy_routes on a bare app (no engine/inst/cat) never crashes
            bare_app = web.Application()
            routes_easy.register_easy_routes(bare_app)
            assert mgr is not None

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #6: Pico 2 W DS5Dongle v0.8.0 real filename, pinned SHA-256 & uf2_url
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-066")
@pytest.mark.e2e
def test_v063_spec06_dongle_v080_filename_sha256_and_url(tmp_path: pathlib.Path) -> None:
    bundled = ModCatalog()
    entry = bundled.get("awalol_ds5dongle")
    assert entry.pinned_sha256 == DONGLE_REAL_SHA256
    assert entry.page_url == DONGLE_REAL_URL
    assert any(DONGLE_REAL_UF2 in p for p in entry.prerequisites_ru)
    assert all("DS5Dongle.uf2" not in p for p in entry.prerequisites_ru)

    with patch.object(
        _easy_models,
        "probe_ds5_dongle_status",
        return_value=DongleProbeStatus(
            connection_kind="pico_bootsel",
            pico_bootsel_detected=True,
            pico_usb_detected=True,
        ),
    ):
        payload = _easy_models.build_dongle_payload(bundled)
        assert payload["uf2_filename"] == DONGLE_REAL_UF2
        assert payload["uf2_sha256"] == DONGLE_REAL_SHA256
        assert payload["uf2_url"] == DONGLE_REAL_URL

        # Empty catalog fallback still exposes filename & release URL
        empty_payload = _easy_models.build_dongle_payload(ModCatalog([]))
        assert empty_payload["uf2_filename"] == DONGLE_REAL_UF2
        assert empty_payload["uf2_url"] == DONGLE_REAL_URL
        assert "uf2_sha256" not in empty_payload

    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, _eng, _mgr, _dl, _inst):
            resp = await client.get("/api/easy/status")
            assert resp.status == 200
            dongle = (await resp.json())["data"]["dongle"]
            assert dongle["uf2_filename"] == DONGLE_REAL_UF2
            assert dongle["uf2_sha256"] == DONGLE_REAL_SHA256
            assert dongle["uf2_url"] == DONGLE_REAL_URL

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #7: OverflowError on huge integer (10**309) in POST /api/profiles/save
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_v063_spec07_huge_integer_overflow_returns_400_not_500(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ValidationError, match="out of range"):
        HapticsDspOverrideModel.model_validate({"crossover_hz": 10**309})
    with pytest.raises(ValidationError, match="out of range"):
        HapticsDspOverrideModel.model_validate({"haptics_gain": -(10**400)})

    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, _eng, _mgr, _dl, _inst):
            hdrs = await _auth_headers(client)
            huge_body = (
                '{"id":"overflow_test","name":"Overflow Test",'
                '"haptics_dsp":{"crossover_hz":' + ("9" * 310) + "}}"
            )
            resp = await client.post(
                "/api/profiles/save",
                data=huge_body.encode("utf-8"),
                headers={**hdrs, "Content-Type": "application/json"},
            )
            assert resp.status == 400
            body = await resp.json()
            assert body["ok"] is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #8: Catalog enforcement on upload-zip/install + protected AppData roots
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-066")
@pytest.mark.e2e
def test_v063_spec08_upload_install_catalog_guards_and_protected_roots(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Protected roots: user_data_dir, %LOCALAPPDATA%\DualSenseBridge, AppData\LocalLow
    custom_data = tmp_path / "BridgeUserData"
    custom_data_sub = custom_data / "sub"
    custom_data_sub.mkdir(parents=True)
    monkeypatch.setenv(ENV_DATA_DIR, str(custom_data))
    for bad_dir in (custom_data, custom_data_sub):
        with pytest.raises(ValueError, match="protected"):
            validate_safe_game_dir(bad_dir)

    fake_profile = tmp_path / "FakeUserProfile"
    locallow = fake_profile / "AppData" / "LocalLow" / "SomeApp"
    locallow.mkdir(parents=True)
    fake_local = fake_profile / "AppData" / "Local"
    bridge_la = fake_local / APP_DATA_DIR_NAME / "profiles"
    bridge_la.mkdir(parents=True)
    monkeypatch.setenv("USERPROFILE", str(fake_profile))
    monkeypatch.setenv("LOCALAPPDATA", str(fake_local))
    for bad_dir in (locallow, fake_profile / "AppData" / "LocalLow", bridge_la):
        with pytest.raises(ValueError, match="protected"):
            validate_safe_game_dir(bad_dir)
    monkeypatch.delenv(ENV_DATA_DIR, raising=False)

    # 2. Live REST checks on /api/mods/upload-zip and /api/mods/install
    pinned_zip = _make_zip_bytes({"pinned.ini": b"ok"})
    pinned_sha = hashlib.sha256(pinned_zip).hexdigest()
    pinned_entry = ModCatalogEntry(
        id="pinned_zip_mod",
        name="Pinned ZIP Mod",
        tier="github_release",
        category="Game Mod",
        games=("rdr2",),
        repo="Test/pinned-zip",
        version="v1.0.0",
        license="MIT",
        stars=1,
        trust="verified",
        bridge_mode="dsx_udp",
        asset_type="zip",
        release_api_url="https://api.github.com/repos/Test/pinned-zip/releases/tags/v1.0.0",
        page_url="https://github.com/Test/pinned-zip/releases/tag/v1.0.0",
        pinned_sha256=pinned_sha,
        requires_manual_exec=False,
    )

    async def _run() -> None:
        async with _open_app(tmp_path) as (client, app, _eng, _mgr, _dl, inst):
            hdrs = await _auth_headers(client)
            csrf_only = {CSRF_TOKEN_HEADER: hdrs[CSRF_TOKEN_HEADER], "Origin": hdrs["Origin"]}
            cat = app[routes_mods.APP_MOD_CATALOG_KEY]
            cat.update_entries([*cat.list_entries(), pinned_entry])
            game_dir = tmp_path / "SafeGame"
            game_dir.mkdir()
            clean_zip = _make_zip_bytes({"readme.txt": b"clean"})

            # Cataloged hardware_dongle, manual .exe, manual .rar, manual .zip -> blocked with 400!
            for blocked_id in (
                "awalol_ds5dongle",
                "tpetsas_control",
                "zelmer69_dualsense4gta5",
                "ragnarok179_haptics_bridge",
            ):
                fd = aiohttp.FormData()
                fd.add_field("mod_id", blocked_id)
                fd.add_field("file", clean_zip, filename="mod.zip")
                r_up = await client.post("/api/mods/upload-zip", data=fd, headers=csrf_only)
                assert r_up.status == 400, f"upload-zip must reject {blocked_id}"

                r_in = await client.post(
                    "/api/mods/install",
                    json={"mod_id": blocked_id, "target_dir": str(game_dir)},
                    headers=hdrs,
                )
                assert r_in.status == 400, f"install must reject {blocked_id}"

            # Pinned catalog entry: wrong ZIP hash -> 400; matching ZIP hash -> 200!
            inst.stage_local_zip("pinned_zip_mod", "wrong.zip", _make_zip_bytes({"x.ini": b"bad"}))
            r_bad_sha = await client.post(
                "/api/mods/install",
                json={"mod_id": "pinned_zip_mod", "target_dir": str(game_dir)},
                headers=hdrs,
            )
            assert r_bad_sha.status == 400 and not (game_dir / "x.ini").exists()

            inst.stage_local_zip("pinned_zip_mod", "good.zip", pinned_zip)
            r_good_sha = await client.post(
                "/api/mods/install",
                json={"mod_id": "pinned_zip_mod", "target_dir": str(game_dir)},
                headers=hdrs,
            )
            assert r_good_sha.status == 200 and (game_dir / "pinned.ini").read_bytes() == b"ok"

            # Unlisted mod_id ("m1") still works; unlisted missing ("nonexistent_mod") -> 404
            fd_m1 = aiohttp.FormData()
            fd_m1.add_field("mod_id", "m1")
            fd_m1.add_field("file", clean_zip, filename="m1.zip")
            assert (
                await client.post("/api/mods/upload-zip", data=fd_m1, headers=csrf_only)
            ).status == 200
            assert (
                await client.post(
                    "/api/mods/install",
                    json={"mod_id": "m1", "target_dir": str(game_dir)},
                    headers=hdrs,
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/mods/install",
                    json={"mod_id": "nonexistent_mod", "target_dir": str(game_dir)},
                    headers=hdrs,
                )
            ).status == 404

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #9: Atomic reinstall & NexusMods staged-zip update in smart-install
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_v063_spec09_atomic_reinstall_nexus_update_and_rollback(tmp_path: pathlib.Path) -> None:
    game_dir = tmp_path / "Games" / "RDR2"
    game_dir.mkdir(parents=True)
    (game_dir / "RDR2.exe").write_bytes(b"MZ")
    (game_dir / "orig.ini").write_bytes(b"original-game-file")

    v1_zip = _make_zip_bytes({"ps_icons/btn.txt": b"v1", "orig.ini": b"mod-v1"})
    v2_zip = _make_zip_bytes({"ps_icons/btn.txt": b"v2", "orig.ini": b"mod-v2"})
    gh_zip = _make_zip_bytes({"DualSenseMod.asi": b"gh-v1"})
    rel_url = "https://api.github.com/repos/OldKrab/rdr2-dualsense/releases/tags/v1.4.0"
    dl_url = "https://github.com/OldKrab/rdr2-dualsense/releases/download/v1.4.0/mod.zip"
    fetcher = _StaticFetcher({
        rel_url: HttpResponseData(
            status=200,
            headers={},
            body=json.dumps({
                "tag_name": "v1.4.0",
                "assets": [{"name": "mod.zip", "browser_download_url": dl_url}],
            }).encode("utf-8"),
        ),
        dl_url: HttpResponseData(status=200, headers={}, body=gh_zip),
    })

    @allow_mock("WAIVER-066")
    async def _run() -> None:
        async with _open_app(tmp_path, fetcher=fetcher) as (
            client, app, _eng, _mgr, dl, inst
        ):
            hdrs = await _auth_headers(client)
            gh_sha = hashlib.sha256(gh_zip).hexdigest()
            cat = app[routes_mods.APP_MOD_CATALOG_KEY]
            cat.update_entries([
                m.model_copy(update={"pinned_sha256": gh_sha})
                if m.id == "oldkrab_rdr2_dualsense"
                else m
                for m in cat.list_entries()
            ])
            fake_rdr2 = [
                InstalledGame(
                    game_id="rdr2",
                    title="Red Dead Redemption 2",
                    launcher="custom",
                    install_dir=str(game_dir),
                    exe_found="RDR2.exe",
                    profile_id="rdr2_western",
                )
            ]
            with patch.object(routes_easy, "scan_installed_games", return_value=fake_rdr2):
                # 1. Install NexusMods mod v1
                inst.stage_local_zip("nexus_rdr2_ps_icons", "icons_v1.zip", v1_zip)
                r1 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"},
                    headers=hdrs,
                )
                assert r1.status == 200
                assert (game_dir / "ps_icons" / "btn.txt").read_bytes() == b"v1"
                assert (game_dir / "orig.ini").read_bytes() == b"mod-v1"

                # 2. Stage corrupt ZIP and attempt update=True -> 400, v1 untouched!
                bad_rec = inst.stage_local_zip(
                    "nexus_rdr2_ps_icons", "icons_bad.zip", _make_zip_bytes({"a.txt": b"x"})
                )
                _corrupt_staged_zip(bad_rec.staged_path, dl.staging_root, "nexus_rdr2_ps_icons")
                r_bad = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons", "update": True},
                    headers=hdrs,
                )
                assert r_bad.status == 400
                assert (game_dir / "ps_icons" / "btn.txt").read_bytes() == b"v1"
                assert (game_dir / "orig.ini").read_bytes() == b"mod-v1"
                assert any(r["mod_id"] == "nexus_rdr2_ps_icons" for r in inst.list_installed())

                # 3. Stage valid v2 ZIP -> NexusMods update=True succeeds atomically!
                inst.stage_local_zip("nexus_rdr2_ps_icons", "icons_v2.zip", v2_zip)
                r_upd = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons", "update": True},
                    headers=hdrs,
                )
                assert r_upd.status == 200
                assert (await r_upd.json())["data"]["status"] == "updated"
                assert (game_dir / "ps_icons" / "btn.txt").read_bytes() == b"v2"
                assert (game_dir / "orig.ini").read_bytes() == b"mod-v2"

                # 4. Mid-reinstall failure triggers atomic rollback restoring v2 + backups!
                with patch.object(inst, "install_staged_zip", side_effect=OSError("disk full")):
                    r_fail = await client.post(
                        "/api/mods/smart-install",
                        json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons", "update": False},
                        headers=hdrs,
                    )
                    assert r_fail.status == 503
                assert (game_dir / "ps_icons" / "btn.txt").read_bytes() == b"v2"
                assert (game_dir / "orig.ini").read_bytes() == b"mod-v2"
                assert any(r["mod_id"] == "nexus_rdr2_ps_icons" for r in inst.list_installed())

                # 5. GitHub mod "Восстановить" (update=False) uses staged zip atomically (0 re-dl!)
                r_gh1 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "oldkrab_rdr2_dualsense"},
                    headers=hdrs,
                )
                assert r_gh1.status == 200
                assert (game_dir / "DualSenseMod.asi").read_bytes() == b"gh-v1"
                calls_before_repair = len(fetcher.calls)
                (game_dir / "DualSenseMod.asi").unlink()
                r_rep = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "oldkrab_rdr2_dualsense", "update": False},
                    headers=hdrs,
                )
                assert r_rep.status == 200
                assert (game_dir / "DualSenseMod.asi").read_bytes() == b"gh-v1"
                assert len(fetcher.calls) == calls_before_repair

                # 6. Direct expected_zip_sha256 mismatch on atomic_reinstall_staged_zip fails early
                with pytest.raises(ValueError, match="SHA-256 mismatch"):
                    await inst.atomic_reinstall_staged_zip(
                        "nexus_rdr2_ps_icons", game_dir, expected_zip_sha256="0" * 64
                    )
                assert (game_dir / "ps_icons" / "btn.txt").read_bytes() == b"v2"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #13: + Своя игра appears in /api/easy/games/smart as launcher="manual"
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_v063_spec13_user_added_games_appear_in_smart_games(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-066")
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, _eng, _mgr, _dl, _inst):
            hdrs = await _auth_headers(client)
            r_add = await client.post(
                "/api/catalog/games",
                json={
                    "id": "custom_racer_demo",
                    "title": "Custom Racer Demo",
                    "exe_names": ["CustomRacer.exe"],
                    "profile_id": "racing_sim",
                    "passthrough_mode": "profile",
                },
                headers=hdrs,
            )
            assert r_add.status == 200

            with patch.object(_easy_models, "scan_installed_games", return_value=[]):
                r_sm = await client.get("/api/easy/games/smart")
                assert r_sm.status == 200
                data = (await r_sm.json())["data"]
            _assert_zero_pii(data, str(tmp_path))
            by_id = {g["game_id"]: g for g in data["games"]}
            assert "custom_racer_demo" in by_id
            card = by_id["custom_racer_demo"]
            assert card["launcher"] == "manual"
            assert card["source"] == "user"
            assert card["name"] == "Custom Racer Demo"
            assert card["exe_name"] == "CustomRacer.exe"
            assert card["profile_id"] == "racing_sim"
            assert card["passthrough_mode"] == "profile"
            assert card["recommended_preset"] == "race"
            assert card["mods"] == []

            # When ALSO found on disk by scanner -> deduplicated (1 entry) with source="user"
            disk_dir = tmp_path / "Games" / "CustomRacer"
            disk_dir.mkdir(parents=True)
            scanned = [
                InstalledGame(
                    game_id="custom_racer_demo",
                    title="Custom Racer Demo",
                    launcher="custom",
                    install_dir=str(disk_dir),
                    exe_found="CustomRacer.exe",
                    profile_id="racing_sim",
                    passthrough_mode="profile",
                )
            ]
            with patch.object(_easy_models, "scan_installed_games", return_value=scanned):
                r_sm2 = await client.get("/api/easy/games/smart")
                assert r_sm2.status == 200
                games2 = (await r_sm2.json())["data"]["games"]
            matches = [g for g in games2 if g["game_id"] == "custom_racer_demo"]
            assert len(matches) == 1
            assert matches[0]["launcher"] == "custom"
            assert matches[0]["source"] == "user"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #20 & #21: GET /api/games/scan uses user_scan_dirs; catalog_sync flags
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_v063_spec20_games_scan_includes_user_scan_dirs_zero_pii(tmp_path: pathlib.Path) -> None:
    standalone_root = tmp_path / "StandaloneLibrary"
    rdr2_dir = standalone_root / "RDR2"
    rdr2_dir.mkdir(parents=True)
    (rdr2_dir / "RDR2.exe").write_bytes(b"MZ")

    @allow_mock("WAIVER-066")
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, _eng, mgr, _dl, _inst):
            mgr.add_user_scan_dir(str(standalone_root))
            captured_kwargs: dict[str, Any] = {}

            def _spy_scan(**kwargs: Any) -> list[InstalledGame]:
                captured_kwargs.update(kwargs)
                return [
                    InstalledGame(
                        game_id="rdr2",
                        title="Red Dead Redemption 2",
                        launcher="custom",
                        install_dir=str(rdr2_dir),
                        exe_found="RDR2.exe",
                    )
                ]

            with patch.object(routes_mods, "scan_installed_games", side_effect=_spy_scan):
                r_scan = await client.get("/api/games/scan")
                assert r_scan.status == 200
                data = (await r_scan.json())["data"]
            assert captured_kwargs["user_scan_dirs"] == [str(standalone_root.resolve())]
            assert any(g["game_id"] == "rdr2" for g in data["installed_games"])
            _assert_zero_pii(data, str(tmp_path), "StandaloneLibrary")

    asyncio.run(_run())


@allow_mock("WAIVER-066")
@pytest.mark.unit
def test_v063_spec21_catalog_sync_auto_decompress_false_and_version_ua(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class _FakeContent:
        async def iter_chunked(self, _n: int) -> AsyncIterator[bytes]:
            yield b"[]"

    class _FakeResp:
        status = 200
        content_length = 2
        content = _FakeContent()

        async def __aenter__(self) -> _FakeResp:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

    class _FakeSession:
        def __init__(self, **kw: Any) -> None:
            captured["session"] = kw

        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

        def get(self, url: str, **kw: Any) -> _FakeResp:
            captured["url"] = url
            captured["get"] = kw
            return _FakeResp()

    monkeypatch.setattr(aiohttp, "ClientSession", _FakeSession)
    body = asyncio.run(
        _default_https_fetcher(
            f"{DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json", MAX_CATALOG_JSON_BYTES
        )
    )
    assert body == b"[]"
    assert captured["get"]["allow_redirects"] is False
    assert captured["get"]["auto_decompress"] is False
    assert captured["session"]["headers"]["User-Agent"] == (
        f"DS5SenseLink-CatalogSync/{__version__}"
    )


@allow_mock("WAIVER-066")
@pytest.mark.unit
def test_v063_edge_branches_routes_mods_and_installer(tmp_path: pathlib.Path) -> None:
    assert routes_mods._lookup_catalog_entry(None, "x") is None

    saved_sets: list[frozenset[str]] = []

    class _FakeChains:
        def persist_direct_hid_yield_games(self, games: Collection[str]) -> None:
            saved_sets.append(frozenset(games))

    class _FakeEng:
        def get_auto_chains(self) -> _FakeChains:
            return _FakeChains()

        def get_snapshot(self) -> dict[str, object]:
            return {"arbitration": {"direct_hid_yield_games": ["rdr2"]}}

    routes_mods.persist_direct_hid_yield_games(_FakeEng(), snap=None)
    assert saved_sets == [frozenset({"rdr2"})]

    bare = web.Application()
    bare_any: Any = bare
    bare_any[APP_ENGINE_KEY] = _FakeEng()
    routes_mods.seed_direct_hid_yield_games(bare)

    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    game_dir = tmp_path / "GameDir"
    game_dir.mkdir()
    inst.stage_local_zip("oldkrab_rdr2_dualsense", "ok.zip", _make_zip_bytes({"a.asi": b"1"}))
    inst.install_staged_zip("oldkrab_rdr2_dualsense", game_dir)  # empty game_id -> entry.games
    inst.stage_local_zip("nexus_rdr2_ps_icons", "nx.zip", _make_zip_bytes({"b.txt": b"2"}))
    inst.install_staged_zip("nexus_rdr2_ps_icons", game_dir, game_id="rdr2")
    assert routes_mods._collect_installed_yield_games(inst, ModCatalog()) == {"rdr2"}
    routes_mods._clear_yield_after_uninstall(bare, inst, None, {"rdr2"})

    # atomic_reinstall_staged_zip post-install SHA-256 mismatch rolls back cleanly
    orig_install = inst.install_staged_zip

    def _tampered_sha(*args: Any, **kwargs: Any) -> Any:
        rec = orig_install(*args, **kwargs)
        return type(rec)(
            mod_id=rec.mod_id,
            target_dir=rec.target_dir,
            zip_sha256="0" * 64,
            created_files=rec.created_files,
            backed_up_files=rec.backed_up_files,
            installed_at=rec.installed_at,
            version=rec.version,
            game_id=rec.game_id,
        )

    with (
        patch.object(inst, "install_staged_zip", side_effect=_tampered_sha),
        pytest.raises(ValueError, match="Installed ZIP SHA-256 mismatch"),
    ):
        asyncio.run(inst.atomic_reinstall_staged_zip("nexus_rdr2_ps_icons", game_dir))
    assert (game_dir / "b.txt").read_bytes() == b"2"

    # _verify_zip_stream_bounds catches actual decompressed overflow and spoofed header size
    small_inst = ModInstaller(
        staging_root=tmp_path / "st2", backup_root=tmp_path / "bk2", max_uncompressed_bytes=16
    )
    payload_zip = _make_zip_bytes({"big.txt": b"A" * 32})
    with zipfile.ZipFile(io.BytesIO(payload_zip), "r") as zf:
        info = zf.infolist()[0]
        with pytest.raises(ValueError, match="actual decompressed size cap"):
            small_inst._verify_zip_stream_bounds(zf, [(info, pathlib.Path("big.txt"))])

    class _SpoofedZip:
        def open(self, _info: zipfile.ZipInfo, _mode: str = "r") -> io.BytesIO:
            return io.BytesIO(b"A" * 32)

    spoof_info = zipfile.ZipInfo("spoof.txt")
    spoof_info.file_size = 4
    with pytest.raises(ValueError, match="declared header size"):
        inst._verify_zip_stream_bounds(
            _SpoofedZip(),  # type: ignore[arg-type]
            [(spoof_info, pathlib.Path("spoof.txt"))],
        )


@pytest.mark.e2e
def test_v063_judge_case_collision_catalog_bypass_blocked_and_uninstall_yield(
    tmp_path: pathlib.Path,
) -> None:
    """Wave-2 Court #405: block uppercase/mixed-case catalog bypasses & fold uninstall yield."""
    pinned_entry = ModCatalogEntry(
        id="pinned_test_mod",
        name="Pinned Test Mod",
        tier="github_release",
        category="Game Mod",
        games=("rdr2",),
        repo="Test/pinned-case",
        version="v1.0.0",
        license="MIT",
        stars=1,
        trust="verified",
        bridge_mode="dsx_udp",
        asset_type="zip",
        release_api_url="https://api.github.com/repos/Test/pinned-case/releases/tags/v1.0.0",
        page_url="https://github.com/Test/pinned-case/releases/tag/v1.0.0",
        pinned_sha256="0" * 64,
        requires_manual_exec=False,
    )
    bundled = ModCatalog()
    # Direct ModInstaller._assert_auto_updatable blocks uppercase dongle, manual .exe & case clash
    for bad_mid in ("AWALOL_DS5DONGLE", "TPETSAS_CONTROL", "OLDKRAB_RDR2_DUALSENSE"):
        with pytest.raises(ValueError):
            ModInstaller._assert_auto_updatable(bad_mid, bundled)
    # Unlisted ID stays allowed in _assert_auto_updatable
    ModInstaller._assert_auto_updatable("truly_unlisted_id", bundled)
    # Invalid mod_id syntax returns cleanly without crashing
    ModInstaller._assert_auto_updatable("../bad", bundled)

    persisted_calls: list[frozenset[str]] = []

    async def _run() -> None:
        async with _open_app(tmp_path, persist_sink=persisted_calls) as (
            client, app, engine, _mgr, _dl, inst
        ):
            hdrs = await _auth_headers(client)
            csrf_only = {CSRF_TOKEN_HEADER: hdrs[CSRF_TOKEN_HEADER], "Origin": hdrs["Origin"]}
            cat = app[routes_mods.APP_MOD_CATALOG_KEY]
            cat.update_entries([*cat.list_entries(), pinned_entry])
            game_dir = tmp_path / "CaseGame"
            game_dir.mkdir()
            clean_zip = _make_zip_bytes({"mod.txt": b"payload"})

            # Every uppercase / mixed-case catalog alias MUST be rejected with HTTP 400!
            for spoof_id in (
                "AWALOL_DS5DONGLE",
                "Awalol_DS5Dongle",
                "TPETSAS_CONTROL",
                "ZELMER69_DUALSENSE4GTA5",
                "PINNED_TEST_MOD",
                "NEXUS_RDR2_PS_ICONS",
            ):
                fd = aiohttp.FormData()
                fd.add_field("mod_id", spoof_id)
                fd.add_field("file", clean_zip, filename="mod.zip")
                r_up = await client.post("/api/mods/upload-zip", data=fd, headers=csrf_only)
                assert r_up.status == 400, f"upload-zip bypassed for {spoof_id}"

                # Even if a zip was pre-staged directly under uppercase ID, /api/mods/install -> 400
                inst.stage_local_zip(spoof_id, "mod.zip", clean_zip)
                r_in = await client.post(
                    "/api/mods/install",
                    json={"mod_id": spoof_id, "target_dir": str(game_dir)},
                    headers=hdrs,
                )
                assert r_in.status == 400, f"install bypassed for {spoof_id}"
            assert not (game_dir / "mod.txt").exists()

            # Case-folded uninstall yield cleanup: mixed-case installed direct_hid_yield mod
            inst.stage_local_zip(
                "OldKrab_RDR2_DualSense", "ok.zip", _make_zip_bytes({"k.asi": b"1"})
            )
            inst.install_staged_zip("OldKrab_RDR2_DualSense", game_dir, game_id="rdr2")
            engine.toggle_direct_hid_yield_game("rdr2", True)
            assert "rdr2" in engine.get_snapshot()["arbitration"]["direct_hid_yield_games"]
            assert routes_mods._capture_uninstall_yield_games(
                inst, cat, "OLDKRAB_RDR2_DUALSENSE"
            ) == {"rdr2"}
            r_un = await client.post(
                "/api/mods/uninstall",
                json={"mod_id": "OldKrab_RDR2_DualSense"},
                headers=hdrs,
            )
            assert r_un.status == 200
            assert "rdr2" not in engine.get_snapshot()["arbitration"]["direct_hid_yield_games"]
            assert persisted_calls and "rdr2" not in persisted_calls[-1]

    asyncio.run(_run())


@allow_mock("WAIVER-066")
@pytest.mark.unit
def test_v063_synced_mod_inherits_bundled_pinned_sha256_on_same_release(
    tmp_path: pathlib.Path,
) -> None:
    """Pre-v0.6.3 synced_mods.json with pinned_sha256=None inherits bundled hash on exact match."""
    bundled_dongle = ModCatalog().get("awalol_ds5dongle")
    stale_synced = bundled_dongle.model_copy(update={"pinned_sha256": None}).model_dump(mode="json")
    assert stale_synced["version"] == "v0.8.0"
    assert stale_synced["pinned_sha256"] is None
    (tmp_path / "synced_mods.json").write_text(json.dumps([stale_synced]), encoding="utf-8")

    mgr = CatalogManager(catalogs_dir=tmp_path)
    merged_cat = ModCatalog(mgr.mods)
    merged_dongle = merged_cat.get("awalol_ds5dongle")
    assert merged_dongle.pinned_sha256 == DONGLE_REAL_SHA256

    with patch.object(
        _easy_models,
        "probe_ds5_dongle_status",
        return_value=DongleProbeStatus(
            connection_kind="pico_bootsel",
            pico_bootsel_detected=True,
            pico_usb_detected=True,
        ),
    ):
        payload = _easy_models.build_dongle_payload(merged_cat)
    assert payload["uf2_filename"] == DONGLE_REAL_UF2
    assert payload["uf2_sha256"] == DONGLE_REAL_SHA256
    assert payload["uf2_url"] == DONGLE_REAL_URL


@allow_mock("WAIVER-066")
@pytest.mark.unit
def test_v063_synced_mod_never_misapplies_or_overwrites_pinned_sha256(
    tmp_path: pathlib.Path,
) -> None:
    """Different version/URL/asset_type stays unpinned; explicit synced hash is never clobbered."""
    bundled_dongle = ModCatalog().get("awalol_ds5dongle")
    v090_api_url = "https://api.github.com/repos/awalol/DS5Dongle/releases/tags/v0.9.0"
    cases: list[tuple[str, dict[str, Any], str | None]] = [
        ("diff_version", {"version": "v0.9.0", "pinned_sha256": None}, None),
        ("diff_url", {"release_api_url": v090_api_url, "pinned_sha256": None}, None),
        ("diff_asset", {"asset_type": "zip", "pinned_sha256": None}, None),
        ("explicit_sha", {"pinned_sha256": "a" * 64}, "a" * 64),
    ]
    from dualsense_bridge.core.catalog_sync import BUNDLED_CATALOG_REVISION

    for subdir, updates, expected_sha in cases:
        cat_dir = tmp_path / subdir
        cat_dir.mkdir()
        synced_entry = bundled_dongle.model_copy(update=updates).model_dump(mode="json")
        (cat_dir / "sync_meta.json").write_text(
            json.dumps({"catalog_revision": BUNDLED_CATALOG_REVISION, "last_sync_ts": 1.0}),
            encoding="utf-8",
        )
        (cat_dir / "synced_mods.json").write_text(json.dumps([synced_entry]), encoding="utf-8")
        mgr = CatalogManager(catalogs_dir=cat_dir)
        merged_cat = ModCatalog(mgr.mods)
        assert merged_cat.get("awalol_ds5dongle").pinned_sha256 == expected_sha
        if expected_sha is None:
            with patch.object(
                _easy_models,
                "probe_ds5_dongle_status",
                return_value=DongleProbeStatus(
                    connection_kind="pico_bootsel",
                    pico_bootsel_detected=True,
                    pico_usb_detected=True,
                ),
            ):
                assert "uf2_sha256" not in _easy_models.build_dongle_payload(merged_cat)
