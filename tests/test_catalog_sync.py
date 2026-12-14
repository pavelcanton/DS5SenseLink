"""Hard-oracle tests for 3-layer catalog sync, custom games/mods CRUD, Web API & CI updater."""

from __future__ import annotations

import asyncio
import json
import pathlib
import sys
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from pydantic import ValidationError
from scripts import check_catalog_updates
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli, paths
from dualsense_bridge.core.catalog_sync import (
    DEFAULT_CATALOG_SYNC_BASE,
    MAX_CATALOG_JSON_BYTES,
    CatalogManager,
    slugify_user_id,
    validate_catalog_sync_url,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameCatalogEntry, GameDetector
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.server import create_web_app


class _StaticProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


def _sample_user_game(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "title": "Silent Hill f",
        "exe_names": ["SilentHillF.exe", "SHf-Win64.exe"],
        "passthrough_mode": "native_usb_yield",
        "profile_id": "horror_tension",
        "native_dualsense_usb": True,
        "notes": "Custom user entry",
    }
    base.update(overrides)
    return base


def _sample_user_mod(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "Custom Game DualSense Mod",
        "tier": "github_release",
        "category": "Custom Mod",
        "games": ["user_game_silent_hill_f"],
        "repo": "example-user/custom-ds5-mod",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 0,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/example-user/custom-ds5-mod/releases/latest",
        "page_url": "https://github.com/example-user/custom-ds5-mod/releases",
        "notes": "Works with DSX UDP 6969",
    }
    base.update(overrides)
    return base


class TestCatalogSyncSecurityOracle:
    """Strict URL allowlist, schema validation, SSRF, and path-traversal checks."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "http://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/src/dualsense_bridge/data/games_catalog.json",
            "https://evil.example/pavelcanton/dualsense-bridge/main/games_catalog.json",
            "https://169.254.169.254/latest/meta-data.json",
            "https://127.0.0.1:8765/pavelcanton/dualsense-bridge/games_catalog.json",
            "https://user:pass@raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/games.json",
            "https://raw.githubusercontent.com:8443/pavelcanton/dualsense-bridge/main/games.json",
            "https://raw.githubusercontent.com/other-owner/repo/main/games_catalog.json",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/../other/games.json",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/script.py",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/games.json\nX: 1",
            r"https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main\games.json",
        ],
    )
    def test_sync_url_rejects_ssrf_and_non_official_paths(self, bad_url: str) -> None:
        with pytest.raises(ValueError):
            validate_catalog_sync_url(bad_url)

    def test_sync_url_accepts_official_github_raw_json(self) -> None:
        url = f"{DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json"
        assert validate_catalog_sync_url(url) == url

    @pytest.mark.parametrize(
        "bad_exe",
        ["../evil.exe", r"C:\Games\game.exe", "game.bat", "game.exe\x00.txt", "   ", "noext"],
    )
    def test_game_entry_rejects_unsafe_executables(self, bad_exe: str) -> None:
        with pytest.raises(ValidationError):
            GameCatalogEntry.model_validate(
                {
                    "id": "bad_game",
                    "title": "Bad",
                    "exe_names": [bad_exe],
                }
            )

    def test_game_entry_rejects_extra_fields_and_bad_telemetry(self) -> None:
        with pytest.raises(ValidationError):
            GameCatalogEntry.model_validate(
                {"id": "g1", "title": "Game", "exe_names": ["a.exe"], "unknown_field": 1}
            )
        with pytest.raises(ValidationError):
            GameCatalogEntry.model_validate(
                {"id": "g1", "title": "Game", "exe_names": ["a.exe"], "telemetry_source": "mario"}
            )
        with pytest.raises(ValidationError):
            GameCatalogEntry.model_validate(
                {"id": "../escape", "title": "Game", "exe_names": ["a.exe"]}
            )

    def test_slugify_handles_empty_and_windows_reserved_names(self) -> None:
        assert slugify_user_id("user_game", "!!!") == "user_game_entry"
        assert (
            slugify_user_id("user_game", "Silent Hill f (2026)") == "user_game_silent_hill_f_2026"
        )
        assert slugify_user_id("x", "CON") == "x_con"

    @allow_mock("WAIVER-002")
    def test_default_catalogs_dir_respects_env_and_frozen(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(paths.ENV_DATA_DIR, str(tmp_path))
        assert paths.default_catalogs_dir() == tmp_path.resolve() / "catalogs"
        monkeypatch.delenv(paths.ENV_DATA_DIR, raising=False)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        assert paths.default_catalogs_dir() == pathlib.Path("catalogs")


class TestCatalogManagerThreeLayerOracle:
    """3-layer merge (bundled < synced < user), rollback, persistence, and live hot-reload."""

    def test_user_games_and_mods_crud_persist_and_hot_reload(self, tmp_path: pathlib.Path) -> None:
        probe = _StaticProbe("silenthillf.exe")
        detector = GameDetector(probe=probe)
        mod_catalog = ModCatalog()
        mgr = CatalogManager(
            catalogs_dir=tmp_path,
            on_games_changed=detector.update_catalog,
            on_mods_changed=mod_catalog.update_entries,
        )

        # Before adding: unknown exe
        assert detector.detect_active_game() == ("silenthillf.exe", None)

        saved_game = mgr.upsert_user_game(_sample_user_game())
        assert saved_game["source"] == "user"
        assert saved_game["id"] == "user_game_silent_hill_f"

        # Hot-reloaded immediately into live GameDetector!
        exe, matched = detector.detect_active_game()
        assert exe == "silenthillf.exe"
        assert matched is not None
        assert matched.title == "Silent Hill f"
        assert matched.passthrough_mode == "native_usb_yield"

        # Duplicate exe on a DIFFERENT user game must be rejected
        with pytest.raises(ValueError, match="already mapped"):
            mgr.upsert_user_game(_sample_user_game(id="other_game", exe_names=["SILENTHILLF.EXE"]))

        # Updating same game ID is allowed
        updated = mgr.upsert_user_game(
            _sample_user_game(id="user_game_silent_hill_f", notes="Updated note")
        )
        assert updated["notes"] == "Updated note"

        # Add custom mod -> immediately resolvable in ModCatalog!
        saved_mod = mgr.upsert_user_mod(_sample_user_mod())
        assert saved_mod["source"] == "user"
        loaded_mod = mod_catalog.get(str(saved_mod["id"]))
        assert loaded_mod.name == "Custom Game DualSense Mod"
        # Backward compatibility when custom JSON omits optional v0.6.1 guide fields
        assert loaded_mod.recommended is False and loaded_mod.role == "triggers_haptics"
        assert loaded_mod.what_it_adds == () and loaded_mod.pair_with == ()
        assert loaded_mod.to_public_dict()["summary_ru"] == ""

        # Reject non-allowlisted mod URL (evil host)
        with pytest.raises(ValidationError):
            mgr.upsert_user_mod(
                _sample_user_mod(
                    id="evil_mod",
                    release_api_url="https://evil.example/payload.zip",
                )
            )

        # Reload fresh CatalogManager from disk -> both user entries survive restart
        mgr2 = CatalogManager(catalogs_dir=tmp_path)
        assert mgr2.get_status()["games_user"] == 1
        assert mgr2.get_status()["mods_user"] == 1

        # Deleting non-existent/bundled ID raises KeyError
        with pytest.raises(KeyError):
            mgr.delete_user_game("tlou1")
        with pytest.raises(KeyError):
            mgr.delete_user_mod("awalol_ds5dongle")

        # Deleting user entries removes them and hot-reloads detector + mod_catalog
        mgr.delete_user_game("user_game_silent_hill_f")
        assert detector.detect_active_game() == ("silenthillf.exe", None)
        mgr.delete_user_mod(str(saved_mod["id"]))
        with pytest.raises(KeyError):
            mod_catalog.get(str(saved_mod["id"]))

    def test_sync_from_github_merges_and_preserves_user_entries(
        self, tmp_path: pathlib.Path
    ) -> None:
        games_base = list(load_json_resource("games_catalog.json"))
        mods_base = list(load_json_resource("mods_catalog.json"))
        guide_base = dict(load_json_resource("buyers_guide.json"))

        synced_game = {
            "id": "new_remote_2026_game",
            "title": "Remote Synced Game 2026",
            "exe_names": ["RemoteGame2026.exe"],
            "profile_id": "fps_tactical",
            "category": "Action",
            "native_dualsense_usb": True,
            "native_dualsense_bt": False,
            "passthrough_mode": "native_usb_yield",
            "notes": "Delivered via GitHub sync",
        }
        synced_mod = _sample_user_mod(id="synced_remote_mod", name="Remote Synced Mod")
        guide_updated = {**guide_base, "target_pc": "Synced Guide Marker"}

        payloads = {
            f"{DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json": json.dumps(
                [*games_base, synced_game]
            ).encode("utf-8"),
            f"{DEFAULT_CATALOG_SYNC_BASE}/mods_catalog.json": json.dumps(
                [*mods_base, synced_mod]
            ).encode("utf-8"),
            f"{DEFAULT_CATALOG_SYNC_BASE}/buyers_guide.json": json.dumps(guide_updated).encode(
                "utf-8"
            ),
        }

        async def _fake_fetch(url: str, _max_bytes: int) -> bytes:
            return payloads[url]

        mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=_fake_fetch)
        mgr.upsert_user_game(_sample_user_game())
        mgr.upsert_user_mod(_sample_user_mod())

        status = asyncio.run(mgr.sync_from_github())
        assert status["has_synced_overlay"] is True
        assert status["games_user"] == 1
        assert status["mods_user"] == 1
        assert status["games_total"] == len(games_base) + 2
        assert status["mods_total"] == len(mods_base) + 2
        assert mgr.buyers_guide["target_pc"] == "Synced Guide Marker"

        # Resetting synced overlay drops remote entries but preserves user entries
        reset_status = mgr.reset_synced()
        assert reset_status["has_synced_overlay"] is False
        assert reset_status["games_user"] == 1
        assert reset_status["mods_user"] == 1
        assert reset_status["games_total"] == len(games_base) + 1

    def test_sync_rejects_oversized_and_corrupt_remote_without_touching_disk(
        self, tmp_path: pathlib.Path
    ) -> None:
        async def _oversized_fetch(_url: str, _max_bytes: int) -> bytes:
            return b"x" * (MAX_CATALOG_JSON_BYTES + 1)

        mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=_oversized_fetch)
        with pytest.raises(ValueError, match="512 KiB"):
            asyncio.run(mgr.sync_from_github())
        assert mgr.get_status()["has_synced_overlay"] is False

        async def _malicious_mod_fetch(url: str, _max_bytes: int) -> bytes:
            if url.endswith("games_catalog.json"):
                return json.dumps(load_json_resource("games_catalog.json")).encode("utf-8")
            if url.endswith("mods_catalog.json"):
                bad = [_sample_user_mod(id="evil", release_api_url="https://evil.com/a.zip")]
                return json.dumps(bad).encode("utf-8")
            return json.dumps(load_json_resource("buyers_guide.json")).encode("utf-8")

        mgr2 = CatalogManager(catalogs_dir=tmp_path, fetcher=_malicious_mod_fetch)
        with pytest.raises(ValidationError):
            asyncio.run(mgr2.sync_from_github())
        assert not (tmp_path / "synced_mods.json").exists()

    def test_corrupt_disk_overlays_fall_back_gracefully(self, tmp_path: pathlib.Path) -> None:
        (tmp_path / "synced_games.json").write_text("{broken json", encoding="utf-8")
        (tmp_path / "synced_mods.json").write_text('{"not": "a list"}', encoding="utf-8")
        (tmp_path / "synced_buyers_guide.json").write_text('{"bad": true}', encoding="utf-8")
        (tmp_path / "user_games.json").write_bytes(b"a" * (MAX_CATALOG_JSON_BYTES + 10))
        (tmp_path / "user_mods.json").write_text('[{"id": "CON"}]', encoding="utf-8")

        mgr = CatalogManager(catalogs_dir=tmp_path)
        st = mgr.get_status()
        assert st["has_synced_overlay"] is False
        assert st["games_total"] == st["games_bundled"]
        assert st["mods_total"] == st["mods_bundled"]


class TestCatalogWebApiAndCliOracle:
    """Live aiohttp REST API + CSRF + hot-reload + CLI sync-catalogs tests."""

    def test_web_catalog_endpoints_csrf_crud_and_sync(self, tmp_path: pathlib.Path) -> None:
        games_base = list(load_json_resource("games_catalog.json"))
        mods_base = list(load_json_resource("mods_catalog.json"))
        guide_base = dict(load_json_resource("buyers_guide.json"))
        fail_sync = {"flag": False}

        async def _fake_fetch(url: str, _max_bytes: int) -> bytes:
            if fail_sync["flag"]:
                raise aiohttp.ClientConnectionError("offline")
            if url.endswith("games_catalog.json"):
                return json.dumps(games_base).encode("utf-8")
            if url.endswith("mods_catalog.json"):
                return json.dumps(mods_base).encode("utf-8")
            return json.dumps(guide_base).encode("utf-8")

        async def _run() -> None:
            probe = _StaticProbe("silenthillf.exe")
            engine = DualSenseWorkbenchEngine(
                MockDualSenseTransport(),
                profile_dir=tmp_path / "profiles",
                game_detector=GameDetector(probe=probe),
                explicit_mock=True,
            )
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs", fetcher=_fake_fetch)
            app = create_web_app(engine, catalog_manager=mgr)
            async with TestClient(TestServer(app)) as client:
                origin = f"http://{client.host}:{client.port}"
                st_resp = await client.get("/api/state")
                csrf = (await st_resp.json())["data"]["csrf_token"]
                hdrs = {"Origin": origin, CSRF_TOKEN_HEADER: csrf}

                # GET /api/catalog/status works and leaks no raw user path
                r_stat = await client.get("/api/catalog/status")
                assert r_stat.status == 200
                stat_text = await r_stat.text()
                assert str(tmp_path) not in stat_text

                # Mutating endpoints enforce CSRF (403 without token)
                assert (
                    await client.post("/api/catalog/sync", headers={"Origin": origin})
                ).status == 403
                assert (
                    await client.delete("/api/catalog/games/x", headers={"Origin": origin})
                ).status == 403

                # Add custom game via API -> live GameDetector + /api/profiles see it
                r_add_g = await client.post(
                    "/api/catalog/games", json=_sample_user_game(), headers=hdrs
                )
                assert r_add_g.status == 200
                g_id = (await r_add_g.json())["data"]["game"]["id"]
                assert any(g.game_id == g_id for g in engine.game_catalog)

                r_prof = await client.get("/api/profiles")
                prof_data = (await r_prof.json())["data"]
                assert any(g["id"] == g_id and g["source"] == "user" for g in prof_data["games"])

                # Add custom mod via API -> /api/mods/catalog sees it
                r_add_m = await client.post(
                    "/api/catalog/mods", json=_sample_user_mod(), headers=hdrs
                )
                assert r_add_m.status == 200
                m_id = (await r_add_m.json())["data"]["mod"]["id"]
                r_mods = await client.get("/api/mods/catalog")
                mods_data = (await r_mods.json())["data"]
                assert any(m["id"] == m_id and m["source"] == "user" for m in mods_data["mods"])

                # Reject evil mod URL -> 400
                r_bad_m = await client.post(
                    "/api/catalog/mods",
                    json=_sample_user_mod(id="bad_m", release_api_url="https://evil.org/x.zip"),
                    headers=hdrs,
                )
                assert r_bad_m.status == 400

                # Sync success -> 200; sync network error -> 502; reset -> 200
                assert (await client.post("/api/catalog/sync", json={}, headers=hdrs)).status == 200
                fail_sync["flag"] = True
                assert (await client.post("/api/catalog/sync", json={}, headers=hdrs)).status == 502
                fail_sync["flag"] = False
                assert (
                    await client.post("/api/catalog/reset", json={}, headers=hdrs)
                ).status == 200

                # Delete custom game & mod -> 200; deleting again -> 404
                r_del_g1 = await client.delete(f"/api/catalog/games/{g_id}", headers=hdrs)
                r_del_g2 = await client.delete(f"/api/catalog/games/{g_id}", headers=hdrs)
                r_del_m1 = await client.delete(f"/api/catalog/mods/{m_id}", headers=hdrs)
                r_del_m2 = await client.delete(f"/api/catalog/mods/{m_id}", headers=hdrs)
                assert r_del_g1.status == 200
                assert r_del_g2.status == 404
                assert r_del_m1.status == 200
                assert r_del_m2.status == 404

        asyncio.run(_run())

    @allow_mock("WAIVER-002")
    def test_cli_sync_catalogs_subcommand(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        async def _ok_sync(self: CatalogManager) -> dict[str, object]:
            return self.get_status()

        monkeypatch.setenv(paths.ENV_DATA_DIR, str(tmp_path))
        monkeypatch.setattr(CatalogManager, "sync_from_github", _ok_sync)

        assert cli.main(["sync-catalogs", "--json"]) == 0
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["games_total"] >= 50

        assert cli.main(["sync-catalogs"]) == 0
        assert "Catalogs synced:" in capsys.readouterr().out

        async def _fail_sync(self: CatalogManager) -> dict[str, object]:
            raise ValueError("simulated offline")

        monkeypatch.setattr(CatalogManager, "sync_from_github", _fail_sync)
        assert cli.main(["sync-catalogs"]) == 1


class TestWeeklyCatalogUpdaterScriptOracle:
    """Deterministic unit tests for scripts/check_catalog_updates.py."""

    def test_detects_new_release_pins_sha256_and_skips_drafts(self, tmp_path: pathlib.Path) -> None:
        check_catalog_updates.validate_all_bundled_catalogs()
        mods_file = tmp_path / "mods_catalog.json"
        pinned_entry = _sample_user_mod(
            id="demo_pinned",
            name="Demo Pinned Mod",
            version="v1.0.0",
            release_api_url="https://api.github.com/repos/owner/demo/releases/tags/v1.0.0",
            page_url="https://github.com/owner/demo/releases/tag/v1.0.0",
        )
        latest_entry = _sample_user_mod(
            id="demo_latest",
            name="Demo Latest Mod",
            release_api_url="https://api.github.com/repos/owner/latest/releases/latest",
        )
        draft_entry = _sample_user_mod(
            id="demo_draft",
            name="Demo Draft Mod",
            version="v1.0.0",
            release_api_url="https://api.github.com/repos/owner/draft/releases/tags/v1.0.0",
            page_url="https://github.com/owner/draft/releases/tag/v1.0.0",
        )
        mods_file.write_text(
            json.dumps([pinned_entry, latest_entry, draft_entry], indent=2), encoding="utf-8"
        )

        new_sha = "a" * 64

        def _fake_gh(url: str) -> dict[str, Any] | None:
            if "/owner/demo/" in url:
                return {
                    "tag_name": "v1.1.0",
                    "draft": False,
                    "prerelease": False,
                    "html_url": "https://github.com/owner/demo/releases/tag/v1.1.0",
                    "assets": [{"name": "demo_v1.1.0.zip", "digest": f"sha256:{new_sha}"}],
                }
            if "/owner/draft/" in url:
                return {"tag_name": "v2.0.0-rc1", "draft": False, "prerelease": True}
            return None

        changes = check_catalog_updates.check_mods_updates(mods_file, fetcher=_fake_gh, write=True)
        assert len(changes) == 1
        assert changes[0].mod_id == "demo_pinned"
        assert changes[0].new_version == "v1.1.0"
        assert changes[0].new_sha256 == new_sha

        reloaded = json.loads(mods_file.read_text(encoding="utf-8"))
        updated_demo = ModCatalogEntry.model_validate(reloaded[0])
        assert updated_demo.version == "v1.1.0"
        assert updated_demo.pinned_sha256 == new_sha
        assert updated_demo.release_api_url.endswith("/releases/tags/v1.1.0")

        md = check_catalog_updates.format_pr_summary(changes)
        assert "Demo Pinned Mod" in md and "v1.1.0" in md
        empty_md = check_catalog_updates.format_pr_summary([])
        assert "No upstream mod release updates found." in empty_md
