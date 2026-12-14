"""Comprehensive v0.6.4 Wave-4B REST API, Zero-PII & integration tests."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import io
import pathlib
import zipfile
from collections.abc import Callable, Coroutine
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__
from dualsense_bridge.core._runtime import _auto_chains, _easy_prefs
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import InstalledGame
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import (
    _easy_models,
    routes_catalog,
    routes_easy,
    routes_features,
    routes_mods,
)
from dualsense_bridge.web.server import create_web_app


def _run_async(
    fn: Callable[..., Coroutine[Any, Any, None]],
) -> Callable[..., None]:
    @functools.wraps(fn)
    def _wrapper(*args: Any, **kwargs: Any) -> None:
        asyncio.run(fn(*args, **kwargs))

    return _wrapper


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _assert_zero_pii(obj: object, forbidden: tuple[str, ...]) -> None:
    if isinstance(obj, str):
        low = obj.lower()
        for bad in forbidden:
            if bad:
                assert bad.lower() not in low, f"Leaked path substring {bad!r} in {obj!r}"
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert k not in ("install_dir", "target_dir", "staged_path", "backup_dir"), (
                f"Forbidden raw path key {k!r} in response"
            )
            _assert_zero_pii(v, forbidden)
        return
    if isinstance(obj, list):
        for item in obj:
            _assert_zero_pii(item, forbidden)


@allow_mock("WAIVER-080")
def _make_isolated_app(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    explicit_mock: bool = True,
) -> tuple[DualSenseWorkbenchEngine, Any]:
    cat_dir = tmp_path / "catalogs"
    cat_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(_easy_prefs, "default_catalogs_dir", lambda: cat_dir)
    tx = MockDualSenseTransport()
    tx.open()
    engine = DualSenseWorkbenchEngine(
        tx,
        profile_dir=tmp_path / "profiles",
        explicit_mock=explicit_mock,
    )
    mgr = CatalogManager(catalogs_dir=cat_dir)
    cat = ModCatalog(mgr.mods)
    dl = ModDownloader(cat, staging_root=tmp_path / "staging")
    inst = ModInstaller(
        staging_root=tmp_path / "staging",
        backup_root=tmp_path / "backups",
    )
    app = create_web_app(
        engine,
        catalog_manager=mgr,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
    )
    return engine, app


async def _csrf_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    token = body["data"]["csrf_token"]
    return {
        "X-CSRF-Token": token,
        "Origin": f"http://127.0.0.1:{client.port}",
        "Content-Type": "application/json",
    }


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_error_codes_csrf_and_duplicate_json_key_rejection(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert __version__ == "0.8.1"
    _, app = _make_isolated_app(tmp_path, monkeypatch)
    async with TestClient(TestServer(app)) as client:
        hdrs = await _csrf_headers(client)

        # CJ-60: Top-level & nested duplicate JSON keys rejected with DUPLICATE_JSON_KEY
        r_dup = await client.post(
            "/api/easy/preset", data=b'{"preset":"fps","preset":"eco"}', headers=hdrs
        )
        assert r_dup.status == 400
        b_dup = await r_dup.json()
        assert b_dup["ok"] is False and b_dup["error_code"] == "DUPLICATE_JSON_KEY"

        r_ndup = await client.post(
            "/api/profiles/save", data=b'{"id":"x","meta":{"a":1,"a":2}}', headers=hdrs
        )
        assert r_ndup.status == 400
        assert (await r_ndup.json())["error_code"] == "DUPLICATE_JSON_KEY"

        # CJ-29: CSRF_FORBIDDEN across new mutating routes
        origin_only = {"Origin": hdrs["Origin"], "Content-Type": "application/json"}
        for method, path, payload in (
            ("POST", "/api/mock/mode", {"enabled": False}),
            ("POST", "/api/bridge/pause", {"paused": True}),
            ("POST", "/api/doctor/action", {"action": "open_windows_sound"}),
            ("POST", "/api/easy/feel-playground", {"sensation": "stop"}),
            ("POST", "/api/easy/games/rdr2/yield", {"enabled": True}),
            ("DELETE", "/api/easy/ignored-apps/demo.exe", None),
            ("POST", "/api/mods/rollback-game", {"game_id": "rdr2"}),
            ("DELETE", "/api/profiles/default", None),
        ):
            r = await client.request(method, path, json=payload, headers=origin_only)
            assert r.status == 403, f"Expected 403 CSRF for {method} {path}"
            assert (await r.json())["error_code"] == "CSRF_INVALID"

        # 415 Unsupported Media Type + 404 Not Found + 400 Validation error codes
        r_415 = await client.post(
            "/api/mock/mode",
            data=b'{"enabled":true}',
            headers={"X-CSRF-Token": hdrs["X-CSRF-Token"], "Origin": hdrs["Origin"]},
        )
        assert r_415.status == 415
        assert (await r_415.json())["error_code"] == "UNSUPPORTED_MEDIA_TYPE"

        r_404 = await client.delete("/api/profiles/nonexistent_prof", headers=hdrs)
        assert r_404.status == 404
        assert (await r_404.json())["error_code"] == "PROFILE_NOT_FOUND"

        r_400 = await client.post("/api/mock/mode", json={"enabled": "yes"}, headers=hdrs)
        assert r_400.status == 400
        assert (await r_400.json())["error_code"] == "VALIDATION_ERROR"


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_mock_mode_manual_pause_and_deck_chords_persistence(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, app = _make_isolated_app(tmp_path, monkeypatch, explicit_mock=True)
    async with TestClient(TestServer(app)) as client:
        hdrs = await _csrf_headers(client)

        r1 = await client.post("/api/mock/mode", json={"enabled": False}, headers=hdrs)
        assert r1.status == 200
        d1 = (await r1.json())["data"]
        assert d1["is_mock"] is True and d1["explicit_mock"] is False

        r2 = await client.post("/api/easy/mode", json={"enabled": True}, headers=hdrs)
        assert r2.status == 200
        assert (await r2.json())["data"]["explicit_mock"] is True

        # Hardware connected -> 409 MOCK_MODE_CONFLICT
        with patch.object(type(engine), "is_mock", new_callable=lambda: property(lambda _: False)):
            r_conf = await client.post("/api/mock/mode", json={"enabled": True}, headers=hdrs)
            assert r_conf.status == 409
            assert (await r_conf.json())["error_code"] == "MOCK_MODE_CONFLICT"

        # Manual pause + alias
        rp1 = await client.post("/api/bridge/pause", json={"paused": True}, headers=hdrs)
        assert rp1.status == 200
        assert (await rp1.json())["data"]["manual_pause"] is True

        rp2 = await client.post("/api/easy/pause", json={"paused": False}, headers=hdrs)
        assert rp2.status == 200
        assert (await rp2.json())["data"]["manual_pause"] is False

        # T1-UX-04: Hardware deck chords_enabled persisted to EasyPrefsStore
        rc = await client.post(
            "/api/hardware-deck/config", json={"chords_enabled": True}, headers=hdrs
        )
        assert rc.status == 200
        assert engine.get_easy_prefs_store().load().get("chords_enabled") is True


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_doctor_export_zero_pii_and_action_allowlist(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, app = _make_isolated_app(tmp_path, monkeypatch)
    async with TestClient(TestServer(app)) as client:
        hdrs = await _csrf_headers(client)

        r_json = await client.get("/api/doctor/export?format=json")
        assert r_json.status == 200
        dj = (await r_json.json())["data"]
        assert dj["app_version"] == "0.8.1"
        assert isinstance(dj["markdown"], str) and "# DS5SenseLink" in dj["markdown"]
        assert isinstance(dj["json"], dict) and isinstance(dj["generated_at"], float)
        _assert_zero_pii(dj, (str(tmp_path), "C:\\Users\\"))

        r_md = await client.get("/api/doctor/export?format=markdown")
        assert r_md.status == 200
        assert (await r_md.json())["data"]["app_version"] == "0.8.1"

        assert (await client.get("/api/doctor/export?format=xml")).status == 400
        assert (await client.get("/api/doctor/export?extra=1")).status == 400

        # Unknown action and non-catalog steam_app_id rejected with 400
        r_bad_act = await client.post(
            "/api/doctor/action", json={"action": "rm_rf"}, headers=hdrs
        )
        assert r_bad_act.status == 400
        r_bad_app = await client.post(
            "/api/doctor/action",
            json={"action": "open_steam_game_properties", "steam_app_id": 999999999},
            headers=hdrs,
        )
        assert r_bad_app.status == 400

        fake_res = {
            "ok": True,
            "action": "fix_dualsense_haptics_volume",
            "changed": True,
            "message_ru": "Громкость DualSense восстановлена",
        }
        with patch.object(routes_features, "execute_doctor_action", return_value=fake_res):
            r_ok = await client.post(
                "/api/doctor/action",
                json={"action": "fix_dualsense_haptics_volume"},
                headers=hdrs,
            )
            assert r_ok.status == 200
            da = (await r_ok.json())["data"]
            assert da["action"] == "fix_dualsense_haptics_volume" and da["changed"] is True


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_profile_lifecycle_origin_clone_reset_delete_and_candidates(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, app = _make_isolated_app(tmp_path, monkeypatch)
    async with TestClient(TestServer(app)) as client:
        hdrs = await _csrf_headers(client)

        r_list = await client.get("/api/profiles")
        assert r_list.status == 200
        by_id = {p["id"]: p for p in (await r_list.json())["data"]["profiles"]}
        assert by_id["default"]["origin"] == "builtin"
        assert by_id["fps_shooter"]["origin"] == "builtin"

        # Built-in protected -> 409 PROFILE_BUILTIN_PROTECTED
        r_del_bi = await client.delete("/api/profiles/default", headers=hdrs)
        assert r_del_bi.status == 409
        assert (await r_del_bi.json())["error_code"] == "PROFILE_BUILTIN_PROTECTED"

        # Clone -> custom, duplicate clone -> 409 PROFILE_ALREADY_EXISTS
        r_cl = await client.post(
            "/api/profiles/fps_shooter/clone",
            json={"new_id": "my_custom_fps", "name": "My Custom FPS"},
            headers=hdrs,
        )
        assert r_cl.status == 200
        cl_data = (await r_cl.json())["data"]
        assert cl_data["origin"] == "custom" and cl_data["profile"]["id"] == "my_custom_fps"

        r_cl_dup = await client.post(
            "/api/profiles/fps_shooter/clone", json={"new_id": "my_custom_fps"}, headers=hdrs
        )
        assert r_cl_dup.status == 409
        assert (await r_cl_dup.json())["error_code"] == "PROFILE_ALREADY_EXISTS"

        # Override built-in via POST /api/profiles/{id}, then reset back to builtin
        override_body = dict(by_id["fps_shooter"])
        override_body.pop("origin", None)
        override_body["name"] = "Tweaked FPS"
        r_ov = await client.post("/api/profiles/fps_shooter", json=override_body, headers=hdrs)
        assert r_ov.status == 200
        assert (await r_ov.json())["data"]["origin"] == "builtin_override"

        r_rst = await client.post("/api/profiles/fps_shooter/reset", json={}, headers=hdrs)
        assert r_rst.status == 200
        assert (await r_rst.json())["data"]["origin"] == "builtin"

        # Cannot reset custom profile (404), can delete custom profile (200)
        assert (
            await client.post("/api/profiles/my_custom_fps/reset", json={}, headers=hdrs)
        ).status == 404
        r_del = await client.delete("/api/profiles/my_custom_fps", headers=hdrs)
        assert r_del.status == 200
        assert (await r_del.json())["data"]["deleted"] == "my_custom_fps"

        # T1-LIB-04: Running candidates (and alias) Zero-PII
        cands = [{"exe_name": "indie_racer.exe", "title_hint": "Indie Racer"}]
        with patch.object(routes_catalog, "list_running_process_candidates", return_value=cands):
            r_rc = await client.get("/api/games/running-candidates")
            assert r_rc.status == 200
            assert (await r_rc.json())["data"]["candidates"] == cands
            r_rp = await client.get("/api/games/running-processes")
            assert r_rp.status == 200
            assert (await r_rp.json())["data"]["candidates"] == cands
        assert (await client.get("/api/games/running-candidates?foo=bar")).status == 400


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_zero_pii_mods_install_plan_preview_bundle_and_rollback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    game_dir = tmp_path / "Red Dead Redemption 2"
    game_dir.mkdir()
    (game_dir / "RDR2.exe").write_bytes(b"MZ")
    (game_dir / "vanilla.ini").write_bytes(b"orig=1\n")

    dep_zip = _make_zip_bytes({"loader.ini": b"loader=1\n"})
    mod_zip = _make_zip_bytes({"vanilla.ini": b"modded=1\n", "ds_mod.ini": b"ok=1\n"})
    dep_sha = hashlib.sha256(dep_zip).hexdigest()
    mod_sha = hashlib.sha256(mod_zip).hexdigest()

    engine, app = _make_isolated_app(tmp_path, monkeypatch)
    base_cat = app[routes_mods.APP_MOD_CATALOG_KEY]
    base_entry = base_cat.get("oldkrab_rdr2_dualsense")
    dep_entry = base_entry.model_copy(
        update={
            "id": "test_rdr2_loader",
            "name": "Test RDR2 Loader",
            "bridge_mode": "mod_loader",
            "role": "loader_dependency",
            "requires": (),
            "pinned_sha256": dep_sha,
            "version": "1.0.0",
        }
    )
    main_entry = base_entry.model_copy(
        update={
            "id": "test_rdr2_ds",
            "name": "Test RDR2 DualSense",
            "bridge_mode": "direct_hid_yield",
            "requires": ("test_rdr2_loader",),
            "pinned_sha256": mod_sha,
            "version": "2.0.0",
            "story_only": True,
        }
    )
    cat = ModCatalog([dep_entry, main_entry])

    app[routes_mods.APP_MOD_CATALOG_KEY] = cat
    inst = app[routes_mods.APP_MOD_INSTALLER_KEY]
    inst.stage_local_zip("test_rdr2_loader", "loader.zip", dep_zip)
    inst.stage_local_zip("test_rdr2_ds", "ds.zip", mod_zip)

    fake_game = InstalledGame(
        game_id="rdr2",
        title="Red Dead Redemption 2",
        launcher="steam",
        install_dir=str(game_dir),
        exe_found="RDR2.exe",
        steam_app_id=1174180,
        passthrough_mode="direct_hid_mod_yield",
        profile_id="rdr2_western",
    )
    forbidden = (str(tmp_path), str(game_dir))

    with (
        patch.object(routes_mods, "scan_installed_games", return_value=[fake_game]),
        patch.object(_easy_models, "scan_installed_games", return_value=[fake_game]),
    ):
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)

            # CJ-03: GET /api/games/scan emits install_label, ZERO install_dir
            r_scan = await client.get("/api/games/scan")
            assert r_scan.status == 200
            scan_data = (await r_scan.json())["data"]
            assert scan_data["installed_games"][0]["install_label"] == "Red Dead Redemption 2"
            _assert_zero_pii(scan_data, forbidden)

            # T1-LIB-05: GET /api/mods/plan topological dependency order
            r_plan = await client.get("/api/mods/plan?mod_id=test_rdr2_ds")
            assert r_plan.status == 200
            plan_data = (await r_plan.json())["data"]
            step_ids = [s["mod_id"] for s in plan_data["ordered_steps"]]
            assert step_ids == ["test_rdr2_loader", "test_rdr2_ds"]
            assert plan_data["story_only"] is True
            assert (await client.get("/api/mods/plan?mod_id=unknown_mod")).status == 404
            assert (await client.get("/api/mods/plan")).status == 400

            # POST /api/mods/preview relative paths only + target_label
            r_prev = await client.post(
                "/api/mods/preview",
                json={"mod_id": "test_rdr2_ds", "game_id": "rdr2"},
                headers=hdrs,
            )
            assert r_prev.status == 200
            prev_data = (await r_prev.json())["data"]
            assert prev_data["target_label"] == "Red Dead Redemption 2"
            assert "vanilla.ini" in prev_data["overwrites_vanilla"]
            _assert_zero_pii(prev_data, forbidden)

            # Validation errors: neither target_dir nor game_id -> 400; undetected game_id -> 404
            assert (
                await client.post(
                    "/api/mods/install", json={"mod_id": "test_rdr2_ds"}, headers=hdrs
                )
            ).status == 400
            assert (
                await client.post(
                    "/api/mods/install",
                    json={"mod_id": "test_rdr2_ds", "game_id": "nonexistent_game"},
                    headers=hdrs,
                )
            ).status == 404

            # POST /api/mods/install with game_id + include_dependencies=True (bundle + yield)
            r_inst = await client.post(
                "/api/mods/install",
                json={"mod_id": "test_rdr2_ds", "game_id": "rdr2", "include_dependencies": True},
                headers=hdrs,
            )
            assert r_inst.status == 200
            inst_data = (await r_inst.json())["data"]
            assert inst_data["target_label"] == "Red Dead Redemption 2"
            assert inst_data["direct_hid_yield_enabled"] is True
            assert len(inst_data["installed_steps"]) == 2
            _assert_zero_pii(inst_data, forbidden)
            assert "rdr2" in engine.get_easy_prefs_store().get_direct_hid_yield_games()

            # GET /api/mods/catalog Zero-PII installed records
            r_cat = await client.get("/api/mods/catalog")
            assert r_cat.status == 200
            cat_data = (await r_cat.json())["data"]
            assert len(cat_data["installed"]) == 2
            assert all(r["target_label"] == "Red Dead Redemption 2" for r in cat_data["installed"])
            _assert_zero_pii(cat_data, forbidden)

            # POST /api/mods/rollback-game restores vanilla files & clears yield
            r_rb = await client.post(
                "/api/mods/rollback-game", json={"game_id": "rdr2"}, headers=hdrs
            )
            assert r_rb.status == 200
            rb_data = (await r_rb.json())["data"]
            assert set(rb_data["rolled_back"]) == {"test_rdr2_loader", "test_rdr2_ds"}
            assert rb_data["yield_cleared"] is True
            assert (game_dir / "vanilla.ini").read_bytes() == b"orig=1\n"
            assert "rdr2" not in engine.get_easy_prefs_store().get_direct_hid_yield_games()

            # POST /api/mods/install-bundle standalone endpoint
            r_bun = await client.post(
                "/api/mods/install-bundle",
                json={"mod_id": "test_rdr2_ds", "game_id": "rdr2"},
                headers=hdrs,
            )
            assert r_bun.status == 200
            bun_data = (await r_bun.json())["data"]
            assert bun_data["direct_hid_yield_enabled"] is True
            assert len(bun_data["installed_steps"]) == 2
            _assert_zero_pii(bun_data, forbidden)


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_connection_policy_loopback_mode_live_haptics_a2t_and_catalog_sync(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, app = _make_isolated_app(tmp_path, monkeypatch)
    async with TestClient(TestServer(app)) as client:
        hdrs = await _csrf_headers(client)

        # CJ-04: POST /api/connection/policy persists direct_hid_yield_games
        r_pol = await client.post(
            "/api/connection/policy",
            json={"direct_hid_yield_games": ["rdr2", "gta5_legacy"]},
            headers=hdrs,
        )
        assert r_pol.status == 200
        assert engine.get_easy_prefs_store().get_direct_hid_yield_games() == frozenset(
            {"rdr2", "gta5_legacy"}
        )

        # T1-LIB-02: POST /api/easy/games/{game_id}/yield toggles & persists
        r_yt = await client.post(
            "/api/easy/games/rdr2/yield", json={"enabled": False}, headers=hdrs
        )
        assert r_yt.status == 200
        yt_data = (await r_yt.json())["data"]
        assert yt_data["enabled"] is False and "rdr2" not in yt_data["direct_hid_yield_games"]
        assert "rdr2" not in engine.get_easy_prefs_store().get_direct_hid_yield_games()

        # CJ-08: Process loopback mode include_tree / exclude_tree + conflict rejection
        r_lb1 = await client.post(
            "/api/audio/process-loopback", json={"mode": "exclude_tree"}, headers=hdrs
        )
        assert r_lb1.status == 200
        assert (await r_lb1.json())["data"]["process_loopback"]["mode"] == "exclude_tree"
        r_pr = await client.get("/api/audio/processes")
        assert r_pr.status == 200
        assert (await r_pr.json())["data"]["process_loopback"]["mode"] == "exclude_tree"
        r_lb_bad = await client.post(
            "/api/audio/process-loopback",
            json={"mode": "include_tree", "include_tree": False},
            headers=hdrs,
        )
        assert r_lb_bad.status == 400

        # CJ-10: Manual live haptics start/stop notifies auto-chains even before Easy visited
        with patch.object(
            _auto_chains.AutoAutomationChains,
            "notify_manual_haptics",
            wraps=_auto_chains.AutoAutomationChains.notify_manual_haptics,
            autospec=True,
        ) as spy_notify:
            r_ls = await client.post("/api/audio/live/start", json={}, headers=hdrs)
            assert r_ls.status == 200
            r_lp = await client.post("/api/audio/live/stop", json={}, headers=hdrs)
            assert r_lp.status == 200
            assert spy_notify.call_count == 2
            assert spy_notify.call_args_list[0].kwargs.get("running") is True
            assert spy_notify.call_args_list[1].kwargs.get("running") is False

        # W2-BUG-04: Audio-to-Trigger release_safe_gate, require_ads_l2 & test l2/r2
        r_a2t = await client.post(
            "/api/audio-trigger",
            json={"release_safe_gate": True, "require_ads_l2": True},
            headers=hdrs,
        )
        assert r_a2t.status == 200
        r_a2t_t = await client.post(
            "/api/audio-trigger/test",
            json={"rms": 0.6, "peak": 0.9, "l2": 220, "r2": 0},
            headers=hdrs,
        )
        assert r_a2t_t.status == 200

        # CJ-15 / CJ-21: POST /api/catalog/sync returns sync status flags
        mgr = app[routes_catalog.APP_CATALOG_MANAGER_KEY]
        with patch.object(
            mgr,
            "sync_from_github",
            new=AsyncMock(
                return_value={
                    "updated": False,
                    "source": "bundled",
                    "games_count": len(mgr.games),
                    "persisted": False,
                    "discarded_by_reset": False,
                    "skipped_stale": True,
                    "reason": "stale_payload",
                }
            ),
        ):
            r_sync = await client.post("/api/catalog/sync", json={}, headers=hdrs)
            assert r_sync.status == 200
            sd = (await r_sync.json())["data"]
            assert sd["persisted"] is False
            assert sd["discarded_by_reset"] is False
            assert sd["skipped_stale"] is True
            assert sd["reason"] == "stale_payload"


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_easy_status_cold_standby_playground_ignored_exes_smart_and_semver(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # CJ-33: SemVer zero-padding, monorepo tag prefix & R-revision compare
    assert _easy_models.is_update_available("v1.4", "1.4.0") is False
    assert _easy_models.is_update_available("1.4", "1.4.1") is True
    assert _easy_models.is_update_available("skyrim-se/v0.1.0", "skyrim-se/v0.2.0") is True
    assert _easy_models.is_update_available("skyrim-se/v0.2.0", "0.2.0") is False
    assert _easy_models.is_update_available("R12", "R11") is False
    assert _easy_models.is_update_available("R11", "R12") is True

    # CJ-12: Cold Standby (explicit_mock=False) runs evaluate_debounced_conflicts!
    engine, app = _make_isolated_app(tmp_path, monkeypatch, explicit_mock=False)
    chains = engine.get_auto_chains()
    fake_conflicts: dict[str, object] = {
        "items": [{"code": "AUDIO_DEFAULT_HIJACK", "level": "warn", "title": "Hijack"}],
        "ok_count": 3,
    }
    fake_audit = {
        "enabled": True,
        "disabled_in_task_manager": True,
        "stale_path": False,
        "port": 8765,
    }

    with (
        patch.object(
            chains, "evaluate_debounced_conflicts", return_value=fake_conflicts
        ) as mock_eval,
        patch.object(routes_easy, "get_autostart_audit", return_value=fake_audit),
        patch.object(routes_easy, "get_autostart_enabled", return_value=True),
    ):
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)

            # W2-BUG-06: Pro Mode turning off auto_profile_enabled reflected in Easy status
            engine.set_auto_profile_enabled(False)
            r_st = await client.get("/api/easy/status?force_conflicts=1")
            assert r_st.status == 200
            assert mock_eval.call_count >= 1
            assert mock_eval.call_args.kwargs.get("force") is True
            st = (await r_st.json())["data"]
            assert st["conflicts"]["count"] == 1
            assert st["easy"]["auto_adapt"] is False
            assert st["easy"]["auto_profile_enabled"] is False
            assert st["easy"]["custom_pro_override"] is False
            assert st["autostart"]["disabled_in_task_manager"] is True
            assert "telemetry" in st["dongle"]
            assert "board_revision" in st and "manual_pause" in st and "dock_sleep_active" in st
            assert (await client.get("/api/easy/status?force_conflicts=maybe")).status == 400

            # T1-UX-02: Feel Playground sensations + invalid rejection
            for sens in ("weapon", "bow_ramp", "abs_brake", "rain_vcm", "stop"):
                r_pg = await client.post(
                    "/api/easy/feel-playground", json={"sensation": sens}, headers=hdrs
                )
                assert r_pg.status == 200
                assert (await r_pg.json())["data"]["sensation"] == sens
            assert (
                await client.post(
                    "/api/easy/feel-playground", json={"sensation": "invalid"}, headers=hdrs
                )
            ).status == 400

            # T1-LIB-01: Persistent ignored_exes via learn-game & DELETE /api/easy/ignored-apps
            r_ign = await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "wallpaper64.exe", "mode": "ignore"},
                headers=hdrs,
            )
            assert r_ign.status == 200
            assert "wallpaper64.exe" in engine.get_easy_prefs_store().get_ignored_exes()

            r_un = await client.delete("/api/easy/ignored-apps/wallpaper64.exe", headers=hdrs)
            assert r_un.status == 200
            assert (await r_un.json())["data"]["ignored_exes"] == []

            await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "tool1.exe", "mode": "ignore"},
                headers=hdrs,
            )
            await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "tool2.exe", "mode": "ignore"},
                headers=hdrs,
            )
            r_clr = await client.delete("/api/easy/ignored-apps/*", headers=hdrs)
            assert r_clr.status == 200
            assert (await r_clr.json())["data"]["ignored_exes"] == []

            # T1-LIB-02 & W2-BUG-08: /api/easy/games/smart yield & health metadata
            fake_rdr2 = InstalledGame(
                game_id="rdr2",
                title="Red Dead Redemption 2",
                launcher="steam",
                install_dir=str(tmp_path),
                exe_found="RDR2.exe",
                steam_app_id=1174180,
                passthrough_mode="direct_hid_mod_yield",
                profile_id="rdr2_western",
            )
            with patch.object(_easy_models, "scan_installed_games", return_value=[fake_rdr2]):
                r_sm = await client.get("/api/easy/games/smart")
                assert r_sm.status == 200
                g0 = (await r_sm.json())["data"]["games"][0]
                assert g0["recommends_direct_hid_yield"] is True
                assert g0["direct_hid_yield_enabled"] is False
                assert all(
                    "backup_intact" in m and "needs_game_verify" in m and "story_only" in m
                    for m in g0["mods"]
                )


@allow_mock("WAIVER-080")
@pytest.mark.integration
@_run_async
async def test_court4b_regressions_bundle_target_validation_trigger_override_and_error_codes(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    game_dir = tmp_path / "GameRoot"
    game_dir.mkdir()
    mod_zip = _make_zip_bytes({"mod.ini": b"ok=1\n"})
    mod_sha = hashlib.sha256(mod_zip).hexdigest()

    _, app = _make_isolated_app(tmp_path, monkeypatch, explicit_mock=True)
    base_cat = app[routes_mods.APP_MOD_CATALOG_KEY]
    base_entry = base_cat.get("oldkrab_rdr2_dualsense")
    gh_entry = base_entry.model_copy(
        update={
            "id": "test_gh_mod",
            "tier": "github_release",
            "requires": (),
            "pinned_sha256": mod_sha,
        }
    )
    nx_api = "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/1/files.json"
    nx_entry = base_entry.model_copy(
        update={
            "id": "test_nx_mod",
            "tier": "nexusmods",
            "requires": (),
            "pinned_sha256": None,
            "release_api_url": nx_api,
            "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/1",
        }
    )
    app[routes_mods.APP_MOD_CATALOG_KEY] = ModCatalog([gh_entry, nx_entry])
    dl = app[routes_mods.APP_MOD_DOWNLOADER_KEY]
    inst = app[routes_mods.APP_MOD_INSTALLER_KEY]

    async with TestClient(TestServer(app)) as client:
        hdrs = await _csrf_headers(client)

        # B1-1 PoC (a): Protected OS dir rejected BEFORE dl.download_mod() is ever called
        with patch.object(dl, "download_mod", new=AsyncMock()) as spy_dl:
            r_sys = await client.post(
                "/api/mods/install-bundle",
                json={"mod_id": "test_gh_mod", "target_dir": "C:\\Windows\\System32"},
                headers=hdrs,
            )
            assert r_sys.status == 400
            assert spy_dl.call_count == 0
            assert (await r_sys.json())["error_code"] == "PROTECTED_PATH"

            r_dep = await client.post(
                "/api/mods/install",
                json={
                    "mod_id": "test_gh_mod",
                    "target_dir": "C:\\Windows\\System32",
                    "include_dependencies": True,
                },
                headers=hdrs,
            )
            assert r_dep.status == 400
            assert spy_dl.call_count == 0

        # B1-1 PoC (b): Protected OS dir STILL rejected with 400 even when mod is already installed
        inst.stage_local_zip("test_gh_mod", "mod.zip", mod_zip)
        r_ok = await client.post(
            "/api/mods/install",
            json={"mod_id": "test_gh_mod", "target_dir": str(game_dir)},
            headers=hdrs,
        )
        assert r_ok.status == 200
        r_sys_after = await client.post(
            "/api/mods/install-bundle",
            json={"mod_id": "test_gh_mod", "target_dir": "C:\\Windows\\System32"},
            headers=hdrs,
        )
        assert r_sys_after.status == 400
        assert (await r_sys_after.json())["error_code"] == "PROTECTED_PATH"

        # Judge 2 #3 (W2-BUG-06): POST /api/triggers after Easy preset -> custom_pro_override=True
        r_ez = await client.post("/api/easy/preset", json={"preset": "fps"}, headers=hdrs)
        assert r_ez.status == 200
        assert (await r_ez.json())["data"]["easy"]["custom_pro_override"] is False
        r_tr = await client.post(
            "/api/triggers",
            json={
                "side": "right",
                "trigger": {"mode": "feedback", "position": 2, "strength": 6},
            },
            headers=hdrs,
        )
        assert r_tr.status == 200
        r_st = await client.get("/api/easy/status")
        assert r_st.status == 200
        assert (await r_st.json())["data"]["easy"]["custom_pro_override"] is True

        # Judge 2 #4 (CJ-29): 415/413/MOD_NOT_STAGED not clobbered by INVALID_ZIP
        r_up415 = await client.post(
            "/api/mods/upload-zip",
            data=b"raw",
            headers={
                "X-CSRF-Token": hdrs["X-CSRF-Token"],
                "Origin": hdrs["Origin"],
                "Content-Type": "application/json",
            },
        )
        assert r_up415.status == 415
        assert (await r_up415.json())["error_code"] == "UNSUPPORTED_MEDIA_TYPE"

        r_up413 = await client.post(
            "/api/mods/upload-zip",
            data=b"x",
            headers={
                "X-CSRF-Token": hdrs["X-CSRF-Token"],
                "Origin": hdrs["Origin"],
                "Content-Type": "multipart/form-data; boundary=abc",
                "Content-Length": str(routes_mods._MAX_MULTIPART_STREAM_BYTES + 100),
            },
        )
        assert r_up413.status == 413
        assert (await r_up413.json())["error_code"] == "PAYLOAD_TOO_LARGE"

        r_unstaged = await client.post(
            "/api/mods/install-bundle",
            json={"mod_id": "test_nx_mod", "target_dir": str(game_dir)},
            headers=hdrs,
        )
        assert r_unstaged.status == 400
        assert (await r_unstaged.json())["error_code"] == "MOD_NOT_STAGED"
