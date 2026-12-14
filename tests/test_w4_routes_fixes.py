"""Wave 4.2B TDD suite covering all 15 Spec IDs in lane42f2a_routes_fixes.

Covers:
  BUG-031, BUG-048, BUG-068, BUG-046, BUG-047, BUG-052, BUG-063, BUG-061,
  BUG-062, BUG-066, BUG-065, BUG-067, BUG-060, ARCH-003, HW-009.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import importlib
import json
import os
import pathlib
import shutil
import stat
import sys
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

import dualsense_bridge.cli as cli_mod
import dualsense_bridge.core._runtime._easy_prefs as easy_prefs_mod
import dualsense_bridge.core._runtime._easy_preset as easy_preset_mod
import dualsense_bridge.core._runtime._fs_guard as fs_guard_mod
import dualsense_bridge.core._scan_policy as scan_policy_mod
import dualsense_bridge.core.catalog_sync as catalog_sync_mod
import dualsense_bridge.core.game_detector as game_detector_mod
import dualsense_bridge.core.profiles as profiles_mod
import dualsense_bridge.core.recipes as recipes_mod
import dualsense_bridge.doctor.conflicts as conflicts_mod
import dualsense_bridge.mods._fs_safe as fs_safe_mod
import dualsense_bridge.web._client_discovery as client_disc_mod
import dualsense_bridge.web.client as web_client_mod
import dualsense_bridge.web.http_utils as http_utils_mod
import dualsense_bridge.web.routes_easy as routes_easy_mod
import dualsense_bridge.web.routes_mods as routes_mods_mod
import dualsense_bridge.web.server as web_server_mod
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.doctor.models import DiagnosticItem
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


def _winerror_32() -> PermissionError:
    if sys.platform == "win32":
        return PermissionError(13, "sharing violation", None, 32)
    return PermissionError(13, "sharing violation")


async def _run_node_async(script: str) -> dict[str, Any]:
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required on PATH"
    proc = await asyncio.create_subprocess_exec(
        node_exe,
        "-e",
        script,
        cwd=str(REPO_ROOT),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await proc.communicate()
    stdout = out_b.decode("utf-8", errors="replace")
    stderr = err_b.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        msg = f"Node script failed (rc={proc.returncode}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        raise AssertionError(msg)
    parsed: dict[str, Any] = json.loads(stdout.strip())
    return parsed


def _run_node(script: str) -> dict[str, Any]:
    return asyncio.run(_run_node_async(script))


@allow_mock("WAIVER-108")
def _make_engine(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    explicit_mock: bool = True,
    data_subdir: str = "data",
) -> tuple[DualSenseWorkbenchEngine, pathlib.Path]:
    data_dir = tmp_path / data_subdir
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(data_dir))
    transport = MockDualSenseTransport()
    transport.open()
    engine = DualSenseWorkbenchEngine(
        transport,
        profile_dir=data_dir / "profiles",
        explicit_mock=explicit_mock,
    )
    return engine, data_dir


@allow_mock("WAIVER-108")
def _make_app(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    explicit_mock: bool = True,
    data_subdir: str = "data",
) -> tuple[DualSenseWorkbenchEngine, Any, pathlib.Path]:
    engine, data_dir = _make_engine(
        tmp_path, monkeypatch, explicit_mock=explicit_mock, data_subdir=data_subdir
    )
    mgr = catalog_sync_mod.CatalogManager(catalogs_dir=data_dir / "catalogs")
    app = web_server_mod.create_web_app(engine, catalog_manager=mgr)
    return engine, app, data_dir


async def _csrf_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    token = str((body.get("data") or {}).get("csrf_token") or "")
    return {
        "X-CSRF-Token": token,
        "Origin": f"http://127.0.0.1:{client.port}",
    }


# ---------------------------------------------------------------------------
# BUG-031: EasyPresetController hydration, legacy migration, snapshot, WinError 32
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug031_easy_hydration_migration_snapshot_and_winerror32(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "bug031_data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(data_dir))

    # (a) Legacy root easy_prefs.json migrates automatically into catalogs/easy_prefs.json
    legacy_file = data_dir / "easy_prefs.json"
    legacy_payload = {
        "schema_version": 1,
        "easy_mode": {
            "preset": "fps",
            "auto_adapt": False,
            "haptics": False,
            "eco": True,
        },
        "chords_enabled": True,
        "direct_hid_yield_games": ["rdr2"],
    }
    legacy_file.write_text(json.dumps(legacy_payload), encoding="utf-8")

    default_store = easy_prefs_mod.EasyPrefsStore()
    loaded = default_store.load()
    assert loaded["easy_mode"]["preset"] == "fps"
    assert loaded["easy_mode"]["auto_adapt"] is False
    assert loaded["chords_enabled"] is True
    assert (data_dir / "catalogs" / "easy_prefs.json").is_file()

    # (b) Cold startup hydrates auto_adapt=False, chords_enabled=True, direct_hid_yield_games
    #     into live subsystems and exposes 'easy' in engine.get_snapshot()
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=data_dir / "profiles", explicit_mock=True)
    snap = eng.get_snapshot()
    assert "easy" in snap
    assert isinstance(snap["easy"], dict)
    assert snap["easy"]["preset"] == "fps"
    assert snap["easy"]["auto_adapt"] is False
    assert eng.is_auto_profile_enabled is False
    assert eng.get_hardware_deck_status()["config"]["chords_enabled"] is True
    assert "rdr2" in snap["arbitration"]["direct_hid_yield_games"]

    # (c) Transient read PermissionError does NOT misclassify as corrupt or wipe keys
    prefs_path = tmp_path / "transient_prefs.json"
    store = easy_prefs_mod.EasyPrefsStore(prefs_path)
    store.save_chords_enabled(True)
    store.save_easy_mode(
        preset="story", trigger_strength_pct=75, haptics_strength_pct=65, auto_adapt=False
    )

    def _boom_read(*_a: Any, **_kw: Any) -> str:
        raise PermissionError(13, "locked by AV", str(prefs_path))

    with (
        patch.object(easy_prefs_mod, "read_bounded_regular_text", side_effect=_boom_read),
        pytest.raises(PermissionError),
    ):
        store.save_chords_enabled(False)
    assert not prefs_path.with_name("transient_prefs.json.corrupt.bak").exists()
    after = store.load()
    assert after["easy_mode"]["preset"] == "story"
    assert after["chords_enabled"] is True

    # (d) Persistent WinError 32 on POST /api/easy/preset returns HTTP 503 (never 200 ok:true)
    @allow_mock("WAIVER-108")
    async def _run_api() -> None:
        _, app, _ = _make_app(tmp_path, monkeypatch, data_subdir="bug031_api")
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            with patch.object(
                easy_prefs_mod.EasyPrefsStore,
                "save_easy_mode",
                side_effect=_winerror_32(),
            ):
                resp = await client.post(
                    "/api/easy/preset", json={"preset": "race"}, headers=hdrs
                )
            assert resp.status == 503
            body = await resp.json()
            assert body["ok"] is False

    asyncio.run(_run_api())


# ---------------------------------------------------------------------------
# BUG-048: Cold-Standby split-brain vs explicit --mock
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug048_cold_standby_consistency_vs_explicit_mock(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def _run() -> None:
        # Cold Standby (explicit_mock=False)
        eng_sb, app_sb, _ = _make_app(
            tmp_path, monkeypatch, explicit_mock=False, data_subdir="sb_data"
        )
        async with TestClient(TestServer(app_sb)) as client:
            r_ctrl = await client.get("/api/controllers")
            assert r_ctrl.status == 200
            mp = (await r_ctrl.json())["data"]["multi_pad"]
            assert mp["connected_count"] == 0
            assert mp["slots"][0]["connected"] is False

            # BridgeLocalClient against live Cold Standby server
            sb_port = client.port
            assert sb_port is not None
            local_cli = web_client_mod.BridgeLocalClient("127.0.0.1", sb_port)
            bat = await asyncio.to_thread(local_cli.get_battery)
            assert bat["connected"] is False
            assert bat["battery_percent"] is None

            st_res = await asyncio.to_thread(local_cli.get_status)
            human_st = web_client_mod._format_human_output("status", st_res)
            assert "90%" not in human_st
            assert "standby" in human_st.lower() or "disconnected" in human_st.lower()

            human_bat = web_client_mod._format_human_output("battery", bat)
            assert "90%" not in human_bat
            assert "standby" in human_bat.lower() or "disconnected" in human_bat.lower()

            # Entering Demo mode reports active mock, exiting restores standby
            hdrs = await _csrf_headers(client)
            r_on = await client.post("/api/mock/mode", json={"enabled": True}, headers=hdrs)
            assert r_on.status == 200
            mp_on = (await (await client.get("/api/controllers")).json())["data"]["multi_pad"]
            assert mp_on["connected_count"] == 1
            assert mp_on["slots"][0]["connected"] is True

            r_off = await client.post("/api/mock/mode", json={"enabled": False}, headers=hdrs)
            assert r_off.status == 200
            mp_off = (await (await client.get("/api/controllers")).json())["data"]["multi_pad"]
            assert mp_off["connected_count"] == 0
            assert mp_off["slots"][0]["connected"] is False
            _ = eng_sb

        # Explicit --mock (explicit_mock=True) stays active mock
        _, app_mk, _ = _make_app(
            tmp_path, monkeypatch, explicit_mock=True, data_subdir="mk_data"
        )
        async with TestClient(TestServer(app_mk)) as client:
            mp_mk = (await (await client.get("/api/controllers")).json())["data"]["multi_pad"]
            assert mp_mk["connected_count"] == 1
            assert mp_mk["slots"][0]["connected"] is True
            mk_port = client.port
            assert mk_port is not None
            local_cli = web_client_mod.BridgeLocalClient("127.0.0.1", mk_port)
            bat_mk = await asyncio.to_thread(local_cli.get_battery)
            assert bat_mk["connected"] is True
            assert isinstance(bat_mk["battery_percent"], int) and bat_mk["battery_percent"] > 0

    asyncio.run(_run())

    # Startup banner in Cold Standby does not claim active Mock controller
    eng_banner, _ = _make_engine(
        tmp_path, monkeypatch, explicit_mock=False, data_subdir="banner_data"
    )
    banner_label = cli_mod._format_controller_banner_label(eng_banner)
    assert "mock" not in banner_label.lower()
    assert "standby" in banner_label.lower() or "waiting" in banner_label.lower()
    eng_banner.set_explicit_mock(True)
    mock_label = cli_mod._format_controller_banner_label(eng_banner)
    assert "mock" in mock_label.lower()
    _ = capsys.readouterr()


# ---------------------------------------------------------------------------
# BUG-046 & BUG-052: Forward-compat, BOM, WinError 32 retry, backups, Cyrillic, tmp sweep
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug046_and_bug052_forward_compat_bom_retry_backups_cyrillic_and_tmp_sweep(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (1) Forward-compat unknown fields survive disk load + write on profiles/user_games/user_mods
    prof_dir = tmp_path / "fc_profiles"
    prof_dir.mkdir()
    future_prof = {
        "id": "future_p",
        "name": "Future Profile",
        "description": "v2 test",
        "future_v2_field": {"nested": 42},
        "left_trigger": {"mode": "off", "future_trig_flag": True},
        "right_trigger": {"mode": "off"},
    }
    (prof_dir / "future_p.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps(future_prof).encode("utf-8")
    )
    pstore = profiles_mod.ProfileStore(prof_dir)
    loaded_p = pstore.get("future_p")
    assert loaded_p.name == "Future Profile"
    pstore.save(loaded_p)
    saved_prof_raw = json.loads((prof_dir / "future_p.json").read_text("utf-8-sig"))
    assert saved_prof_raw.get("future_v2_field") == {"nested": 42}

    cat_dir = tmp_path / "fc_cats"
    cat_dir.mkdir()
    future_game = {
        "id": "future_game_1",
        "title": "Future Game",
        "exe_names": ["игра.exe"],
        "profile_id": "default",
        "category": "Action",
        "future_game_tag": "v99",
    }
    (cat_dir / "user_games.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps([future_game]).encode("utf-8")
    )
    future_mod = {
        "id": "future_mod_1",
        "name": "Future Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["future_game_1"],
        "repo": "example-org/future-mod",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 1,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/example-org/future-mod/releases/latest",
        "page_url": "https://github.com/example-org/future-mod/releases",
        "notes": "Future notes",
        "future_mod_meta": ["keep_me"],
    }
    (cat_dir / "user_mods.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps([future_mod]).encode("utf-8")
    )
    mgr = catalog_sync_mod.CatalogManager(catalogs_dir=cat_dir)
    assert any(g.game_id == "future_game_1" for g in mgr.games)
    assert any(m.id == "future_mod_1" for m in mgr.mods)
    mgr.upsert_user_game(
        {
            "id": "second_game",
            "title": "Second",
            "exe_names": ["Second.exe"],
            "profile_id": "default",
        }
    )
    raw_games_after = json.loads((cat_dir / "user_games.json").read_text("utf-8-sig"))
    g1_after = next(item for item in raw_games_after if item["id"] == "future_game_1")
    assert g1_after.get("future_game_tag") == "v99"

    mgr.upsert_user_mod(
        {
            "id": "second_mod",
            "name": "Second Mod",
            "tier": "github_release",
            "category": "Game Mod",
            "repo": "example-org/second-mod",
            "version": "v1.0.0",
            "license": "MIT",
            "stars": 0,
            "trust": "community",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": (
                "https://api.github.com/repos/example-org/second-mod/releases/latest"
            ),
            "page_url": "https://github.com/example-org/second-mod/releases",
            "notes": "",
        }
    )
    raw_mods_after = json.loads((cat_dir / "user_mods.json").read_text("utf-8-sig"))
    m1_after = next(item for item in raw_mods_after if item["id"] == "future_mod_1")
    assert m1_after.get("future_mod_meta") == ["keep_me"]

    # (2) BOM-prefixed DSB1 recipe decodes cleanly
    code = recipes_mod.encode_profile_recipe(pstore.get("default"))
    decoded = recipes_mod.decode_recipe("\ufeff" + code)
    assert decoded.left_trigger is not None

    # (3) Bounded WinError 32 retry succeeds in BOTH _fs_guard and _fs_safe
    real_replace = os.replace
    for label in ("fs_guard", "fs_safe"):
        target = tmp_path / f"{label}_retry.json"
        attempts = {"n": 0}

        def _flaky_replace(
            src: Any,
            dst: Any,
            _att: dict[str, int] = attempts,
            _orig: Any = real_replace,
        ) -> None:
            _att["n"] += 1
            if _att["n"] <= 3:
                raise _winerror_32()
            _orig(src, dst)

        if label == "fs_guard":
            fs_guard_mod.atomic_write_bytes(target, b'{"ok":true}', replace_fn=_flaky_replace)
        else:
            with patch.object(os, "replace", side_effect=_flaky_replace):
                fs_safe_mod.atomic_write_bytes(target, b'{"ok":true}')
        assert target.read_bytes() == b'{"ok":true}'
        assert attempts["n"] == 4

    # (4) Non-clobbering .corrupt.bak on double corruption, user_scan_dirs.json, profiles/*.json
    prefs_c = tmp_path / "double_corrupt_prefs.json"
    store_c = easy_prefs_mod.EasyPrefsStore(prefs_c)
    prefs_c.write_bytes(b"{corrupt_one")
    store_c.save_chords_enabled(True)
    prefs_c.write_bytes(b"{corrupt_two")
    store_c.save_chords_enabled(False)
    baks = sorted(tmp_path.glob("double_corrupt_prefs.json.corrupt*.bak"))
    assert len(baks) >= 2
    bak_contents = {p.read_bytes() for p in baks}
    assert b"{corrupt_one" in bak_contents and b"{corrupt_two" in bak_contents

    scan_dir_root = tmp_path / "scan_corrupt_root"
    scan_dir_root.mkdir()
    real_game_dir = tmp_path / "my_games"
    real_game_dir.mkdir()
    scan_file = scan_dir_root / "user_scan_dirs.json"
    scan_file.write_bytes(b"{corrupt_scan_dirs")
    scan_policy_mod.save_user_scan_dirs([real_game_dir], data_dir=scan_dir_root)
    scan_baks = list(scan_dir_root.glob("user_scan_dirs.json.corrupt*.bak"))
    assert len(scan_baks) == 1 and scan_baks[0].read_bytes() == b"{corrupt_scan_dirs"

    prof_corrupt_dir = tmp_path / "prof_corrupt"
    prof_corrupt_dir.mkdir()
    (prof_corrupt_dir / "custom_c.json").write_bytes(b"{corrupt_profile")
    pstore_c = profiles_mod.ProfileStore(prof_corrupt_dir)
    pstore_c.save(
        profiles_mod.ProfileConfigModel(
            id="custom_c",
            name="Recovered",
            description="ok",
        )
    )
    prof_baks = list(prof_corrupt_dir.glob("custom_c.json.corrupt*.bak"))
    assert len(prof_baks) == 1 and prof_baks[0].read_bytes() == b"{corrupt_profile"

    # (5) Cyrillic .exe accepted, traversal / reserved / ADS rejected
    assert game_detector_mod.GameCatalogEntry.model_validate(
        {
            "id": "cyrillic_g",
            "title": "Кириллица",
            "exe_names": ["игра.exe"],
            "profile_id": "default",
        }
    )
    for bad_exe in ("../bad.exe", "con.exe", "a:b.exe", "bad\u202e.exe"):
        with pytest.raises(ValueError):
            game_detector_mod.GameCatalogEntry.model_validate(
                {
                    "id": "bad_g",
                    "title": "Bad",
                    "exe_names": [bad_exe],
                    "profile_id": "default",
                }
            )

    # (6) Orphan .*.tmp sweep on startup/write
    stale_tmp = prof_dir / ".orphan.999999.deadbeef.tmp"
    stale_tmp.write_bytes(b"stale")
    old_ts = time.time() - 3600.0
    os.utime(stale_tmp, (old_ts, old_ts))
    fs_guard_mod.sweep_orphan_tmp_files(prof_dir, max_age_s=60.0)
    assert not stale_tmp.exists()

    # (7) HTTP JSON body with UTF-8 BOM parses cleanly AND HTTP API still enforces extra='forbid'
    async def _run_http() -> None:
        _, app, _ = _make_app(tmp_path, monkeypatch, data_subdir="bom_http")
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            bom_headers = {**hdrs, "Content-Type": "application/json"}
            r_bom = await client.post(
                "/api/easy/preset",
                data=b'\xef\xbb\xbf{"preset":"story"}',
                headers=bom_headers,
            )
            assert r_bom.status == 200

            r_extra = await client.post(
                "/api/catalog/games",
                json={
                    "title": "Strict API Check",
                    "exe_names": ["strict.exe"],
                    "profile_id": "default",
                    "unexpected_extra_field": 123,
                },
                headers=hdrs,
            )
            assert r_extra.status == 400

    asyncio.run(_run_http())


# ---------------------------------------------------------------------------
# BUG-047: Pro-mode feature configs persist across cold restart
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug047_pro_feature_configs_persist_across_cold_restart(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _run() -> None:
        _, app1, data_dir = _make_app(tmp_path, monkeypatch, data_subdir="pro_persist")
        async with TestClient(TestServer(app1)) as c1:
            hdrs = await _csrf_headers(c1)
            r1 = await c1.post(
                "/api/power-guardian/config",
                json={
                    "enabled": True,
                    "idle_disarm_seconds": 135.0,
                    "eco_battery_threshold_pct": 25,
                },
                headers=hdrs,
            )
            assert r1.status == 200
            r2 = await c1.post(
                "/api/hardware-deck/config",
                json={"enabled": True, "mute_long_press_ms": 950, "chords_enabled": True},
                headers=hdrs,
            )
            assert r2.status == 200
            r3 = await c1.post(
                "/api/trigger-detents/config",
                json={"enabled": True, "detent_positions": [70, 140, 210], "hysteresis": 12},
                headers=hdrs,
            )
            assert r3.status == 200
            r4 = await c1.post(
                "/api/led-effects/config",
                json={"mode": "charging_pulse", "brightness": 0.45, "min_channel_delta": 8},
                headers=hdrs,
            )
            assert r4.status == 200
            r5 = await c1.post(
                "/api/audio-trigger",
                json={"enabled": True, "threshold": 0.42, "strength": 6, "cooldown_ms": 180},
                headers=hdrs,
            )
            assert r5.status == 200

        # Cold restart: brand-new engine against the SAME data_dir
        _, app2, _ = _make_app(tmp_path, monkeypatch, data_subdir="pro_persist")
        async with TestClient(TestServer(app2)) as c2:
            st = (await (await c2.get("/api/state")).json())["data"]
            assert st["power_guardian"]["config"]["idle_disarm_seconds"] == 135.0
            assert st["power_guardian"]["config"]["eco_battery_threshold_pct"] == 25
            assert st["hardware_deck"]["config"]["enabled"] is True
            assert st["hardware_deck"]["config"]["mute_long_press_ms"] == 950
            assert st["hardware_deck"]["config"]["chords_enabled"] is True
            assert st["trigger_detents"]["config"]["enabled"] is True
            assert st["trigger_detents"]["config"]["detent_positions"] == [70, 140, 210]
            assert st["led_effects"]["config"]["mode"] == "charging_pulse"
            assert st["led_effects"]["config"]["brightness"] == pytest.approx(0.45)
            assert st["audio_trigger"]["config"]["enabled"] is True
            assert st["audio_trigger"]["config"]["threshold"] == pytest.approx(0.42)
            assert st["audio_trigger"]["config"]["strength"] == 6

        # Corrupt persisted files degrade cleanly to defaults without crashing startup
        for candidate in (
            data_dir / "catalogs" / "easy_prefs.json",
            data_dir / "easy_prefs.json",
            data_dir / "settings.json",
            data_dir / "settings.json.bak",
        ):
            if candidate.exists():
                candidate.write_bytes(b"{corrupt_pro_cfg")
        _, app3, _ = _make_app(tmp_path, monkeypatch, data_subdir="pro_persist")
        async with TestClient(TestServer(app3)) as c3:
            st3 = (await (await c3.get("/api/state")).json())["data"]
            assert st3["trigger_detents"]["config"]["enabled"] is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-063: wait_ready, --soft-fail, set_yield, connection/policy, discovery, ctl UX
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug063_client_wait_ready_soft_fail_yield_policy_discovery_and_ctl_ux(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # (1) wait_ready clamps per-request timeout to remaining budget, fails fast on 403,
    #     and does not create a self-referential __cause__ cycle
    cli = web_client_mod.BridgeLocalClient("127.0.0.1", 59999, timeout=30.0)
    seen_timeouts: list[float] = []

    @allow_mock("WAIVER-107")
    def _slow_raw(
        method: str,
        path: str,
        body: Any = None,
        extra_headers: Any = None,
        *,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        _ = (method, path, body, extra_headers)
        seen_timeouts.append(cli.timeout if timeout is None else timeout)
        time.sleep(0.06)
        raise web_client_mod.ClientTransportError("refused")

    with (
        patch.object(cli, "_raw_request", side_effect=_slow_raw),
        pytest.raises(web_client_mod.ClientTransportError) as exc_info,
    ):
        cli.wait_ready(wait_timeout=0.15, poll_interval_s=0.02)
    assert seen_timeouts and all(t <= 0.2 for t in seen_timeouts)
    assert exc_info.value.__cause__ is not exc_info.value

    call_count_403 = {"n": 0}

    def _http_403(*_a: Any, **_kw: Any) -> tuple[int, dict[str, Any]]:
        call_count_403["n"] += 1
        return 403, {"ok": False, "error": "Forbidden"}

    with (
        patch.object(cli, "_raw_request", side_effect=_http_403),
        pytest.raises(web_client_mod.ClientHttpError),
    ):
        cli.wait_ready(wait_timeout=1.0, poll_interval_s=0.05)
    assert call_count_403["n"] == 1

    # (2) --soft-fail returns rc=3 on HTTP 404/400 vs rc=0 when genuinely unreachable
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    web_client_mod.register_ctl_subparser(sub)
    args_sf = parser.parse_args(["ctl", "--port", "59991", "--soft-fail", "pause"])

    with patch.object(
        web_client_mod.BridgeLocalClient,
        "post",
        side_effect=web_client_mod.ClientHttpError("HTTP 404: Not Found", status=404),
    ):
        assert web_client_mod.run_ctl_command(args_sf) == 3

    with patch.object(
        web_client_mod.BridgeLocalClient,
        "post",
        side_effect=web_client_mod.ClientTransportError("connection refused"),
    ):
        assert web_client_mod.run_ctl_command(args_sf) == 0
    _ = capsys.readouterr()

    # (3) set_yield rejects blank game_id; POST /api/connection/policy rejects traversal/null/>64
    with pytest.raises(web_client_mod.ClientValidationError):
        cli.set_yield(True, game_id="   ")

    async def _run_policy() -> None:
        _, app, _ = _make_app(tmp_path, monkeypatch, data_subdir="policy_val")
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            r_trav = await client.post(
                "/api/connection/policy",
                json={"toggle_direct_hid_game": "../../evil"},
                headers=hdrs,
            )
            assert r_trav.status == 400
            r_null = await client.post(
                "/api/connection/policy",
                json={"force_override_native": None},
                headers=hdrs,
            )
            assert r_null.status == 400
            r_cap = await client.post(
                "/api/connection/policy",
                json={"direct_hid_yield_games": [f"game_{i}" for i in range(65)]},
                headers=hdrs,
            )
            assert r_cap.status == 400

    asyncio.run(_run_policy())

    # (4) _client_discovery._is_reparse_or_symlink allows OneDrive/WOF non-surrogate tags,
    #     while blocking name-surrogate mount points / symlinks
    probe_f = tmp_path / "runtime.json"
    probe_f.write_text('{"host":"127.0.0.1","port":8765}', encoding="utf-8")
    with patch.object(
        os,
        "lstat",
        return_value=SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0x9000001A),
    ):
        assert client_disc_mod._is_reparse_or_symlink(probe_f) is False
    with patch.object(
        os,
        "lstat",
        return_value=SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0xA000000C),
    ):
        assert client_disc_mod._is_reparse_or_symlink(probe_f) is True

    # (5) ctl bt-disconnect reflects inner result.ok == False and renders concise human text,
    #     and plain ctl doctor renders human-readable text (not raw JSON/dict literal)
    bt_fail = {"ok": True, "data": {"result": {"ok": False, "message": "No BT radio active"}}}
    with patch.object(web_client_mod.BridgeLocalClient, "post", return_value=bt_fail):
        rc_bt = web_client_mod.run_ctl_command(
            parser.parse_args(["ctl", "--port", "59991", "bt-disconnect"])
        )
    bt_io = capsys.readouterr()
    assert rc_bt != 0
    combined_bt = (bt_io.out + bt_io.err).strip()
    assert "No BT radio active" in combined_bt
    assert not combined_bt.startswith("{")

    doc_payload = {
        "ok": True,
        "data": {
            "app_version": "0.6.4",
            "doctor": {
                "overall": "ok",
                "items": [{"code": "HID", "level": "ok", "summary": "OK"}],
            },
            "conflicts": {
                "overall": "warn",
                "items": [{"code": "STEAM", "level": "warn", "summary": "Warn"}],
            },
        },
    }
    with patch.object(web_client_mod.BridgeLocalClient, "get", return_value=doc_payload):
        rc_doc = web_client_mod.run_ctl_command(
            parser.parse_args(["ctl", "--port", "59991", "doctor"])
        )
    doc_out = capsys.readouterr().out.strip()
    assert rc_doc == 0
    assert not doc_out.startswith("{")
    assert "0.6.4" in doc_out or "ok" in doc_out.lower()


# ---------------------------------------------------------------------------
# BUG-061: Mod install timeout 504, compat check, bundle 404, yield rollback, Offer deps
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug061_mod_install_timeout_504_compat_bundle_404_yield_rollback_and_offer_deps(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @allow_mock("WAIVER-108")
    async def _run() -> None:
        _, app, data_dir = _make_app(tmp_path, monkeypatch, data_subdir="bug061_data")
        game_dir = tmp_path / "game_install_dir"
        game_dir.mkdir()
        catalog = ModCatalog()
        first_mod = next(
            m for m in catalog.list_entries()
            if m.games and m.tier == "github_release" and m.asset_type.lower() == "zip"
            and not m.requires_manual_exec
        )
        mismatched_game = "definitely_unrelated_game_xyz"

        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)

            # (a) Upstream TimeoutError -> HTTP 504 UPSTREAM_TIMEOUT in smart-install & install
            with (
                patch.object(routes_easy_mod, "_resolve_server_game_dir", return_value=game_dir),
                patch.object(
                    ModDownloader,
                    "download_mod",
                    side_effect=TimeoutError("upstream timed out"),
                ),
            ):
                r_sm = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": first_mod.games[0], "mod_id": first_mod.id},
                    headers=hdrs,
                )
                assert r_sm.status == 504
                assert (await r_sm.json())["error_code"] == "UPSTREAM_TIMEOUT"

                r_inst = await client.post(
                    "/api/mods/install",
                    json={
                        "mod_id": first_mod.id,
                        "game_id": first_mod.games[0],
                        "target_dir": str(game_dir),
                        "include_dependencies": True,
                    },
                    headers=hdrs,
                )
                assert r_inst.status == 504
                assert (await r_inst.json())["error_code"] == "UPSTREAM_TIMEOUT"

            # (b) Mismatched game_id in POST /api/mods/install -> HTTP 400
            r_mismatch = await client.post(
                "/api/mods/install",
                json={
                    "mod_id": first_mod.id,
                    "game_id": mismatched_game,
                    "target_dir": str(game_dir),
                },
                headers=hdrs,
            )
            assert r_mismatch.status == 400

            # (c) Unknown mod_id in POST /api/mods/install-bundle -> HTTP 404
            r_unk = await client.post(
                "/api/mods/install-bundle",
                json={"mod_id": "nonexistent_mod_xyz_999", "target_dir": str(game_dir)},
                headers=hdrs,
            )
            assert r_unk.status == 404

            # (d) Yield activation failure rolls back installed files on HTTP 503
            yield_mod = next(
                m for m in catalog.list_entries()
                if m.bridge_mode == "direct_hid_yield" and m.games and m.asset_type.lower() == "zip"
            )
            fake_payload = game_dir / "installed_yield_mod.asi"

            def _fake_install_staged(
                self: ModInstaller,
                mod_id: str,
                target_dir: pathlib.Path,
                **_kw: Any,
            ) -> Any:
                _ = (self, target_dir)
                fake_payload.write_bytes(b"mod-bytes")
                return SimpleNamespace(
                    mod_id=mod_id,
                    to_dict=lambda: {"mod_id": mod_id, "installed_files": [fake_payload.name]},
                )

            rolled_back: list[str] = []

            def _fake_uninstall(self: ModInstaller, mod_id: str) -> dict[str, Any]:
                _ = self
                rolled_back.append(mod_id)
                fake_payload.unlink(missing_ok=True)
                return {"mod_id": mod_id, "removed": 1}

            with (
                patch.object(
                    ModInstaller,
                    "build_install_plan",
                    return_value={
                        "root_mod_id": yield_mod.id,
                        "ordered_steps": [
                            {"mod_id": yield_mod.id, "already_installed": False}
                        ],
                    },
                ),
                patch.object(
                    ModDownloader,
                    "list_staged",
                    return_value=[{"mod_id": yield_mod.id, "sha256": "a" * 64}],
                ),
                patch.object(ModInstaller, "install_staged_zip", _fake_install_staged),
                patch.object(ModInstaller, "uninstall_mod", _fake_uninstall),
                patch.object(
                    routes_mods_mod,
                    "enable_yield_for_installed_mods",
                    side_effect=OSError("disk full saving yield"),
                ),
            ):
                r_rb = await client.post(
                    "/api/mods/install-bundle",
                    json={
                        "mod_id": yield_mod.id,
                        "game_id": yield_mod.games[0],
                        "target_dir": str(game_dir),
                    },
                    headers=hdrs,
                )
            assert r_rb.status == 503
            assert yield_mod.id in rolled_back
            assert not fake_payload.exists()

            # (e) Idempotent already-installed bundle re-run reports direct_hid_yield_enabled=True
            with patch.object(
                ModInstaller,
                "build_install_plan",
                return_value={
                    "root_mod_id": yield_mod.id,
                    "ordered_steps": [
                        {
                            "mod_id": yield_mod.id,
                            "already_installed": True,
                            "staged": True,
                            "bridge_mode": "direct_hid_yield",
                        }
                    ],
                },
            ):
                r_idem = await client.post(
                    "/api/mods/install-bundle",
                    json={
                        "mod_id": yield_mod.id,
                        "game_id": yield_mod.games[0],
                        "target_dir": str(game_dir),
                    },
                    headers=hdrs,
                )
            assert r_idem.status == 200
            idem_data = (await r_idem.json())["data"]
            assert idem_data["direct_hid_yield_enabled"] is True
            _ = data_dir

    asyncio.run(_run())

    # (f) Easy Mode Offer Banner 1-click install honors entry.requires
    offer_check = _run_node(
        """
        const fs = require('fs');
        const src = fs.readFileSync('src/dualsense_bridge/web/static/easy_games_ui.js', 'utf8');
        const idx = src.indexOf('easy-btn-offer-install');
        const slice = idx >= 0 ? src.slice(idx, idx + 600) : '';
        const re = /runSmartInstall\\([^)]*,\\s*[^)]*,\\s*false\\s*,\\s*instBtn\\s*,/;
        const passesIncludeDeps = idx >= 0 && re.test(slice);
        console.log(JSON.stringify({ passesIncludeDeps }));
        """
    )
    assert offer_check["passesIncludeDeps"] is True


# ---------------------------------------------------------------------------
# BUG-062: Route 503 resilience, single off-loop snapshot, debounced Steam cache
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug062_route_503_resilience_single_snapshot_and_conflict_debounce_cache(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @allow_mock("WAIVER-108")
    async def _run() -> None:
        eng, app, _ = _make_app(tmp_path, monkeypatch, explicit_mock=True, data_subdir="bug062")
        async with TestClient(TestServer(app)) as client:
            snap_calls = {"n": 0}
            orig_snap = eng.get_snapshot

            def _counting_snap(*a: Any, **kw: Any) -> dict[str, Any]:
                snap_calls["n"] += 1
                return orig_snap(*a, **kw)

            steam_calls = {"n": 0}

            def _counting_steam(*a: Any, **kw: Any) -> Any:
                _ = (a, kw)
                steam_calls["n"] += 1
                return DiagnosticItem(
                    code="STEAM_INPUT_CONFLICT",
                    title="Steam",
                    level="warn",
                    summary="Steam warn",
                    details={
                        "steam_detected": True,
                        "global_ps_support": "enabled_all",
                        "conflicts": [{"game_id": "rdr2", "steam_app_id": 1174180}],
                    },
                )

            with (
                patch.object(eng, "get_snapshot", side_effect=_counting_snap),
                patch.object(
                    conflicts_mod, "audit_steam_input_conflicts", side_effect=_counting_steam
                ),
            ):
                for _ in range(5):
                    r = await client.get("/api/easy/status")
                    assert r.status == 200
            assert snap_calls["n"] == 5
            assert steam_calls["n"] == 0

            # With explicit_mock=False and force_conflicts=1, 5 polls -> <=1 Steam audit
            eng.set_explicit_mock(False)
            steam_calls["n"] = 0
            with (
                patch.object(
                    conflicts_mod.WindowsConflictProbe, "find_steam_root", return_value=tmp_path
                ),
                patch.object(
                    conflicts_mod, "audit_steam_input_conflicts", side_effect=_counting_steam
                ),
            ):
                r_force = await client.get("/api/easy/status?force_conflicts=1")
                assert r_force.status == 200
                body_force = (await r_force.json())["data"]
                steam_rows = [
                    c
                    for c in body_force["conflicts"]["items"]
                    if c["code"] == "STEAM_INPUT_CONFLICT"
                ]
                assert steam_rows and steam_rows[0].get("steam_app_id") == 1174180
                assert steam_rows[0].get("action_uri") == "steam://nav/games/details/1174180"
                for _ in range(4):
                    r_poll = await client.get("/api/easy/status")
                    assert r_poll.status == 200
            assert steam_calls["n"] == 1

            # OSError/RuntimeError in /api/state and /api/easy/status -> HTTP 503
            with patch.object(eng, "get_snapshot", side_effect=RuntimeError("boom")):
                r_st = await client.get("/api/state")
                assert r_st.status == 503
                assert (await r_st.json())["error_code"] == "SERVICE_UNAVAILABLE"

                r_ez = await client.get("/api/easy/status")
                assert r_ez.status == 503
                assert (await r_ez.json())["error_code"] == "SERVICE_UNAVAILABLE"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# BUG-066: Re-entrant confirmDialog + fail-closed when <dialog> unavailable
# ---------------------------------------------------------------------------


def test_bug066_confirm_dialog_reentrancy_and_fail_closed() -> None:
    res = _run_node(
        """
        const fs = require('fs');
        const vm = require('vm');
        const vwCode = fs.readFileSync('src/dualsense_bridge/web/static/visual_widgets.js', 'utf8');
        const catCode = fs.readFileSync('src/dualsense_bridge/web/static/catalog_ui.js', 'utf8');
        const panCode = fs.readFileSync('src/dualsense_bridge/web/static/panels.js', 'utf8');

        function makeEl(id) {
          const listeners = {};
          return {
            id,
            open: false,
            textContent: '',
            className: '',
            disabled: false,
            isConnected: true,
            _listeners: listeners,
            addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
            removeEventListener(ev, fn) {
              if (!listeners[ev]) return;
              listeners[ev] = listeners[ev].filter(x => x !== fn);
            },
            showModal() {
              if (this.open) throw new Error('InvalidStateError: dialog already open');
              this.open = true;
            },
            close() { this.open = false; },
            contains() { return false; },
            focus() {},
            click() { (listeners.click || []).slice().forEach(fn => fn({ target: this })); },
          };
        }

        const dlg = makeEl('dsb-confirm-dialog');
        const okBtn = makeEl('dsb-confirm-ok');
        const cancelBtn = makeEl('dsb-confirm-cancel');
        const byId = {
          'dsb-confirm-dialog': dlg,
          'dsb-confirm-ok': okBtn,
          'dsb-confirm-cancel': cancelBtn,
          'dsb-confirm-title': makeEl('dsb-confirm-title'),
          'dsb-confirm-body': makeEl('dsb-confirm-body'),
        };
        const alerts = [];
        const ctx = {
          window: {
            DSB: { showAlert(msg, kind) { alerts.push({ msg, kind }); } },
            addEventListener() {},
            dispatchEvent() {},
          },
          document: {
            activeElement: null,
            body: {},
            documentElement: {},
            getElementById(id) { return byId[id] || null; },
            addEventListener() {},
            querySelectorAll() { return []; },
          },
          setTimeout,
          clearTimeout,
          Promise,
          Error,
          CustomEvent: function(t, o) { this.type = t; this.detail = o && o.detail; },
        };
        ctx.globalThis = ctx;
        ctx.window.window = ctx.window;
        vm.runInNewContext(vwCode, ctx);

        (async () => {
          const p1 = ctx.window.DSB_WIDGETS.confirmDialog({ title: 'First' });
          const p2 = ctx.window.DSB_WIDGETS.confirmDialog({ title: 'Second' });
          const r1 = await p1;
          const okCountDuringP2 = (okBtn._listeners.click || []).length;
          const closeCountDuringP2 = (dlg._listeners.close || []).length;
          okBtn.click();
          const r2 = await p2;
          const okCountAfter = (okBtn._listeners.click || []).length;
          const closeCountAfter = (dlg._listeners.close || []).length;

          delete byId['dsb-confirm-dialog'];
          const rMissing = await ctx.window.DSB_WIDGETS.confirmDialog({ title: 'NoDlg' });

          const catFailOpen = /async function askConfirm[\\s\\S]{0,220}return true;/.test(catCode);
          const panFailOpen = /async function askConfirm[\\s\\S]{0,220}return true;/.test(panCode);

          console.log(JSON.stringify({
            r1, r2, okCountDuringP2, closeCountDuringP2, okCountAfter, closeCountAfter,
            rMissing, alertCount: alerts.length, catFailOpen, panFailOpen,
          }));
        })();
        """
    )
    assert res["r1"] is False
    assert res["r2"] is True
    assert res["okCountDuringP2"] == 1
    assert res["closeCountDuringP2"] == 1
    assert res["okCountAfter"] == 0
    assert res["closeCountAfter"] == 0
    assert res["rMissing"] is False
    assert res["alertCount"] >= 1
    assert res["catFailOpen"] is False
    assert res["panFailOpen"] is False


# ---------------------------------------------------------------------------
# BUG-065: fetch() AbortController timeouts + WS busy button lock
# ---------------------------------------------------------------------------


def test_bug065_fetch_abort_timeout_and_ws_busy_button_lock() -> None:
    res = _run_node(
        """
        const fs = require('fs');
        const appCode = fs.readFileSync('src/dualsense_bridge/web/static/app.js', 'utf8');
        const panCode = fs.readFileSync('src/dualsense_bridge/web/static/panels.js', 'utf8');
        const ovCode = fs.readFileSync('src/dualsense_bridge/web/static/overlay.js', 'utf8');

        const appHasAbort = /new AbortController\\(\\)/.test(appCode)
          && /ctrl\\.abort\\(/.test(appCode);
        const ovHasAbort = /new AbortController\\(\\)/.test(ovCode)
          && /\\.abort\\(/.test(ovCode);
        const appPreservesBusy = /applyOutBtn[\\s\\S]{0,160}aria-busy/.test(appCode);
        const panPreservesBusy = /DSX_BTN_IDS\\.forEach[\\s\\S]{0,220}aria-busy/.test(panCode);
        const hasExternalTimeout = /45000|50000|55000|60000/.test(appCode);

        console.log(JSON.stringify({
          appHasAbort, ovHasAbort, appPreservesBusy, panPreservesBusy, hasExternalTimeout
        }));
        """
    )
    assert res["appHasAbort"] is True
    assert res["ovHasAbort"] is True
    assert res["appPreservesBusy"] is True
    assert res["panPreservesBusy"] is True
    assert res["hasExternalTimeout"] is True


# ---------------------------------------------------------------------------
# BUG-067: Profile clone bounds, NexusMods API URL, manual target_dir, Edge null slot
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug067_profile_clone_bounds_nexusmods_target_dir_and_edge_null_slot(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    js_res = _run_node(
        """
        const fs = require('fs');
        const vm = require('vm');
        const vwCode = fs.readFileSync('src/dualsense_bridge/web/static/visual_widgets.js', 'utf8');
        const catCode = fs.readFileSync('src/dualsense_bridge/web/static/catalog_ui.js', 'utf8');
        const panCode = fs.readFileSync('src/dualsense_bridge/web/static/panels.js', 'utf8');
        const pdCode = fs.readFileSync('src/dualsense_bridge/web/static/power_deck_ui.js', 'utf8');

        const ctxVw = {
          window: { DSB: {}, addEventListener() {} },
          document: {
            getElementById() { return null; },
            addEventListener() {},
            querySelectorAll() { return []; },
          },
          Date, Math, String, Number, Boolean, Array, Object, Promise, setTimeout, clearTimeout,
        };
        vm.runInNewContext(vwCode, ctxVw);
        const makeClone = ctxVw.window.DSB_WIDGETS && ctxVw.window.DSB_WIDGETS.buildCloneIdentity;
        let cloneChainOk = false;
        let lastId = 'a'.repeat(40);
        let lastName = 'N'.repeat(75);
        if (typeof makeClone === 'function') {
          cloneChainOk = true;
          for (let i = 0; i < 4; i++) {
            const next = makeClone(lastId, lastName);
            const bad = !next || next.newId.length > 48
              || next.newName.length > 80 || next.newId === lastId;
            if (bad) cloneChainOk = false;
            lastId = next.newId;
            lastName = next.newName;
          }
        }

        const ctxCat = {
          window: { DSB: { profiles: [] }, addEventListener() {}, dispatchEvent() {} },
          document: {
            getElementById() { return null; },
            addEventListener() {},
            createElement() { return {}; },
            createTextNode() { return {}; },
          },
          CustomEvent: function(t, o) { this.type = t; this.detail = o && o.detail; },
        };
        vm.runInNewContext(catCode, ctxCat);
        const deriveFn = ctxCat.window.DSB_CATALOG && ctxCat.window.DSB_CATALOG.deriveModPageUrl;
        let nexusFromSlug = '';
        let nexusFromApi = '';
        if (typeof deriveFn === 'function') {
          const api1 = 'https://api.nexusmods.com/v1/games/cyberpunk2077/mods/12345/files.json';
          const api2 = 'https://api.nexusmods.com/v1/games/witcher3/mods/999/files.json';
          nexusFromSlug = deriveFn('nexusmods', 'nexusmods:cyberpunk2077/12345', api1, '');
          nexusFromApi = deriveFn('nexusmods', 'custom-slug', api2, '');
        }
        const hasGamesInput = /cm-games/.test(catCode);

        const panKeepsTargetDir = !/else if \\(targetDir\\)\\s*body\\.target_dir/.test(panCode)
          && /if \\(targetDir\\)\\s*body\\.target_dir/.test(panCode);

        const slotEl = { textContent: '' };
        const byId = { 'edge-pill-slot': slotEl };
        const ctxPd = {
          window: {
            DSB: {
              setText(el, t) { if (el) el.textContent = String(t); },
              setAttr() {},
              setClass() {},
              showAlert() {},
              safeButtonAction(_b, fn) { return fn; },
            },
            addEventListener() {},
          },
          document: {
            activeElement: null,
            getElementById(id) { return byId[id] || null; },
            addEventListener() {},
          },
        };
        vm.runInNewContext(pdCode, ctxPd);
        let nullSlotText = '';
        let zeroSlotText = '';
        const pdApi = ctxPd.window.DSB_POWER_DECK;
        if (pdApi && typeof pdApi.renderHardwareDeck === 'function') {
          pdApi.renderHardwareDeck({
            config: { enabled: false },
            edge: { is_edge: true, active_profile_slot: null },
          });
          nullSlotText = slotEl.textContent;
          pdApi.renderHardwareDeck({
            config: { enabled: false },
            edge: { is_edge: true, active_profile_slot: 0 },
          });
          zeroSlotText = slotEl.textContent;
        }

        console.log(JSON.stringify({
          cloneChainOk,
          lastIdLen: lastId.length,
          lastNameLen: lastName.length,
          nexusFromSlug,
          nexusFromApi,
          hasGamesInput,
          panKeepsTargetDir,
          nullSlotText,
          zeroSlotText,
        }));
        """
    )
    assert js_res["cloneChainOk"] is True
    assert js_res["nexusFromSlug"] == "https://www.nexusmods.com/cyberpunk2077/mods/12345"
    assert js_res["nexusFromApi"] == "https://www.nexusmods.com/witcher3/mods/999"
    assert js_res["hasGamesInput"] is True
    assert js_res["panKeepsTargetDir"] is True
    assert js_res["nullSlotText"] == "Слот —"
    assert js_res["zeroSlotText"] == "Слот 1"

    async def _run_api() -> None:
        _, app, _ = _make_app(tmp_path, monkeypatch, data_subdir="bug067_api")
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            r_nm = await client.post(
                "/api/catalog/mods",
                json={
                    "name": "Nexus Custom",
                    "tier": "nexusmods",
                    "category": "Custom Mod",
                    "repo": "nexusmods:cyberpunk2077/12345",
                    "games": ["cyberpunk_2077"],
                    "version": "v1.0.0",
                    "license": "Custom",
                    "stars": 0,
                    "trust": "nexus_compliant",
                    "bridge_mode": "dsx_udp",
                    "asset_type": "zip",
                    "release_api_url": (
                        "https://api.nexusmods.com/v1/games/cyberpunk2077/mods/12345/files.json"
                    ),
                    "page_url": "https://www.nexusmods.com/cyberpunk2077/mods/12345",
                    "notes": "Test",
                },
                headers=hdrs,
            )
            assert r_nm.status == 200

    asyncio.run(_run_api())


# ---------------------------------------------------------------------------
# BUG-068: Simple<->Pro sync, .finally() cache race, Add Game native_dualsense_usb,
#          Simple delete confirm, transient 503 health/updates, queued force_conflicts
# ---------------------------------------------------------------------------


def test_bug068_simple_pro_sync_add_game_confirm_503_and_force_conflicts() -> None:
    res = _run_node(
        """
        const fs = require('fs');
        const appCode = fs.readFileSync('src/dualsense_bridge/web/static/app.js', 'utf8');
        const egCode = fs.readFileSync('src/dualsense_bridge/web/static/easy_games_ui.js', 'utf8');
        const euCode = fs.readFileSync('src/dualsense_bridge/web/static/easy_ui.js', 'utf8');
        const catCode = fs.readFileSync('src/dualsense_bridge/web/static/catalog_ui.js', 'utf8');

        const appCacheGuarded =
          /if \\(profilesReqCache === p\\)\\s*profilesReqCache = null/.test(appCode)
          && /if \\(modCatalogReqCache === p\\)\\s*modCatalogReqCache = null/.test(appCode);

        const emitIdx = egCode.indexOf('const emitModsUpdated');
        const emitSlice = emitIdx >= 0 ? egCode.slice(emitIdx, emitIdx + 450) : '';
        const noDupReload = emitIdx >= 0 && emitSlice.includes('dsb:mods-updated')
          && !emitSlice.includes('reloadModHub(true)');

        const uf2Idx = euCode.indexOf('easy-btn-dl-uf2');
        const uf2Syncs = euCode.slice(uf2Idx, uf2Idx + 900).includes('dsb:mods-updated');

        const catNotifies = catCode.includes('dsb:mods-updated')
          && egCode.includes('addEventListener("dsb:mods-updated"');

        const addGameNative =
          /native_dualsense_usb\\s*:\\s*pSel\\.value\\s*===\\s*["']default["']/.test(egCode);

        const delIdx = egCode.indexOf('/api/catalog/games/');
        const delConfirms = delIdx >= 0
          && egCode.slice(Math.max(0, delIdx - 600), delIdx + 120).includes('confirmDialog');

        const huIdx = egCode.indexOf('async function refresh()');
        const huSlice = egCode.slice(huIdx, huIdx + 1400);
        const preservesHealthUpdates =
          !/st\\.health\\.clear\\(\\);\\s*if \\(hRes/.test(huSlice)
          && !/st\\.updates\\.clear\\(\\);\\s*if \\(uRes/.test(huSlice)
          && huSlice.includes('hRes.status === "fulfilled"')
          && huSlice.includes('uRes.status === "fulfilled"');

        const rfIdx = euCode.indexOf('async function refreshEasyStatus');
        const rfSlice = euCode.slice(rfIdx, rfIdx + 1200);
        const queuesForceConflicts = rfSlice.includes('pendingForceConflicts');

        console.log(JSON.stringify({
          appCacheGuarded, noDupReload, uf2Syncs, catNotifies,
          addGameNative, delConfirms, preservesHealthUpdates, queuesForceConflicts,
        }));
        """
    )
    assert res["appCacheGuarded"] is True
    assert res["noDupReload"] is True
    assert res["uf2Syncs"] is True
    assert res["catNotifies"] is True
    assert res["addGameNative"] is True
    assert res["delConfirms"] is True
    assert res["preservesHealthUpdates"] is True
    assert res["queuesForceConflicts"] is True


# ---------------------------------------------------------------------------
# BUG-060: Domain error codes emitted before generic fallbacks + ru_errors.js
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_bug060_domain_error_codes_and_ru_errors_translation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        http_utils_mod._infer_error_code(
            "Validation error: Port 3240 is forbidden (RuDesktop)", 400
        )
        == "PORT_FORBIDDEN"
    )
    assert (
        http_utils_mod._infer_error_code(
            "Simulated input controls are only active in --mock mode", 400
        )
        == "MOCK_ONLY"
    )
    assert (
        http_utils_mod._infer_error_code(
            "Validation error: unsafe URL (non-allowlisted host)", 400
        )
        == "UNSAFE_URL"
    )
    assert (
        http_utils_mod._infer_error_code("Installed game not found: foo", 404)
        == "GAME_NOT_FOUND"
    )
    assert (
        http_utils_mod._infer_error_code("Scan directory not found", 404)
        == "SCAN_DIR_NOT_FOUND"
    )

    async def _run() -> None:
        _, app, _ = _make_app(tmp_path, monkeypatch, explicit_mock=True, data_subdir="bug060")
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            r_sink = await client.post(
                "/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=hdrs
            )
            assert r_sink.status == 400
            sink_body = await r_sink.json()
            assert sink_body["error_code"] != "MOCK_MODE_CONFLICT"

            r_port = await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": 3240}, headers=hdrs
            )
            assert r_port.status == 400
            assert (await r_port.json())["error_code"] == "PORT_FORBIDDEN"

    asyncio.run(_run())

    js_res = _run_node(
        """
        const fs = require('fs');
        const vm = require('vm');
        const code = fs.readFileSync('src/dualsense_bridge/web/static/ru_errors.js', 'utf8');
        const ctx = { window: {} };
        vm.runInNewContext(code, ctx);
        const tr = ctx.window.DSB_RU.translateError;
        const msgUsb = tr(
          'usb_4ch live haptics sink is unavailable in mock mode', 'SINK_UNAVAILABLE_IN_MOCK'
        );
        const msgPort = tr('Port 3240 is forbidden', 'PORT_FORBIDDEN');
        const msgMockOnly = tr('only active in --mock mode', 'MOCK_ONLY');
        const msgFallback = tr('Port 3240 is forbidden', 'VALIDATION_ERROR');
        console.log(JSON.stringify({ msgUsb, msgPort, msgMockOnly, msgFallback }));
        """
    )
    assert "реальный контроллер" not in js_res["msgUsb"].lower()
    assert "3240" in js_res["msgPort"]
    assert "3240" in js_res["msgFallback"]
    assert "mock" in js_res["msgMockOnly"].lower() or "демо" in js_res["msgMockOnly"].lower()


# ---------------------------------------------------------------------------
# ARCH-003: Public owner APIs, typed AppKeys, cross-catalog refs, 1-level static
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_arch003_public_owner_apis_app_keys_catalog_refs_and_nested_static(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) Public owner methods on engine & installer + concurrent delete vs select race safety
    eng, _ = _make_engine(tmp_path, monkeypatch, data_subdir="arch003_race")
    assert eng.profile_origin("default") == "builtin"
    cloned = eng.clone_profile("default", "race_prof", name="Race Prof")
    assert cloned.id == "race_prof"
    assert eng.profile_origin("race_prof") == "custom"
    eng.select_profile("race_prof")

    errors: list[BaseException] = []

    def _select_loop() -> None:
        for _ in range(30):
            try:
                eng.select_profile("default")
                eng.get_snapshot()
            except BaseException as exc:
                errors.append(exc)

    def _delete_call() -> None:
        try:
            eng.delete_custom_profile("race_prof")
        except BaseException as exc:
            errors.append(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_select_loop)
        f2 = pool.submit(_delete_call)
        f1.result()
        f2.result()
    assert not errors
    assert eng.default_profile_id == "default"
    assert not any(p.id == "race_prof" for p in eng.list_profiles())

    inst = ModInstaller(staging_root=tmp_path / "stg", backup_root=tmp_path / "bkp")
    assert inst.staging_root == (tmp_path / "stg").resolve()
    assert inst.backup_root == (tmp_path / "bkp").resolve()

    for rel in (
        "src/dualsense_bridge/web/_easy_models.py",
        "src/dualsense_bridge/web/routes_features.py",
        "src/dualsense_bridge/web/routes_catalog.py",
        "src/dualsense_bridge/web/routes_mods.py",
        "src/dualsense_bridge/web/server.py",
    ):
        txt = (REPO_ROOT / rel).read_text("utf-8")
        assert "app.values()" not in txt, f"app.values() duck-typing still present in {rel}"
        assert "._profiles" not in txt, f"engine._profiles leak in {rel}"
        assert "._default_profile_id" not in txt, f"engine._default_profile_id leak in {rel}"
        assert "._staging_root" not in txt and "._backup_root" not in txt, (
            f"installer leak in {rel}"
        )

    # (b) Cross-file referential integrity in validate_all_bundled_catalogs()
    scripts_path = str(REPO_ROOT / "scripts")
    if scripts_path not in sys.path:
        sys.path.insert(0, scripts_path)
    ccu: Any = importlib.import_module("check_catalog_updates")
    ccu.validate_all_bundled_catalogs()

    base_game: dict[str, Any] = {
        "id": "g1",
        "title": "Game 1",
        "exe_names": ["G1.exe"],
        "profile_id": "default",
        "category": "Action",
        "native_dualsense_usb": False,
        "native_dualsense_bt": False,
        "passthrough_mode": "profile",
        "recommended_mods": ["m1"],
    }
    base_mod: dict[str, Any] = {
        "id": "m1",
        "name": "Mod 1",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["g1"],
        "repo": "org/m1",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 1,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/org/m1/releases/tags/v1.0.0",
        "page_url": "https://github.com/org/m1/releases/tag/v1.0.0",
        "notes": "ok",
    }
    guide_ok: dict[str, Any] = {"revisions": [{}], "connection_plans": [{}]}

    def _write_cat(
        d: pathlib.Path, games_d: list[dict[str, Any]], mods_d: list[dict[str, Any]]
    ) -> None:
        d.mkdir(parents=True, exist_ok=True)
        (d / "games_catalog.json").write_text(json.dumps(games_d), "utf-8")
        (d / "mods_catalog.json").write_text(json.dumps(mods_d), "utf-8")
        (d / "buyers_guide.json").write_text(json.dumps(guide_ok), "utf-8")

    d1 = tmp_path / "cat_bad_prof"
    _write_cat(d1, [{**base_game, "profile_id": "missing_profile_xyz"}], [base_mod])
    with pytest.raises(ValueError, match="profile"):
        ccu.validate_all_bundled_catalogs(d1)

    d2 = tmp_path / "cat_bad_rec"
    _write_cat(d2, [{**base_game, "recommended_mods": ["ghost_mod"]}], [base_mod])
    with pytest.raises(ValueError, match="recommended_mod|mod"):
        ccu.validate_all_bundled_catalogs(d2)

    d3 = tmp_path / "cat_bad_game"
    _write_cat(d3, [base_game], [{**base_mod, "games": ["ghost_game"]}])
    with pytest.raises(ValueError, match="game"):
        ccu.validate_all_bundled_catalogs(d3)

    d4 = tmp_path / "cat_cycle"
    m_a = {**base_mod, "id": "m1", "requires": ["m2"]}
    m_b = {
        **base_mod,
        "id": "m2",
        "repo": "org/m2",
        "release_api_url": "https://api.github.com/repos/org/m2/releases/tags/v1.0.0",
        "page_url": "https://github.com/org/m2/releases/tag/v1.0.0",
        "requires": ["m1"],
    }
    _write_cat(d4, [base_game], [m_a, m_b])
    with pytest.raises(ValueError, match="(?i)cycle|cyclic"):
        ccu.validate_all_bundled_catalogs(d4)

    # (c) Safe 1-level nested static subdirectory support + traversal rejection
    st_root = tmp_path / "static_nested"
    (st_root / "js").mkdir(parents=True)
    (st_root / "js" / "nested.js").write_text("console.log('ok');", encoding="utf-8")
    (st_root / "js" / "deep").mkdir()
    (st_root / "js" / "deep" / "too_deep.js").write_text("x", encoding="utf-8")

    r_ok = http_utils_mod.safe_static_file_response(st_root, "js/nested.js")
    assert r_ok.status == 200
    assert http_utils_mod.safe_static_file_response(st_root, "js/../secret.js").status == 404
    assert http_utils_mod.safe_static_file_response(st_root, "js/deep/too_deep.js").status == 404
    assert http_utils_mod.safe_static_file_response(st_root, "js\\nested.js").status == 404

    pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text("utf-8")
    assert "web/static/*/*" in pyproject_txt


# ---------------------------------------------------------------------------
# HW-009: Autostart exe path hardening + Registry OSError/PermissionError -> HTTP 503
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-108")
def test_hw009_autostart_exe_validation_and_registry_error_503(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmd = easy_preset_mod.build_autostart_command(
        executable=r"C:\Program Files\DualSenseBridge\DualSenseBridge.exe",
        frozen=True,
    )
    assert cmd.startswith(r'"C:\Program Files\DualSenseBridge\DualSenseBridge.exe"')

    bad_paths = [
        "C:\\dir\\app\t.exe",
        "C:\\dir\\app\u0085.exe",
        "C:\\dir\\app\u202e.exe",
        r"\\server\share\dsb.exe",
        r"\\?\C:\dsb.exe",
        r"relative\dsb.exe",
        "dsb.exe",
        "C:\\dir\\trailing\\",
        "C:\\dir\\..\\evil.exe",
    ]
    for bad in bad_paths:
        with pytest.raises(ValueError):
            easy_preset_mod.build_autostart_command(executable=bad, frozen=True)

    def _deny_winreg(*_a: object) -> object:
        raise PermissionError(13, "Access denied")

    perm_denied_winreg = SimpleNamespace(
        HKEY_CURRENT_USER=1,
        KEY_READ=2,
        KEY_SET_VALUE=4,
        REG_SZ=1,
        OpenKey=_deny_winreg,
        CreateKey=_deny_winreg,
    )

    with pytest.raises(PermissionError):
        easy_preset_mod.set_autostart_enabled(
            True, _platform="win32", _winreg_mod=perm_denied_winreg
        )
    with pytest.raises(PermissionError):
        easy_preset_mod.set_autostart_enabled(
            False, _platform="win32", _winreg_mod=perm_denied_winreg
        )

    @allow_mock("WAIVER-108")
    async def _run_api() -> None:
        _, app, _ = _make_app(tmp_path, monkeypatch, data_subdir="hw009_api")
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            with patch.object(
                routes_easy_mod,
                "set_autostart_enabled",
                side_effect=PermissionError(13, "Access denied"),
            ):
                r_en = await client.post(
                    "/api/easy/autostart", json={"enabled": True}, headers=hdrs
                )
                assert r_en.status == 503
                r_dis = await client.post(
                    "/api/easy/autostart", json={"enabled": False}, headers=hdrs
                )
                assert r_dis.status == 503

    asyncio.run(_run_api())
