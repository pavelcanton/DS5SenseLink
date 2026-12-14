"""Comprehensive live aiohttp REST API, CLI & branch-coverage tests for Easy Mode (Task 7)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import zipfile
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import InstalledGame
from dualsense_bridge.doctor.checks import DiagnosticItem
from dualsense_bridge.mods._http_safe import HttpResponseData
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport._win32_enum import DongleProbeStatus
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models, routes_easy, routes_mods
from dualsense_bridge.web.client import BridgeLocalClient, ClientValidationError
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.routes_easy import APP_UNKNOWN_TRACKER_KEY
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


class _FakeFetcher:
    def __init__(
        self, responses: dict[str, HttpResponseData], *, fail: Exception | None = None
    ) -> None:
        self._responses = responses
        self._fail = fail
        self.calls: list[str] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        self.calls.append(url)
        if self._fail is not None:
            raise self._fail
        if url not in self._responses:
            return HttpResponseData(status=404, headers={}, body=b"not found")
        return self._responses[url]


def _sample_mod_entries() -> list[ModCatalogEntry]:
    return [
        ModCatalogEntry(
            id="oldkrab_rdr2_dualsense",
            name="RDR2 Direct HID Mod",
            tier="github_release",
            category="Game Mod",
            games=("rdr2",),
            repo="OldKrab/rdr2-dualsense",
            version="v1.4.0",
            license="MIT",
            stars=10,
            trust="verified",
            bridge_mode="direct_hid_yield",
            asset_type="zip",
            release_api_url="https://api.github.com/repos/OldKrab/rdr2-dualsense/releases/tags/v1.4.0",
            page_url="https://github.com/OldKrab/rdr2-dualsense/releases/tag/v1.4.0",
            recommended=True,
            requires_manual_exec=False,
        ),
        ModCatalogEntry(
            id="zyancalili_rdr2_dsx",
            name="RDR2 DSX Mod",
            tier="github_release",
            category="Game Mod",
            games=("rdr2",),
            repo="Zyancalili/RDR2-DSX-Rumble",
            version="v1.8.2",
            license="BSD-2-Clause",
            stars=5,
            trust="community",
            bridge_mode="dsx_udp",
            asset_type="zip",
            release_api_url="https://api.github.com/repos/Zyancalili/RDR2-DSX-Rumble/releases/tags/v1.8.2",
            page_url="https://github.com/Zyancalili/RDR2-DSX-Rumble/releases/tag/v1.8.2",
            requires_manual_exec=False,
        ),
        ModCatalogEntry(
            id="tpetsas_control",
            name="Control Setup EXE",
            tier="github_release",
            category="Game Mod",
            games=("control",),
            repo="tpetsas/control-dualsense-mod",
            version="v2.3.1",
            license="MIT",
            stars=25,
            trust="community",
            bridge_mode="direct_hid_yield",
            asset_type="exe",
            release_api_url="https://api.github.com/repos/tpetsas/control-dualsense-mod/releases/tags/v2.3.1",
            page_url="https://github.com/tpetsas/control-dualsense-mod/releases/tag/v2.3.1",
            requires_manual_exec=True,
        ),
        ModCatalogEntry(
            id="nexus_rdr2_ps_icons",
            name="RDR2 PlayStation Icons",
            tier="nexusmods",
            category="NexusMods",
            games=("rdr2",),
            repo="nexusmods:reddeadredemption2/660",
            version="NexusMods",
            license="NexusMods ToS",
            stars=0,
            trust="nexus_compliant",
            bridge_mode="game_asset",
            asset_type="zip",
            release_api_url="https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files.json",
            page_url="https://www.nexusmods.com/reddeadredemption2/mods/660",
            requires_manual_exec=False,
        ),
        ModCatalogEntry(
            id="awalol_ds5dongle",
            name="DS5Dongle Firmware",
            tier="github_release",
            category="Hardware Firmware",
            games=("rdr2",),
            repo="awalol/DS5Dongle",
            version="v0.8.0",
            license="MIT",
            stars=3000,
            trust="verified",
            bridge_mode="hardware_dongle",
            asset_type="uf2",
            release_api_url="https://api.github.com/repos/awalol/DS5Dongle/releases/tags/v0.8.0",
            page_url="https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0",
            pinned_sha256="a" * 64,
            requires_manual_exec=True,
        ),
    ]


@contextlib.asynccontextmanager
async def _open_easy_app(
    tmp_path: pathlib.Path,
    *,
    fetcher: Any = None,
    with_dsx: bool = False,
    mod_entries: tuple[ModCatalogEntry, ...] | None = None,
) -> AsyncIterator[
    tuple[
        TestClient[Any, Any],
        Any,
        DualSenseWorkbenchEngine,
        CatalogManager,
        ModDownloader,
        ModInstaller,
    ]
]:
    mock = MockDualSenseTransport()
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "profiles", explicit_mock=True)
    # Isolate prefs file so dismiss-mod-hint never writes to host AppData
    chains = engine.get_auto_chains()
    chains._prefs_path = tmp_path / "easy_prefs.json"
    entries = list(_sample_mod_entries()) if mod_entries is None else list(mod_entries)
    cat = ModCatalog(entries)
    dl = ModDownloader(cat, staging_root=tmp_path / "staging", fetcher=fetcher)
    inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
    mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    dsx = DsxUdpServer(engine, port=0) if with_dsx else None
    app = create_web_app(
        engine,
        dsx_server=dsx,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
        catalog_manager=mgr,
    )
    # Keep isolated test ModCatalog entries instead of bundled 20+ mods
    cat.update_entries(entries)
    server = TestServer(app)
    client = TestClient(server)
    await client.start_server()
    try:
        yield client, app, engine, mgr, dl, inst
    finally:
        await client.close()
        await engine.stop()


async def _auth_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    token = str(body["data"]["csrf_token"])
    origin = f"http://127.0.0.1:{client.server.port}"
    return {CSRF_TOKEN_HEADER: token, "Origin": origin}


def _assert_zero_pii_json(payload: Any, forbidden_substrings: tuple[str, ...] = ()) -> None:
    dumped = json.dumps(payload, ensure_ascii=False)
    assert not re.search(r"(?i)[A-Z]:\\Users\\", dumped), f"Host user path leaked: {dumped}"
    for key in ("install_dir", "target_dir", "staged_path", "backup_dir"):
        assert f'"{key}"' not in dumped, f"Forbidden path key {key!r} leaked: {dumped}"
    for sub in forbidden_substrings:
        if sub:
            assert sub not in dumped, f"Forbidden PII substring {sub!r} leaked: {dumped}"


# ---------------------------------------------------------------------------
# 1. CSRF, Origin & Content-Type Enforcement on All Mutating Easy Endpoints
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_easy_api_csrf_origin_and_content_type_guards(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, _app, _eng, _mgr, _dl, _inst):
            hdrs = await _auth_headers(client)
            mutating: tuple[tuple[str, str, dict[str, Any]], ...] = (
                ("POST", "/api/easy/preset", {"preset": "fps"}),
                ("POST", "/api/easy/feel-test", {}),
                ("POST", "/api/easy/learn-game", {"exe_name": "Foo.exe", "mode": "ignore"}),
                ("POST", "/api/easy/dismiss-mod-hint", {"game_id": "rdr2"}),
                ("POST", "/api/easy/autostart", {"enabled": False}),
                ("POST", "/api/easy/scan-dirs", {"path": str(tmp_path)}),
                ("DELETE", "/api/easy/scan-dirs", {"id": "dir_" + "0" * 16}),
                (
                    "POST",
                    "/api/mods/smart-install",
                    {"game_id": "rdr2", "mod_id": "oldkrab_rdr2_dualsense"},
                ),
            )
            for method, path, body in mutating:
                # Missing CSRF -> 403
                r_no_csrf = await client.request(method, path, json=body)
                assert r_no_csrf.status == 403, f"{method} {path} allowed without CSRF"
                # Wrong CSRF -> 403
                bad_hdrs = {**hdrs, CSRF_TOKEN_HEADER: "wrong-token"}
                r_bad_csrf = await client.request(method, path, json=body, headers=bad_hdrs)
                assert r_bad_csrf.status == 403, f"{method} {path} allowed with bad CSRF"
                # Cross-origin -> 403
                evil_hdrs = {**hdrs, "Origin": "https://evil.example"}
                r_evil = await client.request(method, path, json=body, headers=evil_hdrs)
                assert r_evil.status == 403, f"{method} {path} allowed cross-origin"
                # Non-JSON Content-Type -> 415
                r_ct = await client.request(
                    method, path, data="plain", headers={**hdrs, "Content-Type": "text/plain"}
                )
                assert r_ct.status == 415, f"{method} {path} allowed text/plain"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. POST /api/easy/preset Validation, No-Mutation & Chords Opt-In
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_easy_preset_strict_validation_no_mutation_and_chords_default_off(
    tmp_path: pathlib.Path,
) -> None:
    @allow_mock("WAIVER-005")
    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, _app, engine, _mgr, _dl, _inst):
            hdrs = await _auth_headers(client)
            # Default state: preset=auto, chords_enabled=False
            r0 = await client.get("/api/easy/status")
            assert r0.status == 200
            d0 = (await r0.json())["data"]
            assert d0["easy"]["preset"] == "auto"
            assert d0["easy"]["chords_enabled"] is False
            assert d0["easy"]["auto_profile_enabled"] is True

            # Valid atomic update: fps + sliders + auto_profile_enabled=False + chords_enabled=True
            r_ok = await client.post(
                "/api/easy/preset",
                json={
                    "preset": "fps",
                    "trigger_strength": 65,
                    "haptics_strength": 55,
                    "auto_profile_enabled": False,
                    "chords_enabled": True,
                },
                headers=hdrs,
            )
            assert r_ok.status == 200
            body_ok = await r_ok.json()
            assert body_ok["ok"] is True
            assert body_ok["data"]["easy"]["preset"] == "fps"
            assert body_ok["data"]["easy"]["trigger_strength"] == 65
            assert body_ok["data"]["easy"]["haptics_strength"] == 55
            assert body_ok["data"]["easy"]["auto_profile_enabled"] is False
            assert body_ok["data"]["easy"]["chords_enabled"] is True
            assert engine.get_hardware_deck_status()["config"]["chords_enabled"] is True

            # Snapshot state before adversarial inputs
            snap_before = engine.get_easy_controller().get_status()
            deck_before = engine.get_hardware_deck_status()["config"]["chords_enabled"]

            invalid_payloads: list[dict[str, Any]] = [
                {},
                {"preset": "turbo"},
                {"preset": 123},
                {"preset": None},
                {"trigger_strength": True},
                {"trigger_strength": False},
                {"haptics_strength": True},
                {"trigger_strength": -1},
                {"trigger_strength": 101},
                {"haptics_strength": -5},
                {"haptics_strength": 150},
                {"trigger_strength": 50.5},
                {"trigger_strength": "50"},
                {"auto_profile_enabled": 1},
                {"auto_adapt": "true"},
                {"auto_profile_enabled": True, "auto_adapt": False},
                {"chords_enabled": 1},
                {"preset": "race", "extra_field": "nope"},
            ]
            for bad in invalid_payloads:
                r_bad = await client.post("/api/easy/preset", json=bad, headers=hdrs)
                assert r_bad.status == 400, f"Expected 400 for {bad!r}, got {r_bad.status}"
                assert engine.get_easy_controller().get_status() == snap_before
                assert engine.get_hardware_deck_status()["config"]["chords_enabled"] == deck_before

            # Raw NaN JSON rejected with 400 without mutating state
            r_nan = await client.post(
                "/api/easy/preset",
                data='{"trigger_strength": NaN}',
                headers={**hdrs, "Content-Type": "application/json"},
            )
            assert r_nan.status == 400
            assert engine.get_easy_controller().get_status() == snap_before

            # Chords-only update (no preset/slider fields)
            r_ch = await client.post(
                "/api/easy/preset", json={"chords_enabled": False}, headers=hdrs
            )
            assert r_ch.status == 200
            assert (await r_ch.json())["data"]["easy"]["chords_enabled"] is False

            # auto_adapt alias works cleanly
            r_aa = await client.post("/api/easy/preset", json={"auto_adapt": True}, headers=hdrs)
            assert r_aa.status == 200
            assert (await r_aa.json())["data"]["easy"]["auto_adapt"] is True

            # 503 error path when engine raises RuntimeError
            with patch.object(
                engine.get_easy_controller(), "apply_preset", side_effect=RuntimeError("boom")
            ):
                r_503 = await client.post("/api/easy/preset", json={"preset": "eco"}, headers=hdrs)
                assert r_503.status == 503

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. POST /api/easy/feel-test Cooldown, Yield & R2>=16 Guards
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_easy_feel_test_cooldown_yield_and_r2_guards(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, _app, engine, _mgr, _dl, _inst):
            hdrs = await _auth_headers(client)
            # Non-empty body -> 400
            r_bad = await client.post("/api/easy/feel-test", json={"x": 1}, headers=hdrs)
            assert r_bad.status == 400

            # First feel-test fires cleanly
            r1 = await client.post("/api/easy/feel-test", json={}, headers=hdrs)
            assert r1.status == 200
            d1 = (await r1.json())["data"]
            assert d1["fired"] is True and d1["triggered"] is True and d1["reason"] == "ok"

            # Immediate second call suppressed by 1.0s cooldown
            r2 = await client.post("/api/easy/feel-test", json={}, headers=hdrs)
            assert r2.status == 200
            d2 = (await r2.json())["data"]
            assert d2["fired"] is False and d2["reason"] == "cooldown"

            # Reset cooldown clock, test r2 >= 16 suppression
            engine.get_easy_controller()._last_feel_ts = -1e9
            engine.set_mock_input(r2=40)
            r3 = await client.post("/api/easy/feel-test", json={}, headers=hdrs)
            assert r3.status == 200
            assert (await r3.json())["data"]["reason"] == "r2_pressed"

            # Release r2, activate yield -> suppressed by yield_active
            engine.set_mock_input(r2=0)
            engine._yield_active = True
            r4 = await client.post("/api/easy/feel-test", json={}, headers=hdrs)
            assert r4.status == 200
            assert (await r4.json())["data"]["reason"] == "yield_active"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. GET /api/easy/status: Dongle, Conflicts, Unknown Tracker & Mod Suggestion
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_easy_status_zero_pii_dongle_conflicts_unknown_and_mod_suggestion(
    tmp_path: pathlib.Path,
) -> None:
    @allow_mock("WAIVER-005")
    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, app, engine, mgr, _dl, _inst):
            hdrs = await _auth_headers(client)
            chains = engine.get_auto_chains()
            chains._cached_conflicts = {
                "ready": False,
                "ok_count": 3,
                "warn_count": 2,
                "items": [
                    {"code": "COMPETING_HID_APPS", "level": "ok", "title": "OK", "summary": "ok"},
                    {
                        "code": "AUDIO_DEFAULT_HIJACK",
                        "level": "warn",
                        "title": "Hijack",
                        "summary": "DualSense took default",
                    },
                    {"code": "FATAL_TEST", "level": "error", "title": "Err", "summary": "err"},
                    "non-mapping-ignored",
                ],
            }
            # Simulate active non-native game (rdr2) to trigger on-demand mod_suggestion
            rdr2 = next(g for g in mgr.games if g.game_id == "rdr2")
            engine._policy._active_game = rdr2
            engine._policy._foreground_exe = "rdr2.exe"

            with (
                patch.object(
                    _easy_models,
                    "probe_ds5_dongle_status",
                    return_value=DongleProbeStatus(
                        connection_kind="pico_bootsel",
                        pico_bootsel_detected=True,
                        pico_usb_detected=True,
                    ),
                ),
                patch.object(routes_easy, "get_autostart_enabled", return_value=True),
            ):
                resp = await client.get("/api/easy/status")
                assert resp.status == 200
                data = (await resp.json())["data"]

            _assert_zero_pii_json(data)
            assert data["dongle"]["connection_kind"] == "pico_bootsel"
            assert data["dongle"]["uf2_filename"] == "ds5-bridge-v0.8.0.uf2"
            assert (
                data["dongle"]["uf2_url"]
                == "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0"
            )
            assert data["dongle"]["uf2_sha256"] == "a" * 64
            assert data["autostart_enabled"] is True
            assert data["conflicts"]["ready"] is False
            assert data["conflicts"]["status"] == "error"
            assert data["conflicts"]["count"] == 2
            assert data["conflicts"]["items"][0]["action_uri"] == "ms-settings:sound"
            # Mod suggestion excludes hardware_dongle (awalol_ds5dongle) & promotes primary mod
            sugg = data["mod_suggestion"]
            assert sugg is not None and sugg["game_id"] == "rdr2"
            assert sugg["mod_id"] == "oldkrab_rdr2_dualsense"
            assert sugg["tier"] == "tier1_auto"
            assert all(m["id"] != "awalol_ds5dongle" for m in sugg["mods"])

            # Dismiss mod hint -> persists and clears active suggestion
            r_dis = await client.post(
                "/api/easy/dismiss-mod-hint", json={"game_id": "rdr2"}, headers=hdrs
            )
            assert r_dis.status == 200
            assert (await r_dis.json())["data"]["dismissed"] is True
            assert "rdr2" in chains.get_dismissed_mod_suggestions()

            # Invalid dismiss-mod-hint -> 400
            r_dis_bad = await client.post(
                "/api/easy/dismiss-mod-hint", json={"game_id": "../bad"}, headers=hdrs
            )
            assert r_dis_bad.status == 400

            # Unknown game tracker (> 5s elapsed)
            engine._policy._active_game = None
            engine._policy._foreground_exe = "unlisted_racer.exe"
            tracker = app[APP_UNKNOWN_TRACKER_KEY]
            assert tracker.observe("unlisted_racer.exe", None, now=10.0) is None
            assert tracker.observe("unlisted_racer.exe", None, now=12.0) is None
            cand = tracker.observe("unlisted_racer.exe", None, now=16.5)
            assert cand == {"exe_name": "unlisted_racer.exe", "elapsed_s": 6.5}
            assert tracker.observe("explorer.exe", None, now=30.0) is None

            # Re-prime candidate so GET /api/easy/status surfaces it
            tracker.observe("unlisted_racer.exe", None, now=1.0)
            with patch("dualsense_bridge.web._easy_models.time.monotonic", return_value=10.0):
                r_st2 = await client.get("/api/easy/status")
                d_st2 = (await r_st2.json())["data"]
                assert d_st2["unknown_game_candidate"]["exe_name"] == "unlisted_racer.exe"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. POST /api/easy/learn-game, GET/POST /api/easy/autostart & /api/easy/scan-dirs
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_easy_learn_game_autostart_and_scan_dirs_zero_pii(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-005")
    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, app, engine, mgr, _dl, _inst):
            hdrs = await _auth_headers(client)

            # Learn game -> persists to user_games.json & hot-reloads GameDetector
            r_lg = await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "IndieRacer.exe", "choice": "race", "title": "Indie Racer"},
                headers=hdrs,
            )
            assert r_lg.status == 200
            d_lg = (await r_lg.json())["data"]
            assert d_lg["learned"] is True and d_lg["ignored"] is False and d_lg["mode"] == "race"
            assert any(
                "indieracer.exe" in (e.lower() for e in g.exe_names) for g in engine.game_catalog
            )

            # Learn native_usb with default title from exe stem
            r_nu = await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "SonyNativePort.exe", "mode": "native_usb"},
                headers=hdrs,
            )
            assert r_nu.status == 200
            assert (await r_nu.json())["data"]["game"]["passthrough_mode"] == "native_usb_yield"

            # Ignore mode suppresses exe in tracker without writing to user games
            tracker = app[APP_UNKNOWN_TRACKER_KEY]
            tracker.observe("noiseapp.exe", None, now=1.0)
            r_ig = await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "NoiseApp.exe", "mode": "ignore"},
                headers=hdrs,
            )
            assert r_ig.status == 200
            assert (await r_ig.json())["data"]["ignored"] is True
            assert tracker.observe("noiseapp.exe", None, now=20.0) is None

            # Adversarial learn-game payloads -> HTTP 400
            for bad in (
                {"exe_name": "../evil.exe", "mode": "fps"},
                {"exe_name": "CON.exe", "mode": "fps"},
                {"exe_name": "notanexe.txt", "mode": "fps"},
                {"exe_name": "Valid.exe"},
                {"exe_name": "Valid.exe", "mode": "fps", "choice": "race"},
                {"exe_name": "Valid.exe", "mode": "hack"},
                {"exe_name": "IndieRacer.exe", "mode": "fps", "title": "Other Title"},
            ):
                r_bad = await client.post("/api/easy/learn-game", json=bad, headers=hdrs)
                assert r_bad.status == 400, f"Expected 400 for {bad!r}"

            with patch.object(mgr, "upsert_user_game", side_effect=OSError("disk full")):
                r_503 = await client.post(
                    "/api/easy/learn-game",
                    json={"exe_name": "DiskFail.exe", "mode": "story"},
                    headers=hdrs,
                )
                assert r_503.status == 503

            # Autostart GET / POST (mocked win32 helper -> zero real HKCU mutation)
            autostart_state = {"on": False}

            def _fake_set(enabled: bool, *, port: int = 8765) -> bool:
                assert port != 3240
                autostart_state["on"] = enabled
                return enabled

            with (
                patch.object(
                    routes_easy, "get_autostart_enabled", side_effect=lambda: autostart_state["on"]
                ),
                patch.object(routes_easy, "set_autostart_enabled", side_effect=_fake_set),
            ):
                r_ag = await client.get("/api/easy/autostart")
                assert r_ag.status == 200 and (await r_ag.json())["data"]["enabled"] is False
                r_ap = await client.post(
                    "/api/easy/autostart", json={"enabled": True}, headers=hdrs
                )
                assert r_ap.status == 200 and (await r_ap.json())["data"]["enabled"] is True
                r_ag2 = await client.get("/api/easy/autostart")
                assert (await r_ag2.json())["data"]["enabled"] is True

            # Reject non-bool, port 3240, OOB port, extra key
            for bad_as in (
                {"enabled": 1},
                {"enabled": "true"},
                {"enabled": None},
                {"enabled": True, "port": 3240},
                {"enabled": True, "port": 0},
                {"enabled": True, "extra": 1},
            ):
                r_ab = await client.post("/api/easy/autostart", json=bad_as, headers=hdrs)
                assert r_ab.status == 400, f"Expected 400 for autostart {bad_as!r}"

            # Scan dirs GET/POST/DELETE + Zero-PII + adversarial rejections
            game_root = tmp_path / "StandaloneGames"
            game_root.mkdir()
            r_sd_add = await client.post(
                "/api/easy/scan-dirs", json={"path": str(game_root)}, headers=hdrs
            )
            assert r_sd_add.status == 200
            sd_data = (await r_sd_add.json())["data"]
            assert len(sd_data["dirs"]) == 1
            entry = sd_data["dirs"][0]
            assert entry["label"] == "StandaloneGames"
            assert re.fullmatch(r"dir_[0-9a-f]{16}", entry["id"])
            _assert_zero_pii_json(sd_data, forbidden_substrings=(str(tmp_path), str(game_root)))

            r_sd_get = await client.get("/api/easy/scan-dirs")
            assert r_sd_get.status == 200 and (await r_sd_get.json())["data"]["dirs"] == [entry]

            # Adversarial scan-dirs inputs -> HTTP 400
            bad_dirs: list[str] = [
                r"C:\Windows",
                r"\\fileserver\share\games",
                str(tmp_path / "does_not_exist"),
                str(game_root) + "\x00evil",
                "relative/path",
            ]
            for bad_p in bad_dirs:
                r_sb = await client.post("/api/easy/scan-dirs", json={"path": bad_p}, headers=hdrs)
                assert r_sb.status == 400, f"Expected 400 for scan-dir {bad_p!r}"

            # Symlink/junction rejection (mock is_symlink_or_reparse -> True)
            with patch(
                "dualsense_bridge.core.game_scanner.is_symlink_or_reparse", return_value=True
            ):
                r_sym = await client.post(
                    "/api/easy/scan-dirs", json={"path": str(game_root)}, headers=hdrs
                )
                assert r_sym.status == 400

            with patch.object(mgr, "add_user_scan_dir", side_effect=OSError("io fail")):
                r_sd503 = await client.post(
                    "/api/easy/scan-dirs", json={"path": str(game_root)}, headers=hdrs
                )
                assert r_sd503.status == 503

            # Delete validation errors -> 400 / 404
            r_del_both = await client.delete(
                "/api/easy/scan-dirs",
                json={"id": entry["id"], "path": str(game_root)},
                headers=hdrs,
            )
            assert r_del_both.status == 400
            r_del_none = await client.delete("/api/easy/scan-dirs", json={}, headers=hdrs)
            assert r_del_none.status == 400
            r_del_badid = await client.delete(
                "/api/easy/scan-dirs", json={"id": "bad_id"}, headers=hdrs
            )
            assert r_del_badid.status == 400
            r_del_404 = await client.delete(
                "/api/easy/scan-dirs", json={"id": "dir_" + "f" * 16}, headers=hdrs
            )
            assert r_del_404.status == 404

            # Delete by opaque id succeeds
            r_del_ok = await client.delete(
                "/api/easy/scan-dirs", json={"id": entry["id"]}, headers=hdrs
            )
            assert r_del_ok.status == 200 and (await r_del_ok.json())["data"]["dirs"] == []

            # Add again & delete by path + test 503 on delete
            await client.post("/api/easy/scan-dirs", json={"path": str(game_root)}, headers=hdrs)
            with patch.object(mgr, "remove_user_scan_dir", side_effect=OSError("io fail")):
                r_d503 = await client.delete(
                    "/api/easy/scan-dirs", json={"path": str(game_root)}, headers=hdrs
                )
                assert r_d503.status == 503
            r_del_p = await client.delete(
                "/api/easy/scan-dirs", json={"path": str(game_root)}, headers=hdrs
            )
            assert r_del_p.status == 200 and (await r_del_p.json())["data"]["dirs"] == []

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 6. Smart Games Hub, Smart Install (Zero-PII + Auto-Yield), Health & Updates
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_smart_games_smart_install_health_and_updates_zero_pii(tmp_path: pathlib.Path) -> None:
    zip_v1 = _make_zip_bytes({"DualSenseMod.asi": b"v1-payload"})
    zip_v2 = _make_zip_bytes({"DualSenseMod.asi": b"v2-payload"})
    rel_url = "https://api.github.com/repos/OldKrab/rdr2-dualsense/releases/tags/v1.4.0"
    dl_url = "https://github.com/OldKrab/rdr2-dualsense/releases/download/v1.4.0/rdr2_mod.zip"
    rel_json = json.dumps({
        "tag_name": "v1.3.0",
        "assets": [{
            "name": "rdr2_mod.zip",
            "browser_download_url": dl_url,
            "digest": f"sha256:{hashlib.sha256(zip_v1).hexdigest()}",
        }],
    }).encode("utf-8")

    fetcher = _FakeFetcher({
        rel_url: HttpResponseData(status=200, headers={}, body=rel_json),
        dl_url: HttpResponseData(status=200, headers={}, body=zip_v1),
    })

    @allow_mock("WAIVER-005")
    async def _run() -> None:
        async with _open_easy_app(tmp_path, fetcher=fetcher, with_dsx=True) as (
            client, _app, engine, _mgr, _dl, inst
        ):
            hdrs = await _auth_headers(client)
            game_dir = tmp_path / "MyGames" / "RDR2"
            game_dir.mkdir(parents=True)
            (game_dir / "RDR2.exe").write_bytes(b"MZ")

            fake_games = [
                InstalledGame(
                    game_id="rdr2",
                    title="Red Dead Redemption 2",
                    launcher="custom",
                    install_dir=str(game_dir),
                    exe_found="RDR2.exe",
                    steam_app_id=1174180,
                    passthrough_mode="profile",
                    profile_id="rdr2_western",
                ),
                InstalledGame(
                    game_id="forza_horizon_5",
                    title="Forza Horizon 5",
                    launcher="steam",
                    install_dir=str(game_dir),
                    exe_found="ForzaHorizon5.exe",
                    passthrough_mode="telemetry",
                    profile_id="racing_sim",
                ),
                InstalledGame(
                    game_id="tlou_part_1",
                    title="The Last of Us Part I",
                    launcher="steam",
                    install_dir=str(game_dir),
                    exe_found="tlou-i.exe",
                    passthrough_mode="native_usb_yield",
                    profile_id="tlou_stealth",
                ),
            ]
            steam_diag = DiagnosticItem(
                code="STEAM_INPUT_CONFLICT",
                title="Steam",
                level="warn",
                summary="conflict",
                details={"conflicts": [{"steam_app_id": 1174180}]},
            )

            with (
                patch.object(_easy_models, "scan_installed_games", return_value=fake_games),
                patch.object(routes_easy, "scan_installed_games", return_value=fake_games),
                patch.object(_easy_models, "audit_steam_input_conflicts", return_value=steam_diag),
            ):
                # 1. GET /api/easy/games/smart -> Zero-PII, joins mods, preset, steam conflict
                r_sm = await client.get("/api/easy/games/smart")
                assert r_sm.status == 200
                sm_data = (await r_sm.json())["data"]
                _assert_zero_pii_json(sm_data, forbidden_substrings=(str(tmp_path), str(game_dir)))
                by_gid = {g["game_id"]: g for g in sm_data["games"]}
                assert by_gid["rdr2"]["recommended_preset"] == "story"
                assert by_gid["rdr2"]["steam_input_conflict"] is True
                assert by_gid["forza_horizon_5"]["recommended_preset"] == "race"
                assert by_gid["tlou_part_1"]["recommended_preset"] == "auto"
                mod_ids = {m["id"] for m in by_gid["rdr2"]["mods"]}
                assert "oldkrab_rdr2_dualsense" in mod_ids
                assert "awalol_ds5dongle" not in mod_ids

                # 2. Smart install Tier-1 GitHub .zip -> downloads, installs, enables Auto-Yield
                r_si = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "oldkrab_rdr2_dualsense"},
                    headers=hdrs,
                )
                assert r_si.status == 200
                si_data = (await r_si.json())["data"]
                _assert_zero_pii_json(si_data, forbidden_substrings=(str(tmp_path), str(game_dir)))
                assert si_data["status"] == "installed"
                assert si_data["direct_hid_yield_enabled"] is True
                assert "rdr2" in engine.get_snapshot()["arbitration"]["direct_hid_yield_games"]
                assert (game_dir / "DualSenseMod.asi").read_bytes() == b"v1-payload"

                # 3. GET /api/mods/updates -> v1.3.0 < v1.4.0 => update_available=True
                r_up = await client.get("/api/mods/updates")
                assert r_up.status == 200
                up_items = (await r_up.json())["data"]["items"]
                assert len(up_items) == 1
                assert up_items[0]["mod_id"] == "oldkrab_rdr2_dualsense"
                assert up_items[0]["update_available"] is True

                # 4. Atomic update via smart-install update=True -> downloads v1.4.0 zip_v2
                fetcher._responses[rel_url] = HttpResponseData(
                    status=200,
                    headers={},
                    body=json.dumps({
                        "tag_name": "v1.4.0",
                        "assets": [{
                            "name": "rdr2_mod.zip",
                            "browser_download_url": dl_url,
                            "digest": f"sha256:{hashlib.sha256(zip_v2).hexdigest()}",
                        }],
                    }).encode("utf-8"),
                )
                fetcher._responses[dl_url] = HttpResponseData(status=200, headers={}, body=zip_v2)
                r_upd = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "oldkrab_rdr2_dualsense", "update": True},
                    headers=hdrs,
                )
                assert r_upd.status == 200
                assert (await r_upd.json())["data"]["status"] == "updated"
                assert (game_dir / "DualSenseMod.asi").read_bytes() == b"v2-payload"
                r_up2 = await client.get("/api/mods/updates")
                assert (await r_up2.json())["data"]["items"][0]["update_available"] is False

                # 5. GET /api/mods/health -> healthy, then simulate patch wiping mod file!
                r_h1 = await client.get("/api/mods/health")
                assert r_h1.status == 200
                h1 = (await r_h1.json())["data"]["items"]
                _assert_zero_pii_json(h1, forbidden_substrings=(str(tmp_path), str(game_dir)))
                assert h1[0]["healthy"] is True and h1[0]["yield_or_dsx_ready"] is True

                (game_dir / "DualSenseMod.asi").unlink()
                r_h2 = await client.get("/api/mods/health?mod_id=oldkrab_rdr2_dualsense")
                assert r_h2.status == 200
                h2 = (await r_h2.json())["data"]["items"]
                assert h2[0]["healthy"] is False and h2[0]["missing_files_count"] == 1

                # Bad query params on /api/mods/health -> 400
                assert (await client.get("/api/mods/health?extra=1")).status == 400
                assert (await client.get("/api/mods/health?mod_id=../bad")).status == 400

                # 6. Nexus mod unstaged -> 400; once staged via local zip -> installs & reinstalls!
                r_nx0 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"},
                    headers=hdrs,
                )
                assert r_nx0.status == 400
                inst.stage_local_zip(
                    "nexus_rdr2_ps_icons",
                    "RDR2-660-1-0.zip",
                    _make_zip_bytes({"ps_icons/btn.txt": b"ps5"}),
                )
                r_nx1 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"},
                    headers=hdrs,
                )
                assert r_nx1.status == 200
                assert (await r_nx1.json())["data"]["direct_hid_yield_enabled"] is False
                # Reinstall already-installed staged Nexus mod (update=False)
                r_nx2 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"},
                    headers=hdrs,
                )
                assert r_nx2.status == 200

                # 7. Smart-install errors: 404 unknown mod, 404 uninstalled game, 400 wrong game,
                #    400 manual .exe mod, 400 extra field, 502 ClientError, 503 OSError
                assert (
                    await client.post(
                        "/api/mods/smart-install",
                        json={"game_id": "rdr2", "mod_id": "no_such_mod"},
                        headers=hdrs,
                    )
                ).status == 404
                assert (
                    await client.post(
                        "/api/mods/smart-install",
                        json={"game_id": "forza_horizon_5", "mod_id": "oldkrab_rdr2_dualsense"},
                        headers=hdrs,
                    )
                ).status == 400
                assert (
                    await client.post(
                        "/api/mods/smart-install",
                        json={"game_id": "control", "mod_id": "tpetsas_control"},
                        headers=hdrs,
                    )
                ).status == 400
                assert (
                    await client.post(
                        "/api/mods/smart-install",
                        json={
                            "game_id": "rdr2",
                            "mod_id": "oldkrab_rdr2_dualsense",
                            "target_dir": str(game_dir),
                        },
                        headers=hdrs,
                    )
                ).status == 400

                fetcher._fail = aiohttp.ClientConnectionError("upstream down")
                r_502 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "zyancalili_rdr2_dsx"},
                    headers=hdrs,
                )
                assert r_502.status == 502
                fetcher._fail = OSError("disk")
                r_503 = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "zyancalili_rdr2_dsx"},
                    headers=hdrs,
                )
                assert r_503.status == 503
                fetcher._fail = None

            # Game not found on PC -> 404; games/smart scanner error -> 503
            with patch.object(routes_easy, "scan_installed_games", return_value=[]):
                r_404g = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": "zyancalili_rdr2_dsx"},
                    headers=hdrs,
                )
                assert r_404g.status == 404
            with patch.object(_easy_models, "scan_installed_games", side_effect=RuntimeError("io")):
                assert (await client.get("/api/easy/games/smart")).status == 503

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. CLI `ctl easy preset` + PERF-07 Zero Heavy Import Gate + Helpers + AST
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_ctl_easy_preset_live_and_perf07_cold_import(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # PERF-07: cold import of web.client & cli MUST NOT load aiohttp or pydantic
    probe = (
        "import sys, dualsense_bridge.web.client, dualsense_bridge.cli\n"
        "bad = [m for m in ('aiohttp', 'pydantic') if m in sys.modules]\n"
        "assert not bad, f'Loaded heavy modules: {bad}'\n"
    )
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr

    # Client-side validation fails closed before any socket I/O
    cli_obj = BridgeLocalClient()
    with pytest.raises(ClientValidationError):
        cli_obj.set_easy_preset("invalid")
    with pytest.raises(ClientValidationError):
        cli_obj.set_easy_preset("fps", trigger_strength=True)
    with pytest.raises(ClientValidationError):
        cli_obj.set_easy_preset("fps", haptics_strength=150)

    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, _app, engine, _mgr, _dl, _inst):
            port = client.server.port
            rc = await asyncio.to_thread(
                cli.main,
                [
                    "ctl", "--host", "127.0.0.1", "--port", str(port),
                    "easy", "preset", "race", "--triggers", "70", "--haptics", "60", "--json",
                ],
            )
            assert rc == 0
            out = json.loads(capsys.readouterr().out)
            assert out["ok"] is True
            assert out["data"]["easy"]["preset"] == "race"
            assert out["data"]["easy"]["trigger_strength"] == 70
            assert out["data"]["easy"]["haptics_strength"] == 60
            assert engine.get_easy_controller().get_state().preset == "race"

    asyncio.run(_run())


@pytest.mark.unit
def test_easy_models_edge_branches_and_ast_loc_invariants(tmp_path: pathlib.Path) -> None:
    # Helper edge branches for >= 95% branch coverage
    assert _easy_models.is_update_available("", "1.2.0") is False
    assert _easy_models.is_update_available("1.0", "latest") is False
    assert _easy_models.is_update_available("v1.2.0", "1.2.0") is False
    assert _easy_models.is_update_available("1.2.0", "1.10.0") is True
    assert _easy_models.is_update_available("2.0.0", "1.9.0") is False
    assert _easy_models.is_update_available("2025-a", "2026-b") is True

    cat = ModCatalog(_sample_mod_entries())
    assert _easy_models.format_mod_suggestion(None, cat) is None
    assert _easy_models.format_mod_suggestion({"mods": "bad"}, cat) is None
    assert (
        _easy_models.format_mod_suggestion({"mods": ["bad", {"id": "awalol_ds5dongle"}]}, cat)
        is None
    )
    fb = _easy_models.format_mod_suggestion(
        {"game_id": "g1", "game_title": "G1", "mods": [{"id": "missing_id", "name": "Fallback"}]},
        cat,
    )
    assert fb is not None and fb["mod_id"] == "missing_id" and fb["tier"] == "tier2_nexus"
    assert _easy_models.mod_ui_tier(cat.get("tpetsas_control")) == "tier2_manual"
    assert _easy_models.mod_ui_tier(cat.get("nexus_rdr2_ps_icons")) == "tier2_nexus"
    assert _easy_models.format_conflicts({"items": "bad", "ok_count": "bad"})["ready"] is True

    class _FakeInst:
        def list_installed(self) -> list[dict[str, object]]:
            return [{"mod_id": "unknown_deleted_mod", "version": "1.0"}]

    assert _easy_models.collect_mod_updates(cat, _FakeInst()) == []

    # AST & LOC budget verification on Task 7 files
    caps = (
        ("src/dualsense_bridge/web/routes_easy.py", 380),
        ("src/dualsense_bridge/web/_easy_models.py", 480),
        ("src/dualsense_bridge/web/routes_fw3.py", 480),
        ("src/dualsense_bridge/web/server.py", 720),
    )

    def _max_nest(node: ast.AST, depth: int = 0) -> int:
        best = depth
        for child in ast.iter_child_nodes(node):
            inc = isinstance(
                child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
            )
            best = max(best, _max_nest(child, depth + (1 if inc else 0)))
        return best

    for rel, cap in caps:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert len(text.splitlines()) < cap, f"{rel} exceeded {cap}L"
        assert "type: ignore" not in text
        tree = ast.parse(text)
        assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert (node.end_lineno or node.lineno) - node.lineno + 1 < 50
                assert _max_nest(node) <= 4


def _judge_extra_mod_entries() -> tuple[ModCatalogEntry, ...]:
    pinned = ModCatalogEntry(
        id="pinned_rdr2_mod", name="Pinned RDR2 Mod", tier="github_release", category="Game Mod",
        games=("rdr2",), repo="Test/pinned", version="v1.0.0", license="MIT", stars=1,
        trust="verified", bridge_mode="direct_hid_yield", asset_type="zip",
        release_api_url="https://api.github.com/repos/Test/pinned/releases/tags/v1.0.0",
        page_url="https://github.com/Test/pinned/releases/tag/v1.0.0",
        pinned_sha256="0" * 64, requires_manual_exec=False,
    )
    companion = ModCatalogEntry(
        id="wujekfoliarz_dualsensey", name="DualSenseY Companion", tier="github_release",
        category="Companion", games=(), repo="Test/dsy", version="v2.0.0", license="MIT", stars=1,
        trust="community", bridge_mode="companion", asset_type="zip",
        release_api_url="https://api.github.com/repos/Test/dsy/releases/tags/v2.0.0",
        page_url="https://github.com/Test/dsy/releases/tag/v2.0.0", requires_manual_exec=False,
    )
    dongle_zip = ModCatalogEntry(
        id="dongle_zip_fake", name="Dongle Zip", tier="github_release", category="Hardware",
        games=("rdr2",), repo="Test/dz", version="v1.0.0", license="MIT", stars=1,
        trust="verified", bridge_mode="hardware_dongle", asset_type="zip",
        release_api_url="https://api.github.com/repos/Test/dz/releases/tags/v1.0.0",
        page_url="https://github.com/Test/dz/releases/tag/v1.0.0", requires_manual_exec=False,
    )
    return (*_sample_mod_entries(), pinned, companion, dongle_zip)


def _corrupt_staged_zip(
    staged_path: str, staging_root: pathlib.Path, mod_id: str
) -> None:
    bad_bytes = b"NOT_A_ZIP_AT_ALL"
    pathlib.Path(staged_path).write_bytes(bad_bytes)
    mf = staging_root / mod_id / "stage_manifest.json"
    mf_data = json.loads(mf.read_text(encoding="utf-8"))
    mf_data["sha256"] = hashlib.sha256(bad_bytes).hexdigest()
    mf.write_text(json.dumps(mf_data), encoding="utf-8")


@pytest.mark.e2e
def test_easy_api_judge_security_regressions(tmp_path: pathlib.Path) -> None:
    """Regressions for Wave 2 security audit (#290 items #1-#7)."""
    tracker = _easy_models.UnknownGameTracker()
    for bad_fg in (r"C:\Users\Alice\Secret\game.exe", "../evil.exe", "foo:bar.exe", "con.exe"):
        assert tracker.observe(bad_fg, None, now=100.0) is None
        assert tracker.observe(bad_fg, None, now=110.0) is None

    async def _run() -> None:
        async with _open_easy_app(
            tmp_path, mod_entries=_judge_extra_mod_entries()
        ) as (client, _app, _engine, mgr, dl, inst):
            hdrs = await _auth_headers(client)
            game_root = tmp_path / "SecGames" / "RDR2"
            game_root.mkdir(parents=True)
            (game_root / "RDR2.exe").write_bytes(b"MZ")
            mgr.add_user_scan_dir(str(tmp_path / "SecGames"))

            inst.stage_local_zip("pinned_rdr2_mod", "bad.zip", _make_zip_bytes({"x.txt": b"evil"}))
            r_pin = await client.post(
                "/api/mods/smart-install",
                json={"game_id": "rdr2", "mod_id": "pinned_rdr2_mod"}, headers=hdrs,
            )
            assert r_pin.status == 400 and not (game_root / "x.txt").exists()

            for mid in ("wujekfoliarz_dualsensey", "dongle_zip_fake"):
                r_blk = await client.post(
                    "/api/mods/smart-install",
                    json={"game_id": "rdr2", "mod_id": mid}, headers=hdrs,
                )
                assert r_blk.status == 400

            inst.stage_local_zip(
                "nexus_rdr2_ps_icons", "icons.zip", _make_zip_bytes({"icons/a.txt": b"ok"})
            )
            r_ok = await client.post(
                "/api/mods/smart-install",
                json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"}, headers=hdrs,
            )
            assert r_ok.status == 200 and (game_root / "icons" / "a.txt").is_file()
            for child in (dl.staging_root / "nexus_rdr2_ps_icons").iterdir():
                child.unlink()
            r_rep = await client.post(
                "/api/mods/smart-install",
                json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"}, headers=hdrs,
            )
            assert r_rep.status == 400
            assert len(inst.list_installed()) == 1 and (game_root / "icons" / "a.txt").is_file()

            inst.uninstall_mod("nexus_rdr2_ps_icons")
            rec_st = inst.stage_local_zip(
                "nexus_rdr2_ps_icons", "corrupt.zip", _make_zip_bytes({"a.txt": b"1"})
            )
            _corrupt_staged_zip(rec_st.staged_path, dl.staging_root, "nexus_rdr2_ps_icons")
            r_cor = await client.post(
                "/api/mods/smart-install",
                json={"game_id": "rdr2", "mod_id": "nexus_rdr2_ps_icons"}, headers=hdrs,
            )
            assert r_cor.status == 400

            r_dup = await client.get(
                "/api/mods/health?mod_id=oldkrab_rdr2_dualsense&mod_id=../bad"
            )
            assert r_dup.status == 400

            for bad_del in (
                r"\\host\share", r"\\?\C:\Games", r"\??\C:\Games",
                r"C:\Games\..\Windows", r"C:\Games\foo:ads", r"C:\Games<bad>",
            ):
                r_dd = await client.delete(
                    "/api/easy/scan-dirs", json={"path": bad_del}, headers=hdrs
                )
                assert r_dd.status == 400
            locallow_dir = tmp_path / "AppData" / "LocalLow" / "FakeGames"
            locallow_dir.mkdir(parents=True)
            r_ll = await client.post(
                "/api/easy/scan-dirs", json={"path": str(locallow_dir)}, headers=hdrs
            )
            assert r_ll.status == 400

    asyncio.run(_run())


@pytest.mark.e2e
def test_easy_status_startup_conflicts_and_mod_suggestion_freshness(
    tmp_path: pathlib.Path,
) -> None:
    """Regressions for Wave 2 UX/runtime audit (#291 item #3)."""
    @allow_mock("WAIVER-005")
    async def _run() -> None:
        async with _open_easy_app(tmp_path) as (client, _app, engine, mgr, _dl, inst):
            chains = engine.get_auto_chains()
            fake_conflicts: dict[str, object] = {
                "ready": False, "ok_count": 3, "warn_count": 1,
                "items": [{
                    "code": "STEAM_INPUT_CONFLICT", "title": "Steam Input", "level": "warn",
                    "summary": "Steam Input intercepts DualSense", "recommendation": "Disable it",
                }],
            }
            with (
                patch.object(
                    type(engine), "is_mock", new_callable=lambda: property(lambda _: False)
                ),
                patch.object(
                    chains, "evaluate_debounced_conflicts", return_value=fake_conflicts
                ) as mock_eval,
                patch.object(_easy_models, "_steam_conflict_app_ids", return_value={1174180}),
            ):
                r_c = await client.get("/api/easy/status")
                assert r_c.status == 200
                mock_eval.assert_called_once()
                c_data = (await r_c.json())["data"]["conflicts"]
                assert c_data["ready"] is False and c_data["ok_count"] == 3
                assert c_data["items"][0]["steam_app_id"] == 1174180
                assert c_data["items"][0]["action_uri"] == "steam://nav/games/details/1174180"

            rdr2 = next(g for g in mgr.games if g.game_id == "rdr2")
            control = next(g for g in mgr.games if g.game_id == "control")
            cat = _app[routes_mods.APP_MOD_CATALOG_KEY]
            cat.update_entries([
                m.model_copy(update={"recommended": True, "requires_manual_exec": False})
                if m.id == "tpetsas_control"
                else m
                for m in cat.list_entries()
            ])
            engine._policy._active_game = rdr2
            s1 = (await (await client.get("/api/easy/status")).json())["data"]["mod_suggestion"]
            assert s1 is not None and s1["game_id"] == "rdr2"

            engine._policy._active_game = control
            s2 = (await (await client.get("/api/easy/status")).json())["data"]["mod_suggestion"]
            assert s2 is not None and s2["game_id"] == "control"

            engine._policy._active_game = None
            s3 = (await (await client.get("/api/easy/status")).json())["data"]["mod_suggestion"]
            assert s3 is not None and s3["game_id"] == "control"
            with patch.object(
                inst, "list_installed", return_value=[{"mod_id": "tpetsas_control"}]
            ):
                s4 = (await (await client.get("/api/easy/status")).json())["data"]["mod_suggestion"]
                assert s4 is None

    asyncio.run(_run())


@pytest.mark.e2e
def test_v061_smart_games_enriched_mods_rdr2_sorting_zero_pii_and_perks(
    tmp_path: pathlib.Path,
) -> None:
    """Verify v0.6.1 enriched mod guide payloads, RDR2 ordering, perks & Zero-PII."""
    bundled = ModCatalog()
    # 1. Plain-Russian perks (0 jargon) + performance_fix fallback branch
    for mode_perks in _easy_models._PERKS_BY_MODE.values():
        for txt in mode_perks:
            assert "Auto-Yield" not in txt and "DSX UDP" not in txt
    perf_only = ModCatalogEntry(
        id="perf_fix_demo", name="Perf Fix", tier="github_release", category="Fix",
        games=("silent_hill_2",), repo="a/b", version="v1.0", license="MIT", stars=1,
        trust="community", bridge_mode="companion", asset_type="exe",
        release_api_url="https://api.github.com/repos/a/b/releases/tags/v1.0",
        page_url="https://github.com/a/b/releases/tag/v1.0", role="performance_fix",
    )
    assert any("FPS" in p for p in _easy_models.mod_perks(perf_only))
    oldkrab = bundled.get("oldkrab_rdr2_dualsense")
    assert _easy_models.mod_perks(oldkrab) == list(oldkrab.what_it_adds[:3])

    @allow_mock("WAIVER-005")
    async def _run() -> None:
        bundled_entries = tuple(bundled.list_entries())
        async with _open_easy_app(tmp_path, mod_entries=bundled_entries) as (
            client, _app, _engine, _mgr, _dl, _inst
        ):
            game_dir = tmp_path / "SecretUser" / "RDR2"
            game_dir.mkdir(parents=True)
            (game_dir / "RDR2.exe").write_bytes(b"MZ")
            fake_rdr2 = [
                InstalledGame(
                    game_id="rdr2", title="Red Dead Redemption 2", launcher="custom",
                    install_dir=str(game_dir), exe_found="RDR2.exe",
                    steam_app_id=1174180, passthrough_mode="dsx_udp", profile_id="rdr2_western",
                ),
            ]
            with patch.object(_easy_models, "scan_installed_games", return_value=fake_rdr2):
                resp = await client.get("/api/easy/games/smart")
                assert resp.status == 200
                data = (await resp.json())["data"]
            _assert_zero_pii_json(data, forbidden_substrings=(str(tmp_path), "SecretUser"))
            rdr2_mods = data["games"][0]["mods"]
            ids = [m["id"] for m in rdr2_mods]
            # Recommended DualSense mods FIRST, alternative middle, loader_dependency LAST
            assert ids[:2] == ["oldkrab_rdr2_dualsense", "nexus_rdr2_ps_icons"]
            assert ids[2] == "zyancalili_rdr2_dsx"
            assert all(m["role"] == "loader_dependency" for m in rdr2_mods[3:])
            for m in rdr2_mods:
                for key in (
                    "recommended", "recommended_label", "role", "summary_ru", "what_it_adds",
                    "community_review", "connection_req", "pair_with", "requires", "notes", "perks",
                ):
                    assert key in m
            assert rdr2_mods[0]["pair_with"] == ["nexus_rdr2_ps_icons"]
            assert rdr2_mods[0]["perks"] == rdr2_mods[0]["what_it_adds"][:3]

            # format_mod_suggestion promotes recommended mod before loaders & enriches rows
            sugg = _easy_models.format_mod_suggestion(
                {
                    "game_id": "rdr2", "game_title": "Red Dead Redemption 2",
                    "mods": [
                        {"id": "lemonui", "name": "LemonUI"},
                        {"id": "zyancalili_rdr2_dsx", "name": "RDR2 DSX"},
                        {"id": "oldkrab_rdr2_dualsense", "name": "OldKrab"},
                    ],
                },
                bundled,
            )
            assert sugg is not None and sugg["mod_id"] == "oldkrab_rdr2_dualsense"
            assert sugg["recommended"] is True and sugg["role"] == "triggers_haptics"
            assert sugg["pair_with"] == ["nexus_rdr2_ps_icons"]
            sugg_mods = sugg["mods"]
            assert isinstance(sugg_mods, list)
            assert [m["id"] for m in sugg_mods] == [
                "oldkrab_rdr2_dualsense", "zyancalili_rdr2_dsx", "lemonui"
            ]

    asyncio.run(_run())
