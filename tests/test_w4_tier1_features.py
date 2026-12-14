"""Wave 4.2B Tier-1 Feature TDD suite: FEAT-001, FEAT-002, FEAT-003, FEAT-004."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import pathlib
import struct
import sys
import threading
import time
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.core.profiles import (
    BUILTIN_PROFILES,
    HapticsDspOverrideModel,
    ProfileConfigModel,
    ProfileStore,
    TriggerConfigModel,
)
from dualsense_bridge.core.recipes import (
    RECIPE_PREFIX,
    RecipeValidationError,
    decode_recipe,
    encode_profile_recipe,
    encode_triggers_recipe,
)
from dualsense_bridge.doctor._scrub import scrub_pii_text
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.client import BridgeLocalClient, register_ctl_subparser, run_ctl_command
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_ROOT = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


@asynccontextmanager
async def _open_test_app(
    tmp_path: pathlib.Path,
    *,
    os_build: int = 22631,
) -> AsyncIterator[tuple[TestClient[Any, Any], DualSenseWorkbenchEngine, CatalogManager]]:
    mock = MockDualSenseTransport()
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock,
        profile_dir=tmp_path / "profiles",
        os_build=os_build,
        explicit_mock=True,
    )
    mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    app = create_web_app(engine, catalog_manager=mgr)
    server = TestServer(app)
    client = TestClient(server)
    await client.start_server()
    try:
        yield client, engine, mgr
    finally:
        await client.close()
        await engine.stop()
        mock.close()


async def _csrf_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    token = body["data"]["csrf_token"]
    origin = f"http://{client.host}:{client.port}"
    return {"X-CSRF-Token": token, "Origin": origin}


def _frame_raw_v2(payload: dict[str, Any], *, prefix: str = "DSB2:") -> str:
    raw_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    crc = zlib.crc32(raw_json) & 0xFFFFFFFF
    framed = struct.pack(">I", crc) + zlib.compress(raw_json, level=9)
    return prefix + base64.urlsafe_b64encode(framed).rstrip(b"=").decode("ascii")


# ===========================================================================
# FEAT-001: Unified Atomic Persistence for All 9 Pro Runtime Subsystems
# ===========================================================================


@allow_mock("WAIVER-109")
@pytest.mark.unit
def test_feat001_clean_install_preserves_opt_in_safety_defaults(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    from dualsense_bridge.core._runtime._pro_settings import ProSettingsStore

    store = ProSettingsStore(tmp_path / "settings.json")
    assert store.load() == {}

    mock = MockDualSenseTransport()
    mock.open()
    try:
        engine = DualSenseWorkbenchEngine(
            mock, profile_dir=tmp_path / "profiles", os_build=22631, explicit_mock=True
        )
        snap = engine.get_snapshot()
        assert snap["hardware_deck"]["config"]["enabled"] is False
        assert snap["hardware_deck"]["config"]["chords_enabled"] is False
        assert snap["audio_trigger"]["config"]["enabled"] is False
        assert snap["trigger_detents"]["config"]["enabled"] is False
        assert snap["reactive_triggers"]["config"]["enabled"] is False
        assert snap["process_loopback"]["auto_follow"] is False
        assert snap["led_effects"]["config"]["mode"] == "static"
        assert engine.default_profile_id == "default"
        assert not (tmp_path / "settings.json").exists()
    finally:
        mock.close()


@allow_mock("WAIVER-109")
@pytest.mark.e2e
def test_feat001_all_9_subsystems_and_default_profile_persist_and_hydrate(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))

    async def _run() -> None:
        async with _open_test_app(tmp_path, os_build=22631) as (client, _engine, _mgr):
            hdrs = await _csrf_headers(client)
            mutations: list[tuple[str, dict[str, Any]]] = [
                (
                    "/api/power-guardian/config",
                    {
                        "enabled": True,
                        "idle_disarm_seconds": 180.0,
                        "battery_fuel_bar_enabled": True,
                        "auto_bt_disconnect_minutes": 15,
                        "low_battery_heartbeat_enabled": True,
                    },
                ),
                (
                    "/api/led-effects/config",
                    {"mode": "battery", "brightness": 0.75, "bt_max_hz": 6.0},
                ),
                (
                    "/api/hardware-deck/config",
                    {
                        "enabled": True,
                        "mute_short_action": "cycle_profile",
                        "mute_long_press_ms": 900,
                        "chords_enabled": True,
                    },
                ),
                (
                    "/api/audio-trigger",
                    {"enabled": True, "target": "r2", "strength": 7, "threshold": 0.42},
                ),
                (
                    "/api/trigger-detents/config",
                    {"enabled": True, "detent_positions": [80, 160], "strength": 0.8},
                ),
                (
                    "/api/triggers/reactive",
                    {
                        "enabled": True,
                        "ads_l2_threshold": 110,
                        "ads_l2_release_threshold": 70,
                        "armed_r2_preset": "heavy_rifle",
                    },
                ),
                (
                    "/api/audio/process-loopback",
                    {"target_pid": None, "auto_follow": True},
                ),
                (
                    "/api/audio/haptics",
                    {
                        "crossover_hz": 210.0,
                        "haptics_gain": 1.6,
                        "rumble_vcm_gain": 1.1,
                        "haptics_mode": "transient_center_duck",
                        "center_duck_strength": 0.55,
                        "transient_boost": 1.2,
                    },
                ),
                (
                    "/api/audio/mic-dsp",
                    {
                        "enabled": False,
                        "hpf_cutoff_hz": 120.0,
                        "open_threshold_db": -35.0,
                        "close_threshold_db": -45.0,
                        "closed_floor_db": -28.0,
                        "boost_db": 9.0,
                    },
                ),
                ("/api/profiles/select", {"profile_id": "cyberpunk_2077"}),
            ]
            for path, payload in mutations:
                resp = await client.post(path, json=payload, headers=hdrs)
                assert resp.status == 200, f"POST {path} failed: {await resp.text()}"

    asyncio.run(_run())

    settings_file = tmp_path / "settings.json"
    assert settings_file.is_file()
    raw_doc = json.loads(settings_file.read_text(encoding="utf-8"))
    assert raw_doc["default_profile_id"] == "cyberpunk_2077"
    for forbidden in ("nexus_api_key", "mac_address", "serial"):
        assert forbidden not in json.dumps(raw_doc).lower()

    # Re-initialize a brand-new engine and verify all 9 subsystems + default_profile_id hydrate
    mock2 = MockDualSenseTransport()
    mock2.open()
    try:
        t0 = time.perf_counter()
        eng2 = DualSenseWorkbenchEngine(
            mock2, profile_dir=tmp_path / "profiles", os_build=22631, explicit_mock=True
        )
        hydrate_ms = (time.perf_counter() - t0) * 1000.0
        snap = eng2.get_snapshot()
        assert eng2.default_profile_id == "cyberpunk_2077"
        assert snap["power_guardian"]["config"]["idle_disarm_seconds"] == 180.0
        assert snap["power_guardian"]["config"]["battery_fuel_bar_enabled"] is True
        assert snap["power_guardian"]["config"]["auto_bt_disconnect_minutes"] == 15
        assert snap["led_effects"]["config"]["mode"] == "battery"
        assert snap["led_effects"]["config"]["brightness"] == 0.75
        assert snap["hardware_deck"]["config"]["enabled"] is True
        assert snap["hardware_deck"]["config"]["mute_short_action"] == "cycle_profile"
        assert snap["hardware_deck"]["config"]["chords_enabled"] is True
        assert snap["audio_trigger"]["config"]["enabled"] is True
        assert snap["audio_trigger"]["config"]["strength"] == 7
        assert snap["trigger_detents"]["config"]["enabled"] is True
        assert snap["trigger_detents"]["config"]["detent_positions"] == [80, 160]
        assert snap["reactive_triggers"]["config"]["enabled"] is True
        assert snap["reactive_triggers"]["config"]["ads_l2_threshold"] == 110
        assert snap["reactive_triggers"]["config"]["armed_r2_preset"] == "heavy_rifle"
        assert snap["process_loopback"]["auto_follow"] is True
        assert snap["audio"]["haptics_config"]["crossover_hz"] == 210.0
        assert snap["audio"]["haptics_config"]["haptics_gain"] == 1.6
        assert snap["audio"]["mic_dsp_config"]["enabled"] is False
        assert snap["audio"]["mic_dsp_config"]["hpf_cutoff_hz"] == 120.0
        assert hydrate_ms < 250.0  # generous CI guard; pure store load < 5 ms
    finally:
        mock2.close()


@pytest.mark.unit
def test_feat001_corrupt_bak_recovery_and_negative_security_guards(
    tmp_path: pathlib.Path,
) -> None:
    from dualsense_bridge.core._runtime._pro_settings import ProSettingsStore

    path = tmp_path / "settings.json"
    store = ProSettingsStore(path)
    store.save_subsystem("led_effects", {"mode": "battery", "brightness": 0.6})
    store.save_subsystem("audio_trigger", {"enabled": True, "strength": 5})
    assert (tmp_path / "settings.json.bak").is_file()

    # Corrupt primary file -> must recover from .bak and preserve corrupt artifact
    path.write_text("{broken json!!!", encoding="utf-8")
    recovered = store.load()
    assert recovered["led_effects"]["mode"] == "battery"
    assert any(p.name.startswith("settings.json.corrupt") for p in tmp_path.iterdir())

    # Reject forbidden keys / secrets / unsafe trigger opcodes
    with pytest.raises(ValueError):
        store.save_subsystem("hardware_deck", {"nexus_api_key": "secret_123"})
    with pytest.raises(ValueError):
        store.save_subsystem("reactive_triggers", {"armed_r2_preset": "debug_0xFE"})
    with pytest.raises(ValueError):
        store.save_snapshot({"mac_address": "AA:BB:CC:DD:EE:FF"})


@allow_mock("WAIVER-109")
@pytest.mark.e2e
def test_feat001_settings_reset_endpoint_restores_defaults(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))

    async def _run() -> None:
        async with _open_test_app(tmp_path) as (client, engine, _mgr):
            hdrs = await _csrf_headers(client)
            r1 = await client.post(
                "/api/hardware-deck/config",
                json={"enabled": True, "chords_enabled": True},
                headers=hdrs,
            )
            assert r1.status == 200
            r2 = await client.post(
                "/api/profiles/select", json={"profile_id": "fps_shooter"}, headers=hdrs
            )
            assert r2.status == 200

            r_reset = await client.post("/api/settings/reset", json={}, headers=hdrs)
            assert r_reset.status == 200
            body = await r_reset.json()
            assert body["ok"] is True
            snap = engine.get_snapshot()
            assert engine.default_profile_id == "default"
            assert snap["hardware_deck"]["config"]["enabled"] is False
            assert snap["hardware_deck"]["config"]["chords_enabled"] is False
            assert snap["reactive_triggers"]["config"]["enabled"] is False
            assert snap["trigger_detents"]["config"]["enabled"] is False
            assert snap["audio_trigger"]["config"]["enabled"] is False
            assert snap["led_effects"]["config"]["mode"] == "static"

    asyncio.run(_run())


# ===========================================================================
# FEAT-004: Per-Profile Behavioral Overrides & Lossless DSB2: Recipes
# ===========================================================================


@pytest.mark.unit
def test_feat004_profile_behavioral_override_schema_and_validation(
    tmp_path: pathlib.Path,
) -> None:
    from dualsense_bridge.core._runtime._profile_overrides import (
        ReactiveTriggersOverrideModel,
        TriggerDetentsOverrideModel,
    )

    prof = ProfileConfigModel(
        id="tactical_ads",
        name="Tactical ADS",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=4),
        right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=5, strength=7),
        reactive_triggers=ReactiveTriggersOverrideModel(
            enabled=True,
            ads_l2_threshold=88,
            ads_l2_release_threshold=56,
            armed_r2_preset="heavy_rifle",
        ),
        trigger_detents=TriggerDetentsOverrideModel(
            enabled=True, detent_positions=(90, 170), strength=0.85
        ),
        led_mode="audio_reactive",
    )
    store = ProfileStore(tmp_path / "profiles")
    store.save(prof)
    reloaded = ProfileStore(tmp_path / "profiles").get("tactical_ads")
    assert reloaded.reactive_triggers == prof.reactive_triggers
    assert reloaded.trigger_detents == prof.trigger_detents
    assert reloaded.led_mode == "audio_reactive"

    # Legacy JSON without behavioral fields still validates cleanly with default=None
    legacy_path = tmp_path / "profiles" / "legacy_ok.json"
    legacy_path.write_text(
        json.dumps({"id": "legacy_ok", "name": "Legacy OK"}), encoding="utf-8"
    )
    legacy = ProfileStore(tmp_path / "profiles").get("legacy_ok")
    assert legacy.reactive_triggers is None
    assert legacy.trigger_detents is None
    assert legacy.led_mode is None

    # Invalid overrides rejected
    with pytest.raises(ValueError):
        ReactiveTriggersOverrideModel(ads_l2_threshold=50, ads_l2_release_threshold=60)
    with pytest.raises(ValueError):
        ReactiveTriggersOverrideModel(armed_r2_preset="nonexistent_0xFE")
    with pytest.raises(ValueError):
        ProfileConfigModel.model_validate(
            {"id": "bad_led", "name": "Bad", "led_mode": "strobe_invalid"}
        )


@allow_mock("WAIVER-109")
@pytest.mark.unit
def test_feat004_engine_applies_and_restores_behavioral_baselines_on_switch(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    from dualsense_bridge.core._runtime._profile_overrides import (
        ReactiveTriggersOverrideModel,
        TriggerDetentsOverrideModel,
    )
    from dualsense_bridge.core.game_detector import ForegroundProcess

    fg_exe: list[str | None] = [None]

    class _StubProcessProbe:
        def get_foreground_exe(self) -> str | None:
            return fg_exe[0]

        def get_foreground_process(self) -> ForegroundProcess | None:
            return ForegroundProcess(pid=4242, exe_name=fg_exe[0]) if fg_exe[0] else None

    game_meta = GameMetadata(
        game_id="custom_tactical_game",
        title="Custom Tactical Game",
        exe_names=("tactical_game.exe",),
        profile_id="tactical_game_prof",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        category="FPS",
    )
    detector = GameDetector(probe=_StubProcessProbe(), catalog=(game_meta,))

    mock = MockDualSenseTransport()
    mock.open()
    try:
        engine = DualSenseWorkbenchEngine(
            mock,
            profile_dir=tmp_path / "profiles",
            game_detector=detector,
            explicit_mock=True,
        )
        # Configure explicit user baselines
        engine.update_reactive_triggers_config(
            {"enabled": False, "ads_l2_threshold": 115, "ads_l2_release_threshold": 75}
        )
        engine.update_trigger_detents_config({"enabled": False, "strength": 0.45})
        engine.update_led_effects_config({"mode": "battery"})

        custom_prof = ProfileConfigModel(
            id="tactical_game_prof",
            name="Tactical Game Override",
            reactive_triggers=ReactiveTriggersOverrideModel(
                enabled=True, ads_l2_threshold=85, ads_l2_release_threshold=55
            ),
            trigger_detents=TriggerDetentsOverrideModel(enabled=True, strength=0.9),
            led_mode="audio_reactive",
            haptics_dsp=HapticsDspOverrideModel(crossover_hz=195.0, haptics_gain=1.5),
        )
        engine.save_custom_profile(custom_prof)

        # 1) Manual profile switch applies overrides and restores baseline on return to default
        engine.select_profile("tactical_game_prof")
        assert engine.get_reactive_triggers_status()["config"]["enabled"] is True
        assert engine.get_reactive_triggers_status()["config"]["ads_l2_threshold"] == 85
        assert engine.get_trigger_detents_status()["config"]["enabled"] is True
        assert engine.get_trigger_detents_status()["config"]["strength"] == 0.9
        assert engine.get_led_effects_status()["config"]["mode"] == "audio_reactive"

        engine.select_profile("default")
        assert engine.get_reactive_triggers_status()["config"]["enabled"] is False
        assert engine.get_reactive_triggers_status()["config"]["ads_l2_threshold"] == 115
        assert engine.get_trigger_detents_status()["config"]["enabled"] is False
        assert engine.get_trigger_detents_status()["config"]["strength"] == 0.45
        assert engine.get_led_effects_status()["config"]["mode"] == "battery"

        # 2) Auto-game switch via GameDetector applies overrides and restores on game exit
        fg_exe[0] = "tactical_game.exe"
        engine.tick(now=100.0, poll_game=True, read_transport=False)
        assert engine.get_reactive_triggers_status()["config"]["enabled"] is True
        assert engine.get_trigger_detents_status()["config"]["enabled"] is True
        assert engine.get_led_effects_status()["config"]["mode"] == "audio_reactive"

        fg_exe[0] = "explorer.exe"
        engine.tick(now=101.0, poll_game=True, read_transport=False)
        assert engine.get_reactive_triggers_status()["config"]["enabled"] is False
        assert engine.get_trigger_detents_status()["config"]["enabled"] is False
        assert engine.get_led_effects_status()["config"]["mode"] == "battery"
    finally:
        mock.close()


@pytest.mark.unit
def test_feat004_dsb1_compat_and_dsb2_lossless_roundtrip_and_firewall() -> None:
    from dualsense_bridge.core._runtime._profile_overrides import (
        ReactiveTriggersOverrideModel,
        TriggerDetentsOverrideModel,
    )
    from dualsense_bridge.core.recipes import RECIPE_V2_PREFIX

    # Legacy-only profiles MUST keep emitting DSB1: verbatim
    for legacy_id in ("default", "cyberpunk_2077", "spiderman_pc", "gta_action"):
        code = encode_profile_recipe(BUILTIN_PROFILES[legacy_id])
        assert code.startswith(RECIPE_PREFIX)
        dec = decode_recipe(code)
        assert dec.haptics_dsp is None
        assert dec.reactive_triggers is None

    # All 8 built-in profiles with haptics_dsp MUST emit DSB2: and round-trip losslessly
    with_dsp = [p for p in BUILTIN_PROFILES.values() if p.haptics_dsp is not None]
    assert len(with_dsp) == 8
    for prof in with_dsp:
        code = encode_profile_recipe(prof)
        assert code.startswith(RECIPE_V2_PREFIX)
        dec = decode_recipe(code)
        assert dec.haptics_dsp == prof.haptics_dsp
        restored = dec.to_profile(f"rt_{prof.id}")
        assert restored.haptics_dsp == prof.haptics_dsp

    # Full DSB2: with all 4 override types round-trips losslessly
    full_prof = ProfileConfigModel(
        id="full_v2",
        name="Full V2 Recipe",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
        right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=6, strength=7),
        haptics_dsp=HapticsDspOverrideModel(crossover_hz=175.0, haptics_gain=1.4),
        reactive_triggers=ReactiveTriggersOverrideModel(
            enabled=True, ads_l2_threshold=92, armed_r2_preset="heavy_rifle"
        ),
        trigger_detents=TriggerDetentsOverrideModel(
            enabled=True, detent_positions=(88, 172), strength=0.75
        ),
        led_mode="charging_pulse",
    )
    code_v2 = encode_profile_recipe(full_prof)
    assert code_v2.startswith(RECIPE_V2_PREFIX)
    dec_v2 = decode_recipe(code_v2)
    restored_v2 = dec_v2.to_profile("restored_v2")
    assert restored_v2.haptics_dsp == full_prof.haptics_dsp
    assert restored_v2.reactive_triggers == full_prof.reactive_triggers
    assert restored_v2.trigger_detents == full_prof.trigger_detents
    assert restored_v2.led_mode == "charging_pulse"

    # Inline trigger-only encode stays DSB1:
    inline_code = encode_triggers_recipe(
        TriggerConfigModel(mode="feedback", position=2, strength=4),
        TriggerConfigModel(mode="off"),
        name="Inline V1",
    )
    assert inline_code.startswith(RECIPE_PREFIX)

    # Adversarial DSB2: firewall checks
    bad_opcode_v2 = _frame_raw_v2(
        {"v": 2, "n": "Evil", "l": {"mode": "calibration_0xFC"}, "r": {}}, prefix="DSB2:"
    )
    with pytest.raises(RecipeValidationError):
        decode_recipe(bad_opcode_v2)

    bad_preset_v2 = _frame_raw_v2(
        {"v": 2, "n": "Evil", "l": {}, "r": {}, "rt": {"armed_r2_preset": "0xFE_unsafe"}},
        prefix="DSB2:",
    )
    with pytest.raises(RecipeValidationError):
        decode_recipe(bad_preset_v2)

    smuggled_v1 = _frame_raw_v2(
        {"v": 1, "n": "Smuggle", "l": {}, "r": {}, "lm": "battery"}, prefix="DSB1:"
    )
    with pytest.raises(RecipeValidationError):
        decode_recipe(smuggled_v1)

    assert "DSB2:" in (STATIC_ROOT / "trigger_canvas.js").read_text(encoding="utf-8")


# ===========================================================================
# FEAT-003: Zero-PII Portable User Backup & Restore Bundle
# ===========================================================================


@allow_mock("WAIVER-109")
@pytest.mark.e2e
def test_feat003_backup_export_import_merge_replace_and_zero_pii(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))

    async def _run() -> None:
        async with _open_test_app(tmp_path) as (client, engine, mgr):
            hdrs = await _csrf_headers(client)
            # Create custom profile + override builtin + custom game + custom mod + scan dir
            engine.save_custom_profile(
                ProfileConfigModel(id="my_custom_fps", name="My Custom FPS")
            )
            engine.save_custom_profile(
                ProfileConfigModel(
                    id="default", name="Default Tweaked", lightbar_rgb=(10, 20, 30)
                )
            )
            mgr.upsert_user_game(
                {
                    "id": "my_indie_game",
                    "title": "My Indie Game",
                    "exe_names": ["indiegame.exe"],
                    "profile_id": "my_custom_fps",
                }
            )
            mgr.upsert_user_mod(
                {
                    "id": "my_github_mod",
                    "name": "My GitHub Mod",
                    "games": ["my_indie_game"],
                    "tier": "github_release",
                    "category": "Haptics",
                    "repo": "example/mod",
                    "version": "1.0.0",
                    "stars": 10,
                    "license": "MIT",
                    "trust": "community",
                    "bridge_mode": "dsx_udp",
                    "asset_type": "zip",
                    "release_api_url": "https://api.github.com/repos/example/mod/releases/latest",
                    "page_url": "https://github.com/example/mod/releases",
                }
            )
            (tmp_path / "user_scan_dirs.json").write_text(
                json.dumps(
                    {"schema_version": 1, "dirs": ["D:\\Games\\secret_local_games_dir"]}
                ),
                encoding="utf-8",
            )
            engine.get_easy_prefs_store().add_ignored_exe("helpertool.exe")
            await client.post("/api/led-effects/config", json={"mode": "battery"}, headers=hdrs)

            # Export via REST API
            r_exp = await client.get("/api/config/export")
            assert r_exp.status == 200
            bundle = (await r_exp.json())["data"]
            dumped = json.dumps(bundle)
            assert "user_scan_dirs" not in dumped
            assert "secret_local_games_dir" not in dumped
            assert "nexus_api_key" not in dumped.lower()
            exported_pids = {p["id"] for p in bundle["profiles"]}
            assert exported_pids == {"my_custom_fps", "default"}
            assert {g["id"] for g in bundle["user_games"]} == {"my_indie_game"}
            assert {m["id"] for m in bundle["user_mods"]} == {"my_github_mod"}
            assert bundle["pro_settings"]["led_effects"]["mode"] == "battery"

            # Dry-run import into modified state -> returns diff without mutating
            engine.delete_custom_profile("my_custom_fps")
            r_dry = await client.post(
                "/api/config/import",
                json={"bundle": bundle, "mode": "merge", "dry_run": True},
                headers=hdrs,
            )
            assert r_dry.status == 200
            dry_data = (await r_dry.json())["data"]
            assert dry_data["dry_run"] is True
            assert dry_data["applied"] is False
            assert "my_custom_fps" in dry_data["diff"]["profiles"]["added"]
            with pytest.raises(KeyError):
                engine.get_profile("my_custom_fps")

            # Merge import adds my_custom_fps while keeping an extra local profile
            engine.save_custom_profile(ProfileConfigModel(id="local_extra", name="Local Extra"))
            r_merge = await client.post(
                "/api/config/import",
                json={"bundle": bundle, "mode": "merge", "dry_run": False},
                headers=hdrs,
            )
            assert r_merge.status == 200
            assert engine.get_profile("my_custom_fps").name == "My Custom FPS"
            assert engine.get_profile("local_extra").name == "Local Extra"

            # Replace import removes local_extra cleanly
            r_rep = await client.post(
                "/api/config/import",
                json={"bundle": bundle, "mode": "replace", "dry_run": False},
                headers=hdrs,
            )
            assert r_rep.status == 200
            with pytest.raises(KeyError):
                engine.get_profile("local_extra")
            assert engine.get_profile("my_custom_fps").name == "My Custom FPS"

            # Negative fail-closed tests: forbidden keys, bad mod URL, forbidden trigger opcode
            bad_scan = dict(bundle, user_scan_dirs=["C:/Games"])
            assert (
                await client.post(
                    "/api/config/import",
                    json={"bundle": bad_scan, "mode": "merge", "dry_run": False},
                    headers=hdrs,
                )
            ).status == 400

            bad_mod = json.loads(json.dumps(bundle))
            bad_mod["user_mods"][0]["release_api_url"] = "http://evil.invalid/mod.zip"
            assert (
                await client.post(
                    "/api/config/import",
                    json={"bundle": bad_mod, "mode": "merge", "dry_run": False},
                    headers=hdrs,
                )
            ).status == 400

            bad_trig = json.loads(json.dumps(bundle))
            bad_trig["profiles"][0]["left_trigger"] = {"mode": "unsafe_0xFC"}
            assert (
                await client.post(
                    "/api/config/import",
                    json={"bundle": bad_trig, "mode": "merge", "dry_run": False},
                    headers=hdrs,
                )
            ).status == 400

    asyncio.run(_run())


@allow_mock("WAIVER-109")
@pytest.mark.e2e
def test_feat003_ctl_backup_export_import_and_ui_controls(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse

    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))

    async def _run() -> None:
        async with _open_test_app(tmp_path) as (client, engine, _mgr):
            engine.save_custom_profile(ProfileConfigModel(id="cli_prof", name="CLI Profile"))
            out_file = tmp_path / "exported_backup.json"

            def _parse_and_run(argv: list[str]) -> int:
                parser = argparse.ArgumentParser()
                sub = parser.add_subparsers(dest="command", required=True)
                register_ctl_subparser(sub)
                ns = parser.parse_args(argv)
                return run_ctl_command(ns)

            base = ["ctl", "--host", str(client.host), "--port", str(client.port), "--json"]
            rc_exp = await asyncio.to_thread(
                _parse_and_run, [*base, "backup", "export", "--output", str(out_file)]
            )
            assert rc_exp == 0
            assert out_file.is_file()
            saved_bundle = json.loads(out_file.read_text(encoding="utf-8"))
            assert "csrf_token" not in json.dumps(saved_bundle)
            assert any(p["id"] == "cli_prof" for p in saved_bundle["profiles"])

            engine.delete_custom_profile("cli_prof")
            rc_dry = await asyncio.to_thread(
                _parse_and_run, [*base, "backup", "import", str(out_file), "--dry-run"]
            )
            assert rc_dry == 0
            with pytest.raises(KeyError):
                engine.get_profile("cli_prof")

            rc_imp = await asyncio.to_thread(
                _parse_and_run, [*base, "backup", "import", str(out_file), "--mode", "merge"]
            )
            assert rc_imp == 0
            assert engine.get_profile("cli_prof").name == "CLI Profile"

    asyncio.run(_run())

    ui_text = (STATIC_ROOT / "visual_widgets.js").read_text(encoding="utf-8") + (
        STATIC_ROOT / "panels.js"
    ).read_text(encoding="utf-8")
    assert "/api/config/export" in ui_text
    assert "/api/config/import" in ui_text


# ===========================================================================
# FEAT-002: Zero-PII Rotating Diagnostic Log, Crash Hooks & Support Bundle
# ===========================================================================


@pytest.mark.unit
def test_feat002_scrub_pii_text_strips_emails_ansi_and_control_chars() -> None:
    raw = (
        "User alice.smith@example.com triggered \x1b[31mFATAL\x1b[0m "
        "\x1b]0;secret\x07\x00\x08\u202e!"
    )
    cleaned = scrub_pii_text(raw)
    assert "alice.smith@example.com" not in cleaned
    assert "<email>" in cleaned
    assert "\x1b" not in cleaned
    assert "\x00" not in cleaned
    assert "\x07" not in cleaned
    assert "\u202e" not in cleaned
    assert "FATAL" in cleaned


@allow_mock("WAIVER-109")
@pytest.mark.unit
def test_feat002_rotating_log_ring_buffer_bounded_disk_and_crash_hooks(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    from dualsense_bridge.doctor.diag_logging import (
        get_recent_log_entries,
        install_diagnostic_logging,
        read_last_crash,
        record_unhandled_exception,
        shutdown_diagnostic_logging,
    )

    state = install_diagnostic_logging(data_dir=tmp_path, debug_log=False)
    try:
        test_logger = logging.getLogger("dualsense_bridge.test_feat002")
        test_logger.info("info should be filtered at default WARNING level")
        test_logger.warning(
            "Leak test alice.smith@example.com AA:BB:CC:DD:EE:FF "
            "C:\\Users\\AliceHidden\\secret.txt api_key=supersecret99 \x1b[31mRED\x1b[0m"
        )
        entries = get_recent_log_entries()
        assert any("Leak test" in e["message"] for e in entries)
        assert not any("info should be filtered" in e["message"] for e in entries)
        joined = json.dumps(entries)
        for pii in ("alice.smith@example.com", "AliceHidden", "DD:EE:FF", "supersecret99", "\x1b"):
            assert pii not in joined

        # Verify ring buffer caps at 200 entries and rotating file stays bounded <= 512 KiB
        big_msg = "W" * 1600
        for idx in range(240):
            test_logger.warning("burst-%03d %s", idx, big_msg)
        entries_after = get_recent_log_entries()
        assert len(entries_after) <= 200
        logs_dir = tmp_path / "logs"
        bridge_log = logs_dir / "bridge.log"
        assert bridge_log.is_file()
        log_files = [p for p in logs_dir.iterdir() if p.name.startswith("bridge.log")]
        total_bytes = sum(p.stat().st_size for p in log_files)
        assert total_bytes <= 512 * 1024 + 8192
        assert len(log_files) <= 2

        # Crash breadcrumb hook writes atomic Zero-PII last_crash.json
        try:
            raise RuntimeError(
                "Crash for bob.jones@example.org at C:\\Users\\BobHidden\\app.py \x1b[33mERR\x1b[0m"
            )
        except RuntimeError as exc:
            record_unhandled_exception(
                type(exc), exc, exc.__traceback__, source="sys", data_dir=tmp_path
            )
        crash = read_last_crash(data_dir=tmp_path)
        assert crash is not None
        assert crash["exception_type"] == "RuntimeError"
        crash_dump = json.dumps(crash)
        for pii in ("bob.jones@example.org", "BobHidden", "\x1b"):
            assert pii not in crash_dump

        # Verify sys.excepthook & threading.excepthook installed
        assert state.installed is True
        assert sys.excepthook is not sys.__excepthook__
        assert threading.excepthook is not threading.__excepthook__
    finally:
        shutdown_diagnostic_logging()


@allow_mock("WAIVER-109")
@pytest.mark.e2e
def test_feat002_support_bundle_route_cli_tray_and_ui(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import argparse

    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path))
    from dualsense_bridge import cli
    from dualsense_bridge.core._runtime import _tray_icon
    from dualsense_bridge.core.win32_tray import TrayCallbacks
    from dualsense_bridge.doctor.diag_logging import (
        install_diagnostic_logging,
        record_unhandled_exception,
        shutdown_diagnostic_logging,
    )

    install_diagnostic_logging(data_dir=tmp_path, debug_log=True)
    try:
        logging.getLogger("dualsense_bridge.bundle_probe").warning("Probe warn user@test.org")
        record_unhandled_exception(
            ValueError, ValueError("boom user@test.org"), None, source="test", data_dir=tmp_path
        )

        async def _run() -> None:
            async with _open_test_app(tmp_path) as (client, _engine, _mgr):
                resp = await client.get("/api/doctor/bundle")
                assert resp.status == 200
                bundle = (await resp.json())["data"]
                assert bundle["kind"] == "dualsense_bridge_support_bundle"
                assert "doctor" in bundle
                assert "diagnostic_logs" in bundle
                assert "last_crash" in bundle
                assert bundle["last_crash"]["exception_type"] == "ValueError"
                serialized = json.dumps(bundle)
                assert "user@test.org" not in serialized
                assert "csrf_token" not in serialized

                # ctl doctor --bundle against live local server
                local_cli = BridgeLocalClient(host=str(client.host), port=int(client.port or 0))
                cli_bundle = await asyncio.to_thread(local_cli.get_doctor_bundle)
                assert cli_bundle["kind"] == "dualsense_bridge_support_bundle"

                def _run_ctl_bundle() -> int:
                    parser = argparse.ArgumentParser()
                    sub = parser.add_subparsers(dest="command", required=True)
                    register_ctl_subparser(sub)
                    ns = parser.parse_args(
                        [
                            "ctl",
                            "--host",
                            str(client.host),
                            "--port",
                            str(client.port),
                            "doctor",
                            "--bundle",
                        ]
                    )
                    return run_ctl_command(ns)

                rc = await asyncio.to_thread(_run_ctl_bundle)
                assert rc == 0
                ctl_out = json.loads(capsys.readouterr().out)
                assert ctl_out["kind"] == "dualsense_bridge_support_bundle"

        asyncio.run(_run())

        # Offline CLI `doctor --bundle`
        capsys.readouterr()
        rc_doc = cli.main(["doctor", "--bundle"])
        assert rc_doc in (0, 1)
        out_doc = json.loads(capsys.readouterr().out)
        assert out_doc["kind"] == "dualsense_bridge_support_bundle"
        assert "user@test.org" not in json.dumps(out_doc)

        # Tray + Web UI 1-click button presence
        tool_labels = [lbl for _, _, lbl in _tray_icon._TOOL_MENU_ITEMS]
        assert any("Скачать пакет диагностики" in lbl for lbl in tool_labels)
        called: list[bool] = []
        cb = TrayCallbacks(on_export_support_bundle=lambda: called.append(True))
        _tray_icon.dispatch_tray_command(
            _tray_icon.MENU_EXPORT_SUPPORT_BUNDLE,
            cb,
            can_bt=False,
            can_live=False,
            safe_call=lambda _l, fn, *a: fn(*a) if fn else None,
        )
        assert called == [True]

        for asset in ("index.html", "visual_widgets.js", "easy_ui.js"):
            txt = (STATIC_ROOT / asset).read_text(encoding="utf-8")
            assert ("Скачать пакет диагностики" in txt) or ("/api/doctor/bundle" in txt)
    finally:
        shutdown_diagnostic_logging()
