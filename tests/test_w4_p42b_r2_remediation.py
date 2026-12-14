"""Wave 4.2B Court R2 remediation regression tests (Zero-PII, Atomicity, Cycles, Hydration)."""

from __future__ import annotations

import ast
import asyncio
import json
import logging
import pathlib
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._config_backup import ConfigBackupService
from dualsense_bridge.core._runtime._pro_settings import (
    ProSettingsStore,
    hydrate_pro_settings,
    reset_engine_pro_settings,
    snapshot_engine_pro_settings,
)
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import ProfileConfigModel
from dualsense_bridge.core.recipes import encode_profile_recipe
from dualsense_bridge.doctor import _diag_log
from dualsense_bridge.doctor._scrub import scrub_pii_text
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import http_utils
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "dualsense_bridge"


@pytest.mark.unit
def test_r2_http_utils_zero_pii_env_subpath_email_and_ansi_osc() -> None:
    """4a-breaker blocker: http_utils.sanitize_error_message scrubs %ENV% subpaths, emails, OSC."""
    env_out = http_utils.sanitize_error_message(
        ValueError(r"Failed reading %USERPROFILE%\secret_env\file.txt")
    )
    assert "secret_env" not in env_out
    assert "file.txt" not in env_out
    assert "<path>" in env_out

    email1 = http_utils.sanitize_error_message(
        ValueError("contact alice.bob+tag@corp.example.co.uk now")
    )
    assert "alice.bob" not in email1 and "corp.example" not in email1 and "<email>" in email1

    email2 = http_utils.sanitize_error_message(
        ValueError("ADMIN.USER@CORP-DOMAIN.ORG failed")
    )
    assert "ADMIN.USER" not in email2 and "CORP-DOMAIN" not in email2 and "<email>" in email2

    osc1 = http_utils.sanitize_error_message(ValueError("\x1b]0;evil-title\x07boom"))
    assert "evil-title" not in osc1 and "]0;" not in osc1 and "boom" in osc1

    osc2 = http_utils.sanitize_error_message(
        ValueError("\x1b]8;;http://evil.tld\x1b\\click\x1b]8;;\x1b\\")
    )
    assert "evil.tld" not in osc2 and "]8;;" not in osc2 and osc2 == "click"

    url_out = http_utils.sanitize_error_message(
        ValueError("Failed https://alice:s3cr3t@api.github.com/repos/a/b")
    )
    assert "s3cr3t" not in url_out and "https://<redacted>@api.github.com/repos/a/b" in url_out

    # 4b-breaker nit: WASAPI endpoint GUID immediately following UNC + BTHENUM token
    unc_wasapi = (
        r"\\server\share\dir BTHENUM\DEV_AABBCCDDEEFF "
        "{0.0.0.00000000}.{12345678-1234-1234-1234-123456789abc}"
    )
    scrubbed = scrub_pii_text(unc_wasapi)
    assert "12345678-1234-1234-1234-123456789abc" not in scrubbed
    assert "<endpoint-id>" in scrubbed


@allow_mock("WAIVER-102")
@pytest.mark.unit
def test_r2_feat001_transient_winerr32_read_does_not_wipe_settings(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """4a-arch B2: transient PermissionError (WinError 32) on read never wipes settings.json."""
    settings_path = tmp_path / "settings.json"
    store = ProSettingsStore(settings_path)
    store.save_subsystem("power_guardian", {"enabled": True, "idle_disarm_seconds": 135.0})
    store.save_subsystem("led_effects", {"mode": "battery"})
    before_bytes = settings_path.read_bytes()

    def _locked_read(*_args: Any, **_kwargs: Any) -> str:
        err = PermissionError("sharing violation")
        err.winerror = 32
        raise err

    monkeypatch.setattr(_fg, "read_bounded_regular_text", _locked_read)
    with pytest.raises(PermissionError):
        store.save_subsystem("audio_trigger", {"enabled": True})

    assert settings_path.read_bytes() == before_bytes
    assert not list(tmp_path.glob("*.corrupt*"))


@pytest.mark.unit
def test_r2_feat001_forward_compat_preserves_future_fields(tmp_path: pathlib.Path) -> None:
    """4a-arch B3: unknown future v2 fields survive disk load and subsequent save."""
    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "default_profile_id": "fps_shooter",
                "future_root_v2": {"flag": True},
                "power_guardian": {
                    "enabled": True,
                    "idle_disarm_seconds": 140.0,
                    "future_pg_v2_option": "keep_me",
                },
                "haptics": {
                    "crossover_hz": 175.0,
                    "future_hap_v2_gain": 2.5,
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    store = ProSettingsStore(settings_path)
    loaded = store.load()
    assert loaded["power_guardian"]["enabled"] is True
    assert loaded["power_guardian"]["idle_disarm_seconds"] == 140.0
    assert loaded["haptics"]["crossover_hz"] == 175.0

    store.save_subsystem("led_effects", {"mode": "audio_reactive"})
    raw_after = json.loads(settings_path.read_text(encoding="utf-8"))
    assert raw_after["future_root_v2"] == {"flag": True}
    assert raw_after["power_guardian"]["future_pg_v2_option"] == "keep_me"
    assert raw_after["haptics"]["future_hap_v2_gain"] == 2.5
    assert raw_after["led_effects"]["mode"] == "audio_reactive"


@allow_mock("WAIVER-102")
@pytest.mark.unit
def test_r2_feat003_replace_prevalidation_and_rollback_atomicity(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """4a-arch B1: dry_run rejects catalog case-collision & mid-apply failure rolls back cleanly."""
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    cat = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    svc = ConfigBackupService(eng, cat)

    keep = ProfileConfigModel(id="keep_me", name="Keep Me", description="Must survive")
    eng.save_custom_profile(keep)
    assert (tmp_path / "profiles" / "keep_me.json").exists()

    colliding_bundle: dict[str, Any] = {
        "schema_version": 1,
        "kind": "dualsense_bridge_config_backup",
        "profiles": [{"id": "new_prof", "name": "New Prof", "description": "Temp"}],
        "user_games": [
            {
                "id": "RDR2",
                "title": "Case Colliding RDR2",
                "exe_names": ["FakeRDR2.exe"],
                "profile_id": "default",
                "passthrough_mode": "profile",
            }
        ],
        "user_mods": [],
        "easy_prefs": {},
    }
    with pytest.raises(ValueError, match="RDR2"):
        svc.import_bundle(colliding_bundle, mode="replace", dry_run=True)
    with pytest.raises(ValueError, match="RDR2"):
        svc.import_bundle(colliding_bundle, mode="replace", dry_run=False)

    assert eng.get_profile("keep_me").id == "keep_me"
    assert (tmp_path / "profiles" / "keep_me.json").exists()
    assert not (tmp_path / "profiles" / "new_prof.json").exists()

    # Forced mid-apply crash after _apply_profiles must roll back profiles completely
    valid_bundle: dict[str, Any] = {
        "schema_version": 1,
        "kind": "dualsense_bridge_config_backup",
        "profiles": [{"id": "partial_prof", "name": "Partial", "description": "Rollback me"}],
        "user_games": [],
        "user_mods": [],
        "easy_prefs": {},
    }
    orig_import = cat.import_user_entries

    def _boom_on_apply(games: Any, mods: Any, *, replace: bool, dry_run: bool = False) -> Any:
        if not dry_run:
            raise OSError("disk full mid-import")
        return orig_import(games, mods, replace=replace, dry_run=True)

    monkeypatch.setattr(cat, "import_user_entries", _boom_on_apply)
    with pytest.raises(OSError, match="disk full"):
        svc.import_bundle(valid_bundle, mode="replace", dry_run=False)
    monkeypatch.setattr(cat, "import_user_entries", orig_import)

    assert eng.get_profile("keep_me").id == "keep_me"
    assert (tmp_path / "profiles" / "keep_me.json").exists()
    assert not (tmp_path / "profiles" / "partial_prof.json").exists()


@pytest.mark.unit
def test_r2_feat001_feat003_live_hydration_default_profile_and_reset_sync(
    tmp_path: pathlib.Path,
) -> None:
    """4a-arch B4 + N1 + N2: default restore, easy_prefs live hydration, baselines & reset sync."""
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    cat = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    svc = ConfigBackupService(eng, cat)

    eng.select_profile("fps_shooter")
    eng.persist_default_profile("fps_shooter")
    eng.persist_pro_feature_config("power_guardian", {"enabled": True, "idle_disarm_seconds": 95.0})
    eng.get_easy_prefs_store().add_ignored_exe("noise.exe")

    # Restore default_profile_id='default' + easy_prefs live hydration
    bundle = svc.export_bundle()
    bundle["pro_settings"]["default_profile_id"] = "default"
    bundle["easy_prefs"] = {
        "chords_enabled": True,
        "direct_hid_yield_games": ["tlou_part_1"],
        "easy_mode": {
            "preset": "fps",
            "trigger_strength_pct": 70,
            "haptics_strength_pct": 65,
            "auto_adapt": False,
        },
    }
    svc.import_bundle(bundle, mode="replace", dry_run=False)
    assert eng.default_profile_id == "default"
    assert eng.get_easy_prefs_store().get_ignored_exes() == ()
    assert eng.get_hardware_deck_status()["config"]["chords_enabled"] is True
    assert "tlou_part_1" in eng._direct_hid_yield_games
    assert eng.get_easy_controller().get_state().preset == "fps"

    # Reset clears stale pro_features in easy_prefs.json as well as settings.json
    reset_engine_pro_settings(eng)
    assert eng.get_easy_prefs_store().load()["pro_features"] == {}

    # Baseline export: profile override must not leak into snapshot_engine_pro_settings()
    override_prof = ProfileConfigModel.model_validate(
        {
            "id": "ovr_test",
            "name": "Override Test",
            "led_mode": "audio_reactive",
            "reactive_triggers": {"enabled": True},
        }
    )
    eng.save_custom_profile(override_prof)
    eng.select_profile("ovr_test")
    snap = snapshot_engine_pro_settings(eng)
    assert snap["led_effects"]["mode"] == "static"
    assert snap["reactive_triggers"]["enabled"] is False
    hydrate_pro_settings(eng)


@pytest.mark.unit
def test_r2_feat004_import_recipe_apply_now_applies_dsb2_overrides(
    tmp_path: pathlib.Path,
) -> None:
    """4a-arch N1: POST /api/profiles/import-recipe with apply_now=True applies DSB2 overrides."""
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    prof = ProfileConfigModel.model_validate(
        {
            "id": "dsb2_src",
            "name": "DSB2 Source",
            "led_mode": "audio_reactive",
            "reactive_triggers": {"enabled": True},
            "trigger_detents": {"enabled": True},
        }
    )
    code = encode_profile_recipe(prof)
    assert code.startswith("DSB2:")

    async def _run() -> None:
        app = create_web_app(eng)
        csrf = app[http_utils.APP_CSRF_TOKEN_KEY]
        headers = {http_utils.CSRF_TOKEN_HEADER: csrf}
        async with TestClient(TestServer(app)) as tc:
            resp = await tc.post(
                "/api/profiles/import-recipe",
                json={"code": code, "apply_now": True, "save_as_profile_id": "dsb2_saved"},
                headers=headers,
            )
            assert resp.status == 200
            body = await resp.json()
            assert body["ok"] is True
            assert eng._fw2.get_led_effects_status()["config"]["mode"] == "audio_reactive"
            assert eng._reactive_triggers.get_status()["enabled"] is True
            assert eng._fw3.get_trigger_detents_status()["enabled"] is True

    asyncio.run(_run())


@pytest.mark.unit
def test_r2_b6_no_pro_settings_cycle_no_web_private_engine_and_logger_restore(
    tmp_path: pathlib.Path,
) -> None:
    """4a-arch B6 + 4b-ux logger restore: pure DAG, zero web engine._*, restored logger level."""
    pf_src = (SRC_ROOT / "core" / "_runtime" / "_process_follow.py").read_text(encoding="utf-8")
    assert "_pro_settings" not in pf_src

    for py_path in sorted((SRC_ROOT / "web").glob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and node.attr.startswith("_")
                and isinstance(node.value, ast.Name)
                and node.value.id == "engine"
            ):
                raise AssertionError(
                    f"Private engine.{node.attr} leak in {py_path.name}:{node.lineno}"
                )

    pkg_logger = logging.getLogger("dualsense_bridge")
    orig_level = pkg_logger.level
    pkg_logger.setLevel(logging.NOTSET)
    try:
        _diag_log.install_diagnostic_logging(data_dir=tmp_path, debug_log=False)
        assert pkg_logger.level == logging.WARNING
        _diag_log.shutdown_diagnostic_logging()
        assert pkg_logger.level == logging.NOTSET
    finally:
        pkg_logger.setLevel(orig_level)
