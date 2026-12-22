"""Wave 4.2B Court R3 TDD regression suite: FEAT-003 atomicity, lossless restore & 2-file sync."""

from __future__ import annotations

import json
import pathlib
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.core._runtime._config_backup import ConfigBackupService
from dualsense_bridge.core._runtime._pro_settings import ProSettingsStore
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameCatalogEntry
from dualsense_bridge.mods.catalog import ModCatalogEntry
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import http_utils


def _new_engine(tmp_path: pathlib.Path) -> tuple[DualSenseWorkbenchEngine, CatalogManager]:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    cat = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    return eng, cat


@pytest.mark.unit
def test_r3_b1_lossless_pro_export_replace_preserves_chords_and_haptics(
    tmp_path: pathlib.Path,
) -> None:
    """B1: Pro user lossless export->replace must NOT clobber chords_enabled or haptics_gain."""
    eng, cat = _new_engine(tmp_path)
    svc = ConfigBackupService(eng, cat)

    eng.update_hardware_deck_config({"chords_enabled": True})
    eng.update_haptics_config(HapticsConfig(haptics_gain=1.75))
    eng.persist_pro_feature_config("hardware_deck", {"chords_enabled": True})
    eng.persist_pro_feature_config("haptics", {"haptics_gain": 1.75})

    # Unmodified export_bundle() has easy_prefs with easy_mode=None, chords_enabled=None
    bundle = svc.export_bundle()
    assert bundle["easy_prefs"]["easy_mode"] is None
    assert bundle["easy_prefs"]["chords_enabled"] is None
    assert bundle["pro_settings"]["hardware_deck"]["chords_enabled"] is True
    assert bundle["pro_settings"]["haptics"]["haptics_gain"] == pytest.approx(1.75)

    svc.import_bundle(bundle, mode="replace", dry_run=False)
    assert eng.get_hardware_deck_status()["config"]["chords_enabled"] is True
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(1.75)
    assert eng.get_easy_prefs_store().load()["pro_features"] == {}


@allow_mock("WAIVER-103")
@pytest.mark.unit
def test_r3_b2_clean_and_partial_install_rollback_on_easy_prefs_failure(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B2: mid-apply _apply_easy_prefs OSError rolls back disk + live RAM on clean & partial."""
    # Case 1: Clean install (settings.json does NOT exist prior to import)
    clean_dir = tmp_path / "clean"
    eng, cat = _new_engine(clean_dir)
    svc = ConfigBackupService(eng, cat)
    settings_path = clean_dir / "settings.json"
    assert not settings_path.exists()

    incoming: dict[str, Any] = {
        "schema_version": 1,
        "kind": "dualsense_bridge_config_backup",
        "profiles": [],
        "user_games": [],
        "user_mods": [],
        "easy_prefs": {"ignored_exes": ["bad.exe"]},
        "pro_settings": {
            "schema_version": 1,
            "default_profile_id": "fps_shooter",
            "audio_trigger": {"enabled": True},
            "led_effects": {"mode": "audio_reactive"},
            "trigger_detents": {"enabled": True},
        },
    }
    from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore

    def _boom_write(*_args: Any, **_kwargs: Any) -> None:
        err = PermissionError("access denied on easy_prefs.json")
        err.winerror = 5
        raise err

    with monkeypatch.context() as mp:
        mp.setattr(EasyPrefsStore, "_write_doc_locked", _boom_write)
        with pytest.raises(PermissionError):
            svc.import_bundle(incoming, mode="replace", dry_run=False)

    assert not settings_path.exists()
    assert eng.default_profile_id == "default"
    assert eng.get_audio_trigger_status()["config"]["enabled"] is False
    assert eng._fw2.get_led_effects_status()["config"]["mode"] == "static"
    assert eng._fw3.get_trigger_detents_status()["enabled"] is False

    # Case 2: Partial settings.json (only power_guardian saved on disk)
    part_dir = tmp_path / "partial"
    eng2, cat2 = _new_engine(part_dir)
    svc2 = ConfigBackupService(eng2, cat2)
    eng2.persist_pro_feature_config("power_guardian", {"enabled": True, "idle_disarm_seconds": 99})
    raw_before = (part_dir / "settings.json").read_bytes()
    with monkeypatch.context() as mp:
        mp.setattr(EasyPrefsStore, "_write_doc_locked", _boom_write)
        with pytest.raises(PermissionError):
            svc2.import_bundle(incoming, mode="replace", dry_run=False)

    assert (part_dir / "settings.json").read_bytes() == raw_before
    assert eng2.default_profile_id == "default"
    assert eng2.get_audio_trigger_status()["config"]["enabled"] is False
    assert eng2._fw2.get_led_effects_status()["config"]["mode"] == "static"
    assert eng2._fw3.get_trigger_detents_status()["enabled"] is False

    # Case 3: Catalog crash mid-import must NOT clobber pre-existing Pro chords or haptics
    cat_dir = tmp_path / "cat_crash"
    eng3, cat3 = _new_engine(cat_dir)
    svc3 = ConfigBackupService(eng3, cat3)
    eng3.update_hardware_deck_config({"chords_enabled": True})
    eng3.update_haptics_config(HapticsConfig(haptics_gain=1.8))
    orig_imp = cat3.import_user_entries

    def _boom_cat(g: Any, m: Any, *, replace: bool, dry_run: bool = False) -> Any:
        if not dry_run:
            raise OSError("catalog write boom")
        return orig_imp(g, m, replace=replace, dry_run=True)

    monkeypatch.setattr(cat3, "import_user_entries", _boom_cat)
    with pytest.raises(OSError, match="catalog write boom"):
        svc3.import_bundle(incoming, mode="replace", dry_run=False)
    assert eng3.get_hardware_deck_status()["config"]["chords_enabled"] is True
    assert eng3._audio.haptics_config.haptics_gain == pytest.approx(1.8)


@pytest.mark.unit
def test_r3_b2_replace_omitted_and_partial_pro_settings_and_merge_extras(
    tmp_path: pathlib.Path,
) -> None:
    """B2-4 + N1: mode='replace' resets omitted Pro sections; mode='merge' preserves v2 extras."""
    eng, cat = _new_engine(tmp_path)
    svc = ConfigBackupService(eng, cat)

    eng.select_profile("fps_shooter")
    eng.persist_default_profile("fps_shooter")
    eng.update_audio_trigger_config({"enabled": True})
    eng.persist_pro_feature_config("audio_trigger", {"enabled": True})
    eng.update_led_effects_config({"mode": "audio_reactive"})
    eng.persist_pro_feature_config("led_effects", {"mode": "audio_reactive"})

    # Omitted pro_settings in mode='replace' resets disk + live Pro state to factory defaults
    empty_pro_bundle: dict[str, Any] = {
        "schema_version": 1,
        "kind": "dualsense_bridge_config_backup",
        "profiles": [],
        "user_games": [],
        "user_mods": [],
        "easy_prefs": {},
    }
    svc.import_bundle(empty_pro_bundle, mode="replace", dry_run=False)
    assert eng.default_profile_id == "default"
    assert eng.get_audio_trigger_status()["config"]["enabled"] is False
    assert eng._fw2.get_led_effects_status()["config"]["mode"] == "static"

    # Merge preserves unknown future v2 fields in settings.json
    settings_path = tmp_path / "settings.json"
    doc = json.loads(settings_path.read_text(encoding="utf-8"))
    doc["future_v2_root"] = "keep_root"
    doc["power_guardian"]["future_v2_pg"] = 42
    settings_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    ProSettingsStore(settings_path).load()

    merge_bundle: dict[str, Any] = {
        "schema_version": 1,
        "kind": "dualsense_bridge_config_backup",
        "profiles": [],
        "user_games": [],
        "user_mods": [],
        "easy_prefs": {},
        "pro_settings": {"schema_version": 1, "led_effects": {"mode": "battery"}},
    }
    svc.import_bundle(merge_bundle, mode="merge", dry_run=False)
    after = json.loads(settings_path.read_text(encoding="utf-8"))
    assert after["future_v2_root"] == "keep_root"
    assert after["power_guardian"]["future_v2_pg"] == 42
    assert after["led_effects"]["mode"] == "battery"


@allow_mock("WAIVER-103")
@pytest.mark.unit
def test_r3_b3_catalog_manager_two_file_write_atomicity(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B3: failing write of user_mods.json rolls back user_games.json on disk cleanly."""
    cat = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    g1 = GameCatalogEntry(
        id="custom_g1",
        title="Custom G1",
        exe_names=("CustomG1.exe",),
        profile_id="default",
        passthrough_mode="profile",
    )
    cat.import_user_entries([g1], [], replace=True)
    disk_games_before = (tmp_path / "catalogs" / "user_games.json").read_bytes()

    g2 = GameCatalogEntry(
        id="custom_g2",
        title="Custom G2",
        exe_names=("CustomG2.exe",),
        profile_id="default",
        passthrough_mode="profile",
    )
    m2 = ModCatalogEntry(
        id="custom_m2",
        name="Custom M2",
        category="plugin",
        repo="example/repo",
        license="MIT",
        stars=10,
        bridge_mode="companion",
        games=("custom_g2",),
        tier="github_release",
        trust="community",
        version="1.0.0",
        release_api_url="https://api.github.com/repos/example/repo/releases/latest",
        page_url="https://github.com/example/repo",
        asset_type="zip",
    )
    orig_write = cat._write_user_bucket

    def _fail_mods(fname: str, is_corrupt: bool, items: Any, extras: Any = None) -> None:
        if fname == "user_mods.json":
            raise OSError("disk full on user_mods.json")
        orig_write(fname, is_corrupt, items, extras)

    monkeypatch.setattr(cat, "_write_user_bucket", _fail_mods)
    with pytest.raises(OSError, match="user_mods.json"):
        cat.import_user_entries([g2], [m2], replace=True)

    assert [g.id for g in cat.list_user_games()] == ["custom_g1"]
    assert (tmp_path / "catalogs" / "user_games.json").read_bytes() == disk_games_before


@pytest.mark.unit
def test_r3_n2_spaced_env_path_c1_unterminated_osc_and_bare_tokens() -> None:
    """N2: spaced %ENV% paths, C1/unterminated OSC & bare ghp_/sk- tokens scrubbed cleanly."""
    spaced = http_utils.sanitize_error_message(
        ValueError(r"Cannot open %USERPROFILE%\My Secret Dir\creds.txt now")
    )
    assert "Secret" not in spaced and "creds.txt" not in spaced and "<path>" in spaced

    c1_osc = http_utils.sanitize_error_message(ValueError("\x9d0;evil-c1\x9cok"))
    assert "evil-c1" not in c1_osc and "ok" in c1_osc

    unterm = http_utils.sanitize_error_message(ValueError("prefix \x1b]0;evil-unterm"))
    assert "evil-unterm" not in unterm and "]0;" not in unterm and "prefix" in unterm

    tok = http_utils.sanitize_error_message(
        ValueError("leak ghp_1234567890abcdef1234 and sk-liveSecret99999")
    )
    assert "ghp_1234567890" not in tok and "sk-liveSecret" not in tok
