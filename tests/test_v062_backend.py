"""Unit and integration tests for v0.6.2 backend, catalog merge, dongle & tray EXE."""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import io
import json
import math
import os
import pathlib
import re
import socket
import sys
from typing import Any
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__, _cli_runtime, cli
from dualsense_bridge.core._runtime._snapshot import SnapshotOutputCache, build_engine_snapshot
from dualsense_bridge.core.catalog_sync import (
    _DEPRECATED_SYNCED_MOD_IDS,
    CatalogManager,
    _merge_synced_mod_with_bundled,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import InstalledGame
from dualsense_bridge.core.profiles import ResolvedArbitration
from dualsense_bridge.core.recorder import SessionRecorder
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.transport._win32_enum import (
    _DRIVE_REMOVABLE,
    _PICO_BOOTSEL_MARKERS,
    _detect_pico_bootsel_volume,
    probe_ds5_dongle_status,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _stale_pre_v061_mod(raw: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    """Strip all v0.6.1/v0.6.2 UX/guide/dependency fields to mimic stale synced_mods.json."""
    strip_keys = {
        "recommended",
        "recommended_label",
        "role",
        "summary_ru",
        "what_it_adds",
        "community_review",
        "connection_req",
        "pair_with",
        "requires",
        "prerequisites_ru",
    }
    stale = {k: v for k, v in raw.items() if k not in strip_keys}
    stale.update(overrides)
    return stale


# ---------------------------------------------------------------------------
# 1. Version bump (0.6.2)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v062_version_bump_package_pyproject_and_cli(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert __version__ == "0.8.4"
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.8.4"' in pyproject
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "0.8.4" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 2. Stale synced_mods.json merge & deprecated bogus mod filtering
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v062_stale_synced_mods_merge_preserves_bundled_ux_and_drops_deprecated(
    tmp_path: pathlib.Path,
) -> None:
    bundled_raw: list[dict[str, Any]] = list(load_json_resource("mods_catalog.json"))
    by_id = {m["id"]: m for m in bundled_raw}

    stale_oldkrab = _stale_pre_v061_mod(
        by_id["oldkrab_rdr2_dualsense"],
        version="v1.5.0",
        stars=99,
        notes="Updated remote note from GitHub",
        release_api_url="https://api.github.com/repos/OldKrab/rdr2-dualsense/releases/tags/v1.5.0",
        page_url="https://github.com/OldKrab/rdr2-dualsense/releases/tag/v1.5.0",
    )
    stale_lemonui = _stale_pre_v061_mod(by_id["lemonui"], version="v2.1.2")
    stale_ps_icons = _stale_pre_v061_mod(by_id["nexus_rdr2_ps_icons"])
    bogus_cp2077 = {
        "id": "nexus_cp2077_11463",
        "name": "Bogus Camera Mod #11463",
        "tier": "nexusmods",
        "category": "NexusMods (Compliant)",
        "games": ["cyberpunk_2077"],
        "repo": "nexusmods:cyberpunk2077/11463",
        "version": "NexusMods",
        "license": "NexusMods ToS",
        "stars": 0,
        "trust": "nexus_compliant",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.nexusmods.com/v1/games/cyberpunk2077/mods/11463/files.json",
        "page_url": "https://www.nexusmods.com/cyberpunk2077/mods/11463",
        "requires_manual_exec": False,
        "notes": "Stale bogus entry",
    }

    # Write stale pre-v0.6.1 synced_mods.json to disk (with matching sync_meta revision)
    from dualsense_bridge.core.catalog_sync import BUNDLED_CATALOG_REVISION

    (tmp_path / "sync_meta.json").write_text(
        json.dumps({"catalog_revision": BUNDLED_CATALOG_REVISION, "last_sync_ts": 1.0}),
        encoding="utf-8",
    )
    (tmp_path / "synced_mods.json").write_text(
        json.dumps([stale_oldkrab, stale_lemonui, stale_ps_icons, bogus_cp2077]),
        encoding="utf-8",
    )

    mgr = CatalogManager(catalogs_dir=tmp_path)
    merged_by_id = {m.id: m for m in mgr.mods}

    # Deprecated bogus mod MUST NOT be resurrected!
    assert "nexus_cp2077_11463" in _DEPRECATED_SYNCED_MOD_IDS
    assert "nexus_cp2077_11463" not in merged_by_id

    # OldKrab keeps remote version/stars/url/notes WHILE preserving bundled UX/guide/deps!
    ok_merged = merged_by_id["oldkrab_rdr2_dualsense"]
    assert ok_merged.version == "v1.5.0"
    assert ok_merged.stars == 99
    assert ok_merged.notes == "Updated remote note from GitHub"
    assert ok_merged.release_api_url.endswith("/tags/v1.5.0")
    assert ok_merged.recommended is True
    assert "Рекомендуем" in ok_merged.recommended_label
    assert ok_merged.role == "triggers_haptics"
    assert ok_merged.summary_ru == by_id["oldkrab_rdr2_dualsense"]["summary_ru"]
    assert len(ok_merged.what_it_adds) >= 3
    assert ok_merged.community_review == by_id["oldkrab_rdr2_dualsense"]["community_review"]
    assert ok_merged.connection_req == by_id["oldkrab_rdr2_dualsense"]["connection_req"]
    assert ok_merged.pair_with == ("nexus_rdr2_ps_icons",)
    assert ok_merged.requires == ("ultimate_asi_loader",)
    assert len(ok_merged.prerequisites_ru) >= 2

    # Stale lemonui preserves loader_dependency role & UX fields despite default triggers_haptics
    lem_merged = merged_by_id["lemonui"]
    assert lem_merged.version == "v2.1.2"
    assert lem_merged.role == "loader_dependency"
    assert lem_merged.recommended is False
    assert lem_merged.recommended_label == by_id["lemonui"]["recommended_label"]
    assert lem_merged.summary_ru == by_id["lemonui"]["summary_ru"]
    assert len(lem_merged.prerequisites_ru) >= 1

    # Stale nexus_rdr2_ps_icons preserves ps_icons role, recommended=True, pair_with, prerequisites
    ps_merged = merged_by_id["nexus_rdr2_ps_icons"]
    assert ps_merged.role == "ps_icons"
    assert ps_merged.recommended is True
    assert ps_merged.pair_with == ("oldkrab_rdr2_dualsense",)
    assert any("Lenny's Mod Loader" in item for item in ps_merged.prerequisites_ru)

    # Explicit remote non-recommended label overrides bundled recommended=True cleanly
    bundled_ok = ModCatalogEntry.model_validate(by_id["oldkrab_rdr2_dualsense"])
    explicit_alt = ModCatalogEntry.model_validate(
        {
            **stale_oldkrab,
            "recommended": False,
            "recommended_label": "Альтернатива · обновлено",
            "summary_ru": "Обновлённое описание из GitHub.",
            "prerequisites_ru": ["Новое требование"],
        }
    )
    direct = _merge_synced_mod_with_bundled(bundled_ok, explicit_alt)
    assert direct.recommended is False
    assert direct.recommended_label == "Альтернатива · обновлено"
    assert direct.summary_ru == "Обновлённое описание из GitHub."
    assert direct.prerequisites_ru == ("Новое требование",)

    # SEC-001: Layer 3 user mods MUST NOT shadow bundled/synced curated mod IDs
    user_override = {
        **stale_oldkrab,
        "name": "User Custom OldKrab Override",
        "version": "v9.9.9",
        "trust": "community",
        "notes": "Layer 3 collision blocked",
    }
    with pytest.raises(ValueError, match="curated|shadow|bundled|synced|collision|reserved"):
        mgr.upsert_user_mod(user_override)
    custom_user_mod = {
        **stale_oldkrab,
        "id": "custom_user_rdr2_tweak",
        "name": "User Custom RDR2 Tweak",
        "version": "v9.9.9",
        "trust": "community",
        "notes": "Custom user mod allowed",
    }
    mgr.upsert_user_mod(custom_user_mod)
    user_merged = {m.id: m for m in mgr.mods}["custom_user_rdr2_tweak"]
    assert user_merged.name == "User Custom RDR2 Tweak"
    assert user_merged.version == "v9.9.9"
    assert user_merged.trust == "community"

    # Live sync_from_github() also filters deprecated bogus mod before persisting to disk
    games_raw = load_json_resource("games_catalog.json")
    guide_raw = load_json_resource("buyers_guide.json")

    async def _fake_sync_fetch(url: str, _max: int) -> bytes:
        if url.endswith("games_catalog.json"):
            return json.dumps(
                {"catalog_revision": BUNDLED_CATALOG_REVISION, "games": games_raw}
            ).encode("utf-8")
        if url.endswith("mods_catalog.json"):
            return json.dumps(
                {
                    "catalog_revision": BUNDLED_CATALOG_REVISION,
                    "mods": [stale_oldkrab, bogus_cp2077],
                }
            ).encode("utf-8")
        return json.dumps({**guide_raw, "catalog_revision": BUNDLED_CATALOG_REVISION}).encode(
            "utf-8"
        )

    sync_dir = tmp_path / "sync_filter"
    mgr_sync = CatalogManager(catalogs_dir=sync_dir, fetcher=_fake_sync_fetch)
    asyncio.run(mgr_sync.sync_from_github())
    assert all(m.id != "nexus_cp2077_11463" for m in mgr_sync.mods)
    disk_synced = json.loads((sync_dir / "synced_mods.json").read_text(encoding="utf-8"))
    assert [row["id"] for row in disk_synced] == ["oldkrab_rdr2_dualsense"]


# ---------------------------------------------------------------------------
# 3. mods_catalog.json 27-mod dependency & prerequisites_ru audit + validation
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v062_mods_catalog_27_mods_dependencies_and_prerequisites_ru_audit() -> None:
    cat = ModCatalog()
    entries = cat.list_entries()
    assert len(entries) == 25
    all_ids = {m.id for m in entries}

    # Explicit required dependencies & beginner-friendly prerequisites_ru
    oldkrab = cat.get("oldkrab_rdr2_dualsense")
    assert oldkrab.requires == ("ultimate_asi_loader",)
    assert any("ScriptHookRDR2" in p for p in oldkrab.prerequisites_ru)
    assert any("Steam Input" in p for p in oldkrab.prerequisites_ru)

    zyan = cat.get("zyancalili_rdr2_dsx")
    assert zyan.requires == ("ultimate_asi_loader",)
    assert any("ScriptHookRDR2" in p for p in zyan.prerequisites_ru)

    ps_icons = cat.get("nexus_rdr2_ps_icons")
    assert any("Lenny's Mod Loader" in p for p in ps_icons.prerequisites_ru)

    for gta_id in ("zelmer69_dualsense4gta5", "vrtn096_dualsensev"):
        gta_mod = cat.get(gta_id)
        assert gta_mod.requires == ("scripthookvdotnet", "ultimate_asi_loader")
        assert any("ScriptHookV" in p for p in gta_mod.prerequisites_ru)
        assert any(".rar" in p or "7-Zip" in p for p in gta_mod.prerequisites_ru)

    assert any("RED4ext" in p or "CET" in p for p in cat.get("nexus_cp2077_4156").prerequisites_ru)
    assert any("SKSE64" in p for p in cat.get("nexus_skyrim_dsx").prerequisites_ru)
    assert any("F4SE" in p for p in cat.get("osyka_inputnext_fallout4").prerequisites_ru)
    assert any("Pico 2 W" in p for p in cat.get("awalol_ds5dongle").prerequisites_ru)

    # Truly standalone mods keep prerequisites_ru empty
    for standalone_id in ("ultimate_asi_loader", "osyka_inputnext", "tpetsas_dualsensitive"):
        assert cat.get(standalone_id).prerequisites_ru == ()

    # Every single one of the 27 mods has valid requires, bounded Zero-PII prerequisites_ru
    for mod in entries:
        for dep in mod.requires:
            assert dep in all_ids
        assert len(mod.prerequisites_ru) <= 8
        for item in mod.prerequisites_ru:
            assert 1 <= len(item) <= 160
            assert not re.search(r"(?i)[A-Z]:\\Users\\", item)
            assert "http://" not in item.lower() and "file://" not in item.lower()
        pub = mod.to_public_dict()
        assert pub["prerequisites_ru"] == list(mod.prerequisites_ru)
        assert pub["requires"] == list(mod.requires)

    # Fail-closed validation on invalid prerequisites_ru
    base = load_json_resource("mods_catalog.json")[0]
    for bad in (
        "not-a-list",
        ["   "],
        ["a" * 161],
        [f"req {i}" for i in range(9)],
        ["ok\x00bad"],
        ["ok\u202ebidi"],
    ):
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate({**base, "prerequisites_ru": bad})


# ---------------------------------------------------------------------------
# 4. Pico 2 W (RP2350) & Pico (RP2040) BOOTSEL volume + USB marker detection
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v062_pico_bootsel_rp2350_volume_and_marker_detection_zero_pii() -> None:
    for expected_marker in ("vid_2e8a&pid_000f", "vid_2e8a&pid_0003", "rp2350", "rpi-rp2"):
        assert expected_marker in _PICO_BOOTSEL_MARKERS

    # VID_2E8A&PID_000F (Pico 2 / RP2350) USB marker
    st_pid = probe_ds5_dongle_status(
        hid_devices=[],
        usb_markers=[r"\\?\usb#vid_2e8a&pid_000f#secret_pico_serial"],
        bootsel_volume_detected=False,
    )
    assert st_pid.connection_kind == "pico_bootsel"
    assert st_pid.pico_bootsel_detected is True
    assert "secret_pico_serial" not in json.dumps(st_pid.to_public_dict())

    # Volume-only detection (e.g. USB interface hidden but RP2350 volume mounted)
    st_vol = probe_ds5_dongle_status(
        hid_devices=[],
        usb_markers=[],
        bootsel_volume_detected=True,
    )
    assert st_vol.connection_kind == "pico_bootsel"
    assert st_vol.pico_bootsel_detected is True

    # USB DualSense takes priority over Pico volume
    usb_ds = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#priv",
        vid=0x054C,
        pid=0x0CE6,
        product_name="DualSense",
        connection_mode="usb",
    )
    st_both = probe_ds5_dongle_status(
        hid_devices=[usb_ds], usb_markers=[], bootsel_volume_detected=True
    )
    assert st_both.connection_kind == "usb_or_dongle"
    assert st_both.pico_bootsel_detected is True

    # Deterministic Win32 kernel32 removable-volume probe oracle
    class _FakeKernel32:
        def __init__(self, drive_types: dict[str, int], labels: dict[str, str]) -> None:
            self._types = drive_types
            self._labels = labels
            self.err_modes: list[int] = []

        def SetThreadErrorMode(self, new_mode: int, old_ptr: Any) -> int:  # noqa: N802
            self.err_modes.append(new_mode)
            if old_ptr is not None:
                ctypes.cast(old_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 0x12
            return 1

        def GetLogicalDrives(self) -> int:  # noqa: N802
            mask = 0
            for root in self._types:
                mask |= 1 << (ord(root[0].upper()) - ord("A"))
            return mask

        def GetDriveTypeW(self, root: str) -> int:  # noqa: N802
            return self._types.get(root, 0)

        def GetVolumeInformationW(  # noqa: N802
            self, root: str, buf: Any, _sz: int, *_rest: Any
        ) -> int:
            lbl = self._labels.get(root)
            if lbl is None:
                return 0
            buf.value = lbl
            return 1

    # Removable RP2350 volume -> True + restores thread error mode
    k_rp2350 = _FakeKernel32(
        {"C:\\": 3, "E:\\": _DRIVE_REMOVABLE}, {"C:\\": "OS", "E:\\": "RP2350"}
    )
    res_rp2350 = _detect_pico_bootsel_volume(_kernel32=k_rp2350, _platform="win32")
    assert res_rp2350 is True and type(res_rp2350) is bool
    assert k_rp2350.err_modes == [0x8001, 0x12]

    # Case-insensitive RPI-RP2 removable volume -> True
    k_rp2 = _FakeKernel32({"F:\\": _DRIVE_REMOVABLE}, {"F:\\": "rpi-rp2"})
    assert _detect_pico_bootsel_volume(_kernel32=k_rp2, _platform="win32") is True

    # Fixed drive labeled RP2350 MUST NOT match!
    k_fixed = _FakeKernel32({"D:\\": 3}, {"D:\\": "RP2350"})
    assert _detect_pico_bootsel_volume(_kernel32=k_fixed, _platform="win32") is False

    # Unrelated removable drive -> False; non-Windows -> False
    k_usb = _FakeKernel32({"G:\\": _DRIVE_REMOVABLE}, {"G:\\": "MY_FLASH"})
    assert _detect_pico_bootsel_volume(_kernel32=k_usb, _platform="win32") is False
    assert _detect_pico_bootsel_volume(_kernel32=k_rp2350, _platform="linux") is False


# ---------------------------------------------------------------------------
# 5. explicit_mock, dongle checked_at, smart games profile_id & prerequisites_ru
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_v062_explicit_mock_snapshot_and_easy_api_payloads(tmp_path: pathlib.Path) -> None:
    # Direct build_engine_snapshot backward-compat default (explicit_mock=True)
    snap_default = build_engine_snapshot(
        timestamp=1.0,
        cache=SnapshotOutputCache(),
        device_info=DeviceInfo("mock://0", 0x054C, 0x0CE6, "Mock", "usb"),
        connected=True,
        is_mock=True,
        latest_input=InputState(),
        resolved=ResolvedArbitration(
            active_source="DEFAULT",
            label="default",
            command=OutputCommand(),
            active_layers=("DEFAULT",),
        ),
        arbitration_meta={
            "auto_profile_enabled": True,
            "foreground_exe": None,
            "active_game": None,
            "connection_mode": "usb",
            "yield_active": False,
            "yield_reason": "",
            "force_override_native": False,
            "direct_hid_yield_games": (),
        },
        tx_count=0,
        last_raw_tx=b"",
        audio_snapshot={},
        audio_trigger={},
        telemetry={},
        recorder=SessionRecorder(),
    )
    assert snap_default["explicit_mock"] is True

    @allow_mock("WAIVER-057")
    async def _run() -> None:
        for exp_flag in (False, True):
            mock_tx = MockDualSenseTransport()
            mock_tx.open()
            engine = DualSenseWorkbenchEngine(
                mock_tx,
                profile_dir=tmp_path / f"prof_{exp_flag}",
                os_build=19045,
                explicit_mock=exp_flag,
            )
            engine.get_auto_chains()._prefs_path = tmp_path / f"prefs_{exp_flag}.json"
            assert engine.get_snapshot()["explicit_mock"] is exp_flag
            mgr = CatalogManager(catalogs_dir=tmp_path / f"cat_{exp_flag}")
            app = create_web_app(engine, catalog_manager=mgr)
            async with TestClient(TestServer(app)) as client:
                try:
                    r_st = await client.get("/api/easy/status")
                    assert r_st.status == 200
                    st_data = (await r_st.json())["data"]
                    assert st_data["is_mock"] is True
                    assert st_data["explicit_mock"] is exp_flag
                    checked_at = st_data["dongle"]["checked_at"]
                    assert isinstance(checked_at, (int, float)) and math.isfinite(checked_at)
                    assert checked_at > 1_600_000_000.0

                    if not exp_flag:
                        # /api/easy/games/smart exposes profile_id, requires & prerequisites_ru
                        fake_games = [
                            InstalledGame(
                                game_id="rdr2",
                                title="Red Dead Redemption 2",
                                launcher="steam",
                                install_dir=str(tmp_path / "RDR2"),
                                exe_found="RDR2.exe",
                                steam_app_id=1174180,
                                passthrough_mode="dsx_udp",
                                profile_id="rdr2_western",
                            )
                        ]
                        with patch.object(
                            _easy_models, "scan_installed_games", return_value=fake_games
                        ):
                            r_sg = await client.get("/api/easy/games/smart")
                        assert r_sg.status == 200
                        sg_game = (await r_sg.json())["data"]["games"][0]
                        assert sg_game["profile_id"] == "rdr2_western"
                        ok_mod = next(
                            m for m in sg_game["mods"] if m["id"] == "oldkrab_rdr2_dualsense"
                        )
                        assert ok_mod["requires"] == ["ultimate_asi_loader"]
                        assert any("ScriptHookRDR2" in p for p in ok_mod["prerequisites_ru"])

                        # /api/mods/catalog also exposes requires & prerequisites_ru
                        r_mc = await client.get("/api/mods/catalog?game_id=rdr2")
                        assert r_mc.status == 200
                        mc_mods = (await r_mc.json())["data"]["mods"]
                        ok_cat = next(m for m in mc_mods if m["id"] == "oldkrab_rdr2_dualsense")
                        assert ok_cat["requires"] == ["ultimate_asi_loader"]
                        assert any("ScriptHookRDR2" in p for p in ok_cat["prerequisites_ru"])
                finally:
                    await engine.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 6. Windowed tray EXE spec, console attach, single-instance & MessageBoxW
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-057")
@pytest.mark.unit
def test_v062_spec_windowed_safe_print_and_attach_parent_console(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec_text = (REPO_ROOT / "dualsense_bridge.spec").read_text(encoding="utf-8")
    assert spec_text.count("console=False") == 2
    assert "console=True" not in spec_text

    # safe_print & cli._safe_print never crash when stdout is None or closed
    monkeypatch.setattr(sys, "stdout", None)
    _cli_runtime.safe_print("windowed-safe")
    cli._safe_print("windowed-safe-cli")
    closed_buf = io.StringIO()
    closed_buf.close()
    _cli_runtime.safe_print("closed-safe", file=closed_buf)
    cli._safe_print("closed-safe-cli", file=closed_buf)

    # attach_parent_console_if_cli: attaches on frozen win32 with CLI args & stdout=None
    attached: list[int] = []
    opened: list[str] = []

    class _FakeK32:
        def AttachConsole(self, pid: int) -> int:  # noqa: N802
            attached.append(pid)
            return 1

    def _fake_open(name: str, *_a: Any, **_kw: Any) -> io.StringIO:
        opened.append(name)
        return io.StringIO()

    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            double_clicked=False,
            _frozen=True,
            _platform="win32",
            _kernel32=_FakeK32(),
            _opener=_fake_open,
        )
        is True
    )
    assert attached == [-1]
    assert opened == ["CONOUT$", "CONOUT$"]
    assert sys.stdout is not None and sys.stderr is not None

    # Redirected pipe (stdout already has fileno and is open) -> untouched!
    attached.clear()
    opened.clear()
    pipe_out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", pipe_out)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            double_clicked=False,
            _frozen=True,
            _platform="win32",
            _kernel32=_FakeK32(),
            _opener=_fake_open,
        )
        is False
    )
    assert attached == [] and sys.stdout is pipe_out

    # Double-clicked -> never attaches console
    monkeypatch.setattr(sys, "stdout", None)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            None,
            double_clicked=True,
            _frozen=True,
            _platform="win32",
            _kernel32=_FakeK32(),
            _opener=_fake_open,
        )
        is False
    )
    assert attached == []


@allow_mock("WAIVER-057")
@pytest.mark.integration
def test_v062_single_instance_double_click_reopens_browser_and_messagebox_gating(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Start a live DualSense Bridge server on an ephemeral loopback port
    @allow_mock("WAIVER-057")
    async def _run_single_instance_check() -> None:
        mock_tx = MockDualSenseTransport()
        mock_tx.open()
        engine = DualSenseWorkbenchEngine(
            mock_tx, profile_dir=tmp_path / "si_prof", os_build=19045, explicit_mock=True
        )
        mgr = CatalogManager(catalogs_dir=tmp_path / "si_cat")
        app = create_web_app(engine, catalog_manager=mgr)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        site = aiohttp.web.TCPSite(runner, host="127.0.0.1", port=0)
        await site.start()
        try:
            live_port = cli._resolve_bound_port(site, 0)
            assert live_port > 0

            # Loopback probe succeeds for live Bridge, rejects non-loopback
            assert await asyncio.to_thread(
                _cli_runtime.probe_existing_bridge_instance, "127.0.0.1", live_port
            )
            assert _cli_runtime.probe_existing_bridge_instance("192.168.1.10", live_port) is False

            # Double-click on already-running Bridge port -> opens browser & returns 0!
            opened_urls: list[str] = []
            ns = argparse.Namespace(
                host="127.0.0.1",
                port=live_port,
                udp_port=0,
                dsu_port=0,
                mock=True,
                wire_mode="usb",
                no_browser=False,
                tray=True,
                minimized=False,
            )
            monkeypatch.delenv("DUALSENSE_NO_BROWSER", raising=False)
            with (
                patch("dualsense_bridge.cli._run_serve", side_effect=OSError("port busy")),
                patch(
                    "dualsense_bridge.web._client_discovery.launch_chromium_app_window",
                    return_value=False,
                ),
                patch("dualsense_bridge.cli._open_browser_url", side_effect=opened_urls.append),
                patch.object(_cli_runtime, "show_windows_error_dialog") as mock_dlg,
            ):
                rc = await asyncio.to_thread(cli._run_serve_cli, ns, pause_on_error=True)
            assert rc == 0
            assert opened_urls == [f"http://127.0.0.1:{live_port}"]
            mock_dlg.assert_not_called()
        finally:
            await runner.cleanup()
            await engine.stop()

    asyncio.run(_run_single_instance_check())

    # Non-Bridge TCP listener on port -> probe returns False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    dead_port = int(sock.getsockname()[1])
    sock.close()
    assert (
        _cli_runtime.probe_existing_bridge_instance("127.0.0.1", dead_port, timeout_s=0.3) is False
    )

    # show_windows_error_dialog scrubs PII before calling user32.MessageBoxW
    mb_calls: list[tuple[Any, str, str, int]] = []

    class _FakeUser32:
        def MessageBoxW(self, hwnd: Any, text: str, caption: str, flags: int) -> int:  # noqa: N802
            mb_calls.append((hwnd, text, caption, flags))
            return 1

    assert (
        _cli_runtime.show_windows_error_dialog(
            r"Failed at C:\Users\SecretAlice\AppData\Local\DualSenseBridge token=ghp_secret",
            _user32=_FakeUser32(),
            _platform="win32",
        )
        is True
    )
    assert len(mb_calls) == 1
    assert "SecretAlice" not in mb_calls[0][1] and "ghp_secret" not in mb_calls[0][1]
    assert mb_calls[0][3] == 0x10

    # Windowed double-click fatal error triggers MessageBoxW ONLY when DUALSENSE_NO_PAUSE is unset
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "argv", ["DualSenseBridge.exe"])
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(sys, "stderr", None)
    monkeypatch.delenv("DUALSENSE_NO_PAUSE", raising=False)
    with (
        patch("dualsense_bridge.cli._run_serve", side_effect=RuntimeError("fatal_windowed_boom")),
        patch.object(_cli_runtime, "show_windows_error_dialog", return_value=True) as mock_box,
    ):
        assert cli.main() == 1
        mock_box.assert_called_once()
        assert "fatal_windowed_boom" in mock_box.call_args[0][0]

    monkeypatch.setenv("DUALSENSE_NO_PAUSE", "1")
    with (
        patch("dualsense_bridge.cli._run_serve", side_effect=RuntimeError("fatal_suppressed")),
        patch.object(_cli_runtime, "show_windows_error_dialog", return_value=True) as mock_box_off,
    ):
        assert cli.main() == 1
        mock_box_off.assert_not_called()


# ---------------------------------------------------------------------------
# 7. Dual Judge Court regressions (redirects, non-HTTP banner, --onefile, tray)
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_v062_judge_probe_blocks_redirects_raw_banners_and_oversized_bodies() -> None:
    import http.server
    import threading

    # 1. Local 302 redirect MUST return False and MUST NEVER hit redirect target
    target_hits: list[str] = []

    class _TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            target_hits.append(self.path)
            body = json.dumps({"ok": True, "data": {"arbitration": {}}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    target_port = int(target_srv.server_address[1])
    t_target = threading.Thread(target=target_srv.serve_forever, daemon=True)
    t_target.start()

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target_port}/api/state")
            self.end_headers()

        def log_message(self, *_args: object) -> None:
            return

    redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    redir_port = int(redir_srv.server_address[1])
    t_redir = threading.Thread(target=redir_srv.serve_forever, daemon=True)
    t_redir.start()
    try:
        assert (
            _cli_runtime.probe_existing_bridge_instance("127.0.0.1", redir_port, timeout_s=1.0)
            is False
        )
        assert target_hits == []
    finally:
        redir_srv.shutdown()
        redir_srv.server_close()
        target_srv.shutdown()
        target_srv.server_close()

    # 2. Raw non-HTTP banner (SSH) MUST return False without raising BadStatusLine
    banner_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    banner_srv.bind(("127.0.0.1", 0))
    banner_srv.listen(2)
    banner_port = int(banner_srv.getsockname()[1])

    def _serve_ssh_banner() -> None:
        try:
            conn, _addr = banner_srv.accept()
            with conn:
                conn.sendall(b"SSH-2.0-OpenSSH_9.0\r\n")
        except OSError:
            pass

    t_ssh = threading.Thread(target=_serve_ssh_banner, daemon=True)
    t_ssh.start()
    try:
        assert (
            _cli_runtime.probe_existing_bridge_instance("127.0.0.1", banner_port, timeout_s=1.0)
            is False
        )
    finally:
        banner_srv.close()
        t_ssh.join(timeout=1.0)

    # 3. Non-int port rejected cleanly
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", True) is False
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", "8765") is False  # type: ignore[arg-type]


@allow_mock("WAIVER-057")
@pytest.mark.unit
def test_v062_judge_onefile_ancestor_console_devnull_ctl_tray_and_dialog(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. --onefile ancestor PID walk: AttachConsole(-1) fails, grandparent PID succeeds!
    attached_pids: list[int] = []
    opened_paths: list[str] = []
    fake_tree = [(100, 1), (200, 100), (300, 200)]  # shell=100 -> bootloader=200 -> child=300

    class _OnefileK32:
        def __init__(self, *, allow_pid: int | None) -> None:
            self._allow_pid = allow_pid
            self._idx = 0
            self.closed: list[int] = []

        def AttachConsole(self, pid: int) -> int:  # noqa: N802
            attached_pids.append(pid)
            return 1 if (self._allow_pid is not None and pid == self._allow_pid) else 0

        def CreateToolhelp32Snapshot(self, _flags: int, _pid: int) -> int:  # noqa: N802
            self._idx = 0
            return 777

        def _write_entry(self, ptr: Any) -> int:
            if self._idx >= len(fake_tree):
                return 0
            pid, ppid = fake_tree[self._idx]
            self._idx += 1
            entry = ctypes.cast(ptr, ctypes.POINTER(_cli_runtime._ProcessEntry32W)).contents
            entry.th32ProcessID = pid
            entry.th32ParentProcessID = ppid
            return 1

        def Process32FirstW(self, _snap: int, ptr: Any) -> int:  # noqa: N802
            return self._write_entry(ptr)

        def Process32NextW(self, _snap: int, ptr: Any) -> int:  # noqa: N802
            return self._write_entry(ptr)

        def CloseHandle(self, handle: int) -> int:  # noqa: N802
            self.closed.append(handle)
            return 1

    def _fake_open(name: str, *_a: Any, **_kw: Any) -> io.StringIO:
        opened_paths.append(name)
        return io.StringIO()

    k32_anc = _OnefileK32(allow_pid=100)
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["--version"],
            double_clicked=False,
            _frozen=True,
            _platform="win32",
            _kernel32=k32_anc,
            _opener=_fake_open,
            _pid=300,
        )
        is True
    )
    assert attached_pids == [-1, 200, 100]
    assert k32_anc.closed == [777]
    assert opened_paths == ["CONOUT$", "CONOUT$"]

    # 2. No console ancestor (e.g. Steam/Playnite launch): binds os.devnull so argparse/ctl work!
    attached_pids.clear()
    opened_paths.clear()
    k32_none = _OnefileK32(allow_pid=None)
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["--help"],
            double_clicked=False,
            _frozen=True,
            _platform="win32",
            _kernel32=k32_none,
            _opener=_fake_open,
            _pid=300,
        )
        is False
    )
    assert sys.stdout is not None and sys.stderr is not None
    assert len(opened_paths) == 2 and all(p == os.devnull for p in opened_paths)

    # argparse --help / --version and ctl NEVER crash with None stdout/stderr!
    with pytest.raises(SystemExit) as exc_help:
        cli.build_parser().parse_args(["--help"])
    assert exc_help.value.code == 0

    from dualsense_bridge.web.client import run_ctl_command

    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    bad_ctl = argparse.Namespace(
        host="evil.example", port=8765, timeout=0.5, ctl_group="status", json=False
    )
    assert run_ctl_command(bad_ctl) == 2
    assert cli._cmd_doctor(as_json=True) in (0, 1)

    # 3. build_tray_state reports honest disconnected state when is_mock=True, explicit_mock=False
    mock_standby = MockDualSenseTransport()
    mock_standby.open()
    eng_standby = DualSenseWorkbenchEngine(
        mock_standby, profile_dir=tmp_path / "tray_standby", explicit_mock=False
    )
    st_standby = cli._build_tray_state(eng_standby)
    assert st_standby.connected is False
    assert st_standby.battery_percent == 0
    assert st_standby.battery_status == "unknown"
    mock_standby.close()

    mock_explicit = MockDualSenseTransport()
    mock_explicit.open()
    eng_explicit = DualSenseWorkbenchEngine(
        mock_explicit, profile_dir=tmp_path / "tray_explicit", explicit_mock=True
    )
    st_explicit = cli._build_tray_state(eng_explicit)
    assert st_explicit.connected is True
    assert st_explicit.battery_percent > 0
    mock_explicit.close()

    # 4. Piped stderr + stdin=None MUST NOT trigger MessageBoxW; closed stdin does not crash
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    with patch.object(_cli_runtime, "show_windows_error_dialog") as mock_mb_pipe:
        _cli_runtime.notify_double_click_failure(
            "ERROR: busy\nHint: alt", no_pause=False, frozen=True, err_fn=lambda _s: None
        )
        mock_mb_pipe.assert_not_called()

    closed_in = io.StringIO()
    closed_in.close()
    monkeypatch.setattr(sys, "stdin", closed_in)
    assert _cli_runtime._is_interactive_tty(closed_in) is False

    # 5. MessageBoxW preserves newline between ERROR: and Hint: while scrubbing PII
    mb_texts: list[str] = []

    class _FakeU32:
        def MessageBoxW(self, _h: Any, text: str, _c: str, _f: int) -> int:  # noqa: N802
            mb_texts.append(text)
            return 1

    assert (
        _cli_runtime.show_windows_error_dialog(
            "ERROR: Could not bind on http://127.0.0.1:8765\nHint: Retry with --port 8766.",
            _user32=_FakeU32(),
            _platform="win32",
        )
        is True
    )
    assert len(mb_texts) == 1
    assert "\n" in mb_texts[0]
    assert mb_texts[0].splitlines()[0].startswith("ERROR:")
    assert mb_texts[0].splitlines()[1].startswith("Hint:")

