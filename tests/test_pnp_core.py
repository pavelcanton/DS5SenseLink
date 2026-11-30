"""TDD regression and integration suite for Wave 1 Track A (Tasks 1-4: PnP Core)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import pathlib
import re
import time
import zipfile
from collections.abc import AsyncIterator, Callable
from unittest.mock import patch

import pytest
from aiohttp import test_utils, web

from dualsense_bridge.audio import live_stream as live_stream_mod
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker
from dualsense_bridge.core.game_scanner import InstalledGame
from dualsense_bridge.core.profiles import BUILTIN_PROFILES, HapticsDspOverrideModel
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.web.routes_mods import (
    APP_MOD_INSTALLER_KEY,
    register_mod_routes,
)

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_CATALOG_UI_JS = _REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static" / "catalog_ui.js"


class _DummyCapture:
    endpoint_name = "Dummy Loopback"

    def open(self) -> None:
        return None

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        time.sleep(min(timeout_ms / 1000.0, 0.005))
        return []

    def close(self) -> None:
        return None


class _DummyBtSink:
    def prime_bt_audio(self) -> bytes:
        return b"\x00" * 10

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        return tlv_64b


class _DelayedUsbRender:
    """Simulates Win 11 USB audio PnP delay (first N opens raise OSError, then succeeds)."""

    endpoint_name = "DualSense Wireless Controller (USB 4-ch)"

    def __init__(self, fail_counter: list[int]) -> None:
        self._fail_counter = fail_counter
        self.opened = False

    def open(self) -> object:
        if self._fail_counter[0] > 0:
            self._fail_counter[0] -= 1
            raise OSError("No active DualSense WASAPI render endpoint found")
        self.opened = True
        return self

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        return min(len(stereo_frames), len(vcm_frames))

    def close(self) -> None:
        self.opened = False


def _wait_until(predicate: Callable[[], bool], timeout_s: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def _make_clean_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme_pnp.txt", "DualSense mod test payload")
    return buf.getvalue()


@contextlib.asynccontextmanager
async def _open_mods_client(
    tmp_path: pathlib.Path,
) -> AsyncIterator[tuple[test_utils.TestClient[web.Request, web.Application], web.Application]]:
    app = web.Application()
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "staging")
    inst = ModInstaller(staging_root=dl.staging_root, backup_root=tmp_path / "backups")
    register_mod_routes(app, catalog=cat, downloader=dl, installer=inst)
    server = test_utils.TestServer(app)
    client = test_utils.TestClient(server)
    await client.start_server()
    try:
        yield client, app
    finally:
        await client.close()


# ---------------------------------------------------------------------------
# Task 1: BUG-1..3 & Built-In Profile haptics_dsp Defaults
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug1_usb_auto_sink_never_falls_back_to_mock_during_pnp_delay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-1: Cold USB start and BT->USB hot-plug stay on usb_4ch retry even if WASAPI is empty."""
    monkeypatch.setattr(live_stream_mod, "enumerate_wasapi_render_endpoints", lambda: [])
    fail_budget = [2]
    monkeypatch.setattr(
        live_stream_mod,
        "Win32WasapiDualSenseRender",
        lambda: _DelayedUsbRender(fail_budget),
    )

    # Case A: Cold start on USB before WASAPI USB audio finishes PnP
    worker = LiveAudioHapticsWorker(capture_factory=_DummyCapture)
    worker._reconnect_backoff_min_s = 0.01
    worker._reconnect_backoff_max_s = 0.02
    try:
        st_start = worker.start(sink_mode="auto", connection_mode="usb", connected=True)
        assert st_start.sink_mode == "usb_4ch"
        assert _wait_until(
            lambda: worker.get_status().sink_mode == "usb_4ch" and fail_budget[0] == 0
        )
        assert worker.get_status().sink_mode == "usb_4ch"
    finally:
        worker.stop()

    # Case B: BT -> USB hot-plug while WASAPI still returns [] during PnP delay
    fail_budget_bt = [2]
    monkeypatch.setattr(
        live_stream_mod,
        "Win32WasapiDualSenseRender",
        lambda: _DelayedUsbRender(fail_budget_bt),
    )
    worker_bt = LiveAudioHapticsWorker(capture_factory=_DummyCapture)
    worker_bt._reconnect_backoff_min_s = 0.01
    worker_bt._reconnect_backoff_max_s = 0.02
    bt_sink = _DummyBtSink()
    try:
        worker_bt.start(
            sink_mode="auto", connection_mode="bluetooth", bt_sink=bt_sink, connected=True
        )
        assert _wait_until(lambda: worker_bt.get_status().sink_mode == "bt_0x32")
        worker_bt.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
        assert _wait_until(
            lambda: worker_bt.get_status().sink_mode == "usb_4ch" and fail_budget_bt[0] == 0
        )
        assert worker_bt.get_status().sink_mode == "usb_4ch"
    finally:
        worker_bt.stop()


@pytest.mark.unit
def test_bug2_catalog_ui_default_profile_ids_exist_in_builtin_profiles() -> None:
    """BUG-2: Every profile ID in catalog_ui.js DEFAULT_PROFILE_OPTIONS matches BUILTIN_PROFILES."""
    src = _CATALOG_UI_JS.read_text(encoding="utf-8")
    match = re.search(r"const\s+DEFAULT_PROFILE_OPTIONS\s*=\s*\[(.*?)\];", src, re.DOTALL)
    assert match is not None, "DEFAULT_PROFILE_OPTIONS array not found in catalog_ui.js"
    ids = re.findall(r'\[\s*"([a-z0-9_]+)"\s*,', match.group(1))
    assert ids, "No profile IDs parsed from DEFAULT_PROFILE_OPTIONS"
    missing = [pid for pid in ids if pid not in BUILTIN_PROFILES]
    assert missing == [], f"Stale profile IDs in catalog_ui.js: {missing}"


@pytest.mark.unit
def test_bug3_routes_mods_public_payloads_strip_raw_host_paths(tmp_path: pathlib.Path) -> None:
    """BUG-3: Mod Hub & game scan REST responses must NEVER leak raw target_dir or install_dir."""
    secret_game_dir = tmp_path / "SecretHostUser_GameDir"
    secret_game_dir.mkdir()

    async def _run() -> None:
        async with _open_mods_client(tmp_path) as (client, app):
            installer = app[APP_MOD_INSTALLER_KEY]
            installer.stage_local_zip("nexus_rdr2_ps_icons", "mod.zip", _make_clean_zip())

            r_inst = await client.post(
                "/api/mods/install",
                json={"mod_id": "nexus_rdr2_ps_icons", "target_dir": str(secret_game_dir)},
            )
            assert r_inst.status == 200
            inst_body = await r_inst.text()
            inst_json = await r_inst.json()
            assert "target_dir" not in inst_json["data"]
            assert "SecretHostUser_GameDir" not in inst_body

            r_cat = await client.get("/api/mods/catalog")
            assert r_cat.status == 200
            cat_body = await r_cat.text()
            cat_json = await r_cat.json()
            assert len(cat_json["data"]["installed"]) == 1
            assert "target_dir" not in cat_json["data"]["installed"][0]
            assert "SecretHostUser_GameDir" not in cat_body

            fake_games = [
                InstalledGame(
                    game_id="rdr2",
                    title="RDR2",
                    launcher="steam",
                    install_dir=str(secret_game_dir),
                )
            ]
            with patch(
                "dualsense_bridge.web.routes_mods.scan_installed_games",
                return_value=fake_games,
            ):
                r_scan = await client.get("/api/games/scan")
                assert r_scan.status == 200
                scan_body = await r_scan.text()
                scan_json = await r_scan.json()
                assert len(scan_json["data"]["installed_games"]) == 1
                assert "install_dir" not in scan_json["data"]["installed_games"][0]
                assert "SecretHostUser_GameDir" not in scan_body

    asyncio.run(_run())


@pytest.mark.unit
def test_builtin_profiles_have_valid_tuned_haptics_dsp_overrides() -> None:
    """Task 1: All 8 action/genre built-in profiles ship tuned HapticsDspOverrideModel defaults."""
    expected_ids = (
        "fps_shooter",
        "racing_sim",
        "survival_horror",
        "bow_adventure",
        "tlou_stealth",
        "action_rpg",
        "melee_souls",
        "rdr2_western",
    )
    base_cfg = HapticsConfig()
    for pid in expected_ids:
        prof = BUILTIN_PROFILES[pid]
        assert isinstance(prof.haptics_dsp, HapticsDspOverrideModel), (
            f"Built-in profile {pid!r} is missing tuned haptics_dsp defaults"
        )
        applied = prof.haptics_dsp.apply_to(base_cfg)
        assert 40.0 <= applied.crossover_hz <= 500.0
        assert 0.0 < applied.haptics_gain <= 4.0
