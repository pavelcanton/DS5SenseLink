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
from typing import Any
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


# ---------------------------------------------------------------------------
# Task 2: Passive DS5Dongle/Pico Probe, CM Hotplug, Audio Sessions & Hijack
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_task2_probe_ds5_dongle_status_classification_zero_pii_and_live_smoke() -> None:
    """Task 2: 3-state passive DS5Dongle/Pico probe, Zero-PII dict, and live Win11 smoke."""
    from dualsense_bridge.transport._win32_enum import (
        DongleProbeStatus,
        probe_ds5_dongle_status,
    )
    from dualsense_bridge.transport.base import DeviceInfo

    usb_dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#secret_serial_999",
        vid=0x054C,
        pid=0x0CE6,
        product_name="DualSense",
        connection_mode="usb",
        serial="SECRET_SERIAL_999",
    )
    bt_dev = DeviceInfo(
        path=r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}#bt_mac_aabbcc",
        vid=0x054C,
        pid=0x0CE6,
        product_name="DualSense BT",
        connection_mode="bluetooth",
        serial="AA:BB:CC:DD:EE:FF",
    )

    st_usb = probe_ds5_dongle_status(hid_devices=[usb_dev], usb_markers=[])
    assert isinstance(st_usb, DongleProbeStatus)
    assert st_usb.connection_kind == "usb_or_dongle"
    assert st_usb.dualsense_usb_count == 1
    pub_usb = str(st_usb.to_public_dict())
    assert "SECRET_SERIAL_999" not in pub_usb and "vid_054c" not in pub_usb.lower()

    st_bt = probe_ds5_dongle_status(hid_devices=[bt_dev], usb_markers=[])
    assert st_bt.connection_kind == "bluetooth"
    assert st_bt.dualsense_bt_count == 1
    assert "AA:BB:CC" not in str(st_bt.to_public_dict())

    st_pico = probe_ds5_dongle_status(
        hid_devices=[],
        usb_markers=[r"\\?\usb#vid_2e8a&pid_000f#e66123456789"],
    )
    assert st_pico.connection_kind == "pico_bootsel"
    assert st_pico.pico_bootsel_detected is True
    assert "e66123456789" not in str(st_pico.to_public_dict())

    st_none = probe_ds5_dongle_status(hid_devices=[], usb_markers=[])
    assert st_none.connection_kind == "none"

    # Live Win 11 smoke (strictly passive, never raises)
    live = probe_ds5_dongle_status()
    assert live.connection_kind in ("usb_or_dongle", "bluetooth", "pico_bootsel", "none")


@pytest.mark.unit
def test_task2_device_arrival_watcher_fail_closed_and_no_callback_unregister() -> None:
    """Task 2: CM_Register_Notification watcher uses 416B filter, never unregisters in callback."""
    import ctypes

    from dualsense_bridge.transport._win32_enum import (
        CM_NOTIFY_FILTER_BYTES,
        DeviceArrivalWatcher,
    )

    assert CM_NOTIFY_FILTER_BYTES == 416

    # Non-Windows fail-closed
    w_lin = DeviceArrivalWatcher(_platform="linux")
    assert w_lin.start(lambda _ev: None) is False
    w_lin.stop()

    # Fake cfgmgr32 verifying 2 registrations, callback dispatch, and re-entrant stop() safety
    registered_cb: list[tuple[object, int]] = []
    unregistered: list[int] = []
    cb_sizes: list[int] = []

    class _FakeCfgMgr:
        def CM_Register_Notification(  # noqa: N802
            self, p_filter: Any, p_ctx: int, p_cb: object, p_out: Any
        ) -> int:
            sz = int(ctypes.cast(p_filter, ctypes.POINTER(ctypes.c_uint32)).contents.value)
            cb_sizes.append(sz)
            registered_cb.append((p_cb, int(p_ctx or 0)))
            out_ptr = ctypes.cast(p_out, ctypes.POINTER(ctypes.c_void_p))
            out_ptr.contents.value = 100 + len(registered_cb)
            return 0

        def CM_Unregister_Notification(self, handle: int) -> int:  # noqa: N802
            unregistered.append(int(handle))
            return 0

    events: list[str] = []
    watcher = DeviceArrivalWatcher(_platform="win32", _cfgmgr32_loader=_FakeCfgMgr)

    def _on_ev(kind: str) -> None:
        events.append(kind)
        # Re-entrant stop() inside callback MUST NOT call CM_Unregister_Notification!
        watcher.stop()

    assert watcher.start(_on_ev) is True
    assert cb_sizes == [416, 416]
    assert len(registered_cb) == 2

    cb_fn, ctx_tag = registered_cb[0]
    assert callable(cb_fn)
    cb_fn(101, ctx_tag, 0, 0, 0)  # CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
    assert events == ["hid_arrival"]
    assert unregistered == []  # Deadlock guard: never unregistered inside callback!

    watcher.stop()
    assert sorted(unregistered) == [101, 102]

    # Live Win 11 smoke: register & unregister cleanly
    live_w = DeviceArrivalWatcher()
    started = live_w.start(lambda _ev: None)
    assert isinstance(started, bool)
    live_w.stop()


@pytest.mark.unit
def test_task2_session_probe_zero_pii_fail_closed_and_live_smoke() -> None:
    """Task 2: ActiveAudioSession probe skips PII slots, aggregates PIDs, and runs live on Win11."""
    from dualsense_bridge.audio._session_probe import (
        ActiveAudioSession,
        DefaultAudioHijackWatcher,
        list_active_audio_sessions,
    )

    # Non-Windows fail-closed
    assert list_active_audio_sessions(_platform="linux") == ()
    hijack_lin = DefaultAudioHijackWatcher(_platform="linux")
    assert hijack_lin.start(lambda _k: None) is False
    hijack_lin.stop()

    # Live Win 11 smoke for both audio sessions and IMMNotificationClient watcher
    sessions = list_active_audio_sessions()
    assert isinstance(sessions, tuple)
    for sess in sessions:
        assert isinstance(sess, ActiveAudioSession)
        assert sess.pid > 0 and sess.exe_name and 0.0 <= sess.peak <= 1.0
        pub = sess.to_dict()
        assert set(pub.keys()) == {"pid", "exe_name", "peak", "muted"}

    live_hijack = DefaultAudioHijackWatcher()
    assert isinstance(live_hijack.start(lambda _k: None), bool)
    live_hijack.stop()


@pytest.mark.unit
def test_task2_session_probe_mock_com_aggregation_and_hijack_callback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Task 2: Deterministic COM mock proves PII slots never called + hijack async signaling."""
    import ctypes

    from dualsense_bridge.audio import _session_probe as sp
    from dualsense_bridge.audio import process_loopback as pl

    monkeypatch.setattr(
        pl,
        "enumerate_audio_candidate_processes",
        lambda **_kw: [
            pl.ProcessCandidate(pid=4242, exe_name="helldivers2.exe"),
            pl.ProcessCandidate(pid=5151, exe_name="discord.exe"),
        ],
    )
    called_slots: list[tuple[int, int]] = []
    released: list[int] = []

    class _FakeOle32:
        def CoInitializeEx(self, _p: object, _f: int) -> int:  # noqa: N802
            return 0

        def CoUninitialize(self) -> None:  # noqa: N802
            return None

        def CoCreateInstance(  # noqa: N802
            self, _c: object, _u: object, _ctx: int, _i: object, out: Any
        ) -> int:
            ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 1000
            return 0

    def _vtable(ptr: int, slot: int, _rt: Any, *_at: Any) -> Any:
        called_slots.append((ptr, slot))
        if ptr == 1000 and slot == 4:
            return lambda _p, _fl, _r, out: _set_ptr(out, 2000)
        if ptr == 2000 and slot == 3:
            return lambda _p, _iid, _ctx, _pa, out: _set_ptr(out, 3000)
        if ptr == 3000 and slot == 5:
            return lambda _p, out: _set_ptr(out, 4000)
        if ptr == 4000 and slot == 3:
            return lambda _p, out: _set_int(out, 3)
        if ptr == 4000 and slot == 4:
            return lambda _p, idx, out: _set_ptr(out, 5000 + idx)
        if ptr in (5000, 5001, 5002) and slot == 3:
            return lambda _p, out: _set_int(out, 1 if ptr != 5002 else 0)
        if ptr in (5000, 5001) and slot == 0:
            def _qi(_p: int, riid_p: Any, out: Any) -> int:
                raw = ctypes.string_at(riid_p, 16)
                if raw == sp.IID_IAUDIO_SESSION_CONTROL2.to_bytes():
                    return _set_ptr(out, ptr + 100)
                if raw == sp.IID_IAUDIO_METER_INFORMATION.to_bytes():
                    return _set_ptr(out, ptr + 200)
                if raw == sp.IID_ISIMPLE_AUDIO_VOLUME.to_bytes():
                    return _set_ptr(out, ptr + 300)
                return -1
            return _qi
        if ptr in (5100, 5101) and slot == 15:
            return lambda _p: 1  # S_FALSE (not system sounds)
        if ptr in (5100, 5101) and slot == 14:
            return lambda _p, out: _set_int(out, 4242 if ptr == 5100 else 5151)
        if ptr in (5200, 5201) and slot == 3:
            return lambda _p, out: _set_float(out, 0.75 if ptr == 5200 else 0.10)
        if ptr in (5300, 5301) and slot == 6:
            return lambda _p, out: _set_int(out, 0 if ptr == 5300 else 1)
        raise AssertionError(f"Unexpected COM slot call: ptr={ptr} slot={slot}")

    def _set_ptr(out: Any, val: int) -> int:
        ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p)).contents.value = val
        return 0

    def _set_int(out: Any, val: int) -> int:
        ctypes.cast(out, ctypes.POINTER(ctypes.c_int)).contents.value = val
        return 0

    def _set_float(out: Any, val: float) -> int:
        ctypes.cast(out, ctypes.POINTER(ctypes.c_float)).contents.value = val
        return 0

    res = sp.list_active_audio_sessions(
        _platform="win32",
        _ole32_loader=_FakeOle32,
        _vtable_resolver=_vtable,
        _releaser=lambda p: released.append(int(p or 0)),
    )
    assert len(res) == 2
    assert res[0].pid == 4242 and res[0].exe_name == "helldivers2.exe" and res[0].muted is False
    assert res[1].pid == 5151 and res[1].muted is True
    # PII vtable slots (4=DisplayName, 6=IconPath, 12=SessionId, 13=InstanceId) MUST NEVER run!
    for ptr, slot in called_slots:
        if ptr in (5000, 5001, 5100, 5101):
            assert slot not in (4, 6, 12, 13)

    # Hijack watcher COM callback fires asynchronously with zero COM calls inside callback
    reg_clients: list[int] = []
    unreg_clients: list[int] = []
    signals: list[str] = []

    def _hijack_vt(ptr: int, slot: int, _rt: Any, *_at: Any) -> Any:
        if ptr == 1000 and slot == 6:
            def _reg(_p: int, cli: int) -> int:
                reg_clients.append(int(cli))
                return 0
            return _reg
        if ptr == 1000 and slot == 7:
            def _unreg(_p: int, cli: int) -> int:
                unreg_clients.append(int(cli))
                return 0
            return _unreg
        raise AssertionError(f"Unexpected hijack COM call: {ptr}:{slot}")

    hw = sp.DefaultAudioHijackWatcher(
        _platform="win32",
        _ole32_loader=_FakeOle32,
        _vtable_resolver=_hijack_vt,
        _releaser=lambda _p: None,
    )
    assert hw.start(signals.append) is True
    assert len(reg_clients) == 1
    cli_ptr = reg_clients[0]
    vt_addr = ctypes.cast(cli_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
    assert vt_addr
    slot6_val = ctypes.cast(
        vt_addr + 6 * ctypes.sizeof(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)
    ).contents.value
    assert slot6_val
    on_default = ctypes.WINFUNCTYPE(
        ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p
    )(int(slot6_val))
    assert on_default(cli_ptr, 0, 0, 0) == 0
    assert hw.changed_event.is_set() and signals == ["default_device_changed"]
    hw.stop()
    assert unreg_clients == [cli_ptr]


@pytest.mark.unit
def test_task2_conflicts_dongle_specialk_and_live_steam_catalog(
    tmp_path: pathlib.Path,
) -> None:
    """Task 2: Dongle readiness, Special K / PadWave advisories, and catalog_games Steam check."""
    from dualsense_bridge.doctor.conflicts import (
        audit_steam_input_conflicts,
        check_ds5_dongle_readiness,
        check_special_k_padwave_conflicts,
    )
    from dualsense_bridge.transport._win32_enum import DongleProbeStatus

    d_ok = check_ds5_dongle_readiness(
        DongleProbeStatus(connection_kind="usb_or_dongle", dualsense_usb_count=1)
    )
    assert d_ok.code == "DS5_DONGLE_READINESS" and d_ok.level == "ok"

    d_boot = check_ds5_dongle_readiness(
        DongleProbeStatus(
            connection_kind="pico_bootsel", pico_bootsel_detected=True, pico_usb_detected=True
        )
    )
    assert d_boot.level == "info" and "uf2" in (d_boot.recommendation or "").lower()

    sk_warn = check_special_k_padwave_conflicts(frozenset({"skif.exe", "padwave.exe"}))
    assert sk_warn.code == "SPECIAL_K_PADWAVE_CONFLICT" and sk_warn.level == "warn"
    sk_ok = check_special_k_padwave_conflicts(frozenset({"explorer.exe"}))
    assert sk_ok.level == "ok"

    # Custom catalog_games passed to audit_steam_input_conflicts detects conflict on new AppID
    steam_root = tmp_path / "Steam"
    (steam_root / "config").mkdir(parents=True)
    cfg_vdf = (
        '"InstallConfigStore" { "Software" { "Valve" { "Steam" '
        '{ "SteamController_PSSupport" "1" } } } }'
    )
    (steam_root / "config" / "config.vdf").write_text(cfg_vdf, encoding="utf-8")
    user_cfg = steam_root / "userdata" / "12345" / "config"
    user_cfg.mkdir(parents=True)
    (user_cfg / "localconfig.vdf").write_text(
        '"UserLocalConfigStore" { "apps" { "999888" { "UseSteamControllerConfig" "2" } } }',
        encoding="utf-8",
    )
    item = audit_steam_input_conflicts(
        steam_root,
        catalog_games=[
            {
                "id": "custom_2026_hit",
                "title": "Custom Native 2026 Hit",
                "steam_app_id": 999888,
                "native_dualsense_usb": True,
            }
        ],
    )
    assert item.level == "warn"
    assert item.details is not None
    conflicts = item.details["conflicts"]
    assert isinstance(conflicts, list) and len(conflicts) == 1
    assert conflicts[0]["game_id"] == "custom_2026_hit"


# ---------------------------------------------------------------------------
# Task 3: EasyPresetController, P1-P4 Auto-Chains, Tray Balloons & Autostart
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_task3_scale_trigger_effect_firewall_and_easy_presets(tmp_path: pathlib.Path) -> None:
    """Task 3: scale_trigger_effect enforces allow_unofficial=False & 0%->off; 5 Easy presets."""
    from dualsense_bridge.core._runtime._easy_preset import (
        EasyPresetController,
        scale_trigger_effect,
    )
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError
    from dualsense_bridge.transport.mock import MockDualSenseTransport

    # 0% always -> off; bool & OOB rejected; unofficial opcodes blocked!
    wep = TriggerEffect(mode="weapon", position=2, end_position=6, strength=8)
    assert scale_trigger_effect(wep, 0).mode == "off"
    scaled_half = scale_trigger_effect(wep, 50)
    assert scaled_half.mode == "weapon" and scaled_half.strength == 4
    scaled_half.encode(allow_unofficial=False)

    fb_z = TriggerEffect(mode="feedback", zones=(0, 2, 4, 6, 8, 8, 6, 4, 2, 0))
    scaled_z = scale_trigger_effect(fb_z, 50)
    assert scaled_z.zones == (0, 1, 2, 3, 4, 4, 3, 2, 1, 0)

    for bad_pct in (True, False, -1, 101):
        with pytest.raises(ValueError):
            scale_trigger_effect(wep, bad_pct)

    bow = TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=7)
    with pytest.raises(UnsafeTriggerOpcodeError):
        scale_trigger_effect(bow, 80)

    # All 5 Easy presets + feel_test guards (cooldown, yield_active, r2 >= 16)
    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_easy", explicit_mock=True)
    now_box = [100.0]
    ctrl = EasyPresetController(eng, clock=lambda: now_box[0])

    for pid in ("auto", "fps", "race", "story", "eco"):
        st = ctrl.apply_preset(pid, trigger_strength_pct=75, haptics_strength_pct=60)
        assert st["preset"] == pid
        assert st["trigger_strength_pct"] == 75
        assert st["haptics_strength_pct"] == 60
    assert eng.get_power_guardian_status()["config"]["auto_eco_throttle_enabled"] is True

    # Mid-pull protection: r2 >= 16 defers R2 trigger swap & blocks feel_test
    eng.set_mock_input(r2=40)
    st_def = ctrl.apply_preset("fps", trigger_strength_pct=90)
    assert st_def["r2_deferred"] is True
    ft_r2 = ctrl.run_feel_test(now=100.0)
    assert ft_r2["triggered"] is False and ft_r2["reason"] == "r2_pressed"

    # Yield supremacy: blocks feel_test and HID writes
    eng.set_mock_input(r2=0)
    eng._yield_active = True
    tx_before = len(mock_tx.sent_reports)
    ft_y = ctrl.run_feel_test(now=100.0)
    assert ft_y["triggered"] is False and ft_y["reason"] == "yield_active"
    ctrl.apply_preset("story", trigger_strength_pct=80)
    assert len(mock_tx.sent_reports) == tx_before

    # Normal feel_test + 1.0s cooldown enforcement
    eng._yield_active = False
    ft_ok = ctrl.run_feel_test(now=105.0)
    assert ft_ok["triggered"] is True and ft_ok["reason"] == "ok"
    ft_cd = ctrl.run_feel_test(now=105.4)
    assert ft_cd["triggered"] is False and ft_cd["reason"] == "cooldown"
    ft_ok2 = ctrl.run_feel_test(now=106.2)
    assert ft_ok2["triggered"] is True


@pytest.mark.unit
def test_task3_p1_paused_capture_closes_stream_for_zero_idle_cpu() -> None:
    """Task 3 P1: Pausing LiveAudioHapticsWorker closes capture & sleeps on ctx.wake."""
    counts = {"open": 0, "close": 0, "reads": 0}

    class _CountingCapture:
        endpoint_name = "Counting Loopback"

        def open(self) -> None:
            counts["open"] += 1

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            counts["reads"] += 1
            time.sleep(0.004)
            return [(0.1, -0.1)] * 64

        def close(self) -> None:
            counts["close"] += 1

    worker = LiveAudioHapticsWorker(capture_factory=_CountingCapture)
    try:
        worker.start(sink_mode="mock")
        assert _wait_until(lambda: counts["open"] >= 1 and counts["reads"] >= 1)
        worker.set_paused(True, reason="idle")
        assert _wait_until(lambda: counts["close"] == counts["open"])
        reads_while_paused = counts["reads"]
        time.sleep(0.08)
        assert counts["reads"] == reads_while_paused  # 0% idle polling while paused!

        worker.set_paused(False)
        assert _wait_until(lambda: counts["open"] >= 2 and counts["reads"] > reads_while_paused)
    finally:
        worker.stop()
    assert counts["close"] == counts["open"]


@pytest.mark.unit
def test_task3_telemetry_single_source_filter_and_p1_p4_auto_chains(
    tmp_path: pathlib.Path,
) -> None:
    """Task 3: Single-port telemetry, P1/P2/P3/P4 auto-chains, mod hints, tray & autostart."""
    from dualsense_bridge.audio._session_probe import ActiveAudioSession
    from dualsense_bridge.core._runtime._auto_chains import AutoAutomationChains
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.game_detector import GameMetadata
    from dualsense_bridge.core.win32_tray import (
        NullTrayBackend,
        TrayState,
        WindowsTrayController,
        get_autostart_enabled,
        set_autostart_enabled,
    )
    from dualsense_bridge.telemetry.receivers import TelemetryManager
    from dualsense_bridge.transport.base import DeviceInfo
    from dualsense_bridge.transport.mock import MockDualSenseTransport

    async def _run() -> None:
        # P3 single-port TelemetryManager filter binds ONLY Forza (0 idle sockets!)
        tm = TelemetryManager(forza_port=0, f1_port=0, beamng_port=0, codemasters_port=0)
        try:
            st = await tm.start(poll_hz=30.0, sources=frozenset({"forza"}))
            assert list(st["ports"].keys()) == ["forza"]
            assert tm.bound_ports.keys() == {"forza"}
        finally:
            await tm.stop()

        mock_tx = MockDualSenseTransport(wire_mode="usb")
        mock_tx.open()
        eng = DualSenseWorkbenchEngine(
            mock_tx,
            profile_dir=tmp_path / "p_auto",
            telemetry_manager=TelemetryManager(
                forza_port=0, f1_port=0, beamng_port=0, codemasters_port=0
            ),
            os_build=26100,
        )
        tray_be = NullTrayBackend()
        tray = WindowsTrayController(backend=tray_be)
        tray.start()
        try:
            chains = AutoAutomationChains(
                eng,
                prefs_path=tmp_path / "easy_prefs.json",
                tray_notifier=tray.show_notification,
                session_lister=lambda **_kw: (
                    ActiveAudioSession(
                        pid=7777, exe_name="unlisted_game.exe", peak=0.6, muted=False
                    ),
                ),
                allow_mock=True,
            )

            # P1 auto-start -> idle auto-pause -> manual override wins
            game_rdr2 = GameMetadata(
                game_id="rdr2",
                title="Red Dead Redemption 2",
                exe_names=("rdr2.exe",),
                profile_id="rdr2_western",
                native_dualsense_usb=False,
                native_dualsense_bt=False,
                notes="",
                passthrough_mode="profile",
            )
            act1 = chains.evaluate_p1_haptics(
                active_game=game_rdr2,
                yield_active=False,
                connected=True,
                is_mock=False,
                idle_s=0.0,
                auto_adapt=True,
                eco_active=False,
            )
            assert act1 == "auto_started" and eng.get_live_haptics_status().running is True

            act2 = chains.evaluate_p1_haptics(
                active_game=None,
                yield_active=False,
                connected=True,
                is_mock=False,
                idle_s=20.0,
                auto_adapt=True,
                eco_active=False,
            )
            assert act2 == "auto_paused" and eng.get_live_haptics_status().paused is True

            chains.notify_manual_haptics(running=False)
            eng.stop_live_haptics()
            act3 = chains.evaluate_p1_haptics(
                active_game=game_rdr2,
                yield_active=False,
                connected=True,
                is_mock=False,
                idle_s=0.0,
                auto_adapt=True,
                eco_active=False,
            )
            assert act3 == "skipped" and eng.get_live_haptics_status().running is False

            # P2 active audio session F7 attach + BT->USB check
            eng.start_live_haptics("mock")
            attached_pid = chains.evaluate_p2_audio_session(
                active_game=None,
                fg_pid=7777,
                fg_exe="unlisted_game.exe",
                yield_active=False,
                is_mock=False,
                now=50.0,
            )
            assert attached_pid == 7777
            usb_dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6#1", 0x054C, 0x0CE6, "DS5", "usb")
            assert chains.should_promote_bt_to_usb("bluetooth", [usb_dev]) is True
            assert chains.should_promote_bt_to_usb("usb", [usb_dev]) is False

            # P3 auto-telemetry (Forza single-port) + auto-DSU on emulator + auto-stop on exit
            forza_game = GameMetadata(
                game_id="forza_horizon_5",
                title="Forza Horizon 5",
                exe_names=("forzahorizon5.exe",),
                profile_id="racing_sim",
                native_dualsense_usb=False,
                native_dualsense_bt=False,
                notes="",
                passthrough_mode="telemetry",
                telemetry_source="forza",
            )
            p3_race = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=forza_game, fg_exe="forzahorizon5.exe", auto_adapt=True
            )
            assert p3_race["telemetry_source"] == "forza"
            assert eng._telemetry.bound_ports.keys() == {"forza"}
            p3_exit = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="explorer.exe", auto_adapt=True
            )
            assert p3_exit["telemetry_source"] is None and not eng._telemetry.is_running

            import socket

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _s:
                _s.bind(("127.0.0.1", 0))
                free_dsu_port = int(_s.getsockname()[1])
            p3_emu = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="cemu.exe", auto_adapt=True, dsu_port=free_dsu_port
            )
            assert p3_emu["dsu_auto_started"] is True and eng.get_dsu_status()["running"] is True
            p3_emu_end = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="explorer.exe", auto_adapt=True
            )
            assert p3_emu_end["dsu_auto_started"] is False
            assert eng.get_dsu_status()["running"] is False

            # P4/P5 proactive uninstalled mod suggestion + deduped tray balloon + dismiss persist
            sugg = chains.evaluate_mod_suggestion(
                active_game=game_rdr2, mod_catalog=ModCatalog(), installed_mod_ids=frozenset()
            )
            assert sugg is not None and sugg["game_id"] == "rdr2"
            assert len(tray_be.notifications) == 1
            # Repeat call in same session must be deduped (no second balloon spam!)
            chains.evaluate_mod_suggestion(
                active_game=game_rdr2, mod_catalog=ModCatalog(), installed_mod_ids=frozenset()
            )
            assert len(tray_be.notifications) == 1
            assert chains.dismiss_mod_suggestion("rdr2") is True
            # Reloaded AutoAutomationChains honors persisted dismissed_mod_suggestions!
            chains2 = AutoAutomationChains(eng, prefs_path=tmp_path / "easy_prefs.json")
            assert "rdr2" in chains2.get_dismissed_mod_suggestions()
            assert (
                chains2.evaluate_mod_suggestion(
                    active_game=game_rdr2, mod_catalog=ModCatalog(), installed_mod_ids=frozenset()
                )
                is None
            )
        finally:
            eng.stop_live_haptics()
            await eng.stop_telemetry()
            await eng.stop_dsu()
            tray.stop()

    asyncio.run(_run())

    # Tray autostart blocks port 3240 + mock winreg round-trip + frozen CLI double-click
    with pytest.raises(ValueError, match="3240"):
        set_autostart_enabled(True, port=3240, _platform="win32")

    reg_store: dict[str, str] = {}

    class _FakeKey:
        def __enter__(self) -> _FakeKey:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _FakeWinreg:
        HKEY_CURRENT_USER = 1
        KEY_READ = 2
        KEY_SET_VALUE = 4
        REG_SZ = 1

        def OpenKey(self, _h: int, _p: str, _r: int = 0, _a: int = 0) -> _FakeKey:  # noqa: N802
            return _FakeKey()

        def CreateKey(self, _h: int, _p: str) -> _FakeKey:  # noqa: N802
            return _FakeKey()

        def QueryValueEx(self, _k: _FakeKey, name: str) -> tuple[str, int]:  # noqa: N802
            if name not in reg_store:
                raise FileNotFoundError(name)
            return reg_store[name], 1

        def SetValueEx(  # noqa: N802
            self, _k: _FakeKey, name: str, _r: int, _t: int, val: str
        ) -> None:
            reg_store[name] = val

        def DeleteValue(self, _k: _FakeKey, name: str) -> None:  # noqa: N802
            if name not in reg_store:
                raise FileNotFoundError(name)
            del reg_store[name]

    fake_wr = _FakeWinreg()
    assert get_autostart_enabled(_platform="win32", _winreg_mod=fake_wr) is False
    assert set_autostart_enabled(True, port=8765, _platform="win32", _winreg_mod=fake_wr) is True
    assert get_autostart_enabled(_platform="win32", _winreg_mod=fake_wr) is True
    assert "--tray" in reg_store["DualSenseBridge"]
    assert set_autostart_enabled(False, _platform="win32", _winreg_mod=fake_wr) is False
    assert get_autostart_enabled(_platform="win32", _winreg_mod=fake_wr) is False
    assert TrayState().connected is False


@pytest.mark.unit
def test_task3_cli_frozen_double_click_defaults_to_serve_tray(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Task 3: Frozen double-click (zero CLI args) launches ['serve', '--tray']."""
    import sys

    from dualsense_bridge import cli as cli_mod

    monkeypatch.setattr(cli_mod, "is_frozen", lambda: True)
    monkeypatch.setattr(sys, "argv", ["DualSenseBridge.exe"])
    argv, dbl = cli_mod._resolve_cli_argv(None)
    assert argv == ["serve", "--tray"] and dbl is True


