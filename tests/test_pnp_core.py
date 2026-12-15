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
from tests._waiver_helpers import allow_mock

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

    @allow_mock("WAIVER-031")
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


@allow_mock("WAIVER-031")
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


@allow_mock("WAIVER-032")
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
    secret_game_dir = tmp_path / "SecretHostUser" / "GameDir"
    secret_game_dir.mkdir(parents=True)

    @allow_mock("WAIVER-032")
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
            assert inst_json["data"]["target_label"] == "GameDir"
            assert "SecretHostUser" not in inst_body

            r_cat = await client.get("/api/mods/catalog")
            assert r_cat.status == 200
            cat_body = await r_cat.text()
            cat_json = await r_cat.json()
            assert len(cat_json["data"]["installed"]) == 1
            assert "target_dir" not in cat_json["data"]["installed"][0]
            assert "SecretHostUser" not in cat_body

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
                assert "SecretHostUser" not in scan_body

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

    in_cb_unreg: list[int] = []

    def _on_ev(kind: str) -> None:
        events.append(kind)
        # Re-entrant stop() inside callback MUST NOT call CM_Unregister_Notification!
        watcher.stop()
        in_cb_unreg.extend(unregistered)

    assert watcher.start(_on_ev) is True
    assert cb_sizes == [416, 416]
    assert len(registered_cb) == 2

    cb_fn, ctx_tag = registered_cb[0]
    assert callable(cb_fn)
    cb_fn(101, ctx_tag, 0, 0, 0)  # CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
    assert events == ["hid_arrival"]
    assert in_cb_unreg == []  # Deadlock guard: never unregistered inside callback!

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


@allow_mock("WAIVER-032")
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


@allow_mock("WAIVER-031")
@pytest.mark.unit
def test_task3_p1_paused_capture_closes_stream_for_zero_idle_cpu() -> None:
    """Task 3 P1: Pausing LiveAudioHapticsWorker closes capture & sleeps on ctx.wake."""
    counts = {"open": 0, "close": 0, "reads": 0}

    class _CountingCapture:
        endpoint_name = "Counting Loopback"

        def open(self) -> None:
            counts["open"] += 1

        @allow_mock("WAIVER-031")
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

            # P2 active audio session F7: blocked under manual override, attaches once reset!
            eng.start_live_haptics("mock")
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=None,
                    fg_pid=7777,
                    fg_exe="unlisted_game.exe",
                    yield_active=False,
                    is_mock=False,
                    now=49.0,
                )
                is None
            )
            chains.reset_manual_haptics_override()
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


@allow_mock("WAIVER-032")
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




# ---------------------------------------------------------------------------
# Task 4: P10 Collision-Free Controller Chords & Lightbar/VCM Feedback
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_task4_chords_strictly_off_by_default_and_zero_sendinput() -> None:
    """Task 4: P10 chords MUST default to OFF (chords_enabled=False) & zero SendInput."""
    from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
    from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
    from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID, DUALSENSE_PID
    from dualsense_bridge.protocol.reports import InputState

    cfg = HardwareDeckConfig()
    assert cfg.chords_enabled is False
    assert cfg.to_dict()["chords_enabled"] is False
    with pytest.raises(ValueError):
        cfg.with_patch({"chords_enabled": "yes"})

    # Zero SendInput invariant across Task 4 files
    src_root = pathlib.Path(__file__).resolve().parents[1] / "src" / "dualsense_bridge" / "core"
    for rel in ("hardware_deck.py", "led_effects.py", "_runtime/_fw2_runtime.py"):
        assert "SendInput" not in (src_root / rel).read_text(encoding="utf-8")

    # Even with enabled=True (regular Mute deck on) and chords_enabled=False -> 0 chords fire!
    events: list[str] = []
    audio = MockAudioEndpointController()
    deck = HardwareControlDeck(
        audio,
        HardwareDeckConfig(enabled=True, chords_enabled=False),
        on_toggle_live_haptics=lambda: events.append("haptics"),
        on_cycle_easy_mode=lambda d: events.append(f"mode:{d}"),
        on_adjust_haptics=lambda d: events.append(f"gain:{d}"),
        on_request_bt_disconnect=lambda: events.append("bt_disc"),
    )
    # Mute + D-Pad Right / Left / Up / Down / Touchpad / Options(2s) / Edge Fn+Right
    for ts, st, pid in (
        (1.0, InputState(buttons_2=0x04, dpad=2), DUALSENSE_PID),
        (1.1, InputState(buttons_2=0x04, dpad=6), DUALSENSE_PID),
        (1.2, InputState(buttons_2=0x04, dpad=0), DUALSENSE_PID),
        (1.3, InputState(buttons_2=0x04, dpad=4), DUALSENSE_PID),
        (1.4, InputState(buttons_2=0x06), DUALSENSE_PID),
        (1.5, InputState(buttons_2=0x04, buttons_1=0x20), DUALSENSE_PID),
        (3.5, InputState(buttons_2=0x04, buttons_1=0x20), DUALSENSE_PID),
        (3.6, InputState(buttons_2=0x10, dpad=2), DUALSENSE_EDGE_PID),
    ):
        res = deck.process_input(st, pid=pid, now=ts)
        assert not any(a.startswith(("chord_", "edge_fn_mode")) for a in res.actions_fired)
    assert events == []


@pytest.mark.unit
def test_task4_opt_in_chords_zero_mute_bleed_edge_fn_and_yield_suppression() -> None:
    """Task 4: Opt-in chords dispatch cleanly with zero mic-mute bleed & yield suppression."""
    from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
    from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
    from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID, DUALSENSE_PID
    from dualsense_bridge.protocol.reports import InputState

    events: list[str] = []
    audio = MockAudioEndpointController(master_volume=0.5, mic_muted=False, master_muted=False)
    deck = HardwareControlDeck(
        audio,
        HardwareDeckConfig(enabled=True, chords_enabled=True, mute_long_press_ms=750),
        on_toggle_live_haptics=lambda: events.append("toggle_haptics"),
        on_cycle_easy_mode=lambda d: events.append(f"mode:{d}"),
        on_adjust_haptics=lambda d: events.append(f"gain:{d}"),
        on_request_bt_disconnect=lambda: events.append("bt_disc"),
    )

    # 1. Mute + D-Pad Right -> mode:+1, then Mute release MUST NOT toggle mic/master mute!
    r1 = deck.process_input(InputState(buttons_2=0x04, dpad=8), pid=DUALSENSE_PID, now=10.0)
    assert r1.actions_fired == ()
    r2 = deck.process_input(InputState(buttons_2=0x04, dpad=2), pid=DUALSENSE_PID, now=10.1)
    assert "chord_mode_next" in r2.actions_fired
    # Held D-Pad Right on next frame does NOT re-trigger (edge-triggered!)
    r2b = deck.process_input(InputState(buttons_2=0x04, dpad=2), pid=DUALSENSE_PID, now=10.2)
    assert r2b.actions_fired == ()
    # Release Mute -> ZERO mic/master mute leak!
    r3 = deck.process_input(InputState(buttons_2=0x00, dpad=8), pid=DUALSENSE_PID, now=10.3)
    assert r3.actions_fired == ()
    assert audio.get_status().mic_muted is False and audio.get_status().master_muted is False

    # 2. Mute + D-Pad Left -> mode:-1; Mute + Up/Down -> gain:+10/-10; Mute + Touchpad -> haptics
    deck.process_input(InputState(buttons_2=0x04, dpad=6), pid=DUALSENSE_PID, now=11.0)
    deck.process_input(InputState(buttons_2=0x04, dpad=0), pid=DUALSENSE_PID, now=11.2)
    deck.process_input(InputState(buttons_2=0x04, dpad=4), pid=DUALSENSE_PID, now=11.5)
    deck.process_input(InputState(buttons_2=0x06, dpad=8), pid=DUALSENSE_PID, now=11.6)
    r_rel = deck.process_input(InputState(buttons_2=0x00, dpad=8), pid=DUALSENSE_PID, now=12.5)
    assert r_rel.actions_fired == ()
    assert audio.get_status().mic_muted is False and audio.get_status().master_muted is False
    assert events == ["mode:1", "mode:-1", "gain:10", "gain:-10", "toggle_haptics"]

    # 3. Mute + Options held 1.5s -> BT disconnect once, zero master_mute bleed at 0.75s!
    deck.process_input(InputState(buttons_2=0x04, buttons_1=0x20), pid=DUALSENSE_PID, now=20.0)
    r_mid = deck.process_input(
        InputState(buttons_2=0x04, buttons_1=0x20), pid=DUALSENSE_PID, now=21.0
    )
    assert r_mid.actions_fired == () and audio.get_status().master_muted is False
    r_bt = deck.process_input(
        InputState(buttons_2=0x04, buttons_1=0x20), pid=DUALSENSE_PID, now=21.55
    )
    assert "chord_bt_disconnect" in r_bt.actions_fired
    r_bt_hold = deck.process_input(
        InputState(buttons_2=0x04, buttons_1=0x20), pid=DUALSENSE_PID, now=22.0
    )
    assert r_bt_hold.actions_fired == ()
    deck.process_input(InputState(), pid=DUALSENSE_PID, now=22.1)
    assert events[-1] == "bt_disc"

    # 4. DualSense Edge Fn + D-Pad Left / Right cycles Easy modes!
    re1 = deck.process_input(InputState(buttons_2=0x10, dpad=6), pid=DUALSENSE_EDGE_PID, now=25.0)
    re2 = deck.process_input(InputState(buttons_2=0x20, dpad=2), pid=DUALSENSE_EDGE_PID, now=25.1)
    assert "edge_fn_mode_prev" in re1.actions_fired
    assert "edge_fn_mode_next" in re2.actions_fired

    # 5. yield_active=True completely suppresses ALL chords!
    before = len(events)
    ry = deck.process_input(
        InputState(buttons_2=0x04, dpad=2), pid=DUALSENSE_PID, now=30.0, yield_active=True
    )
    assert ry.actions_fired == () and len(events) == before


@pytest.mark.unit
def test_task4_led_mode_flash_decay_guards_and_fw2_bt_only_wiring() -> None:
    """Task 4: 0.4s Lightbar mode pulse + VCM tap, yield/r2>=16 guards, & FW2 BT-only wiring."""
    from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
    from dualsense_bridge.core._runtime._fw2_runtime import Fw2RuntimeCoordinator
    from dualsense_bridge.core.hardware_deck import HardwareDeckConfig
    from dualsense_bridge.core.led_effects import (
        MODE_FLASH_COLORS,
        DynamicLightbarConfig,
        DynamicLightbarController,
    )
    from dualsense_bridge.protocol.constants import DUALSENSE_PID
    from dualsense_bridge.protocol.reports import InputState, OutputCommand

    assert set(MODE_FLASH_COLORS) >= {"auto", "fps", "race", "story", "eco", "yield"}
    led = DynamicLightbarController(DynamicLightbarConfig(mode="static"))
    vcm_taps: list[str] = []

    # Strictly suppressed when yield_active=True OR r2 >= 16!
    f_yield = led.trigger_mode_flash(
        "fps", yield_active=True, r2=0, now=10.0, vcm_tap_cb=lambda: vcm_taps.append("y")
    )
    assert f_yield.active is False and f_yield.suppressed_reason == "yield_active"
    f_r2 = led.trigger_mode_flash(
        "fps", yield_active=False, r2=16, now=10.0, vcm_tap_cb=lambda: vcm_taps.append("r2")
    )
    assert f_r2.active is False and f_r2.suppressed_reason == "r2_pressed"
    assert vcm_taps == [] and led.has_active_flash(now=10.05) is False

    # Valid flash fires 0.4s Lightbar pulse even in static mode + decays cleanly after 0.4s!
    f_ok = led.trigger_mode_flash(
        "fps", yield_active=False, r2=0, now=10.0, vcm_tap_cb=lambda: vcm_taps.append("fps")
    )
    assert f_ok.active is True and f_ok.vcm_tap_triggered is True and vcm_taps == ["fps"]
    t_mid = led.tick(battery_percent=80, battery_status="discharging", now=10.1)
    assert t_mid.should_emit is True and t_mid.rgb is not None and t_mid.rgb[0] > 120
    t_end = led.tick(battery_percent=80, battery_status="discharging", now=10.45)
    assert t_end.rgb is None and led.has_active_flash(now=10.45) is False

    # Fw2RuntimeCoordinator: BT-only disconnect for Mute+Options 1.5s + Lightbar overlay
    disc_calls: list[int] = []

    class _FakeBtOps:
        def find_first_radio(self) -> tuple[int | None, int | None, int]:
            return (1, 1, 0)

        def find_next_radio(self, _find_handle: int) -> tuple[int | None, int]:
            return (None, 259)

        def find_radio_close(self, _find_handle: int) -> None:
            return None

        def disconnect_acl(self, _radio_handle: int, _bth_addr: int) -> tuple[bool, int]:
            disc_calls.append(1)
            return (True, 0)

        def close_handle(self, _handle: int) -> None:
            return None

    fw2 = Fw2RuntimeCoordinator(
        MockAudioEndpointController(),
        hardware_deck_config=HardwareDeckConfig(enabled=False, chords_enabled=True),
        bt_disconnect_ops=_FakeBtOps(),
    )
    # USB mode: Mute+Options 1.5s MUST NOT trigger BT disconnect!
    fw2.on_input_sample(
        InputState(buttons_2=0x04, buttons_1=0x20),
        pid=DUALSENSE_PID, connection_mode="usb", connected=True, mac_address="AA:BB:CC:DD:EE:FF",
        now=50.0,
    )
    eff_usb = fw2.on_input_sample(
        InputState(buttons_2=0x04, buttons_1=0x20),
        pid=DUALSENSE_PID, connection_mode="usb", connected=True, mac_address="AA:BB:CC:DD:EE:FF",
        now=51.6,
    )
    assert eff_usb.bt_disconnect_triggered is False
    # Release & repeat on Bluetooth -> triggers clean BT ACL disconnect!
    fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=52.0,
    )
    fw2.on_input_sample(
        InputState(buttons_2=0x04, buttons_1=0x20),
        pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=53.0,
    )
    eff_bt = fw2.on_input_sample(
        InputState(buttons_2=0x04, buttons_1=0x20),
        pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=54.6,
    )
    assert eff_bt.bt_disconnect_triggered is True
    # Flash overlay in FW2 shows on static mode and clears after 0.4s decay!
    fw2.trigger_mode_flash("race", yield_active=False, r2=0, now=60.0)
    fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="usb", connected=True, now=60.1
    )
    ov_on = fw2.apply_output_overlays(OutputCommand())
    assert ov_on.lightbar_rgb is not None and ov_on.lightbar_rgb[0] > 120
    fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="usb", connected=True, now=60.5
    )
    ov_off = fw2.apply_output_overlays(OutputCommand())
    assert ov_off.lightbar_rgb is None


@allow_mock("WAIVER-032")
@pytest.mark.unit
def test_task4_end_to_end_engine_chord_flash_vcm_and_yield_clear(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 4: ensure_pnp_controllers auto-binds P10 chords, VCM tap, and yield flash clear."""
    from dualsense_bridge.core._runtime._auto_chains import ensure_pnp_controllers
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.protocol.constants import DUALSENSE_PID
    from dualsense_bridge.protocol.reports import InputState
    from dualsense_bridge.transport.mock import MockDualSenseTransport

    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_e2e", explicit_mock=True)
    vcm_calls: list[tuple[str, int, float]] = []

    def _fake_channel_test(
        target: str, *, duration_ms: int = 350, gain: float = 0.6, **_kw: object
    ) -> dict[str, object]:
        vcm_calls.append((target, duration_ms, gain))
        return {"played": True}

    monkeypatch.setattr(eng, "run_channel_test", _fake_channel_test)
    easy, _chains = ensure_pnp_controllers(eng)
    assert easy.get_state().preset == "auto"

    # Opt in to P10 chords -> Mute + D-Pad Right cycles auto -> fps + Lightbar flash + VCM tap
    eng.update_hardware_deck_config({"chords_enabled": True})
    eng._fw2.on_input_sample(
        InputState(buttons_2=0x04, dpad=2),
        pid=DUALSENSE_PID, connection_mode="usb", connected=True, now=10.0,
    )
    assert easy.get_state().preset == "fps"
    assert eng._fw2._led_effects.has_active_flash() is True
    assert vcm_calls == [("vcm_both", 60, 0.22)]

    # Entering yield immediately clears active Lightbar flash
    eng._fw2.on_enter_yield()
    assert eng._fw2._led_effects.has_active_flash() is False

    # Deferred R2 swap applies cleanly once user releases R2 below 16
    eng.set_mock_input(r2=45)
    assert easy.apply_preset("race")["r2_deferred"] is True
    assert easy.poll_pending_release() is False
    eng.set_mock_input(r2=0)
    assert easy.poll_pending_release() is True
    assert easy.get_status()["r2_deferred"] is False


@pytest.mark.unit
def test_task3_win32_tray_quiet_balloon_flags_and_p4_hijack_dedup(
    tmp_path: pathlib.Path,
) -> None:
    """Task 3: Win32TrayBackend quiet balloon flags + click + P4 hijack alert dedup."""
    import ctypes
    from types import SimpleNamespace

    from dualsense_bridge.audio.wasapi_com import AudioEndpointRoutingInfo, AudioRoutingSnapshot
    from dualsense_bridge.core._runtime._auto_chains import AutoAutomationChains
    from dualsense_bridge.core._runtime._tray_icon import NOTIFYICONDATAW
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.win32_tray import (
        NIF_INFO,
        NIIF_NOSOUND,
        NIIF_RESPECT_QUIET_TIME,
        NIIF_WARNING,
        NIM_MODIFY,
        NIN_BALLOONUSERCLICK,
        WM_TRAY_CALLBACK,
        WM_TRAY_NOTIFY,
        NullTrayBackend,
        TrayCallbacks,
        TrayState,
        Win32TrayBackend,
        Win32TrayLibs,
        WindowsTrayController,
    )
    from dualsense_bridge.transport.mock import MockDualSenseTransport

    posted: list[int] = []
    notify_calls: list[tuple[int, int, int, str, str]] = []
    clicked: list[str] = []

    def _post_msg(_h: object, m: int, _w: int, _l: int) -> int:
        posted.append(int(m))
        return 1

    def _shell_notify(msg: int, nid_ptr: object) -> int:
        nid = ctypes.cast(nid_ptr, ctypes.POINTER(NOTIFYICONDATAW)).contents  # type: ignore[arg-type]
        notify_calls.append(
            (int(msg), int(nid.uFlags), int(nid.dwInfoFlags), str(nid.szInfoTitle), str(nid.szInfo))
        )
        return 1

    fake_libs = Win32TrayLibs(
        user32=SimpleNamespace(PostMessageW=_post_msg),
        shell32=SimpleNamespace(Shell_NotifyIconW=_shell_notify),
        kernel32=SimpleNamespace(),
    )
    be = Win32TrayBackend(libs=fake_libs)
    be._hwnd, be._icon_added = 1234, True
    be._callbacks = TrayCallbacks(on_balloon_click=lambda: clicked.append("balloon"))
    assert be.show_notification(
        "Hijack C:\\Users\\Alice\\game.exe",
        "Switch default audio (serial: ABC123456)",
        level="warn",
    )
    assert posted == [WM_TRAY_NOTIFY]
    assert be._handle_tray_msg(fake_libs, WM_TRAY_NOTIFY, 0) is True
    assert len(notify_calls) == 1
    msg_id, flags, info_flags, title, body = notify_calls[0]
    assert msg_id == NIM_MODIFY and flags == NIF_INFO
    assert (info_flags & NIIF_RESPECT_QUIET_TIME) != 0
    assert (info_flags & NIIF_NOSOUND) != 0 and (info_flags & NIIF_WARNING) != 0
    assert "Alice" not in title and "ABC123456" not in body
    assert be._handle_tray_msg(fake_libs, WM_TRAY_CALLBACK, NIN_BALLOONUSERCLICK) is True
    assert clicked == ["balloon"]

    # P4 debounced conflicts + AUDIO_DEFAULT_HIJACK tray warning deduped once per session
    class _FakeHijackProbe:
        def list_running_process_names(self) -> frozenset[str]:
            return frozenset({"explorer.exe"})

        def find_steam_root(self) -> pathlib.Path | None:
            return None

        def inspect_audio_routing(self) -> AudioRoutingSnapshot:
            return AudioRoutingSnapshot(
                probe_available=True,
                default_render_console=AudioEndpointRoutingInfo(
                    label="Wireless Controller", is_dualsense=True
                ),
            )

    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_p4", explicit_mock=True)
    null_be = NullTrayBackend()
    tray = WindowsTrayController(backend=null_be)
    tray.start()
    try:
        chains = AutoAutomationChains(
            eng,
            prefs_path=tmp_path / "p4_prefs.json",
            tray_notifier=tray.show_notification,
            conflict_probe=_FakeHijackProbe(),
        )
        s1 = chains.evaluate_debounced_conflicts(now=100.0, force=True)
        assert s1["ready"] is False and len(null_be.notifications) == 1
        # Repeat forced evaluation in same session does NOT re-spam hijack balloon!
        s2 = chains.evaluate_debounced_conflicts(now=200.0, force=True)
        assert s2["ready"] is False and len(null_be.notifications) == 1
        assert chains.get_cached_conflicts()["ready"] is False
    finally:
        tray.stop()
    assert TrayState().active_label == "Default"


# ---------------------------------------------------------------------------
# Judge #275 & #276 Regression + >=95% Branch Coverage Tests
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-032")
@pytest.mark.unit
def test_judge_fixes_device_arrival_watcher_races_and_win32_enum_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#275-1 & #276-4: CM callback pinning, in-callback stop->start->stop, concurrent stop race."""
    import ctypes
    import sys
    import threading
    from types import SimpleNamespace

    from dualsense_bridge.transport import _win32_enum as we

    # 1. stop-inside-callback -> start(cb2) drains stale handles -> final stop (zero UAF/leak)
    live_handles: list[int] = []
    unregistered: list[int] = []
    next_h = [100]
    registered_cbs: list[object] = []

    def _reg(_flt: object, _ctx: int, cb_fn: object, out_ptr: object) -> int:
        next_h[0] += 1
        h = next_h[0]
        live_handles.append(h)
        registered_cbs.append(cb_fn)
        ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = h  # type: ignore[arg-type]
        return 0

    def _unreg(h: int) -> int:
        if h in live_handles:
            live_handles.remove(h)
        unregistered.append(h)
        return 0

    fake_cfg = SimpleNamespace(
        CM_Register_Notification=_reg, CM_Unregister_Notification=_unreg
    )
    w = we.DeviceArrivalWatcher(_platform="win32", _cfgmgr32_loader=lambda: fake_cfg)
    seen: list[str] = []
    in_cb_start_result: list[bool] = []

    in_cb_live: list[int] = []
    in_cb_pinned: list[bool] = []

    def _cb1(ev: str) -> None:
        seen.append(ev)
        w.stop()
        in_cb_start_result.append(w.start(lambda _e: None))
        in_cb_live.extend(live_handles)
        in_cb_pinned.append(first_cb_ref in w._pinned_cbs.values())

    assert w.start(_cb1) is True
    assert live_handles == [101, 102]
    first_cb_ref = w._cb_ref
    # Simulate CM notification firing on callback thread
    w._on_cm_notify(101, we._CM_TAG_HID, we._CM_NOTIFY_ACTION_ARRIVAL, None, 0)
    assert seen == ["hid_arrival"] and in_cb_start_result == [False]
    # Inside callback, deferred stop kept handles registered AND old cb_ref still pinned!
    assert in_cb_live == [101, 102] and in_cb_pinned == [True]
    # Callback while stopped returns 0 immediately
    assert w._on_cm_notify(101, we._CM_TAG_HID, we._CM_NOTIFY_ACTION_REMOVAL, None, 0) == 0
    # Restart off-callback completes deferred unregister [101, 102], drops old cb_ref, registers
    seen2: list[str] = []
    assert w.start(seen2.append) is True
    assert unregistered == [101, 102] and live_handles == [103, 104]
    assert first_cb_ref not in w._pinned_cbs.values()
    # Duplicate start while running updates callback & returns True
    assert w.start(lambda e: seen2.append(f"dup:{e}")) is True
    w._on_cm_notify(103, we._CM_TAG_AUDIO, we._CM_NOTIFY_ACTION_REMOVAL, None, 0)
    assert seen2 == ["dup:audio_render_removal"]
    # Callback raising exception is swallowed cleanly
    assert w.start(lambda _e: (_ for _ in ()).throw(RuntimeError("boom"))) is True
    assert w._on_cm_notify(103, we._CM_TAG_HID, we._CM_NOTIFY_ACTION_REMOVAL, None, 0) == 0
    w.stop()
    assert live_handles == [] and unregistered == [101, 102, 103, 104]
    assert w._pinned_cbs == {} and w._cb_ref is None

    # 2. Concurrent stop() while start() is inside CM_Register_Notification -> abort & zero leak!
    entered_reg = threading.Event()
    allow_reg = threading.Event()
    race_handles: list[int] = []
    race_unreg: list[int] = []

    def _blocking_reg(_flt: object, _ctx: int, _cb: object, out_ptr: object) -> int:
        h = 200 + len(race_handles) + 1
        race_handles.append(h)
        ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = h  # type: ignore[arg-type]
        if len(race_handles) == 1:
            entered_reg.set()
            allow_reg.wait(timeout=2.0)
        return 0

    def _race_unreg(h: int) -> int:
        race_unreg.append(h)
        return 0

    w_race = we.DeviceArrivalWatcher(
        _platform="win32",
        _cfgmgr32_loader=lambda: SimpleNamespace(
            CM_Register_Notification=_blocking_reg, CM_Unregister_Notification=_race_unreg
        ),
    )
    res_box: list[bool] = []
    th = threading.Thread(target=lambda: res_box.append(w_race.start(lambda _e: None)))
    th.start()
    assert entered_reg.wait(timeout=2.0)
    w_race.stop()
    allow_reg.set()
    th.join(timeout=2.0)
    assert res_box == [False]
    assert set(race_unreg) == set(race_handles) and w_race._pinned_cbs == {}

    # 3. Partial failure rollback + exception rollback + map/bind/probe branches
    fail_unreg: list[int] = []
    calls = [0]

    def _partial_fail(_flt: object, _ctx: int, _cb: object, out_ptr: object) -> int:
        calls[0] += 1
        if calls[0] == 1:
            ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 301  # type: ignore[arg-type]
            return 0
        return 19

    def _fail_unreg_fn(h: int) -> int:
        fail_unreg.append(h)
        return 0

    w_fail = we.DeviceArrivalWatcher(
        _platform="win32",
        _cfgmgr32_loader=lambda: SimpleNamespace(
            CM_Register_Notification=_partial_fail,
            CM_Unregister_Notification=_fail_unreg_fn,
        ),
    )
    assert w_fail.start(lambda _e: None) is False
    assert fail_unreg == [301] and w_fail._pinned_cbs == {}

    # Registration raising OSError on 2nd target rolls back 1st handle cleanly
    exc_unreg: list[int] = []
    exc_calls = [0]

    def _exc_reg(_flt: object, _ctx: int, _cb: object, out_ptr: object) -> int:
        exc_calls[0] += 1
        if exc_calls[0] == 1:
            ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 401  # type: ignore[arg-type]
            return 0
        raise OSError("cm failure")

    def _exc_unreg_fn(h: int) -> int:
        exc_unreg.append(h)
        return 0

    w_exc = we.DeviceArrivalWatcher(
        _platform="win32",
        _cfgmgr32_loader=lambda: SimpleNamespace(
            CM_Register_Notification=_exc_reg,
            CM_Unregister_Notification=_exc_unreg_fn,
        ),
    )
    assert w_exc.start(lambda _e: None) is False
    assert exc_unreg == [401] and w_exc._pinned_cbs == {}

    w_load_err = we.DeviceArrivalWatcher(
        _platform="win32", _cfgmgr32_loader=lambda: (_ for _ in ()).throw(OSError("no dll"))
    )
    assert w_load_err.start(lambda _e: None) is False

    assert we._map_cm_event(99, we._CM_NOTIFY_ACTION_ARRIVAL) is None
    assert we._map_cm_event(we._CM_TAG_HID, 99) is None
    assert we._map_cm_event(we._CM_TAG_HID, we._CM_NOTIFY_ACTION_REMOVAL) == "hid_removal"

    # _bind_cfgmgr32 missing WinDLL + _scan_usb_interface_markers / probe_ds5_dongle_status errors
    we._bind_cfgmgr32.cache_clear()
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    with pytest.raises(OSError, match="WinDLL"):
        we._bind_cfgmgr32()
    monkeypatch.undo()
    we._bind_cfgmgr32.cache_clear()

    monkeypatch.setattr(sys, "platform", "linux")
    assert we._scan_usb_interface_markers() == ()
    assert we.probe_ds5_dongle_status(usb_markers=()).connection_kind == "none"
    monkeypatch.undo()

    monkeypatch.setattr(
        we, "_get_cached_win32_hid_libs", lambda: (_ for _ in ()).throw(OSError("no setupapi"))
    )
    assert we._scan_usb_interface_markers() == ()
    assert we.probe_ds5_dongle_status(usb_markers=()).connection_kind == "none"
    monkeypatch.undo()

    # _scan_usb_interface_markers invalid handle & Pico VID match
    bad_setup = SimpleNamespace(
        setupapi=SimpleNamespace(SetupDiGetClassDevsW=lambda *_a: we._INVALID_HANDLE_VALUE)
    )
    monkeypatch.setattr(we, "_get_cached_win32_hid_libs", lambda: bad_setup)
    assert we._scan_usb_interface_markers() == ()
    monkeypatch.undo()

    enum_step = [0]
    destroyed = [0]

    def _fake_enum(*_a: object) -> int:
        enum_step[0] += 1
        return 1 if enum_step[0] == 1 else 0

    good_setup = SimpleNamespace(
        setupapi=SimpleNamespace(
            SetupDiGetClassDevsW=lambda *_a: 777,
            SetupDiEnumDeviceInterfaces=_fake_enum,
            SetupDiDestroyDeviceInfoList=lambda _h: destroyed.__setitem__(0, destroyed[0] + 1),
        )
    )
    monkeypatch.setattr(we, "_get_cached_win32_hid_libs", lambda: good_setup)
    monkeypatch.setattr(
        we, "_extract_interface_path", lambda *_a: r"\\?\usb#vid_2e8a&pid_0003#pico"
    )
    assert we._scan_usb_interface_markers() == (r"\\?\usb#vid_2e8a&pid_0003#pico",)
    assert destroyed == [1]


@allow_mock("WAIVER-031")
@pytest.mark.unit
def test_judge_fixes_live_stream_paused_reconnect_and_led_flash_wall_clock() -> None:
    """#276-2 & #276-5: _wait_paused preserves reconnecting & label; wall-clock flash expires."""
    from collections.abc import Sequence

    from dualsense_bridge.core.led_effects import DynamicLightbarController

    # #276-2: paused with reason='idle' + disconnect preserves reconnecting=True & non-Yielded label
    class _StubCap:
        endpoint_name = "Loopback"

        def open(self) -> None:
            return None

        @allow_mock("WAIVER-031")
        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            time.sleep(0.004)
            return [(0.05, -0.05)] * 64

        def close(self) -> None:
            return None

    class _StubRender:
        endpoint_name = "DualSense 4-ch WASAPI"

        def open(self) -> None:
            return None

        def write_frames(
            self,
            stereo_frames: Sequence[tuple[float, float]],
            vcm_frames: Sequence[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            return len(vcm_frames)

        def close(self) -> None:
            return None

    worker = LiveAudioHapticsWorker(
        capture_factory=_StubCap, usb_render_factory=_StubRender
    )
    try:
        worker.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
        assert _wait_until(lambda: worker.get_status().frames_processed > 0)
        worker.set_paused(True, reason="idle")
        assert _wait_until(lambda: worker.get_status().paused is True)
        worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        time.sleep(0.04)
        st_idle = worker.get_status()
        assert st_idle.paused is True and st_idle.pause_reason == "idle"
        assert st_idle.reconnecting is True
        assert "(Yielded)" not in st_idle.render_endpoint

        # Yield pause DOES label '(Yielded)'
        worker.set_paused(True, reason="native_usb_yield")
        assert _wait_until(lambda: "(Yielded)" in worker.get_status().render_endpoint)
        assert worker.get_status().reconnecting is True
    finally:
        worker.stop()

    # #276-5: Wall-clock trigger_mode_flash expires in has_active_flash(now=None) without tick()
    led = DynamicLightbarController()
    res = led.trigger_mode_flash("fps", duration_s=0.05)
    assert res.active is True and led.has_active_flash() is True
    time.sleep(0.08)
    assert led.has_active_flash() is False


@allow_mock("WAIVER-032")
@pytest.mark.unit
def test_judge_fixes_auto_chains_p1_p2_p3_prefs_and_lifecycle(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#275-2 & #276-1/#276-3/#276-6: Prefs safety, P1 yield-resume, P2/P3 guards, lifecycle."""
    from types import SimpleNamespace

    from dualsense_bridge.audio._session_probe import ActiveAudioSession
    from dualsense_bridge.core._runtime import _auto_chains as ac
    from dualsense_bridge.core._runtime import _hid_async as ha
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.game_detector import GameMetadata
    from dualsense_bridge.paths import default_catalogs_dir
    from dualsense_bridge.telemetry.receivers import TelemetryManager
    from dualsense_bridge.transport.base import DeviceInfo
    from dualsense_bridge.transport.mock import MockDualSenseTransport

    # #276-1: Default prefs path lives under default_catalogs_dir(), NOT repo root!
    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng = DualSenseWorkbenchEngine(
        mock_tx,
        profile_dir=tmp_path / "p_judge",
        telemetry_manager=TelemetryManager(
            forza_port=0, f1_port=0, beamng_port=0, codemasters_port=0
        ),
        os_build=26100,
    )
    default_chains = ac.AutoAutomationChains(eng)
    assert default_chains._prefs_file() == default_catalogs_dir() / "easy_prefs.json"

    # Corrupt UTF-8, >64 KiB oversized, non-dict JSON, invalid game_id entries never crash __init__
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    assert not ac.AutoAutomationChains(eng, prefs_path=bad_utf8).get_dismissed_mod_suggestions()

    oversized = tmp_path / "oversized.json"
    oversized.write_text("x" * 70_000, encoding="utf-8")
    assert not ac.AutoAutomationChains(eng, prefs_path=oversized).get_dismissed_mod_suggestions()

    mixed_json = tmp_path / "mixed.json"
    mixed_json.write_text(
        '{"dismissed_mod_suggestions": ["good_id", "", "bad/id!", 123]}', encoding="utf-8"
    )
    mixed_res = ac.AutoAutomationChains(eng, prefs_path=mixed_json).get_dismissed_mod_suggestions()
    assert mixed_res == frozenset({"good_id"})

    nondict_json = tmp_path / "nondict.json"
    nondict_json.write_text('["not-a-dict"]', encoding="utf-8")
    assert not ac.AutoAutomationChains(eng, prefs_path=nondict_json).get_dismissed_mod_suggestions()

    # Nested missing parent dir is auto-created by atomic_write_text without error!
    nested_prefs = tmp_path / "nested" / "sub" / "easy_prefs.json"
    c_nested = ac.AutoAutomationChains(eng, prefs_path=nested_prefs)
    assert c_nested.dismiss_mod_suggestion("cyberpunk_2077") is True
    assert nested_prefs.exists()
    with pytest.raises(ValueError):
        ac._sanitize_game_id(123)
    with pytest.raises(ValueError):
        ac._sanitize_game_id("../escape")

    # Helper branches: resolve_telemetry_source & is_emulator_active
    assert ac.resolve_telemetry_source(None, "unknown.exe") is None
    g_exe_hint = SimpleNamespace(
        game_id="custom_race",
        telemetry_source="",
        exe_names=("f1_24.exe",),
        passthrough_mode="profile",
    )
    assert ac.resolve_telemetry_source(g_exe_hint, None) == "f1"
    g_tel_hint = SimpleNamespace(
        game_id="euro_truck_sim_2", telemetry_source="", exe_names=(), passthrough_mode="telemetry"
    )
    assert ac.resolve_telemetry_source(g_tel_hint, None) == "scs"
    g_no_tel = SimpleNamespace(
        game_id="puzzle_game", telemetry_source="", exe_names=(), passthrough_mode="profile"
    )
    assert ac.resolve_telemetry_source(g_no_tel, None) is None
    assert ac.is_emulator_active(SimpleNamespace(passthrough_mode="dsu"), None) is True
    assert ac.is_emulator_active(None, "explorer.exe", frozenset({"ryujinx.exe"})) is True

    @allow_mock("WAIVER-032")
    async def _run_async() -> None:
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
        sessions_box: list[tuple[ActiveAudioSession, ...]] = [
            (ActiveAudioSession(pid=4242, exe_name="Teams.exe", peak=0.7, muted=False),)
        ]
        chains = ac.AutoAutomationChains(
            eng,
            prefs_path=tmp_path / "run_prefs.json",
            session_lister=lambda **_kw: sessions_box[0],
            hid_enumerator=lambda: [
                DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6#1", 0x054C, 0x0CE6, "DS5", "usb")
            ],
            allow_mock=True,
        )
        # set_tray_notifier with raising callback swallows cleanly
        chains.set_tray_notifier(lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("tray err")))
        assert chains._notify_tray("k1", "t", "m") is False
        assert chains.get_active_mod_suggestion() is None

        try:
            # #276-3 P1: yield pause -> yield exit MUST resume haptics ('auto_resumed')!
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=False, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
                )
                == "auto_started"
            )
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=True, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
                )
                == "yield_paused"
            )
            assert eng.get_live_haptics_status().pause_reason == "native_usb_yield"
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=False, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
                )
                == "auto_resumed"
            )
            assert eng.get_live_haptics_status().paused is False
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=False, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
                )
                == "steady"
            )
            # Eco pauses, repeat eco is idle_noop
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=False, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=True,
                )
                == "auto_paused"
            )
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=False, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=True,
                )
                == "idle_noop"
            )
            assert (
                chains.evaluate_p1_haptics(
                    active_game=game_rdr2, yield_active=False, connected=True,
                    is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
                )
                == "auto_resumed"
            )

            # #275-2 P2: NEVER attach to background Teams.exe when no game context!
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=None, fg_pid=999, fg_exe="explorer.exe",
                    yield_active=False, is_mock=True, now=10.0, auto_adapt=True,
                )
                is None
            )
            # auto_adapt=False returns None immediately
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=game_rdr2, fg_pid=4242, fg_exe="Teams.exe",
                    yield_active=False, is_mock=True, now=20.0, auto_adapt=False,
                )
                is None
            )
            # Game exe match in active_game attaches, throttle returns cached PID, repeat skips
            sessions_box[0] = (
                ActiveAudioSession(pid=8888, exe_name="rdr2.exe", peak=0.8, muted=False),
            )
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=game_rdr2, fg_pid=111, fg_exe="explorer.exe",
                    yield_active=False, is_mock=True, now=30.0, auto_adapt=True,
                )
                == 8888
            )
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=game_rdr2, fg_pid=111, fg_exe="explorer.exe",
                    yield_active=False, is_mock=True, now=30.5, auto_adapt=True,
                )
                == 8888
            )
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=game_rdr2, fg_pid=111, fg_exe="explorer.exe",
                    yield_active=False, is_mock=True, now=35.0, auto_adapt=True,
                )
                == 8888
            )
            # Manual override blocks P2 even when foreground matches!
            chains.notify_manual_haptics(running=True)
            assert (
                chains.evaluate_p2_audio_session(
                    active_game=game_rdr2, fg_pid=8888, fg_exe="rdr2.exe",
                    yield_active=False, is_mock=True, now=40.0, auto_adapt=True,
                )
                is None
            )
            chains.reset_manual_haptics_override()

            # P2 maybe_scan_secondary_pads (skipped, throttled, forced, error)
            assert not chains.maybe_scan_secondary_pads(yield_active=True, is_mock=False, now=1.0)
            assert chains.maybe_scan_secondary_pads(yield_active=False, is_mock=False, now=10.0)
            assert not chains.maybe_scan_secondary_pads(
                yield_active=False, is_mock=False, now=12.0
            )
            monkeypatch.setattr(
                eng, "scan_controllers", lambda: (_ for _ in ()).throw(OSError("scan fail"))
            )
            assert chains.maybe_scan_secondary_pads(
                yield_active=False, is_mock=False, now=25.0, force=True
            ) is False
            monkeypatch.undo()

            # #276-3 P3: Manual telemetry MUST NOT be clobbered or stopped on game exit!
            await eng.start_telemetry()
            manual_ports = set(eng._telemetry.bound_ports.keys())
            assert len(manual_ports) >= 2
            res_manual = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="ForzaHorizon5.exe", auto_adapt=True
            )
            assert res_manual["telemetry_source"] is None
            assert set(eng._telemetry.bound_ports.keys()) == manual_ports
            await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="explorer.exe", auto_adapt=True
            )
            assert eng._telemetry.is_running is True
            await eng.stop_telemetry()

            # #276-3 P3: Flipping auto_adapt True -> False stops auto-owned telemetry AND DSU!
            import socket

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _s:
                _s.bind(("127.0.0.1", 0))
                free_dsu = int(_s.getsockname()[1])
            p3_on = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="ForzaHorizon5.exe",
                running_exes=frozenset({"cemu.exe"}), auto_adapt=True, dsu_port=free_dsu,
            )
            assert p3_on["telemetry_source"] == "forza" and p3_on["dsu_auto_started"] is True
            p3_off = await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="ForzaHorizon5.exe",
                running_exes=frozenset({"cemu.exe"}), auto_adapt=False, dsu_port=free_dsu,
            )
            assert p3_off["telemetry_source"] is None and p3_off["dsu_auto_started"] is False
            assert eng._telemetry.is_running is False and eng.get_dsu_status()["running"] is False

            # P4 conflict debounce cache hit + mod suggestion getter
            c1 = chains.evaluate_debounced_conflicts(now=100.0, force=True)
            c2 = chains.evaluate_debounced_conflicts(now=103.0, force=False)
            assert c1 == c2
            chains.evaluate_mod_suggestion(
                active_game=game_rdr2, mod_catalog=ModCatalog(), installed_mod_ids=frozenset()
            )
            assert chains.get_active_mod_suggestion() is not None
            chains.dismiss_mod_suggestion("rdr2")
            assert chains.get_active_mod_suggestion() is None

            # Watcher start/stop + on_engine_start / on_engine_stop / on_engine_tick hotplug+hijack
            stopped_watchers: list[str] = []

            class _FakeW:
                def __init__(self, tag: str) -> None:
                    self._tag = tag

                def start(self, _cb: object) -> bool:
                    return True

                def stop(self) -> None:
                    stopped_watchers.append(self._tag)

            monkeypatch.setattr(ac, "DeviceArrivalWatcher", lambda: _FakeW("dev"))
            monkeypatch.setattr(ac._sp, "DefaultAudioHijackWatcher", lambda: _FakeW("hijack"))
            chains.start_watchers()
            chains.start_watchers()  # idempotent
            chains.stop_watchers()
            assert stopped_watchers == ["dev", "hijack"]

            eng._auto_chains = chains
            hotplug_called = [0]

            async def _fake_reconn() -> bool:
                hotplug_called[0] += 1
                return True

            monkeypatch.setattr(eng, "_try_hotplug_reconnect", _fake_reconn)
            monkeypatch.setattr(eng._policy, "effective_connection_mode", lambda _tx: "bluetooth")
            chains._hotplug_wakeup.set()
            chains._hijack_wakeup.set()
            await ac.on_engine_tick(eng, detect_counter=30)
            assert hotplug_called == [1]
            assert not chains._hotplug_wakeup.is_set() and not chains._hijack_wakeup.is_set()
            await ac.on_engine_tick(eng, detect_counter=1)

            # #276-3: start_engine_lifecycle error rollback & _stop_fallback call on_engine_stop!
            stop_hits = [0]
            monkeypatch.setattr(ac, "on_engine_start", lambda _h: None)
            monkeypatch.setattr(
                ac, "on_engine_stop", lambda _h: stop_hits.__setitem__(0, stop_hits[0] + 1)
            )
            def _fail_create_task(coro: object, **_k: object) -> object:
                if callable(close_fn := getattr(coro, "close", None)):
                    close_fn()
                raise RuntimeError("fail")

            monkeypatch.setattr(asyncio, "create_task", _fail_create_task)
            with pytest.raises(RuntimeError, match="fail"):
                await ha.start_engine_lifecycle(eng, 60.0)
            assert stop_hits == [1]
            ha._stop_fallback(eng, getattr(eng, "_fw3", None))
            assert stop_hits == [2]
        finally:
            monkeypatch.undo()
            eng.stop_live_haptics()
            await eng.stop_telemetry()
            await eng.stop_dsu()

    asyncio.run(_run_async())


@allow_mock("WAIVER-032")
@pytest.mark.unit
def test_session_probe_and_easy_preset_full_branch_coverage(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#276-6: Cover remaining error/edge branches in _session_probe.py and _easy_preset.py."""
    import ctypes
    import sys
    from types import SimpleNamespace

    from dualsense_bridge.audio import _session_probe as sp
    from dualsense_bridge.audio import process_loopback as pl
    from dualsense_bridge.audio import wasapi_com as wc
    from dualsense_bridge.core._runtime import _easy_preset as ep
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.protocol.triggers import TriggerEffect
    from dualsense_bridge.transport.mock import MockDualSenseTransport

    # --- _session_probe.py ---
    s0 = sp.ActiveAudioSession(pid=101, exe_name="game.exe", peak=0.12345, muted=False)
    assert s0.to_dict() == {"pid": 101, "exe_name": "game.exe", "peak": 0.1235, "muted": False}

    # Fake COM vtable covering every branch of _qi_scalar, _probe_session, _enum_sessions, list_*
    # Session pointers:
    # 1001: inactive (state=0)
    # 1002: QI Control2 fails
    # 1003: IsSystemSounds == S_OK
    # 1004: PID == 4 (filtered)
    # 1005: active PID 500 peak=0.4 muted=True
    # 1006: duplicate PID 500 peak=0.9 muted=False (merges to peak=0.9 muted=False)
    # 1007: null entry from GetSession
    fail_mode = {"ep_dev": False, "mgr": False, "se": False, "cnt": False, "co_fail": False}

    def _fake_vtable(ptr: int, slot: int, *_a: object) -> Callable[..., int]:
        if ptr == 100 and slot == 4:  # IMMDeviceEnumerator::GetDefaultAudioEndpoint
            def _get_dev(_p: int, _f: int, _r: int, out_p: object) -> int:
                if fail_mode["ep_dev"]:
                    return sp._E_FAIL
                ctypes.cast(out_p, sp._P_VP).contents.value = 200  # type: ignore[arg-type]
                return 0
            return _get_dev
        if ptr == 200 and slot == 3:  # IMMDevice::Activate -> IAudioSessionManager2
            def _act(_p: int, _iid: object, _ctx: int, _pp: object, out_p: object) -> int:
                if fail_mode["mgr"]:
                    return sp._E_FAIL
                ctypes.cast(out_p, sp._P_VP).contents.value = 300  # type: ignore[arg-type]
                return 0
            return _act
        if ptr == 300 and slot == 5:  # GetSessionEnumerator
            def _get_se(_p: int, out_p: object) -> int:
                if fail_mode["se"]:
                    return sp._E_FAIL
                ctypes.cast(out_p, sp._P_VP).contents.value = 400  # type: ignore[arg-type]
                return 0
            return _get_se
        if ptr == 400 and slot == 3:  # GetCount
            def _get_cnt(_p: int, out_c: object) -> int:
                if fail_mode["cnt"]:
                    return sp._E_FAIL
                ctypes.cast(out_c, ctypes.POINTER(ctypes.c_int)).contents.value = 7  # type: ignore[arg-type]
                return 0
            return _get_cnt
        if ptr == 400 and slot == 4:  # GetSession
            ptrs = [1001, 1002, 1003, 1004, 1005, 1006, 0]
            def _get_s(_p: int, idx: int, out_p: object) -> int:
                ctypes.cast(out_p, sp._P_VP).contents.value = ptrs[idx]  # type: ignore[arg-type]
                return 0
            return _get_s
        if 1001 <= ptr <= 1006 and slot == 3:  # GetState
            def _st(_p: int, out_s: object) -> int:
                ctypes.cast(out_s, ctypes.POINTER(ctypes.c_int)).contents.value = (  # type: ignore[arg-type]
                    0 if ptr == 1001 else 1
                )
                return 0
            return _st
        if 1001 <= ptr <= 1006 and slot == 0:  # QueryInterface
            def _qi(_p: int, riid_p: object, out_p: object) -> int:
                raw = ctypes.string_at(ctypes.addressof(riid_p._obj), 16)  # type: ignore[attr-defined]
                if raw == sp.IID_IAUDIO_SESSION_CONTROL2.to_bytes():
                    if ptr == 1002:
                        return sp._E_NOINTERFACE
                    ctypes.cast(out_p, sp._P_VP).contents.value = ptr + 1000  # type: ignore[arg-type]
                    return 0
                if raw == sp.IID_IAUDIO_METER_INFORMATION.to_bytes():
                    if ptr == 1005:
                        return sp._E_NOINTERFACE  # exercises _qi_scalar QI-None branch
                    ctypes.cast(out_p, sp._P_VP).contents.value = ptr + 2000  # type: ignore[arg-type]
                    return 0
                if raw == sp.IID_ISIMPLE_AUDIO_VOLUME.to_bytes():
                    ctypes.cast(out_p, sp._P_VP).contents.value = ptr + 3000  # type: ignore[arg-type]
                    return 0
                return sp._E_NOINTERFACE
            return _qi
        if 2001 <= ptr <= 2006 and slot == 15:  # IsSystemSoundsSession
            return lambda _p: 0 if ptr == 2003 else 1
        if 2001 <= ptr <= 2006 and slot == 14:  # GetProcessId
            def _pid(_p: int, out_pid: object) -> int:
                val = 4 if ptr == 2004 else 500
                ctypes.cast(out_pid, ctypes.POINTER(ctypes.c_uint32)).contents.value = val  # type: ignore[arg-type]
                return 0
            return _pid
        if 3001 <= ptr <= 3006 and slot == 3:  # GetPeakValue
            def _pk(_p: int, out_pk: object) -> int:
                ctypes.cast(out_pk, ctypes.POINTER(ctypes.c_float)).contents.value = 0.9  # type: ignore[arg-type]
                return 0
            return _pk
        if 4001 <= ptr <= 4006 and slot == 6:  # GetMute
            def _mu(_p: int, out_mu: object) -> int:
                ctypes.cast(out_mu, ctypes.POINTER(ctypes.c_int)).contents.value = (  # type: ignore[arg-type]
                    1 if ptr == 4005 else 0
                )
                return 0
            return _mu
        return lambda *_args: sp._E_FAIL

    fake_ole = SimpleNamespace(
        CoInitializeEx=lambda *_a: sp._E_FAIL if fail_mode["co_fail"] else 0,
        CoUninitialize=lambda: None,
    )
    monkeypatch.setattr(wc, "_create_device_enumerator", lambda _o: 100)
    monkeypatch.setattr(
        pl,
        "enumerate_audio_candidate_processes",
        lambda **_kw: (SimpleNamespace(pid=500, exe_name="hero.exe"),),
    )
    res = sp.list_active_audio_sessions(
        _platform="win32", _ole32_loader=lambda: fake_ole,
        _vtable_resolver=_fake_vtable, _releaser=lambda _p: None,
    )
    assert len(res) == 1 and res[0].pid == 500 and res[0].muted is False and res[0].peak > 0.8

    # Error branches in list_active_audio_sessions & _enum_sessions (HW-013: fatal CoInit aborts)
    for key in ("ep_dev", "mgr", "se", "cnt", "co_fail"):
        fail_mode[key] = True
        out = sp.list_active_audio_sessions(
            _platform="win32", _ole32_loader=lambda: fake_ole,
            _vtable_resolver=_fake_vtable, _releaser=lambda _p: None,
        )
        assert out == ()
        fail_mode[key] = False
    # RPC_E_CHANGED_MODE is non-fatal (COM already initialized on thread) and must still proceed
    changed_ole = SimpleNamespace(
        CoInitializeEx=lambda *_a: wc.RPC_E_CHANGED_MODE,
        CoUninitialize=lambda: None,
    )
    out_changed = sp.list_active_audio_sessions(
        _platform="win32", _ole32_loader=lambda: changed_ole,
        _vtable_resolver=_fake_vtable, _releaser=lambda _p: None,
    )
    assert len(out_changed) == 1 and out_changed[0].pid == 500

    monkeypatch.setattr(pl, "enumerate_audio_candidate_processes", lambda **_kw: ())
    assert sp.list_active_audio_sessions(_platform="win32") == ()
    monkeypatch.setattr(
        pl, "enumerate_audio_candidate_processes", lambda **_kw: (_ for _ in ()).throw(OSError("x"))
    )
    assert sp.list_active_audio_sessions(_platform="win32") == ()
    monkeypatch.undo()

    # _nt_qi / _ImmNotifyComObj / _NT_CBS all slots & edge cases
    sigs: list[str] = []
    cli = sp._ImmNotifyComObj(lambda k: sigs.append(k))
    ppv = ctypes.c_void_p(0)
    ppv_addr = ctypes.addressof(ppv)
    iid_addr = ctypes.addressof(sp.IID_IMM_NOTIFICATION_CLIENT)
    bad_guid = wc.make_guid(1, 2, 3, (0, 0, 0, 0, 0, 0, 0, 0))
    assert sp._nt_qi(cli.com_ptr, iid_addr, 0) == sp._E_POINTER
    assert sp._nt_qi(cli.com_ptr, 0, ppv_addr) == sp._E_POINTER
    assert sp._nt_qi(999999, iid_addr, ppv_addr) == sp._E_FAIL
    assert sp._nt_qi(cli.com_ptr, ctypes.addressof(bad_guid), ppv_addr) == sp._E_NOINTERFACE
    assert sp._nt_qi(cli.com_ptr, iid_addr, ppv_addr) == sp._S_OK
    assert ppv.value == cli.com_ptr
    assert cli.release() == 1
    assert sp._NT_CBS[3](cli.com_ptr, 0, 1) == sp._S_OK
    assert sp._NT_CBS[6](cli.com_ptr, 0, 0, 0) == sp._S_OK
    assert sigs == ["device_state_changed", "default_device_changed"]
    assert cli.release() == 0
    assert cli.add_ref() == 0
    # After release to 0, signal is ignored and QI returns E_FAIL
    assert cli.signal("late") == sp._S_OK and len(sigs) == 2
    assert sp._nt_qi(cli.com_ptr, iid_addr, ppv_addr) == sp._E_FAIL
    # Callback raising inside signal is swallowed
    cli_err = sp._ImmNotifyComObj(lambda _k: (_ for _ in ()).throw(RuntimeError("cb err")))
    assert cli_err.signal("default_device_changed") == sp._S_OK
    cli_err.release()

    # DefaultAudioHijackWatcher: duplicate start, error start, stop-in-callback, on_change=None
    reg_cli_ptr = [0]

    def _hw_vt(ptr: int, slot: int, *_a: object) -> Callable[..., int]:
        if slot == 6:
            def _r(_p: int, c_ptr: int) -> int:
                reg_cli_ptr[0] = c_ptr
                return 0
            return _r
        return lambda *_args: 0

    monkeypatch.setattr(wc, "_create_device_enumerator", lambda _o: 100)
    hw = sp.DefaultAudioHijackWatcher(
        _platform="win32", _ole32_loader=lambda: fake_ole,
        _vtable_resolver=_hw_vt, _releaser=lambda _p: None,
    )
    assert hw.start(None) is True
    assert hw.start(None) is True  # already running
    sp._sig(reg_cli_ptr[0], "default_device_changed")
    assert hw.changed_event.is_set()
    hw.stop()

    hw_fail = sp.DefaultAudioHijackWatcher(
        _platform="win32", _ole32_loader=lambda: (_ for _ in ()).throw(OSError("no ole")),
        _releaser=lambda _p: None,
    )
    assert hw_fail.start() is False
    hw_fail.stop()
    monkeypatch.undo()

    # --- _easy_preset.py ---
    with pytest.raises(TypeError):
        ep.scale_trigger_effect("not_effect", 50)  # type: ignore[arg-type]
    assert ep.scale_trigger_effect(TriggerEffect(mode="off"), 80).mode == "off"
    with pytest.raises(ValueError):
        ep._require_preset("invalid")
    with pytest.raises(ValueError):
        ep._require_bool("auto_adapt", "yes")
    with pytest.raises(ValueError):
        ep._validate_now(True, lambda: 1.0)
    with pytest.raises(ValueError):
        ep._validate_now(float("nan"), lambda: 1.0)
    assert ep._validate_now(None, lambda: 42.5) == 42.5

    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_ep", explicit_mock=True)
    ctrl = ep.EasyPresetController(eng, clock=lambda: 500.0)
    assert ctrl.cycle_preset(-1)["preset"] == "eco"
    assert ctrl.adjust_haptics_strength(500)["haptics_strength_pct"] == 100
    assert ctrl.adjust_haptics_strength(-500)["haptics_strength_pct"] == 0
    assert ctrl.apply_preset(auto_adapt=False)["auto_adapt"] is False
    # Deferred R2 when preset == 'auto' invokes clear_manual_override on release
    eng.set_mock_input(r2=50)
    assert ctrl.apply_preset("auto")["r2_deferred"] is True
    eng.set_mock_input(r2=0)
    assert ctrl.poll_pending_release() is True
    assert ctrl.poll_pending_release() is False
    assert ctrl.run_feel_test()["triggered"] is True

    # Autostart edge & error branches
    for bad_port in (0, 70000, True):
        with pytest.raises(ValueError):
            ep.build_autostart_command(port=bad_port)
    for bad_exe in ("", 'C:\\bad"path.exe', "bad\nexe"):
        with pytest.raises(ValueError):
            ep.build_autostart_command(executable=bad_exe)
    assert "-m dualsense_bridge" not in ep.build_autostart_command(
        executable="C:\\app\\dsb.exe", frozen=True
    )
    assert "-m dualsense_bridge" in ep.build_autostart_command(
        executable="C:\\py\\python.exe", frozen=False
    )
    assert ep.get_autostart_enabled(_platform="linux") is False
    assert ep.set_autostart_enabled(True, _platform="linux") is False
    with pytest.raises(ValueError):
        ep.set_autostart_enabled("yes", _platform="win32")  # type: ignore[arg-type]

    class _ErrWinreg:
        HKEY_CURRENT_USER = 1
        KEY_READ = 2
        KEY_SET_VALUE = 4
        REG_SZ = 1

        def OpenKey(self, *_a: object) -> object:  # noqa: N802
            raise OSError("denied")

        def CreateKey(self, *_a: object) -> object:  # noqa: N802
            raise OSError("denied")

    assert ep.get_autostart_enabled(_platform="win32", _winreg_mod=_ErrWinreg()) is False
    with pytest.raises(OSError):
        ep.set_autostart_enabled(True, _platform="win32", _winreg_mod=_ErrWinreg())
    if sys.platform == "win32":
        assert ep._load_winreg(None) is not None
