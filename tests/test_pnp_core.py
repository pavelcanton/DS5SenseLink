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

