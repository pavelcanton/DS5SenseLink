"""Stage 2A Tier-1 regression suite for lane L2B_CORE_RUNTIME_ENGINE (34 specs + extras)."""

from __future__ import annotations

import asyncio
import json
import pathlib
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, cast

import pytest

from dualsense_bridge.audio import _session_probe as _sp
from dualsense_bridge.audio._wasapi_capture import CaptureSource
from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker, LiveHapticsStatus
from dualsense_bridge.audio.wasapi_com import AudioRoutingSnapshot
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _config_backup as _cb
from dualsense_bridge.core._runtime import _easy_prefs as _eprefs
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _engine_audio as _ea
from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime import _fw2_runtime as _fw2
from dualsense_bridge.core._runtime import _fw3_runtime as _fw3
from dualsense_bridge.core._runtime import _hid_async as _hid
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core._runtime import _profile_overrides as _po
from dualsense_bridge.core._runtime import _subscribers as _sub
from dualsense_bridge.core._runtime import _tray_icon as _ti
from dualsense_bridge.core._runtime import _trigger_rules as _tr
from dualsense_bridge.core._runtime import _yield_policy as _yp
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameDetector, GameMetadata
from dualsense_bridge.core.profiles import (
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
)
from dualsense_bridge.core.recorder import RecordingFrame, TriggerRecording
from dualsense_bridge.core.win32_tray import (
    WM_TRAY_UPDATE,
    TrayCallbacks,
    TrayState,
    Win32TrayBackend,
    Win32TrayLibs,
    WindowsTrayController,
)
from dualsense_bridge.protocol.constants import DUALSENSE_PID, SONY_VID
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport


class _StaticFgProbe:
    def __init__(self, fg: ForegroundProcess | None = None) -> None:
        self.fg = fg

    def get_foreground_process(self) -> ForegroundProcess | None:
        return self.fg

    def get_foreground_exe(self) -> str | None:
        return self.fg.exe_name if self.fg is not None else None


class _FakePhysicalTransport:
    """Real in-memory non-Mock ControllerTransport for physical USB/BT lifecycle tests."""

    def __init__(
        self,
        mode: ConnectionMode = "usb",
        *,
        connected: bool = True,
        path: str = "hid://ds5-phys-1",
    ) -> None:
        self._info = DeviceInfo(
            path=path,
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            product_name="DualSense Wireless Controller",
            connection_mode=mode,
            serial="DS5PHYS0001",
            mac_address="AA:BB:CC:DD:EE:FF" if mode == "bluetooth" else "",
        )
        self._connected = connected
        self.sent: list[OutputCommand] = []
        self.sent_raw: list[bytes] = []
        self.closed_count = 0
        self.open_count = 0
        self.feature05_calls = 0
        self.on_open: Callable[[], None] | None = None
        self.on_send: Callable[[OutputCommand], None] | None = None
        self.next_input: InputState | None = None
        self._is_conn_hook: Callable[[], bool] | None = None

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        if self._is_conn_hook is not None:
            return self._is_conn_hook()
        return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def open(self) -> None:
        if self.on_open is not None:
            self.on_open()
        self._connected = True
        self.open_count += 1

    def close(self) -> None:
        self._connected = False
        self.closed_count += 1

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        _ = timeout_ms
        inp = self.next_input
        self.next_input = None
        return inp

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        _ = max_drain
        return self.read_input(timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        if not self._connected:
            raise OSError("HID device is not open")
        if self.on_send is not None:
            self.on_send(command)
        self.sent.append(command)
        raw = (
            build_bt_output_report(command, seq=len(self.sent) & 0x0F)
            if self._info.connection_mode == "bluetooth"
            else build_usb_output_report(command)
        )
        self.sent_raw.append(raw)
        return raw

    def _get_feature_report_overlapped(self, report_id: int, min_len: int) -> bytes | None:
        _ = min_len
        if report_id == 0x05:
            self.feature05_calls += 1
        return None


class _FakeRegKey:
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def __enter__(self) -> _FakeRegKey:
        return self

    def __exit__(self, *_a: object) -> None:
        return None


class _FakeWinReg:
    HKEY_CURRENT_USER = 1
    KEY_READ = 1
    KEY_SET_VALUE = 2
    REG_SZ = 1

    def __init__(self, run_cmd: str, approved: bytes | None = None) -> None:
        self._run_cmd = run_cmd
        self._approved = approved
        cast(Any, self).OpenKey = self._open_key
        cast(Any, self).QueryValueEx = self._query_value_ex

    def _open_key(self, _root: int, subkey: str, _res: int = 0, _acc: int = 0) -> _FakeRegKey:
        if subkey == _ep.AUTOSTART_REG_PATH:
            return _FakeRegKey({_ep.AUTOSTART_VALUE_NAME: self._run_cmd})
        if subkey == _ep.STARTUP_APPROVED_REG_PATH and self._approved is not None:
            return _FakeRegKey({_ep.AUTOSTART_VALUE_NAME: self._approved})
        raise FileNotFoundError(subkey)

    def _query_value_ex(self, key: _FakeRegKey, name: str) -> tuple[Any, int]:
        if name not in key._data:
            raise FileNotFoundError(name)
        return key._data[name], self.REG_SZ


class _CountingConflictProbe:
    def __init__(self) -> None:
        self.calls = 0

    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        return AudioRoutingSnapshot()

    def list_running_process_names(self) -> frozenset[str]:
        self.calls += 1
        return frozenset({"explorer.exe"})

    def find_steam_root(self) -> pathlib.Path | None:
        return None


def _make_engine(
    tmp_path: pathlib.Path,
    *,
    wire_mode: ConnectionMode = "usb",
    explicit_mock: bool = True,
    os_build: int = 22621,
    detector: GameDetector | None = None,
    open_tx: bool = True,
) -> tuple[DualSenseWorkbenchEngine, MockDualSenseTransport]:
    tx = MockDualSenseTransport(wire_mode=wire_mode)
    if open_tx:
        tx.open()
    eng = DualSenseWorkbenchEngine(
        tx,
        profile_dir=tmp_path / "profiles",
        game_detector=detector,
        os_build=os_build,
        explicit_mock=explicit_mock,
    )
    return eng, tx


# =====================================================================
# BUG-022: set_manual_pause(True) stops active rumble & clears _motors_active
# =====================================================================
@pytest.mark.unit
def test_bug_022_manual_pause_stops_active_rumble_and_clears_motors(
    tmp_path: pathlib.Path,
) -> None:
    eng, tx = _make_engine(tmp_path)
    weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
    eng.apply_manual_command(
        OutputCommand(left_trigger=weapon, motor_left=200, motor_right=180, enable_rumble=True)
    )
    assert eng._motors_active is True

    eng.set_manual_pause(True)
    last_cmd = tx.sent_reports[-1].command
    assert last_cmd.left_trigger is not None and last_cmd.left_trigger.mode == "off"
    assert last_cmd.right_trigger is not None and last_cmd.right_trigger.mode == "off"
    assert last_cmd.enable_rumble is True
    assert last_cmd.motor_left == 0 and last_cmd.motor_right == 0
    assert eng._motors_active is False
    assert eng._last_sent_command == last_cmd


# =====================================================================
# BUG-033: _auto_chains P2 denied reset, now=, id sanitization, ignored_exes, auto_profile gate
# =====================================================================
@pytest.mark.unit
def test_bug_033_auto_chains_p2_denied_sanitization_ignored_exes_and_auto_profile_gate(
    tmp_path: pathlib.Path,
) -> None:
    # (1) M11B-004: P2 denied attached PID calls configure_process_loopback(None) & honors now=
    eng, _ = _make_engine(tmp_path / "p2a", os_build=22621)
    eng.start_live_haptics("mock")
    try:
        cfg_calls: list[int | None] = []
        orig_cfg = eng.configure_process_loopback

        def _spy_cfg(pid: int | None, **kw: Any) -> dict[str, Any]:
            cfg_calls.append(pid)
            return orig_cfg(pid, **kw)

        cast(Any, eng).configure_process_loopback = _spy_cfg
        sess = _sp.ActiveAudioSession(pid=1234, exe_name="game.exe", peak=0.7, muted=False)
        chains = _ac.AutoAutomationChains(
            eng,
            prefs_path=tmp_path / "p2a" / "easy_prefs.json",
            session_lister=lambda **_kw: (sess,),
            pid_alive_fn=lambda _p: True,
            allow_mock=True,
        )
        assert chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=1234, fg_exe="game.exe",
            yield_active=False, is_mock=True, now=10.0,
        ) == 1234
        cfg_calls.clear()
        eng._fw3._auto_follow.mark_pid_access_denied(1234, now=12.0)
        res = chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=1234, fg_exe="game.exe",
            yield_active=False, is_mock=True, now=15.0,
        )
        assert res is None
        assert None in cfg_calls

        # Virtual-clock denial at now=12.0 must NOT expire at now=15.0
        sess2 = _sp.ActiveAudioSession(pid=5678, exe_name="hero.exe", peak=0.7, muted=False)
        chains2 = _ac.AutoAutomationChains(
            eng,
            prefs_path=tmp_path / "p2a" / "easy_prefs2.json",
            session_lister=lambda **_kw: (sess2,),
            pid_alive_fn=lambda _p: True,
            allow_mock=True,
        )
        eng._fw3._auto_follow.mark_pid_access_denied(5678, now=12.0)
        assert chains2.evaluate_p2_audio_session(
            active_game=None, fg_pid=5678, fg_exe="hero.exe",
            yield_active=False, is_mock=True, now=15.0,
        ) is None

        # (2) M11B-014: P2 ignores user-configured ignored_exes from EasyPrefsStore
        p_ign = tmp_path / "p2_ign" / "easy_prefs.json"
        _eprefs.EasyPrefsStore(p_ign).add_ignored_exe("vlc.exe")
        vlc_sess = _sp.ActiveAudioSession(pid=777, exe_name="vlc.exe", peak=0.8, muted=False)
        chains_ign = _ac.AutoAutomationChains(
            eng,
            prefs_path=p_ign,
            session_lister=lambda **_kw: (vlc_sess,),
            pid_alive_fn=lambda _p: True,
            allow_mock=True,
        )
        assert chains_ign.evaluate_p2_audio_session(
            active_game=None, fg_pid=777, fg_exe="vlc.exe",
            yield_active=False, is_mock=True, now=20.0,
        ) is None
    finally:
        eng.stop_live_haptics()

    # (3) M11B-011: Unified sanitization, cap 256, OSError rollback, yield game bounds
    c_san = _ac.AutoAutomationChains(eng, prefs_path=tmp_path / "san" / "easy_prefs.json")
    for bad in ("con", "игра", "a" * 65, "x\x00y"):
        with pytest.raises(ValueError):
            c_san.dismiss_mod_suggestion(bad)
        with pytest.raises(ValueError):
            _yp.validate_direct_hid_yield_games([bad])
    with pytest.raises(ValueError):
        _yp.validate_direct_hid_yield_games([f"g_{i}" for i in range(257)])

    # OSError rollback in dismiss_mod_suggestion
    class _FailingStore(_eprefs.EasyPrefsStore):
        def save_dismissed_mod_suggestions(self, ids: Any) -> None:
            raise OSError("disk full")

    c_san._store = _FailingStore(tmp_path / "san" / "easy_prefs.json")
    c_san._active_mod_suggestion = {"game_id": "witcher3", "game_title": "W3", "mods": []}
    with pytest.raises(OSError):
        c_san.dismiss_mod_suggestion("witcher3")
    assert "witcher3" not in c_san.get_dismissed_mod_suggestions()
    assert c_san.get_active_mod_suggestion() is not None

    # (4) W1B-FLOW-1-005: set_auto_profile_enabled(False) gates P1/P2/P3 in on_engine_tick
    det = GameDetector(probe=_StaticFgProbe(ForegroundProcess(4321, "rpcs3.exe")))
    det.detect_active_game_process()
    tx_phys = _FakePhysicalTransport("usb")
    eng_p = DualSenseWorkbenchEngine(
        tx_phys, profile_dir=tmp_path / "gate" / "profiles", game_detector=det, explicit_mock=False
    )
    _easy, chains_p = _ac.ensure_pnp_controllers(eng_p)
    eng_p.set_auto_profile_enabled(False)
    dsu_starts: list[int] = []

    async def _spy_dsu(*_a: Any, **_kw: Any) -> dict[str, Any]:
        dsu_starts.append(1)
        return {"running": True}

    cast(Any, eng_p).start_dsu = _spy_dsu
    seen_p3_adapt: list[bool] = []
    orig_p3 = chains_p.evaluate_p3_telemetry_and_dsu

    async def _spy_p3(**kw: Any) -> dict[str, object]:
        seen_p3_adapt.append(bool(kw.get("auto_adapt")))
        return await orig_p3(**kw)

    cast(Any, chains_p).evaluate_p3_telemetry_and_dsu = _spy_p3
    asyncio.run(_ac.on_engine_tick(eng_p, 30))
    assert seen_p3_adapt == [False]
    assert dsu_starts == []


# =====================================================================
# BUG-034: ConfigBackupService caps, diff accuracy, dangling default, arbiter, corrupt, single fsync
# =====================================================================
@pytest.mark.unit
def test_bug_034_config_backup_caps_diff_dangling_default_arbiter_corrupt_and_fsync(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path / "b1")
    svc = _cb.ConfigBackupService(eng)
    store = eng.get_easy_prefs_store()

    # (1) Merge cap overflow rejected in dry_run=True (ignored_exes & yield_games)
    for i in range(80):
        store.add_ignored_exe(f"cur_{i:03d}.exe")
    overflow_ign = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "easy_prefs": {"ignored_exes": [f"new_{i:03d}.exe" for i in range(60)]},
    }
    with pytest.raises(ValueError):
        svc.import_bundle(overflow_ign, mode="merge", dry_run=True)

    store.save_direct_hid_yield_games([f"zgame_{i:03d}" for i in range(150)])
    overflow_yield = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "easy_prefs": {"direct_hid_yield_games": [f"agame_{i:03d}" for i in range(150)]},
    }
    with pytest.raises(ValueError):
        svc.import_bundle(overflow_yield, mode="merge", dry_run=True)
    with pytest.raises(ValueError):
        svc.import_bundle(overflow_yield, mode="merge", dry_run=False)
    assert len(store.get_direct_hid_yield_games()) == 150

    # (2) Dangling default_profile_id rejected fail-closed
    dangling = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "pro_settings": {"default_profile_id": "nonexistent_ghost"},
    }
    with pytest.raises(ValueError):
        svc.import_bundle(dangling, mode="merge", dry_run=True)

    # (3) Diff accuracy: replace shows omitted wipes; merge hides None / subset no-ops
    eng2, _ = _make_engine(tmp_path / "b2")
    svc2 = _cb.ConfigBackupService(eng2)
    st2 = eng2.get_easy_prefs_store()
    st2.save_easy_mode(
        preset="fps", trigger_strength_pct=80, haptics_strength_pct=80, auto_adapt=True
    )
    st2.save_chords_enabled(True)
    st2.add_ignored_exe("alpha.exe")
    st2.add_ignored_exe("beta.exe")
    eng2.update_power_guardian_config({"enabled": False})
    rep_diff = svc2.import_bundle(
        {"schema_version": 1, "kind": _cb.BACKUP_KIND}, mode="replace", dry_run=True
    )["diff"]
    assert "easy_mode" in rep_diff["easy_prefs"]["changed_keys"]
    assert "chords_enabled" in rep_diff["easy_prefs"]["changed_keys"]
    assert "ignored_exes" in rep_diff["easy_prefs"]["changed_keys"]
    assert "power_guardian" in rep_diff["pro_settings"]["changed_sections"]

    noop_merge = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "easy_prefs": {
            "easy_mode": None,
            "chords_enabled": None,
            "ignored_exes": ["alpha.exe"],
        },
    }
    merge_diff = svc2.import_bundle(noop_merge, mode="merge", dry_run=True)["diff"]
    assert merge_diff["easy_prefs"]["changed_keys"] == []

    # (4) Replace-mode recovery tolerates oversized corrupt settings.json & updates active arbiter
    settings_path = tmp_path / "b2" / "settings.json"
    settings_path.write_bytes(b"{" + b"x" * 135_000)
    custom_default = ProfileConfigModel(
        id="default", name="Updated Default", lightbar_rgb=(12, 34, 56)
    ).model_dump(mode="json")
    res_rep = svc2.import_bundle(
        {"schema_version": 1, "kind": _cb.BACKUP_KIND, "profiles": [custom_default]},
        mode="replace",
        dry_run=False,
    )
    assert res_rep["applied"] is True
    assert eng2._arbiter.resolve().command.lightbar_rgb == (12, 34, 56)

    # (4b) Importing an updated profile for active GAME_PROFILE refreshes arbiter immediately
    eng_gp, _ = _make_engine(tmp_path / "b2_gp")
    svc_gp = _cb.ConfigBackupService(eng_gp)
    gm = GameMetadata(
        game_id="fps_demo", title="FPS Demo", exe_names=("fps_demo.exe",),
        profile_id="fps_shooter", native_dualsense_usb=False, native_dualsense_bt=False,
        notes="", steam_app_id=None,
    )
    eng_gp._policy.sync_foreground_game("fps_demo.exe", gm, connection_mode="usb", now=1.0)
    assert eng_gp._arbiter.resolve().active_source == "GAME_PROFILE"
    updated_fps = ProfileConfigModel(
        id="fps_shooter",
        name="Updated FPS",
        lightbar_rgb=(77, 88, 99),
        haptics_dsp=_po.HapticsDspOverrideModel(haptics_gain=2.15),
        led_mode="battery",
        trigger_detents=_po.TriggerDetentsOverrideModel(enabled=True),
        reactive_triggers=_po.ReactiveTriggersOverrideModel(enabled=True),
    ).model_dump(mode="json")
    svc_gp.import_bundle(
        {"schema_version": 1, "kind": _cb.BACKUP_KIND, "profiles": [updated_fps]},
        mode="merge", dry_run=False,
    )
    assert eng_gp._arbiter.resolve().command.lightbar_rgb == (77, 88, 99)
    assert eng_gp.get_snapshot()["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(2.15)
    assert eng_gp._fw2.get_led_effects_status()["config"]["mode"] == "battery"
    assert eng_gp._fw3.get_trigger_detents_status()["config"]["enabled"] is True
    assert eng_gp.get_reactive_triggers_status()["config"]["enabled"] is True

    # Unrelated ignored_exes merge must preserve active GAME_PROFILE behavioral overrides
    svc_gp.import_bundle(
        {
            "schema_version": 1,
            "kind": _cb.BACKUP_KIND,
            "easy_prefs": {"ignored_exes": ["notepad.exe"]},
        },
        mode="merge",
        dry_run=False,
    )
    assert eng_gp.get_snapshot()["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(2.15)
    assert eng_gp._fw2.get_led_effects_status()["config"]["mode"] == "battery"
    assert eng_gp._fw3.get_trigger_detents_status()["config"]["enabled"] is True
    assert eng_gp.get_reactive_triggers_status()["config"]["enabled"] is True

    # (4c) Merge against malformed easy_prefs.json (bare string / int) never splits chars or crashes
    eng_m, _ = _make_engine(tmp_path / "b2_mal")
    svc_m = _cb.ConfigBackupService(eng_m)
    ep_path = eng_m.get_easy_prefs_store().path
    ep_path.parent.mkdir(parents=True, exist_ok=True)
    ep_path.write_text(
        json.dumps({"ignored_exes": "vlc.exe", "direct_hid_yield_games": 12345}),
        encoding="utf-8",
    )
    mal_bundle = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "easy_prefs": {
            "ignored_exes": ["obs64.exe"],
            "direct_hid_yield_games": ["rdr2"],
        },
    }
    assert svc_m.import_bundle(mal_bundle, mode="merge", dry_run=True)["dry_run"] is True
    assert svc_m.import_bundle(mal_bundle, mode="merge", dry_run=False)["applied"] is True
    assert eng_m.get_easy_prefs_store().get_ignored_exes() == ("obs64.exe",)
    assert eng_m.get_easy_prefs_store().get_direct_hid_yield_games() == frozenset({"rdr2"})

    # (5) Single atomic write for 40 ignored_exes (not 40 fsyncs)
    eng3, _ = _make_engine(tmp_path / "b3")
    svc3 = _cb.ConfigBackupService(eng3)
    easy_writes = 0
    orig_write = _fg.atomic_write_text

    def _counting_write(dest: pathlib.Path, content: str, **kw: Any) -> None:
        nonlocal easy_writes
        if dest.name == "easy_prefs.json":
            easy_writes += 1
        orig_write(dest, content, **kw)

    _fg.atomic_write_text = _counting_write
    try:
        svc3.import_bundle(
            {
                "schema_version": 1,
                "kind": _cb.BACKUP_KIND,
                "easy_prefs": {"ignored_exes": [f"app_{i:02d}.exe" for i in range(40)]},
            },
            mode="replace",
            dry_run=False,
        )
    finally:
        _fg.atomic_write_text = orig_write
    assert easy_writes <= 1

    # (6) Case-folding contract: replace 'CustomMixed' -> 'custommixed' succeeds;
    #     merge case-collision & exact-case dangling default_profile_id fail in dry_run & apply
    eng_cf, _ = _make_engine(tmp_path / "b6_cf")
    svc_cf = _cb.ConfigBackupService(eng_cf)
    eng_cf.save_custom_profile(ProfileConfigModel(id="CustomMixed", name="Mixed Case"))
    low_prof = ProfileConfigModel(id="custommixed", name="Lower Case").model_dump(mode="json")
    merge_coll = {"schema_version": 1, "kind": _cb.BACKUP_KIND, "profiles": [low_prof]}
    with pytest.raises(ValueError, match="Case-colliding"):
        svc_cf.import_bundle(merge_coll, mode="merge", dry_run=True)
    with pytest.raises(ValueError, match="Case-colliding"):
        svc_cf.import_bundle(merge_coll, mode="merge", dry_run=False)
    rep_cf = svc_cf.import_bundle(merge_coll, mode="replace", dry_run=True)
    assert rep_cf["diff"]["profiles"]["added"] == ["custommixed"]
    assert rep_cf["diff"]["profiles"]["removed"] == ["CustomMixed"]
    assert svc_cf.import_bundle(merge_coll, mode="replace", dry_run=False)["applied"] is True
    assert eng_cf.get_profile("custommixed").name == "Lower Case"
    with pytest.raises(ValueError, match="does not exist"):
        svc_cf.import_bundle(
            {
                "schema_version": 1,
                "kind": _cb.BACKUP_KIND,
                "pro_settings": {"default_profile_id": "FPS_SHOOTER"},
            },
            mode="merge",
            dry_run=True,
        )

    # (7) export_bundle -> import_bundle (replace & merge) with persisted easy_mode preset='auto'
    #     preserves Pro settings and active GAME_PROFILE DSP + _haptics_baseline
    eng_rt, _ = _make_engine(tmp_path / "b7_rt")
    svc_rt = _cb.ConfigBackupService(eng_rt)
    eng_rt.get_easy_prefs_store().save_easy_mode(
        preset="auto", trigger_strength_pct=80, haptics_strength_pct=80, auto_adapt=True
    )
    eng_rt.configure_haptics(haptics_gain=2.5)
    eng_rt.set_auto_profile_enabled(False)
    rt_bundle = svc_rt.export_bundle()
    assert rt_bundle["easy_prefs"]["easy_mode"]["preset"] == "auto"
    assert rt_bundle["pro_settings"]["haptics"]["haptics_gain"] == pytest.approx(2.5)
    assert rt_bundle["pro_settings"]["connection_policy"]["auto_profile_enabled"] is False
    svc_rt.import_bundle(rt_bundle, mode="replace", dry_run=False)
    assert eng_rt.get_snapshot()["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(2.5)
    assert eng_rt._policy.auto_profile_enabled is False

    # Same round-trip with active GAME_PROFILE must keep GAME_PROFILE DSP & baseline intact
    eng_rt.set_auto_profile_enabled(True)
    eng_rt.save_custom_profile(
        ProfileConfigModel(
            id="fps_shooter",
            name="RT FPS",
            haptics_dsp=_po.HapticsDspOverrideModel(haptics_gain=2.15),
            led_mode="battery",
            trigger_detents=_po.TriggerDetentsOverrideModel(enabled=True),
        )
    )
    gm_rt = GameMetadata(
        game_id="rt_fps", title="RT FPS", exe_names=("rt_fps.exe",),
        profile_id="fps_shooter", native_dualsense_usb=False, native_dualsense_bt=False,
        notes="", steam_app_id=None,
    )
    eng_rt._policy.sync_foreground_game("rt_fps.exe", gm_rt, connection_mode="usb", now=1.0)
    _po.sync_effective_profile_overrides(eng_rt)
    rt_gp_bundle = svc_rt.export_bundle()
    for imp_mode in ("replace", "merge"):
        svc_rt.import_bundle(rt_gp_bundle, mode=imp_mode, dry_run=False)
        assert eng_rt._arbiter.resolve().active_source == "GAME_PROFILE"
        assert eng_rt.get_snapshot()["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(
            2.15
        )
        assert eng_rt._haptics_baseline is not None
        assert eng_rt._haptics_baseline.haptics_gain == pytest.approx(2.5)
        assert eng_rt._fw2.get_led_effects_status()["config"]["mode"] == "battery"
        assert eng_rt._fw3.get_trigger_detents_status()["config"]["enabled"] is True

    # (8) Active game exit racing _apply_profiles() must NOT resurrect zombie GAME_PROFILE layer
    eng_ag, _ = _make_engine(tmp_path / "b8_ag")
    svc_ag = _cb.ConfigBackupService(eng_ag)
    eng_ag.save_custom_profile(ProfileConfigModel(id="game_p", name="Game P"))
    gm_ag = GameMetadata(
        game_id="z_game", title="Z Game", exe_names=("z_game.exe",),
        profile_id="game_p", native_dualsense_usb=False, native_dualsense_bt=False,
        notes="", steam_app_id=None,
    )
    eng_ag._policy.sync_foreground_game("z_game.exe", gm_ag, connection_mode="usb", now=1.0)
    assert eng_ag._arbiter.resolve().active_source == "GAME_PROFILE"
    orig_save_prof = eng_ag.save_custom_profile

    def _save_and_exit_game(prof: ProfileConfigModel) -> ProfileConfigModel:
        res = orig_save_prof(prof)
        eng_ag._policy.sync_foreground_game("explorer.exe", None, connection_mode="usb", now=10.0)
        return res

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(eng_ag, "save_custom_profile", _save_and_exit_game)
        svc_ag.import_bundle(
            {
                "schema_version": 1,
                "kind": _cb.BACKUP_KIND,
                "profiles": [
                    ProfileConfigModel(id="game_p", name="Game P Updated").model_dump(mode="json")
                ],
            },
            mode="merge",
            dry_run=False,
        )
    assert eng_ag._policy.active_game is None
    assert eng_ag._arbiter.resolve().active_source == "DEFAULT"

    # (9) Partial bundle with easy_mode preset='auto' & omitted haptics/connection_policy
    #     must preserve imported easy_mode.auto_adapt=False and haptics_strength_pct=25 (gain=0.4)
    eng_part, _ = _make_engine(tmp_path / "b9_part")
    svc_part = _cb.ConfigBackupService(eng_part)
    partial_easy = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "easy_prefs": {
            "easy_mode": {
                "preset": "auto",
                "trigger_strength_pct": 80,
                "haptics_strength_pct": 25,
                "auto_adapt": False,
            }
        },
    }
    svc_part.import_bundle(partial_easy, mode="replace", dry_run=False)
    assert eng_part._policy.auto_profile_enabled is False
    assert eng_part.get_easy_controller().get_state().auto_adapt is False
    assert eng_part.get_snapshot()["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(0.4)

    eng_part.configure_haptics(haptics_gain=1.9)
    eng_part.set_auto_profile_enabled(True)
    partial_merge = {
        **partial_easy,
        "pro_settings": {"led_effects": {"mode": "battery"}},
    }
    svc_part.import_bundle(partial_merge, mode="merge", dry_run=False)
    assert eng_part._policy.auto_profile_enabled is False
    assert eng_part.get_snapshot()["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(0.4)
    assert eng_part._fw2.get_led_effects_status()["config"]["mode"] == "battery"

    # (10) Partial mode='merge' preserves active Easy preset MANUAL_LAB triggers, and
    #      mid-apply OSError rollback restores MANUAL_LAB (_slots + hardware flush)
    eng_ml, tx_ml = _make_engine(tmp_path / "b10_ml")
    svc_ml = _cb.ConfigBackupService(eng_ml)
    ctrl_ml = eng_ml.get_easy_controller()
    ctrl_ml.apply_preset("fps", now=1.0)
    assert eng_ml._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_ml._arbiter.resolve().label == "easy:fps"

    svc_ml.import_bundle(
        {
            "schema_version": 1,
            "kind": _cb.BACKUP_KIND,
            "easy_prefs": {"ignored_exes": ["vlc.exe"]},
        },
        mode="merge",
        dry_run=False,
    )
    assert eng_ml._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_ml._arbiter.resolve().label == "easy:fps"

    svc_ml.import_bundle(
        {
            "schema_version": 1,
            "kind": _cb.BACKUP_KIND,
            "pro_settings": {"led_effects": {"mode": "battery"}},
        },
        mode="merge",
        dry_run=False,
    )
    assert eng_ml._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_ml._arbiter.resolve().label == "easy:fps"
    assert eng_ml._fw2.get_led_effects_status()["config"]["mode"] == "battery"

    # Partial merge updating 'default' profile refreshes DEFAULT in-place without popping MANUAL_LAB
    upd_def_m = ProfileConfigModel(
        id="default",
        name="Default Merge",
        lightbar_rgb=(44, 55, 66),
        haptics_dsp=_po.HapticsDspOverrideModel(haptics_gain=2.5),
    ).model_dump(mode="json")
    svc_ml.import_bundle(
        {"schema_version": 1, "kind": _cb.BACKUP_KIND, "profiles": [upd_def_m]},
        mode="merge",
        dry_run=False,
    )
    assert eng_ml._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_ml._arbiter.resolve().label == "easy:fps"
    assert eng_ml._arbiter._slots["DEFAULT"].command.lightbar_rgb == (44, 55, 66)

    # Set Easy live haptics gain to 0.8 (50%) and confirm rollback preserves 0.8 & 0 trigger-off TX
    ctrl_ml.apply_preset("fps", haptics_strength_pct=50, now=2.0)
    assert eng_ml._audio.haptics_config.haptics_gain == pytest.approx(0.8)

    rb_start_idx = [0]

    def _boom_easy_write(*_args: Any, **_kwargs: Any) -> None:
        rb_start_idx[0] = len(tx_ml.sent_reports)
        raise OSError("simulated easy_prefs write failure")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(_eprefs.EasyPrefsStore, "_write_doc_locked", _boom_easy_write)
        with pytest.raises(OSError, match="simulated easy_prefs"):
            svc_ml.import_bundle(
                {"schema_version": 1, "kind": _cb.BACKUP_KIND},
                mode="replace",
                dry_run=False,
            )
    assert eng_ml._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_ml._arbiter.resolve().label == "easy:fps"
    assert eng_ml._audio.haptics_config.haptics_gain == pytest.approx(0.8)
    new_rb_reports = tx_ml.sent_reports[rb_start_idx[0]:]
    assert len(new_rb_reports) == 1
    assert new_rb_reports[0].command.right_trigger is not None
    assert new_rb_reports[0].command.right_trigger.mode != "off"

    # (10b) Self-merge export_bundle()->import_bundle(mode='merge') preserves MANUAL_LAB, and
    #       rollback starting from unmodified built-in 'default' emits exactly 1 non-off TX
    eng_sm, tx_sm = _make_engine(tmp_path / "b10_sm")
    svc_sm = _cb.ConfigBackupService(eng_sm)
    eng_sm.get_easy_controller().apply_preset("fps", now=1.0)
    self_bundle = svc_sm.export_bundle()
    svc_sm.import_bundle(self_bundle, mode="merge", dry_run=False)
    assert eng_sm._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_sm._arbiter.resolve().label == "easy:fps"

    rb_idx2 = [0]

    def _boom_easy_write2(*_args: Any, **_kwargs: Any) -> None:
        rb_idx2[0] = len(tx_sm.sent_reports)
        raise OSError("simulated easy_prefs write failure 2")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(_eprefs.EasyPrefsStore, "_write_doc_locked", _boom_easy_write2)
        with pytest.raises(OSError, match="simulated easy_prefs"):
            svc_sm.import_bundle(
                {
                    "schema_version": 1,
                    "kind": _cb.BACKUP_KIND,
                    "profiles": [
                        ProfileConfigModel(id="tmp_custom_prof", name="Tmp").model_dump(mode="json")
                    ],
                    "pro_settings": {"default_profile_id": "tmp_custom_prof"},
                },
                mode="replace",
                dry_run=False,
            )
    assert eng_sm._arbiter.resolve().active_source == "MANUAL_LAB"
    assert eng_sm._arbiter.resolve().label == "easy:fps"
    rb_reports2 = tx_sm.sent_reports[rb_idx2[0]:]
    assert len(rb_reports2) == 1
    assert rb_reports2[0].command.right_trigger is not None
    assert rb_reports2[0].command.right_trigger.mode != "off"

    # (10c) Lock-held merge cap re-check fails closed if concurrent writes exceed 128 cap
    eng_cap, _ = _make_engine(tmp_path / "b10_cap")
    svc_cap = _cb.ConfigBackupService(eng_cap)
    st_cap = eng_cap.get_easy_prefs_store()
    with st_cap._lock:
        st_cap._write_doc_locked(
            {"ignored_exes": [f"seed_{i:03d}.exe" for i in range(126)]}, is_corrupt=False
        )
    orig_val_caps = svc_cap._validate_merge_caps

    def _racy_validate_caps(easy: dict[str, Any]) -> None:
        orig_val_caps(easy)
        # Simulate concurrent store writes right after pre-validation passes
        st_cap.add_ignored_exe("race_a.exe")
        st_cap.add_ignored_exe("race_b.exe")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(svc_cap, "_validate_merge_caps", _racy_validate_caps)
        with pytest.raises(ValueError, match="exceeds 128-item cap"):
            svc_cap.import_bundle(
                {
                    "schema_version": 1,
                    "kind": _cb.BACKUP_KIND,
                    "easy_prefs": {"ignored_exes": ["inc_1.exe", "inc_2.exe"]},
                },
                mode="merge",
                dry_run=False,
            )
    assert len(st_cap.get_ignored_exes()) <= 128
    assert "inc_1.exe" not in st_cap.get_ignored_exes()

    # (11) Transitioning from 'eco' -> 'fps' via replace/merge honors imported power_guardian
    eng_eco, _ = _make_engine(tmp_path / "b11_eco")
    svc_eco = _cb.ConfigBackupService(eng_eco)
    ctrl_eco = eng_eco.get_easy_controller()
    ctrl_eco.apply_preset("eco", now=1.0)
    assert eng_eco.get_power_guardian_status()["config"]["enabled"] is True
    fps_pg_bundle = {
        "schema_version": 1,
        "kind": _cb.BACKUP_KIND,
        "easy_prefs": {
            "easy_mode": {
                "preset": "fps",
                "trigger_strength_pct": 80,
                "haptics_strength_pct": 80,
                "auto_adapt": True,
            }
        },
        "pro_settings": {
            "power_guardian": {"enabled": False, "auto_eco_throttle_enabled": False}
        },
    }
    svc_eco.import_bundle(fps_pg_bundle, mode="replace", dry_run=False)
    assert eng_eco._arbiter.resolve().label == "easy:fps"
    pg_after = eng_eco.get_power_guardian_status()["config"]
    assert pg_after["enabled"] is False and pg_after["auto_eco_throttle_enabled"] is False


# =====================================================================
# BUG-035: EasyPresetController playground state & rehydrate_from_prefs
# =====================================================================
@pytest.mark.unit
def test_bug_035_easy_preset_playground_and_rehydrate_from_prefs(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path / "e1")
    prefs = _eprefs.EasyPrefsStore(tmp_path / "e1" / "easy_prefs.json")
    ctrl = _ep.EasyPresetController(eng, prefs_store=prefs)

    # Case A: apply_preset(trigger_strength_pct=25) clears playground_active immediately
    ctrl.run_feel_playground("weapon", now=10.0)
    ctrl.apply_preset(trigger_strength_pct=25, now=11.0)
    assert ctrl.get_status()["playground_active"] is None

    # Case C: weapon (R2 held) -> rain_vcm -> R2 release must not strand rain_vcm w/ exp=None
    eng.set_mock_input(r2=128)
    ctrl.run_feel_playground("weapon", now=20.0)
    ctrl.run_feel_playground("rain_vcm", now=21.0)
    eng.set_mock_input(r2=0)
    ctrl.poll_pending_release(now=22.0)
    assert not (ctrl._playground_active is not None and ctrl._playground_expires_at is None)

    # M11A-002 / M11B-012: rehydrate_from_prefs eco -> auto restores PG & clears MANUAL_LAB
    eng2, _ = _make_engine(tmp_path / "e2")
    prefs2 = _eprefs.EasyPrefsStore(tmp_path / "e2" / "easy_prefs.json")
    eng2.update_power_guardian_config({"enabled": False, "auto_eco_throttle_enabled": False})
    ctrl2 = _ep.EasyPresetController(eng2, prefs_store=prefs2)
    ctrl2.apply_preset("eco", now=1.0)
    assert eng2.get_power_guardian_status()["config"]["enabled"] is True

    prefs2.save_easy_mode(
        preset="auto", trigger_strength_pct=80, haptics_strength_pct=80, auto_adapt=True
    )
    ctrl2.rehydrate_from_prefs(clear_missing_yield=True)
    assert eng2._arbiter.resolve().active_source == "DEFAULT"
    pg_cfg = eng2.get_power_guardian_status()["config"]
    assert pg_cfg["enabled"] is False and pg_cfg["auto_eco_throttle_enabled"] is False

    # fps -> rehydrate(auto) resets DSP crossover_hz back to 160.0 and clears MANUAL_LAB
    ctrl2.apply_preset("fps", now=2.0)
    assert eng2._audio.haptics_config.crossover_hz == 180.0
    prefs2.save_easy_mode(
        preset="auto", trigger_strength_pct=80, haptics_strength_pct=80, auto_adapt=True
    )
    ctrl2.rehydrate_from_prefs(clear_missing_yield=True)
    assert eng2._arbiter.resolve().active_source == "DEFAULT"
    assert eng2._audio.haptics_config.crossover_hz == 160.0
    assert eng2._audio.haptics_config.haptics_mode == "standard"


# =====================================================================
# BUG-036: start_live_haptics failed start & mid-start yield + burst runner TypeError
# =====================================================================
@pytest.mark.unit
def test_bug_036_engine_audio_start_live_haptics_and_burst_runner_exception() -> None:
    coord = _ea.EngineAudioCoordinator()
    lh = LiveAudioHapticsWorker()
    lh.start(sink_mode="mock", connection_mode="mock")
    try:
        lh.set_paused(True, reason="system_suspend")
        disc_bt = _FakePhysicalTransport("bluetooth", connected=False)
        with pytest.raises(ValueError):
            coord.start_live_haptics(
                lh,
                disc_bt,
                sink_mode="bt_0x32",
                connection_mode="bluetooth",
                yield_active=False,
                yield_reason="",
                is_mock=False,
            )
        st = lh.get_status()
        assert st.running is True
        assert st.paused is True
        assert st.pause_reason == "system_suspend"
    finally:
        lh.stop()

    # M10B-13: _CoalescedBurstRunner survives TypeError and runs queued job2
    runner = _ea._CoalescedBurstRunner()
    job1_started = threading.Event()
    job1_release = threading.Event()
    job2_done = threading.Event()

    def _job1(_cancel: threading.Event) -> None:
        job1_started.set()
        job1_release.wait(timeout=2.0)
        raise TypeError("unexpected_dsp_type_error")

    def _job2(_cancel: threading.Event) -> None:
        job2_done.set()

    try:
        assert runner.submit(_job1) is True
        assert job1_started.wait(timeout=2.0)
        assert runner.submit(_job2) is True
        job1_release.set()
        assert job2_done.wait(timeout=2.0) is True
    finally:
        runner.stop()


# =====================================================================
# BUG-037: start_dsu preserves running server when replacement host/port is busy
# =====================================================================
@pytest.mark.unit
def test_bug_037_start_dsu_preserves_running_server_on_busy_port() -> None:
    async def _run() -> None:
        fw2 = _fw2.Fw2RuntimeCoordinator(MockAudioEndpointController())
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        blocker.bind(("127.0.0.1", 0))
        busy_port = blocker.getsockname()[1]

        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_sock.bind(("127.0.0.1", 0))
        free_port = probe_sock.getsockname()[1]
        probe_sock.close()
        try:
            st_a = await fw2.start_dsu("127.0.0.1", free_port)
            assert st_a["running"] is True and st_a["port"] == free_port
            with pytest.raises(OSError):
                await fw2.start_dsu("127.0.0.1", busy_port)
            st_after = fw2.get_dsu_status()
            assert st_after["running"] is True
            assert st_after["port"] == free_port
        finally:
            blocker.close()
            await fw2.stop()

    asyncio.run(_run())


# =====================================================================
# BUG-038: _hid_async rollback isolation, hz/interval bounds, pump recovery, disconnect reset
# =====================================================================
@pytest.mark.unit
def test_bug_038_hid_async_rollback_bounds_pump_recovery_and_disconnect_reset(
    tmp_path: pathlib.Path,
) -> None:
    # (1) M10A-04 / M10B-08: start_engine_lifecycle closes opened tx even if pump.stop raises
    async def _test_rollback() -> None:
        tx = _FakePhysicalTransport("usb", connected=False)
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "rb", explicit_mock=True)

        def _boom_start() -> None:
            raise RuntimeError("pump_start_boom")

        def _boom_stop() -> None:
            raise RuntimeError("pump_stop_boom")

        cast(Any, eng._fast_hid_pump).start = _boom_start
        cast(Any, eng._fast_hid_pump).stop = _boom_stop
        with pytest.raises(RuntimeError, match="pump_start_boom"):
            await _hid.start_engine_lifecycle(eng, 30.0)
        assert tx.closed_count >= 1
        assert tx.is_connected is False
        assert eng._was_connected is False

        # M10B-08 part 2: try_hotplug_reconnect closes new_tx if _commit_hotplug_swap raises
        eng_hp, _ = _make_engine(tmp_path / "rb_hp", explicit_mock=False)
        eng_hp._running = True
        new_tx = _FakePhysicalTransport("usb", connected=False, path="hid://new-leak-check")
        def _boom_reapply(*_a: Any, **_kw: Any) -> Any:
            raise RuntimeError("reapply_boom")

        cast(Any, eng_hp._policy).compute_yield_decision = _boom_reapply
        with pytest.raises(RuntimeError, match="reapply_boom"):
            await _hid.try_hotplug_reconnect(
                eng_hp,
                lambda: [new_tx.device_info],
                lambda _dev: new_tx,
            )
        assert new_tx.closed_count >= 1

        # M10B-09: invalid hz and interval_s rejected with ValueError
        for bad in (float("nan"), float("inf"), float("-inf"), 0.0, -5.0, True):
            with pytest.raises(ValueError):
                await _hid.start_engine_lifecycle(eng, bad)
            with pytest.raises(ValueError):
                await _hid.run_engine_loop(eng, bad)

    asyncio.run(_test_rollback())

    # (2) M10B-18: FastHidInputPump._run survives transient transport.is_connected error
    tx_flaky = _FakePhysicalTransport("usb", connected=True)
    calls = 0
    recovered = threading.Event()

    def _flaky_conn() -> bool:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient_hid_prop_error")
        if calls >= 3:
            recovered.set()
        return False

    eng_p = DualSenseWorkbenchEngine(tx_flaky, profile_dir=tmp_path / "pf", explicit_mock=False)
    tx_flaky._is_conn_hook = _flaky_conn
    pump = _hid.FastHidInputPump(eng_p)
    pump.start()
    try:
        assert recovered.wait(timeout=2.0) is True
        assert pump.is_running is True
    finally:
        pump.stop()

    # (3) W1B-FLOW-1-003: physical disconnect resets _latest_input and _motors_active
    tx_disc = _FakePhysicalTransport("usb", connected=True)
    eng_d = DualSenseWorkbenchEngine(tx_disc, profile_dir=tmp_path / "dc", explicit_mock=False)
    eng_d._was_connected = True
    eng_d._motors_active = True
    eng_d._latest_input = InputState(
        lx=250, ly=128, l2=210, r2=220, battery_percent=85, headphones_connected=True
    )
    tx_disc._connected = False
    asyncio.run(eng_d._maybe_handle_hotplug())
    assert eng_d._motors_active is False
    assert eng_d._latest_input.lx == 128
    assert eng_d._latest_input.l2 == 0 and eng_d._latest_input.r2 == 0
    assert eng_d._latest_input.headphones_connected is False
    easy = _ep.EasyPresetController(eng_d)
    assert easy.apply_preset("fps")["r2_deferred"] is False


# =====================================================================
# BUG-039: DockSleepTracker & Win32PowerEventsWatcher reject NaN/Inf/bool/overflow
# =====================================================================
@pytest.mark.unit
def test_bug_039_power_events_nan_inf_validation_dock_and_watcher() -> None:
    tracker = _pe.DockSleepTracker(debounce_s=2.0, auto_dock_bt_disconnect=True)
    docked = InputState(dock_detected=True)
    for bad in (float("nan"), float("inf"), float("-inf"), True, 10**400):
        bad_f = cast(Any, bad)
        with pytest.raises(ValueError):
            _pe.DockSleepTracker(debounce_s=bad_f)
        with pytest.raises(ValueError):
            tracker.evaluate(docked, connected=True, connection_mode="bluetooth", now=bad_f)
        with pytest.raises(ValueError):
            _pe.Win32PowerEventsWatcher(resume_debounce_s=bad_f)
    assert tracker.is_active is False
    dec = tracker.evaluate(docked, connected=True, connection_mode="bluetooth", now=10.0)
    assert dec.active is False and dec.should_disconnect_bt is False


# =====================================================================
# BUG-041: Per-profile DSP/behavioral overrides synced across policy/yield/hotplug/select/missing
# =====================================================================
@pytest.mark.unit
def test_bug_041_profile_overrides_sync_across_policy_yield_hotplug_select_missing(
    tmp_path: pathlib.Path,
) -> None:
    pdir = tmp_path / "profiles"
    store = ProfileStore(pdir)
    custom_prof = ProfileConfigModel(
        id="game_dsp_custom",
        name="Game Custom DSP",
        haptics_dsp=_po.HapticsDspOverrideModel(haptics_gain=2.15),
        led_mode="battery",
    )
    store.save(custom_prof)
    g_native = GameMetadata(
        exe_names=("customgame.exe",),
        title="Custom Game",
        profile_id="game_dsp_custom",
        native_dualsense_usb=True,
        native_dualsense_bt=False,
        notes="",
        game_id="custom_game",
        passthrough_mode="native_usb_yield",
    )
    g_missing = GameMetadata(
        exe_names=("missingprof.exe",),
        title="Missing Prof Game",
        profile_id="deleted_profile_xyz",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        game_id="missing_game",
        passthrough_mode="profile",
    )
    probe = _StaticFgProbe(ForegroundProcess(1001, "customgame.exe"))
    det = GameDetector(probe=probe, catalog=(g_native, g_missing))
    eng, _ = _make_engine(tmp_path, detector=det)
    base_gain = eng._audio.haptics_config.haptics_gain

    # (A) Yielded on USB -> force_override_native=True activates GAME_PROFILE & syncs gain=2.15
    eng.set_connection_policy(simulated_connection_mode="usb")
    eng.tick(poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(base_gain)
    eng.set_connection_policy(force_override_native=True)
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(2.15)

    # (B) Switch back to yield on USB -> restores baseline
    eng.set_connection_policy(force_override_native=False)
    assert eng.is_yielding_hid is True
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(base_gain)

    # (C) Activate on BT -> switch to game with missing profile_id -> restores baseline
    eng.set_connection_policy(simulated_connection_mode="bluetooth")
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(2.15)
    probe.fg = ForegroundProcess(1002, "missingprof.exe")
    eng.tick(poll_game=True, read_transport=False)
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(base_gain)

    # (E) toggle_direct_hid_yield_game True -> baseline, False -> 2.15
    probe.fg = ForegroundProcess(1001, "customgame.exe")
    eng.tick(poll_game=True, read_transport=False)
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(2.15)
    eng.toggle_direct_hid_yield_game("custom_game", True)
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(base_gain)
    eng.toggle_direct_hid_yield_game("custom_game", False)
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(2.15)


# =====================================================================
# BUG-042: ReactiveTriggersOverrideModel symmetric hysteresis & no stale prior game on failure
# =====================================================================
@pytest.mark.unit
def test_bug_042_reactive_override_symmetric_hysteresis_and_failure_restore() -> None:
    base = _tr.ReactiveTriggerConfig()
    ov_mid = _po.ReactiveTriggersOverrideModel(
        enabled=True, ads_l2_release_threshold=120, armed_r2_preset="heavy_rifle"
    )
    applied = ov_mid.apply_to(base)
    assert applied.enabled is True
    assert applied.ads_l2_release_threshold == 120
    assert applied.ads_l2_threshold > 120

    ov_hi = _po.ReactiveTriggersOverrideModel(enabled=True, ads_l2_release_threshold=249)
    applied_hi = ov_hi.apply_to(base)
    assert applied_hi.ads_l2_release_threshold == 249
    assert applied_hi.ads_l2_threshold == 250

    # Failure in override must NOT leave prior game's override active or set _reactive_baseline
    @dataclass
    class _Host:
        _reactive_triggers: _tr.ReactiveTriggerEngine
        _reactive_baseline: Any = None
        _latest_input: InputState = InputState()

    class _BadOverride:
        def apply_to(self, _b: Any) -> Any:
            raise ValueError("broken_override")

    host = _Host(_reactive_triggers=_tr.ReactiveTriggerEngine())
    prof_a = ProfileConfigModel(
        id="game_a",
        name="Game A",
        reactive_triggers=_po.ReactiveTriggersOverrideModel(
            enabled=True, armed_r2_preset="heavy_rifle"
        ),
    )
    _po.sync_profile_behavioral_overrides(host, prof_a)
    assert host._reactive_triggers.config.enabled is True
    assert host._reactive_triggers.config.armed_r2_preset == "heavy_rifle"

    @dataclass
    class _BrokenProf:
        reactive_triggers: Any
        trigger_detents: Any = None
        led_mode: Any = None

    _po.sync_profile_behavioral_overrides(host, _BrokenProf(reactive_triggers=_BadOverride()))
    assert host._reactive_triggers.config.enabled is False
    assert host._reactive_baseline is None


# =====================================================================
# BUG-043: update_trigger_detents_config preserves _detents_baseline on invalid patch
# =====================================================================
@pytest.mark.unit
def test_bug_043_update_trigger_detents_preserves_baseline_on_invalid_patch(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path)
    p_det = ProfileConfigModel(
        id="det_prof",
        name="Detents Profile",
        trigger_detents=_po.TriggerDetentsOverrideModel(enabled=True),
    )
    eng.save_custom_profile(p_det)
    eng.select_profile("det_prof")
    assert eng._detents_baseline is not None
    with pytest.raises(ValueError):
        eng.update_trigger_detents_config({"unknown_invalid_key": 123})
    assert eng._detents_baseline is not None
    with pytest.raises(ValueError):
        eng.update_trigger_detents_config({"strength": 999.0})
    assert eng._detents_baseline is not None
    eng.select_profile("default")
    assert eng.get_trigger_detents_status()["config"]["enabled"] is False


# =====================================================================
# BUG-046: default.json init overrides, select_profile under GAME_PROFILE & closed tx,
#          apply_trigger label/TTL ownership, update_led_effects_config baseline preservation
# =====================================================================
@pytest.mark.unit
def test_bug_046_engine_yield_overrides_default_init_select_apply_trigger_led_baseline(
    tmp_path: pathlib.Path,
) -> None:
    # (1) M7A-003: Overridden default.json behavioral overrides hydrated at init
    pdir = tmp_path / "m7a3" / "profiles"
    ProfileStore(pdir).save(
        ProfileConfigModel(
            id="default",
            name="Default Override",
            haptics_dsp=_po.HapticsDspOverrideModel(haptics_gain=2.25),
            led_mode="battery",
            trigger_detents=_po.TriggerDetentsOverrideModel(enabled=True),
            reactive_triggers=_po.ReactiveTriggersOverrideModel(enabled=True),
        )
    )
    tx3 = MockDualSenseTransport()
    tx3.open()
    eng3 = DualSenseWorkbenchEngine(tx3, profile_dir=pdir, explicit_mock=True)
    snap3 = eng3.get_snapshot()
    assert snap3["audio"]["haptics_config"]["haptics_gain"] == pytest.approx(2.25)
    assert snap3["led_effects"]["config"]["mode"] == "battery"
    assert snap3["trigger_detents"]["config"]["enabled"] is True
    assert snap3["reactive_triggers"]["config"]["enabled"] is True

    # (2) M7A-004: select_profile does not overwrite active GAME_PROFILE DSP overrides
    rdr2 = GameMetadata(
        exe_names=("rdr2.exe",),
        title="RDR2",
        profile_id="rdr2_western",
        native_dualsense_usb=True,
        native_dualsense_bt=False,
        notes="",
        game_id="rdr2",
        passthrough_mode="native_usb_yield",
    )
    probe = _StaticFgProbe(ForegroundProcess(4001, "rdr2.exe"))
    det = GameDetector(probe=probe, catalog=(rdr2,))
    eng4, _ = _make_engine(tmp_path / "m7a4", wire_mode="bluetooth", detector=det)
    eng4.set_connection_policy(
        simulated_connection_mode="bluetooth", sticky_on_alt_tab=False, focus_debounce_s=0.0
    )
    eng4.tick(poll_game=True, read_transport=False)
    assert eng4._audio.haptics_config.haptics_gain == pytest.approx(1.30)
    eng4.select_profile("racing_sim")
    assert eng4._audio.haptics_config.haptics_gain == pytest.approx(1.30)
    assert eng4._audio.haptics_config.crossover_hz == pytest.approx(165.0)
    probe.fg = None
    eng4.tick(poll_game=True, read_transport=False)
    assert eng4._audio.haptics_config.haptics_gain == pytest.approx(1.45)

    # (3) M7A-006: select_profile on closed transport succeeds cleanly (no partial state / OSError)
    eng6, _ = _make_engine(tmp_path / "m7a6", open_tx=False)
    prof6 = eng6.select_profile("racing_sim")
    assert prof6.id == "racing_sim"
    assert eng6.default_profile_id == "racing_sim"

    # (4) M7A-005: apply_trigger takes label ownership and clears health_bench TTL
    eng5, _ = _make_engine(tmp_path / "m7a5")
    eng5.apply_actuator_bench("rumble_left")
    weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
    eng5.apply_trigger("left", weapon, ttl_seconds=None, now=100.0)
    snap5 = eng5.get_snapshot(now=110.0)
    assert snap5["arbitration"]["active_source"] == "MANUAL_LAB"
    assert snap5["arbitration"]["label"] == "manual_lab"
    assert snap5["output"]["left_trigger"]["mode"] == "weapon"

    # (5) M7B-008: update_led_effects_config preserves _led_mode_baseline on error & non-mode patch
    eng8, _ = _make_engine(tmp_path / "m7b8")
    eng8.save_custom_profile(
        ProfileConfigModel(id="bat_led", name="Battery LED", led_mode="battery")
    )
    eng8.select_profile("bat_led")
    with pytest.raises(ValueError):
        eng8.update_led_effects_config({"mode": "totally_invalid_mode"})
    assert eng8._led_mode_baseline == "static"
    eng8.update_led_effects_config({"brightness": 0.5})
    assert eng8._led_mode_baseline == "static"
    eng8.select_profile("default")
    assert eng8.get_led_effects_status()["config"]["mode"] == "static"


# =====================================================================
# CONCURRENCY-014: TOCTOU race in _apply_auto_follow_step vs manual pin / disable
# =====================================================================
@pytest.mark.unit
def test_concurrency_014_auto_follow_toctou_manual_pin_and_disable(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path / "c14", os_build=22621)
    eng._fw3.update_auto_follow_config(
        {"enabled": True, "match_mode": "all_non_ignored", "focus_debounce_s": 0.0}
    )
    orig_cfg = eng._fw3.configure_process_loopback
    injected = [False]

    def _race_manual(target_pid: int | None, **kw: Any) -> Any:
        if kw.get("_from_auto_follow") and not injected[0]:
            injected[0] = True
            orig_cfg(9999, _from_auto_follow=False)
        return orig_cfg(target_pid, **kw)

    cast(Any, eng._fw3).configure_process_loopback = _race_manual
    _pf._apply_auto_follow_step(eng, ForegroundProcess(5555, "game.exe"), None, now=100.0)
    st = eng.get_process_loopback_status()
    assert st["target_pid"] == 9999
    assert st["auto_follow_manual_override"] is True

    # Case 2: concurrent disable between evaluate and configure_process_loopback
    eng2, _ = _make_engine(tmp_path / "c14b", os_build=22621)
    eng2._fw3.update_auto_follow_config(
        {"enabled": True, "match_mode": "all_non_ignored", "focus_debounce_s": 0.0}
    )
    orig_cfg2 = eng2._fw3.configure_process_loopback
    injected2 = [False]

    def _race_disable(target_pid: int | None, **kw: Any) -> Any:
        if kw.get("_from_auto_follow") and not injected2[0]:
            injected2[0] = True
            eng2._fw3.update_auto_follow_config({"enabled": False})
        return orig_cfg2(target_pid, **kw)

    cast(Any, eng2._fw3).configure_process_loopback = _race_disable
    _pf._apply_auto_follow_step(eng2, ForegroundProcess(4242, "helldivers2.exe"), None, now=100.0)
    st2 = eng2.get_process_loopback_status()
    assert st2["auto_follow"] is False
    assert st2["target_pid"] is None


# =====================================================================
# CONCURRENCY-015: start_watchers -> stop_watchers -> start_watchers no lost restart
# =====================================================================
@pytest.mark.unit
def test_concurrency_015_start_stop_start_watchers_no_lost_restart(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path)
    chains = _ac.AutoAutomationChains(eng, prefs_path=tmp_path / "easy_prefs.json")
    entered_first = threading.Event()
    release_first = threading.Event()
    created_dw: list[Any] = []
    created_hw: list[Any] = []

    class _BarrierDW:
        def __init__(self) -> None:
            self.stopped = False
            self.idx = len(created_dw)
            created_dw.append(self)

        def start(self, _cb: Any) -> None:
            if self.idx == 0:
                entered_first.set()
                release_first.wait(timeout=3.0)

        def stop(self) -> None:
            self.stopped = True

    class _FakeHW:
        def __init__(self) -> None:
            self.stopped = False
            created_hw.append(self)

        def start(self, _cb: Any) -> None:
            return None

        def stop(self) -> None:
            self.stopped = True

    orig_dw = cast(Any, _ac).DeviceArrivalWatcher
    orig_hw = _sp.DefaultAudioHijackWatcher
    cast(Any, _ac).DeviceArrivalWatcher = _BarrierDW
    cast(Any, _sp).DefaultAudioHijackWatcher = _FakeHW
    try:
        t1 = threading.Thread(target=chains.start_watchers)
        t1.start()
        assert entered_first.wait(timeout=2.0)
        chains.stop_watchers()
        chains.start_watchers()
        release_first.set()
        t1.join(timeout=3.0)
        assert not t1.is_alive()
        assert len(chains._watchers) == 2
        assert chains._watchers_starting is False
        assert created_dw[0].stopped is True
        assert all(not w.stopped for w in chains._watchers)
    finally:
        chains.stop_watchers()
        cast(Any, _ac).DeviceArrivalWatcher = orig_dw
        cast(Any, _sp).DefaultAudioHijackWatcher = orig_hw


# =====================================================================
# CONCURRENCY-020: Fw3RuntimeCoordinator non-reentrant _pl_config_lock self-deadlock
# =====================================================================
@pytest.mark.unit
def test_concurrency_020_fw3_pl_config_lock_sync_access_denied_no_deadlock() -> None:
    def _denied_cap(_pid: int, **_kw: Any) -> Any:
        raise PermissionError("E_ACCESSDENIED 0x80070005")

    coord = _fw3.Fw3RuntimeCoordinator(
        os_build=22631, _platform="win32", _process_capture_factory=_denied_cap
    )
    done = threading.Event()
    errors: list[BaseException] = []

    def _apply_fac(fac: Callable[[], CaptureSource] | None) -> None:
        if fac is not None:
            fac()

    def _worker() -> None:
        try:
            with pytest.raises(PermissionError):
                coord.configure_process_loopback(1234, apply_factory_cb=_apply_fac)
        except BaseException as exc:
            errors.append(exc)
        finally:
            done.set()

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    assert done.wait(timeout=1.5) is True, "Self-deadlock in _pl_config_lock"
    assert errors == []
    assert coord._auto_follow.is_pid_denied(1234) is True


# =====================================================================
# CONCURRENCY-021: dock_sleep exit respects active yield and manual_pause
# =====================================================================
@pytest.mark.unit
def test_concurrency_021_dock_sleep_exit_respects_yield_and_manual_pause(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path)
    eng.start_live_haptics("mock")
    try:
        eng._live_haptics.set_paused(True, reason="dock_sleep")
        eng._policy.force_set_yield_active(True)
        eff = _pe.Fw2TickEffect(
            False, False, False, False, dock_sleep_active=False, dock_sleep_changed=True
        )
        _pe.handle_engine_fw2_side_effects(eng, eng._transport, InputState(), eff)
        st = eng._live_haptics.get_status()
        assert st.paused is True

        eng._policy.force_set_yield_active(False)
        eng.set_manual_pause(True)
        eng._live_haptics.set_paused(True, reason="dock_sleep")
        _pe.handle_engine_fw2_side_effects(eng, eng._transport, InputState(), eff)
        assert eng._live_haptics.get_status().paused is True
        eng.set_manual_pause(False)
        assert eng._live_haptics.get_status().paused is False

        # Lattice 1: dock -> suspend -> undock (while suspended) -> resume unpauses cleanly
        eff_on = _pe.Fw2TickEffect(
            False, False, False, False, dock_sleep_active=True, dock_sleep_changed=True
        )
        eng._fw2._dock_sleep._active = True
        _pe.handle_engine_fw2_side_effects(eng, eng._transport, InputState(), eff_on)
        _pe.apply_engine_suspend(eng)
        eng._fw2._dock_sleep._active = False
        _pe.handle_engine_fw2_side_effects(eng, eng._transport, InputState(), eff)
        assert eng._live_haptics.get_status().paused is True
        assert eng._live_haptics.get_status().pause_reason == "system_suspend"
        _pe.apply_engine_resume(eng)
        assert eng._live_haptics.get_status().paused is False

        # Lattice 2: suspend -> dock -> resume (while docked) -> undock unpauses cleanly
        _pe.apply_engine_suspend(eng)
        eng._fw2._dock_sleep._active = True
        _pe.handle_engine_fw2_side_effects(eng, eng._transport, InputState(), eff_on)
        _pe.apply_engine_resume(eng)
        assert eng._live_haptics.get_status().paused is True
        assert eng._live_haptics.get_status().pause_reason == "dock_sleep"
        eng._fw2._dock_sleep._active = False
        _pe.handle_engine_fw2_side_effects(eng, eng._transport, InputState(), eff)
        assert eng._live_haptics.get_status().paused is False

        # Lattice 3: manual_pause release during active suspend stays paused ('system_suspend')
        eng.set_manual_pause(True)
        _pe.apply_engine_suspend(eng)
        eng.set_manual_pause(False)
        st_mp_sus = eng._live_haptics.get_status()
        assert st_mp_sus.paused is True
        assert st_mp_sus.pause_reason == "system_suspend"
        _pe.apply_engine_resume(eng)
        assert eng._live_haptics.get_status().paused is False

        # Lattice 4: P1 evaluate_p1_haptics never unpauses 'idle' during suspend/dock/live-yield
        chains = _ac.AutoAutomationChains(eng, allow_mock=True)
        chains._haptics_auto_owned = True
        gm_p1 = GameMetadata(
            game_id="p1_g", title="P1", exe_names=("p1.exe",),
            profile_id="default", native_dualsense_usb=False, native_dualsense_bt=False,
            notes="", steam_app_id=None,
        )
        eng._live_haptics.set_paused(True, reason="idle")
        _pe.apply_engine_suspend(eng)
        assert chains.evaluate_p1_haptics(
            active_game=gm_p1, yield_active=False, connected=True,
            is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
        ) == "steady"
        assert eng._live_haptics.get_status().paused is True
        _pe.apply_engine_resume(eng)

        eng._fw2._dock_sleep._active = True
        eng._live_haptics.set_paused(True, reason="idle")
        assert chains.evaluate_p1_haptics(
            active_game=gm_p1, yield_active=False, connected=True,
            is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
        ) == "steady"
        assert eng._live_haptics.get_status().paused is True
        eng._fw2._dock_sleep._active = False

        # Stale yield_active=False param must still respect live pol.yield_active=True
        eng._policy.force_set_yield_active(True)
        eng._live_haptics.set_paused(True, reason="native_usb_yield")
        assert chains.evaluate_p1_haptics(
            active_game=gm_p1, yield_active=False, connected=True,
            is_mock=True, idle_s=0.0, auto_adapt=True, eco_active=False,
        ) == "yield_paused"
        assert eng._live_haptics.get_status().paused is True
        eng._policy.force_set_yield_active(False)
        eng._live_haptics.set_paused(False, reason="")
    finally:
        eng.stop_live_haptics()

    # Lattice 5: exiting manual_pause during active suspend suppresses USB speaker mute TX
    usb_tx = _FakePhysicalTransport("usb", connected=True)
    eng_usb = DualSenseWorkbenchEngine(
        usb_tx, profile_dir=tmp_path / "usb_sus", explicit_mock=False
    )
    eng_usb.start_live_haptics("mock")
    try:
        eng_usb.set_manual_pause(True)
        _pe.apply_engine_suspend(eng_usb)
        tx_before = len(usb_tx.sent)
        eng_usb.set_manual_pause(False)
        assert len(usb_tx.sent) == tx_before
        assert eng_usb._live_haptics.get_status().paused is True
        assert eng_usb._live_haptics.get_status().pause_reason == "system_suspend"
        # Headphones transition while suspended must emit 0 USB HID TX
        _pe.handle_engine_fw2_side_effects(
            eng_usb, usb_tx, InputState(headphones_connected=True), _pe.Fw2TickEffect(
                False, False, False, False
            )
        )
        assert len(usb_tx.sent) == tx_before
        # set_manual_pause(True) while already suspended emits 0 redundant disarm TX
        eng_usb.set_manual_pause(True)
        assert len(usb_tx.sent) == tx_before
        eng_usb.set_manual_pause(False)
    finally:
        eng_usb.stop_live_haptics()

    # Lattice 6: start_live_haptics('auto') during suspend/dock emits 0 USB TX & pre-pauses worker
    usb_tx2 = _FakePhysicalTransport("usb", connected=True)
    eng_usb2 = DualSenseWorkbenchEngine(
        usb_tx2, profile_dir=tmp_path / "usb_sus_start", explicit_mock=False
    )
    paused_at_start: list[tuple[bool, str]] = []
    orig_lh_start = eng_usb2._live_haptics.start

    def _spy_start(**kw: Any) -> LiveHapticsStatus:
        pre = eng_usb2._live_haptics.get_status()
        paused_at_start.append((pre.paused, pre.pause_reason))
        return orig_lh_start(**kw)

    try:
        _pe.apply_engine_suspend(eng_usb2)
        tx_after_sus = len(usb_tx2.sent)
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(eng_usb2._live_haptics, "start", _spy_start)
            st_s = eng_usb2.start_live_haptics("auto")
        assert len(usb_tx2.sent) == tx_after_sus
        assert paused_at_start == [(True, "system_suspend")]
        assert st_s.paused is True and st_s.pause_reason == "system_suspend"
        # Dock sleep headphones toggle must also emit 0 USB TX
        _pe.apply_engine_resume(eng_usb2)
        eng_usb2._fw2._dock_sleep._active = True
        eff_dk = _pe.Fw2TickEffect(
            False, False, False, False, dock_sleep_active=True, dock_sleep_changed=True
        )
        tx_before_dk = len(usb_tx2.sent)
        _pe.handle_engine_fw2_side_effects(
            eng_usb2, usb_tx2, InputState(headphones_connected=True), eff_dk
        )
        assert len(usb_tx2.sent) == tx_before_dk
        assert eng_usb2._live_haptics.get_status().paused is True
        assert eng_usb2._live_haptics.get_status().pause_reason == "dock_sleep"
    finally:
        eng_usb2.stop_live_haptics()

    # Stopped live_haptics resume clears stale system_suspend status cleanly
    eng_stop, _ = _make_engine(tmp_path / "stop_sus")
    eng_stop.set_manual_pause(True)
    _pe.apply_engine_suspend(eng_stop)
    eng_stop.set_manual_pause(False)
    _pe.apply_engine_resume(eng_stop)
    assert eng_stop._live_haptics.get_status().paused is False


# =====================================================================
# CONCURRENCY-027: evaluate_p3_telemetry_and_dsu races with reset_runtime_flags across await
# =====================================================================
@pytest.mark.unit
def test_concurrency_027_p3_telemetry_dsu_reset_generation_race(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        eng, _ = _make_engine(tmp_path)
        chains = _ac.AutoAutomationChains(eng, prefs_path=tmp_path / "easy_prefs.json")
        dsu_entered = asyncio.Event()
        dsu_release = asyncio.Event()
        dsu_stops = 0

        async def _slow_start_dsu(**_kw: Any) -> dict[str, Any]:
            dsu_entered.set()
            await dsu_release.wait()
            return {"running": True}

        async def _spy_stop_dsu() -> dict[str, Any]:
            nonlocal dsu_stops
            dsu_stops += 1
            return {"running": False}

        cast(Any, eng).start_dsu = _slow_start_dsu
        cast(Any, eng).stop_dsu = _spy_stop_dsu

        task = asyncio.create_task(
            chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe="dolphin.exe", auto_adapt=True
            )
        )
        await dsu_entered.wait()
        chains.reset_runtime_flags()
        dsu_release.set()
        res = await task
        assert res["dsu_auto_started"] is False
        assert chains._dsu_auto_started is False
        assert dsu_stops >= 1

    asyncio.run(_run())


# =====================================================================
# CONCURRENCY-028: ConfigBackupService import lock & concurrent delete TOCTOU KeyError
# =====================================================================
@pytest.mark.unit
def test_concurrency_028_config_backup_serialization_and_concurrent_delete_toctou(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path / "c28a")
    in_flight = 0
    max_in_flight = 0
    count_lock = threading.Lock()
    hold_first = threading.Event()
    entered_first = threading.Event()
    orig_save = eng.save_custom_profile

    def _slow_save(prof: ProfileConfigModel) -> ProfileConfigModel:
        nonlocal in_flight, max_in_flight
        with count_lock:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            first = max_in_flight == 1 and not entered_first.is_set()
        if first:
            entered_first.set()
            hold_first.wait(timeout=0.4)
        try:
            return orig_save(prof)
        finally:
            with count_lock:
                in_flight -= 1

    cast(Any, eng).save_custom_profile = _slow_save
    p_a = ProfileConfigModel(id="conc_a", name="Conc A").model_dump(mode="json")
    p_b = ProfileConfigModel(id="conc_b", name="Conc B").model_dump(mode="json")
    b_a = {"schema_version": 1, "kind": _cb.BACKUP_KIND, "profiles": [p_a]}
    b_b = {"schema_version": 1, "kind": _cb.BACKUP_KIND, "profiles": [p_b]}

    errs: list[BaseException] = []
    second_started = threading.Event()

    def _run_a() -> None:
        try:
            _cb.ConfigBackupService(eng).import_bundle(b_a, mode="merge")
        except BaseException as exc:
            errs.append(exc)

    def _run_b() -> None:
        second_started.set()
        try:
            _cb.ConfigBackupService(eng).import_bundle(b_b, mode="merge")
        except BaseException as exc:
            errs.append(exc)

    ta = threading.Thread(target=_run_a)
    tb = threading.Thread(target=_run_b)
    ta.start()
    assert entered_first.wait(timeout=2.0)
    tb.start()
    assert second_started.wait(timeout=2.0)
    threading.Event().wait(0.05)
    hold_first.set()
    ta.join(timeout=3.0)
    tb.join(timeout=3.0)
    assert errs == []
    assert max_in_flight == 1

    # W1C5B-004: concurrent profile deletion during _export_portable_profiles never raises KeyError
    eng2, _ = _make_engine(tmp_path / "c28b")
    for i in range(6):
        eng2.save_custom_profile(ProfileConfigModel(id=f"dyn_p_{i}", name=f"Dyn {i}"))
    orig_origin = eng2.profile_origin
    deleted_once = [False]

    def _racing_origin(pid: str) -> Any:
        if pid == "dyn_p_2" and not deleted_once[0]:
            deleted_once[0] = True
            eng2.delete_custom_profile("dyn_p_2")
        return orig_origin(pid)

    cast(Any, eng2).profile_origin = _racing_origin
    exported = _cb.ConfigBackupService(eng2).export_bundle()
    ids = {p["id"] for p in exported["profiles"]}
    assert "dyn_p_2" not in ids and "dyn_p_0" in ids


# =====================================================================
# CONCURRENCY-029: start_live_haptics concurrent yield/hotplug & queued channel test cancel
# =====================================================================
@pytest.mark.unit
def test_concurrency_029_engine_audio_disconnected_start_and_queued_channel_cancel(
    tmp_path: pathlib.Path,
) -> None:
    coord = _ea.EngineAudioCoordinator()
    tx = _FakePhysicalTransport("usb", connected=False)
    yielding = [False]

    class _StubWorker:
        def __init__(self) -> None:
            self.paused = False
            self.reason = ""
            self.reconnecting = False
            self.reconfig_calls: list[bool] = []

        def set_headphones_connected(self, _v: bool) -> None:
            return None

        def get_status(self) -> LiveHapticsStatus:
            return LiveHapticsStatus(
                running=True,
                paused=self.paused,
                pause_reason=self.reason,
                reconnecting=self.reconnecting,
            )

        def set_paused(self, paused: bool, reason: str = "") -> LiveHapticsStatus:
            self.paused = paused
            self.reason = reason if paused else ""
            return self.get_status()

        def reconfigure_transport(self, *, connected: bool, **_kw: Any) -> LiveHapticsStatus:
            self.reconfig_calls.append(connected)
            self.reconnecting = not connected
            return self.get_status()

        def start(self, **_kw: Any) -> LiveHapticsStatus:
            yielding[0] = True
            self.set_paused(True, reason="native_usb_yield_concurrent")
            tx._connected = True
            self.reconfigure_transport(connected=True)
            return self.get_status()

    w = _StubWorker()
    st = coord.start_live_haptics(
        cast(Any, w),
        tx,
        sink_mode="auto",
        connection_mode="usb",
        yield_active=False,
        yield_reason="",
        is_mock=False,
        is_yielding=lambda: yielding[0],
    )
    assert st.paused is True
    assert st.pause_reason == "native_usb_yield_concurrent"
    assert w.reconfig_calls == [True]

    # Disconnected start (device_reconnecting) + mid-start yield must record yield pause
    tx_dc = _FakePhysicalTransport("usb", connected=False)
    y_dc = [False]
    real_w = LiveAudioHapticsWorker()
    orig_start = real_w.start

    def _start_and_yield(**kw: Any) -> LiveHapticsStatus:
        res_st = orig_start(**kw)
        y_dc[0] = True
        return res_st

    coord_dc = _ea.EngineAudioCoordinator()
    try:
        st_dc = coord_dc.start_live_haptics(
            cast(Any, SimpleNamespace(
                set_headphones_connected=real_w.set_headphones_connected,
                get_status=real_w.get_status,
                set_paused=real_w.set_paused,
                reconfigure_transport=real_w.reconfigure_transport,
                start=_start_and_yield,
            )),
            tx_dc,
            sink_mode="auto",
            connection_mode="usb",
            yield_active=False,
            yield_reason="native_usb_yield",
            is_mock=False,
            is_yielding=lambda: y_dc[0],
        )
        assert st_dc.paused is True
        st_reconn = real_w.reconfigure_transport(
            connection_mode="usb", bt_sink=None, connected=True
        )
        assert st_reconn.paused is True
        assert st_reconn.pause_reason == "native_usb_yield"
    finally:
        real_w.stop()

    # Engine-level mid-start manual_pause must preserve exact pause_reason='manual_pause'
    eng_mp = DualSenseWorkbenchEngine(
        _FakePhysicalTransport("usb", connected=False),
        profile_dir=tmp_path / "c29_mp",
        explicit_mock=False,
    )
    real_w2 = eng_mp._live_haptics
    orig_start2 = real_w2.start

    def _start_then_manual_pause(**kw: Any) -> LiveHapticsStatus:
        res_st = orig_start2(**kw)
        eng_mp._policy.set_manual_pause(True, connection_mode="usb")
        return res_st

    eng_mp._live_haptics = cast(
        Any,
        SimpleNamespace(
            set_headphones_connected=real_w2.set_headphones_connected,
            get_status=real_w2.get_status,
            set_paused=real_w2.set_paused,
            reconfigure_transport=real_w2.reconfigure_transport,
            start=_start_then_manual_pause,
            stop=real_w2.stop,
        ),
    )
    try:
        st_mp = _pe.start_engine_live_haptics_unlocked(eng_mp, "auto")
        assert st_mp.paused is True
        assert st_mp.pause_reason == "manual_pause"
    finally:
        real_w2.stop()

    # Engine-level concurrent un-yield during start_live_haptics must NOT wedge paused
    eng_uy, _ = _make_engine(tmp_path / "c29_uy")
    eng_uy._policy.set_manual_pause(True, connection_mode="mock")
    orig_is_yielding = eng_uy._policy.is_yielding
    uy_calls = [0]

    def _racy_is_yielding() -> bool:
        uy_calls[0] += 1
        val = orig_is_yielding()
        if uy_calls[0] == 3:
            # Simulate concurrent set_manual_pause(False) right after now_yield=True is read
            eng_uy._policy.set_manual_pause(False, connection_mode="mock")
        return val

    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(eng_uy._policy, "is_yielding", _racy_is_yielding)
            st_uy = _pe.start_engine_live_haptics_unlocked(eng_uy, "mock")
        assert eng_uy._policy.yield_active is False
        assert st_uy.running is True
        assert st_uy.paused is False
        assert st_uy.pause_reason == ""
    finally:
        eng_uy._live_haptics.stop()

    # Pre-existing system_suspend & dock_sleep must remain paused across start_live_haptics
    eng_sus, _ = _make_engine(tmp_path / "c29_sus")
    try:
        _pe.apply_engine_suspend(eng_sus)
        assert eng_sus._suspended is True
        st_sus = _pe.start_engine_live_haptics_unlocked(eng_sus, "mock")
        assert st_sus.running is True
        assert st_sus.paused is True
        assert st_sus.pause_reason == "system_suspend"
        _pe.apply_engine_resume(eng_sus)
        assert eng_sus._live_haptics.get_status().paused is False
    finally:
        eng_sus._live_haptics.stop()

    eng_dock, _ = _make_engine(tmp_path / "c29_dock")
    try:
        eng_dock._fw2._dock_sleep._active = True
        st_dock = _pe.start_engine_live_haptics_unlocked(eng_dock, "mock")
        assert st_dock.running is True
        assert st_dock.paused is True
        assert st_dock.pause_reason == "dock_sleep"
    finally:
        eng_dock._live_haptics.stop()

    # M10B-12: queued run_channel_test aborts when cancel_active_burst() arrives while waiting
    coord2 = _ea.EngineAudioCoordinator()
    result_box: list[dict[str, Any]] = []
    coord2._playback_lock.acquire()
    try:
        def _queued() -> None:
            result_box.append(
                coord2.run_channel_test(
                    "vcm_left",
                    connection_mode="mock",
                    connected=True,
                    yield_active=False,
                    is_mock=True,
                    bt_sink=None,
                )
            )

        th = threading.Thread(target=_queued)
        th.start()
        deadline = time.monotonic() + 2.0
        while coord2._active_channel_tests == 0 and time.monotonic() < deadline:
            threading.Event().wait(0.005)
        assert coord2._active_channel_tests == 1
        coord2.cancel_active_burst()
    finally:
        coord2._playback_lock.release()
    th.join(timeout=2.0)
    assert len(result_box) == 1
    assert result_box[0]["played"] is False


# =====================================================================
# CONCURRENCY-030: Fw2 heartbeat yield race & disconnect_bluetooth guards
# =====================================================================
@pytest.mark.unit
def test_concurrency_030_fw2_heartbeat_yield_race_and_bt_disconnect_guards() -> None:
    fw2 = _fw2.Fw2RuntimeCoordinator(MockAudioEndpointController())
    fw2.update_power_guardian_config({"enabled": True, "low_battery_heartbeat_enabled": True})
    orig_commit = fw2._commit_tick_overlays
    raced = [False]

    def _race_yield(*args: Any, **kw: Any) -> bool | None:
        res = orig_commit(*args, **kw)
        if not raced[0]:
            raced[0] = True
            fw2.on_enter_yield()
        return res

    cast(Any, fw2)._commit_tick_overlays = _race_yield
    eff = fw2.on_input_sample(
        InputState(battery_percent=5, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        now=100.0,
    )
    assert eff.needs_flush is False
    assert fw2._heartbeat.get_status()["active"] is False
    ov_cmd = fw2.apply_output_overlays(OutputCommand())
    assert (ov_cmd.motor_left, ov_cmd.motor_right) == (0, 0)

    # M10B-17: non-str MAC returns error_code=87 & in-flight guard blocks concurrent overlap
    res_none = fw2.disconnect_bluetooth(
        cast(Any, None), connection_mode="bluetooth", connected=True
    )
    assert res_none["ok"] is False and res_none["error_code"] == 87

    fw2._bt_disconnect_in_flight = True
    try:
        res_busy = fw2.disconnect_bluetooth(
            "AA:BB:CC:DD:EE:FF", connection_mode="bluetooth", connected=True
        )
        assert res_busy["ok"] is False
    finally:
        fw2._bt_disconnect_in_flight = False


# =====================================================================
# CONCURRENCY-031: maybe_handle_hotplug swap race, audio clear_stop, run_teardown_steps priority
# =====================================================================
@pytest.mark.unit
def test_concurrency_031_hid_async_hotplug_swap_audio_clear_stop_and_teardown_priority(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        # (1) M10B-10: concurrent transport swap during maybe_handle_hotplug does not reset new_tx
        old_tx = _FakePhysicalTransport("usb", connected=True, path="hid://old")
        new_tx = _FakePhysicalTransport("usb", connected=True, path="hid://new")
        eng = DualSenseWorkbenchEngine(old_tx, profile_dir=tmp_path / "c31a", explicit_mock=False)
        eng._was_connected = True
        sentinel_cmd = OutputCommand(lightbar_rgb=(1, 2, 3))
        eng._last_sent_command = sentinel_cmd
        resets: list[Any] = []
        cast(Any, eng)._on_fw2_transport_reset = lambda t: resets.append(t)

        def _swap_on_check() -> bool:
            eng._transport = new_tx
            eng._was_connected = True
            return False

        old_tx._is_conn_hook = _swap_on_check
        await _hid.maybe_handle_hotplug(eng)
        assert eng._was_connected is True
        assert eng._last_sent_command == sentinel_cmd
        assert resets == []

        # (2) M10B-11: BaseException during stop_engine_lifecycle still clears _audio stopping flags
        eng2, _ = _make_engine(tmp_path / "c31b")
        eng2._audio.begin_stop()
        def _boom_lh_stop() -> Any:
            raise KeyboardInterrupt("boom")

        cast(Any, eng2._live_haptics).stop = _boom_lh_stop
        with pytest.raises(KeyboardInterrupt):
            await _hid.stop_engine_lifecycle(eng2)
        res_ct = eng2._audio.run_channel_test(
            "vcm_left",
            connection_mode="mock",
            connected=True,
            yield_active=False,
            is_mock=True,
            bt_sink=None,
        )
        assert res_ct["backend"] != "stopping"
        ran = threading.Event()
        assert eng2._audio._burst_runner.submit(lambda _e: ran.set()) is True
        assert ran.wait(timeout=2.0) is True
        eng2._audio.stop()

        # (3) M10B-16: KeyboardInterrupt beats CancelledError, fallback error cannot mask fatal
        def _raise_cancel() -> None:
            raise asyncio.CancelledError()

        def _raise_kbi() -> None:
            raise KeyboardInterrupt("user_interrupt")

        with pytest.raises(KeyboardInterrupt):
            await _hid.run_teardown_steps([_raise_cancel, _raise_kbi])

        with pytest.raises(asyncio.CancelledError):
            await _hid.run_teardown_steps(
                [_raise_cancel],
                on_cancelled_fallback=lambda: (_ for _ in ()).throw(RuntimeError("fallback_err")),
            )

    asyncio.run(_run())


# =====================================================================
# CONCURRENCY-032: apply_engine_suspend fallback re-checks tx & yield under _flush_lock
# =====================================================================
@pytest.mark.unit
def test_concurrency_032_apply_engine_suspend_fallback_toctou_under_flush_lock() -> None:
    @dataclass
    class _Pol:
        yield_active: bool = False
        manual_pause: bool = False
        yield_reason: str = ""

    class _Tx:
        def __init__(self) -> None:
            self.is_connected = True
            self.sent: list[OutputCommand] = []

        def send_output(self, cmd: OutputCommand) -> None:
            self.sent.append(cmd)

    old_tx = _Tx()
    new_tx = _Tx()
    entering_lock = threading.Event()
    inner_lock = threading.Lock()

    class _SignalLock:
        def __enter__(self) -> None:
            entering_lock.set()
            inner_lock.acquire()

        def __exit__(self, *_a: object) -> None:
            inner_lock.release()

    class _FallbackEngine:
        def __init__(self) -> None:
            self._flush_lock = _SignalLock()
            self._transport: Any = old_tx
            self._policy = _Pol()
            self._motors_active = True
            self._last_sent_command: OutputCommand | None = OutputCommand(lightbar_rgb=(9, 8, 7))
            self._live_haptics = None
            self._fw2 = None

    eng = _FallbackEngine()
    inner_lock.acquire()
    th = threading.Thread(target=_pe.apply_engine_suspend, args=(eng,))
    th.start()
    assert entering_lock.wait(timeout=2.0)
    eng._policy.yield_active = True
    old_tx.is_connected = False
    eng._transport = new_tx
    inner_lock.release()
    th.join(timeout=2.0)
    assert old_tx.sent == []
    assert new_tx.sent == []
    assert eng._motors_active is True
    assert eng._last_sent_command == OutputCommand(lightbar_rgb=(9, 8, 7))


# =====================================================================
# CONCURRENCY-033: TrayHotkeyManager._sync_done reordered updates & skipped WM_TRAY_UPDATE
# =====================================================================
@pytest.mark.unit
def test_concurrency_033_tray_hotkey_manager_reordered_updates_and_skipped_msg() -> None:
    def _make_fake_u32() -> Any:
        return SimpleNamespace(
            RegisterHotKey=lambda _hwnd, _hid, _mods, _vk: 1,
            UnregisterHotKey=lambda _hwnd, _hid: 1,
        )

    def _make_fake_shell32() -> Any:
        return SimpleNamespace(Shell_NotifyIconW=lambda _msg, _nid: 1)

    u32 = _make_fake_u32()
    s_a = TrayState(global_hotkeys_enabled=False)
    s_b = TrayState(global_hotkeys_enabled=True)
    s_c = TrayState(
        global_hotkeys_enabled=True,
        global_hotkey_bindings=(
            ("pause", "Ctrl+Alt+F7"),
            ("cycle_preset", "Ctrl+Alt+F8"),
            ("toggle_haptics", "Ctrl+Alt+F12"),
        ),
    )

    # Path A1: M12-B-005
    hk = _ti.TrayHotkeyManager()
    hk.sync(u32, 100, s_a)
    hk.prepare_update(s_a)
    hk.prepare_update(s_b)
    hk.sync(u32, 100, s_a)
    assert hk._sync_done.is_set() is True

    # Path A2: M12A-001
    hk2 = _ti.TrayHotkeyManager()
    hk2.sync(u32, 100, s_a)
    hk2.prepare_update(s_c)
    hk2.prepare_update(s_b)
    hk2.sync(u32, 100, s_c)
    hk2.sync(u32, 100, s_c)
    assert hk2._sync_done.is_set() is True

    # Path B: skipped WM_TRAY_UPDATE when _icon_added is False must not wedge _sync_done
    libs = Win32TrayLibs(u32, _make_fake_shell32(), object())
    backend = Win32TrayBackend(libs=libs)
    backend._hwnd = 100
    backend._icon_added = False
    backend._hotkeys.prepare_update(s_b)
    backend._handle_tray_msg(libs, WM_TRAY_UPDATE, 0, 0)
    assert backend._hotkeys._sync_done.is_set() is True


# =====================================================================
# CONCURRENCY-034: manual-pause disarm and _yield_active=True atomic under _flush_lock
# =====================================================================
@pytest.mark.unit
def test_concurrency_034_manual_pause_disarm_and_yield_atomic_under_flush_lock(
    tmp_path: pathlib.Path,
) -> None:
    flush_lock = threading.Lock()
    store = ProfileStore(tmp_path / "profiles")
    arb = CommandArbiter(store.get("default"))
    pol = _yp.YieldPolicyController(
        flush_lock=flush_lock,
        profiles=store,
        arbiter=arb,
        on_enter_yield=lambda: None,
        set_live_paused=lambda _p, _r: None,
        is_live_running=lambda: False,
        mute_usb_speaker=lambda: None,
    )
    wire_seq: list[str] = []
    disarm_entered = threading.Event()
    flusher_waiting = threading.Event()

    def _flusher() -> None:
        assert disarm_entered.wait(timeout=2.0)
        flusher_waiting.set()
        with flush_lock:
            if not pol.yield_active:
                wire_seq.append("flush:armed_weapon")

    def _disarm() -> None:
        wire_seq.append("disarm:off")
        disarm_entered.set()
        flusher_waiting.wait(timeout=2.0)
        threading.Event().wait(0.02)

    th = threading.Thread(target=_flusher)
    th.start()
    pol.set_manual_pause(True, connection_mode="usb", disarm_cb=_disarm)
    th.join(timeout=2.0)
    assert pol.yield_active is True
    assert wire_seq == ["disarm:off"]


# =====================================================================
# CONCURRENCY-038: WindowsTrayController preserves update_state during backend.initialize()
# =====================================================================
@pytest.mark.unit
def test_concurrency_038_tray_controller_preserves_update_during_initialize() -> None:
    init_entered = threading.Event()
    init_release = threading.Event()
    stop_evt = threading.Event()
    updates: list[TrayState] = []

    class _BarrierBackend:
        def initialize(
            self, _st: TrayState, _cb: TrayCallbacks, _getter: Callable[[], TrayState]
        ) -> bool:
            init_entered.set()
            init_release.wait(timeout=3.0)
            return True

        def run_message_loop(self) -> None:
            stop_evt.wait(timeout=3.0)

        def update_tooltip(self, _tooltip: str, state: TrayState) -> None:
            updates.append(state)

        def request_close(self) -> None:
            stop_evt.set()

        def cleanup(self) -> None:
            stop_evt.set()

    s0 = TrayState(connected=False, global_hotkeys_enabled=False)
    s1 = TrayState(connected=True, global_hotkeys_enabled=True)
    ctrl = WindowsTrayController(initial_state=s0, backend=_BarrierBackend())
    started = [False]
    t_start = threading.Thread(target=lambda: started.__setitem__(0, ctrl.start()))
    t_start.start()
    try:
        assert init_entered.wait(timeout=2.0)
        ctrl.update_state(s1)
        init_release.set()
        t_start.join(timeout=3.0)
        assert started[0] is True
        assert s1 in updates
    finally:
        ctrl.stop()


# =====================================================================
# SEC-023: get_autostart_audit & _validate_autostart_executable hardening
# =====================================================================
@pytest.mark.unit
def test_sec_023_autostart_audit_blocks_unc_empty_quotes_slashes_and_reserved_names(
    tmp_path: pathlib.Path,
) -> None:
    # (1) Reserved DOS names, forbidden chars, and non-.exe rejected by build_autostart_command
    for bad_exe in (
        r"C:\app\CON.exe",
        r"C:\app\NUL",
        r"C:\app\script.bat",
        r"C:\app\bad<name>.exe",
        r"C:\app\bad|name.exe",
        r"\\192.0.2.1\share\evil.exe",
    ):
        with pytest.raises(ValueError):
            _ep.build_autostart_command(executable=bad_exe)

    # (2) Empty quotes -> stale_path=True
    res_empty = _ep.get_autostart_audit(
        executable=r"C:\Python\python.exe",
        _platform="win32",
        _winreg_mod=_FakeWinReg('"" serve --port 8765'),
    )
    assert res_empty["enabled"] is True and res_empty["stale_path"] is True

    # (3) Forward slashes vs backslashes normalized accurately on real file
    real_exe = tmp_path / "python.exe"
    real_exe.write_bytes(b"MZ")
    fwd = str(real_exe).replace("\\", "/")
    back = str(real_exe).replace("/", "\\")
    res_slash = _ep.get_autostart_audit(
        executable=back,
        _platform="win32",
        _winreg_mod=_FakeWinReg(f'"{fwd}" serve --port 8765'),
    )
    assert res_slash["stale_path"] is False

    # (4) UNC path never probes SMB & immediately returns stale_path=True
    t0 = time.monotonic()
    res_unc = _ep.get_autostart_audit(
        executable=back,
        _platform="win32",
        _winreg_mod=_FakeWinReg(r'"\\192.0.2.1\share\evil.exe" serve --port 8765'),
    )
    assert res_unc["stale_path"] is True
    assert (time.monotonic() - t0) < 1.0


# =====================================================================
# HW-002: apply_engine_suspend latches disarm across ticks until apply_engine_resume
# =====================================================================
@pytest.mark.unit
def test_hw_002_apply_engine_suspend_latches_disarm_until_resume(
    tmp_path: pathlib.Path,
) -> None:
    eng, tx = _make_engine(tmp_path)
    weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
    eng.apply_manual_command(
        OutputCommand(left_trigger=weapon, motor_left=180, motor_right=120, enable_rumble=True)
    )
    _pe.apply_engine_suspend(eng)
    count_after_suspend = len(tx.sent_reports)
    assert tx.sent_reports[-1].command.left_trigger is not None
    assert tx.sent_reports[-1].command.left_trigger.mode == "off"
    assert tx.sent_reports[-1].command.motor_left == 0

    # Subsequent ticks & flushes MUST keep triggers/motors disarmed while suspended
    eng.tick(poll_game=False, read_transport=False)
    eng.flush_output(note="should_skip_while_suspended")
    assert len(tx.sent_reports) == count_after_suspend

    # After resume, flushing re-arms active arbiter layer
    _pe.apply_engine_resume(eng)
    eng.flush_output(note="after_resume")
    assert len(tx.sent_reports) > count_after_suspend
    resumed_cmd = tx.sent_reports[-1].command
    assert resumed_cmd.left_trigger is not None and resumed_cmd.left_trigger.mode == "weapon"
    assert resumed_cmd.motor_left == 180


# =====================================================================
# HW-003: Graceful shutdown disarms triggers (0x05) & stops rumble on owned transports
# =====================================================================
@pytest.mark.unit
def test_hw_003_graceful_shutdown_disarms_primary_and_secondary_hid_transports(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        # (1) Owned primary transport (not yielding) -> emits 0x05 + (0,0) before close
        eng, tx = _make_engine(tmp_path / "hw3a")
        await eng.start(poll_hz=20.0)
        vib = TriggerEffect(mode="vibration", position=2, strength=6, frequency=30)
        eng.apply_manual_command(
            OutputCommand(
                left_trigger=vib, right_trigger=vib,
                motor_left=255, motor_right=200, enable_rumble=True,
            )
        )
        sent_before = len(tx.sent_reports)
        await eng.stop()
        assert tx.is_connected is False
        assert len(tx.sent_reports) > sent_before
        last = tx.sent_reports[-1]
        assert last.command.left_trigger is not None and last.command.left_trigger.mode == "off"
        assert last.command.right_trigger is not None and last.command.right_trigger.mode == "off"
        assert last.command.motor_left == 0 and last.command.motor_right == 0
        raw = last.raw_bytes
        # DualSense v2 explicit zero-stop: HAPTICS_SELECT (0x02) + COMPAT_VIB2 (0x04), never 0x01
        assert (raw[1] & 0x01) == 0 and (raw[1] & 0x02) == 0x02 and (raw[39] & 0x04) == 0x04
        assert raw[3] == 0 and raw[4] == 0
        assert raw[11] == 0x05 and raw[22] == 0x05

        # (2) Yielded transport -> MUST NOT emit disarm report on stop()
        eng_y, tx_y = _make_engine(tmp_path / "hw3b")
        await eng_y.start(poll_hz=20.0)
        eng_y._policy.force_set_yield_active(True)
        sent_y = len(tx_y.sent_reports)
        await eng_y.stop()
        assert len(tx_y.sent_reports) == sent_y

        # (3) Secondary slot via Fw3RuntimeCoordinator.close_all() disarms before close
        sec_tx = _FakePhysicalTransport("usb", connected=False, path="hid://sec-slot-1")
        sec_dev = sec_tx.device_info
        fw3 = _fw3.Fw3RuntimeCoordinator(
            os_build=22621,
            transport_factory=lambda _d: sec_tx,
            device_enumerator=lambda: [sec_dev],
        )
        fw3.scan_controllers([sec_dev], primary_device_path="hid://primary")
        fb = TriggerEffect(mode="feedback", position=2, strength=6)
        fw3._multi_pad.apply_slot_output(
            1,
            OutputCommand(
                left_trigger=fb, right_trigger=fb,
                motor_left=220, motor_right=180, enable_rumble=True,
            ),
        )
        sec_before = len(sec_tx.sent)
        fw3.close_all()
        assert len(sec_tx.sent) > sec_before
        assert sec_tx.sent[-1].left_trigger is not None
        assert sec_tx.sent[-1].left_trigger.mode == "off"
        assert sec_tx.sent[-1].motor_left == 0 and sec_tx.sent[-1].motor_right == 0
        assert sec_tx.sent[-1].enable_rumble is True
        sec_raw = sec_tx.sent_raw[-1]
        assert (sec_raw[1] & 0x01) == 0 and (sec_raw[1] & 0x02) == 0x02
        assert (sec_raw[39] & 0x04) == 0x04 and sec_raw[3] == 0 and sec_raw[4] == 0
        assert sec_raw[11] == 0x05 and sec_raw[22] == 0x05

    asyncio.run(_run())


# =====================================================================
# HW-005: Stale _playground_active after trigger_strength_pct=0 does not resurrect weapon
# =====================================================================
@pytest.mark.unit
def test_hw_005_stale_playground_active_not_resurrected_on_r2_release(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path)
    ctrl = _ep.EasyPresetController(eng)
    ctrl.apply_preset("fps", trigger_strength_pct=80, now=1.0)
    ctrl.run_feel_playground("weapon", now=10.0)
    eng.set_mock_input(r2=200)
    ctrl.apply_preset(trigger_strength_pct=0, now=11.0)
    assert ctrl.get_status()["playground_active"] is None
    eng.set_mock_input(r2=0)
    ctrl.poll_pending_release(now=25.0)
    res = eng._arbiter.resolve(now=25.0)
    assert res.label != "easy:playground:weapon"
    assert res.command.right_trigger is not None and res.command.right_trigger.mode == "off"


# =====================================================================
# HW-006: Concurrent MANUAL_LAB update during replay_recording() isolation
# =====================================================================
@pytest.mark.unit
def test_hw_006_concurrent_manual_update_during_replay_no_stuck_motors_or_wiped_trigger(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        # Case A: lightbar-only manual update during rumble replay -> cancel stops 255/255 motors
        eng_a, _ = _make_engine(tmp_path / "hw6a")
        rec_a = TriggerRecording(
            name="rumble_rec",
            frames=(
                RecordingFrame(offset_ms=0, motor_left=255, motor_right=255),
                RecordingFrame(offset_ms=500, motor_left=255, motor_right=255),
            ),
        )
        eng_a.load_recording(rec_a)
        task_a = asyncio.create_task(eng_a.replay_recording(speed=1.0))
        await asyncio.sleep(0.03)
        eng_a.apply_manual_command(OutputCommand(lightbar_rgb=(0, 255, 0)))
        task_a.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task_a
        res_a = eng_a._arbiter.resolve()
        assert res_a.command.motor_left == 0 and res_a.command.motor_right == 0
        assert eng_a._motors_active is False
        assert res_a.command.lightbar_rgb == (0, 255, 0)

        # Case B: apply_trigger mid-replay -> replay finish/cancel preserves user weapon trigger
        eng_b, _ = _make_engine(tmp_path / "hw6b")
        rec_b = TriggerRecording(
            name="trig_rec",
            frames=(
                RecordingFrame(offset_ms=0, motor_left=100, motor_right=100),
                RecordingFrame(offset_ms=100, motor_left=100, motor_right=100),
            ),
        )
        eng_b.load_recording(rec_b)
        task_b = asyncio.create_task(eng_b.replay_recording(speed=1.0))
        await asyncio.sleep(0.02)
        weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
        eng_b.apply_trigger("left", weapon)
        await task_b
        res_b = eng_b._arbiter.resolve()
        assert res_b.active_source == "MANUAL_LAB"
        assert res_b.label == "manual_lab"
        assert res_b.command.left_trigger is not None
        assert res_b.command.left_trigger.mode == "weapon"
        assert res_b.command.motor_left == 0

        # Case C: Concurrent MOD_UDP must NOT mask transient MANUAL_LAB replay/bench replacement
        eng_c, _ = _make_engine(tmp_path / "hw6c")
        eng_c._arbiter.set_layer("MOD_UDP", OutputCommand(lightbar_rgb=(1, 2, 3)), label="dsx")
        eng_c.load_recording(rec_a)
        task_c = asyncio.create_task(eng_c.replay_recording(speed=1.0))
        await asyncio.sleep(0.03)
        eng_c.apply_manual_command(OutputCommand(lightbar_rgb=(0, 255, 0)))
        task_c.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task_c
        eng_c._arbiter.clear_layer("MOD_UDP")
        res_c = eng_c._arbiter.resolve()
        assert res_c.active_source == "MANUAL_LAB"
        assert res_c.command.motor_left == 0 and res_c.command.motor_right == 0
        assert res_c.command.lightbar_rgb == (0, 255, 0)

        eng_c._arbiter.set_layer("MOD_UDP", OutputCommand(lightbar_rgb=(1, 2, 3)), label="dsx")
        eng_c.apply_actuator_bench("rumble_left")
        eng_c.apply_trigger("left", weapon, ttl_seconds=None)
        eng_c._arbiter.clear_layer("MOD_UDP")
        res_d = eng_c._arbiter.resolve()
        assert res_d.active_source == "MANUAL_LAB" and res_d.label == "manual_lab"
        assert res_d.command.motor_left == 0 and res_d.command.motor_right == 0
        assert res_d.command.left_trigger is not None
        assert res_d.command.left_trigger.mode == "weapon"

    asyncio.run(_run())


# =====================================================================
# MATH-005: AutoAutomationChains finite bounds & None cold-boot sentinels
# =====================================================================
@pytest.mark.unit
def test_math_005_auto_chains_finite_bounds_and_cold_boot_none_sentinels(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path)
    for bad in (float("nan"), float("inf"), float("-inf"), True):
        bad_f = cast(Any, bad)
        with pytest.raises(ValueError):
            _ac.AutoAutomationChains(eng, prefs_path=tmp_path / "p.json", idle_pause_s=bad_f)

    probe = _CountingConflictProbe()
    chains = _ac.AutoAutomationChains(
        eng, prefs_path=tmp_path / "p.json", conflict_probe=probe
    )
    # Cold boot at now=5.0 (< 10s debounce) MUST execute first conflict check
    chains.evaluate_debounced_conflicts(now=5.0)
    assert probe.calls == 1

    for bad in (float("nan"), float("inf"), float("-inf"), True):
        bad_f = cast(Any, bad)
        with pytest.raises(ValueError):
            chains.evaluate_debounced_conflicts(now=bad_f)
        with pytest.raises(ValueError):
            chains.evaluate_p1_haptics(
                active_game=None, yield_active=False, connected=True,
                is_mock=False, idle_s=bad_f, auto_adapt=True, eco_active=False,
            )
        with pytest.raises(ValueError):
            chains.evaluate_usb_after_bt_audio(
                connection_mode="usb", connected=True, is_mock=False, now=bad_f
            )
        with pytest.raises(ValueError):
            chains.mark_bt_promoted_to_usb(now=bad_f)


# =====================================================================
# PERF-001: SnapshotBroadcaster coalesces stopped loop callbacks & enforces subscriber cap
# =====================================================================
@pytest.mark.unit
def test_perf_001_snapshot_broadcaster_coalesces_stopped_loop_and_caps_subscribers() -> None:
    bc = _sub.SnapshotBroadcaster(maxsize=2, max_subscribers=3)
    loop_b = asyncio.new_event_loop()
    try:
        async def _sub_on_b() -> asyncio.Queue[dict[str, Any]]:
            return bc.subscribe()

        q = loop_b.run_until_complete(_sub_on_b())
        ready_before = len(getattr(loop_b, "_ready", ()))
        for i in range(150):
            bc.broadcast({"seq": i})
        ready_after = len(getattr(loop_b, "_ready", ()))
        assert (ready_after - ready_before) <= 2

        # When loop_b resumes, it receives the latest coalesced snapshot
        latest = loop_b.run_until_complete(asyncio.wait_for(q.get(), timeout=1.0))
        assert latest["seq"] == 149

        # Subscriber cap enforced
        bc.subscribe()
        bc.subscribe()
        with pytest.raises(RuntimeError):
            bc.subscribe()
    finally:
        loop_b.close()


# =====================================================================
# QWF-01: Alt-Tab sticky yield, 1.5s focus debounce, force_profile_games, native_dualsense_bt
# =====================================================================
@pytest.mark.unit
def test_qwf_01_sticky_alt_tab_focus_debounce_force_profile_and_native_bt_yield(
    tmp_path: pathlib.Path,
) -> None:
    native_usb_game = GameMetadata(
        exe_names=("tlou-i.exe",),
        title="The Last of Us",
        profile_id="tlou_stealth",
        native_dualsense_usb=True,
        native_dualsense_bt=False,
        notes="",
        game_id="tlou_part_1",
        passthrough_mode="native_usb_yield",
    )
    native_bt_game = GameMetadata(
        exe_names=("btgame.exe",),
        title="Native BT Game",
        profile_id="fps_shooter",
        native_dualsense_usb=False,
        native_dualsense_bt=True,
        notes="",
        game_id="native_bt_demo",
        passthrough_mode="profile",
    )
    alive_pids = {4001}
    probe = _StaticFgProbe(ForegroundProcess(4001, "tlou-i.exe"))
    det = GameDetector(probe=probe, catalog=(native_usb_game, native_bt_game))
    eng, _ = _make_engine(tmp_path, wire_mode="usb", detector=det)
    cast(Any, eng._policy).set_pid_alive_fn(lambda pid: pid in alive_pids)
    eng.set_connection_policy(simulated_connection_mode="usb")

    # (1) Sticky Alt-Tab: while game PID 4001 is alive, Alt-Tab to Discord keeps yield locked
    eng.tick(now=10.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True and eng._yield_reason == "native_usb_yield"
    probe.fg = ForegroundProcess(9001, "discord.exe")
    eng.tick(now=11.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True and eng._policy.active_game == native_usb_game

    # Game PID exits -> releases yield immediately
    alive_pids.discard(4001)
    eng.tick(now=11.2, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is False and eng._policy.active_game is None

    # (2) sticky_on_alt_tab=False uses 1.5s focus_debounce_s before reverting on Alt-Tab
    alive_pids.add(4001)
    cast(Any, eng).set_connection_policy(sticky_on_alt_tab=False, focus_debounce_s=1.5)
    probe.fg = ForegroundProcess(4001, "tlou-i.exe")
    eng.tick(now=20.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    probe.fg = ForegroundProcess(9001, "discord.exe")
    eng.tick(now=20.5, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    eng.tick(now=22.1, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is False

    # (3) Per-game force_profile_games opts out 1 native-USB game without disabling global yield
    probe.fg = ForegroundProcess(4001, "tlou-i.exe")
    eng.tick(now=30.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    cast(Any, eng).toggle_force_profile_game("tlou_part_1", True)
    assert eng.is_yielding_hid is False
    assert "tlou_part_1" in eng.get_snapshot()["arbitration"]["force_profile_games"]

    # (4) native_dualsense_bt yields over Bluetooth with reason 'native_bt_yield'
    eng.set_connection_policy(simulated_connection_mode="bluetooth")
    probe.fg = ForegroundProcess(5001, "btgame.exe")
    eng.tick(now=40.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    assert eng._yield_reason == "native_bt_yield"


# =====================================================================
# QWF-02: Bluetooth wake_resync LIGHT_OUT (0x02), Feature 0x05 & bounded 4s follow-up
# =====================================================================
@pytest.mark.unit
def test_qwf_02_bt_wake_resync_light_out_feature05_and_bounded_followup(
    tmp_path: pathlib.Path,
) -> None:
    tx = _FakePhysicalTransport("bluetooth", connected=True)
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "qwf2", explicit_mock=False)
    eng.select_profile("fps_shooter")
    tx.sent.clear()
    tx.sent_raw.clear()
    tx.feature05_calls = 0

    # First enhanced 0x31 BT sample establishes session
    enhanced_inp = InputState(
        battery_percent=80, battery_status="discharging", sensor_timestamp=100
    )
    _hid._finalize_physical_input(eng, tx, enhanced_inp, 10.0, None, sync_flush=True, rx_seq=1)

    # Silence >= 3.0s -> wake_resync must emit Feature 0x05 + LIGHT_OUT (0x02) + resolved state
    _hid._finalize_physical_input(eng, tx, enhanced_inp, 14.0, 10.0, sync_flush=True, rx_seq=2)
    assert tx.feature05_calls >= 1
    assert any(c.lightbar_fade_out is True for c in tx.sent)
    assert any(raw[44] == 0x02 for raw in tx.sent_raw if len(raw) >= 45)
    assert tx.sent[-1].lightbar_rgb == (230, 57, 70)

    # Bounded ~4s delayed follow-up fires ONCE at t=18.5, never again at t=25.0
    before_fu = len(tx.sent)
    eng.tick(now=18.5, poll_game=False, read_transport=False)
    after_fu = len(tx.sent)
    assert after_fu > before_fu
    assert any(c.lightbar_fade_out for c in tx.sent[before_fu:after_fu])
    eng.tick(now=25.0, poll_game=False, read_transport=False)
    assert len(tx.sent) == after_fu

    # Compat 0x01 fallback after enhanced 0x31 triggers Feature 0x05 + LIGHT_OUT once per cooldown
    tx.sent.clear()
    f05_before = tx.feature05_calls
    compat_inp = InputState(battery_percent=0, battery_status="unknown", sensor_timestamp=0)
    _hid._finalize_physical_input(eng, tx, compat_inp, 26.0, 25.5, sync_flush=True, rx_seq=3)
    assert tx.feature05_calls == f05_before + 1
    assert sum(1 for c in tx.sent if c.lightbar_fade_out) == 1
    sent_after_first_compat = len(tx.sent)
    fu_ts_after_first = eng._bt_wake_followup_at

    # 20 consecutive 0x01 compat packets at 250 Hz (4ms apart) MUST NOT flood BT or postpone fu
    for k in range(1, 21):
        _hid._finalize_physical_input(
            eng, tx, compat_inp, 26.0 + k * 0.004, 26.0 + (k - 1) * 0.004,
            sync_flush=True, rx_seq=3 + k,
        )
    assert tx.feature05_calls == f05_before + 1
    assert len(tx.sent) == sent_after_first_compat
    assert eng._bt_wake_followup_at == fu_ts_after_first

    # Follow-up is suppressed if yield_active is True
    eng._policy.force_set_yield_active(True)
    before_y = len(tx.sent)
    eng.tick(now=31.0, poll_game=False, read_transport=False)
    assert len(tx.sent) == before_y


# =====================================================================
# Extra CONCURRENCY-018: W1C5A-004 (start_engine_lifecycle nonblocking) &
#                        W1C5A-005 (start_live_haptics no _policy.lock stall)
# =====================================================================
@pytest.mark.unit
def test_extra_concurrency_018_w1c5a004_and_w1c5a005_event_loop_nonblocking(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        # W1C5A-004: blocking tx.open() must not stall the asyncio event loop
        open_entered = threading.Event()
        open_exited = threading.Event()
        open_release = threading.Event()
        tx = _FakePhysicalTransport("usb", connected=False)

        def _slow_open() -> None:
            open_entered.set()
            try:
                open_release.wait(timeout=0.35)
            finally:
                open_exited.set()

        tx.on_open = _slow_open
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "c18a", explicit_mock=True)
        ticks_during_open = 0

        async def _monitor_open() -> None:
            nonlocal ticks_during_open
            for _ in range(40):
                await asyncio.sleep(0.01)
                if open_entered.is_set() and not open_exited.is_set():
                    ticks_during_open += 1
                    if ticks_during_open >= 3:
                        open_release.set()
                        return

        mon = asyncio.create_task(_monitor_open())
        try:
            await eng.start(poll_hz=20.0)
            await mon
            assert ticks_during_open >= 3
        finally:
            open_release.set()
            await eng.stop()

        # W1C5A-005: slow start_live_haptics must not hold _policy.lock across blocking start()
        lh_entered = threading.Event()
        lh_exited = threading.Event()
        lh_release = threading.Event()

        class _SlowLiveWorker:
            def set_vcm_post_mixer(self, *_a: Any, **_kw: Any) -> None:
                return None

            def set_headphones_connected(self, _v: bool) -> None:
                return None

            def set_paused(self, _p: bool, reason: str = "") -> LiveHapticsStatus:
                return LiveHapticsStatus(running=False)

            def get_status(self) -> LiveHapticsStatus:
                return LiveHapticsStatus(running=False)

            def start(self, **_kw: Any) -> LiveHapticsStatus:
                lh_entered.set()
                try:
                    lh_release.wait(timeout=0.35)
                finally:
                    lh_exited.set()
                return LiveHapticsStatus(running=True)

            def stop(self) -> LiveHapticsStatus:
                return LiveHapticsStatus(running=False)

        tx2 = MockDualSenseTransport()
        tx2.open()
        eng2 = DualSenseWorkbenchEngine(
            tx2,
            profile_dir=tmp_path / "c18b",
            live_haptics=cast(Any, _SlowLiveWorker()),
            explicit_mock=True,
        )
        snaps_during_lh = 0

        async def _monitor_policy() -> None:
            nonlocal snaps_during_lh
            for _ in range(40):
                await asyncio.sleep(0.01)
                if (
                    lh_entered.is_set()
                    and not lh_exited.is_set()
                    and eng2._policy.lock.acquire(blocking=False)
                ):
                    eng2._policy.lock.release()
                    snaps_during_lh += 1
                    if snaps_during_lh >= 2:
                        lh_release.set()
                        return

        mon2 = asyncio.create_task(_monitor_policy())
        try:
            await asyncio.to_thread(eng2.start_live_haptics, "auto")
            await mon2
            assert snaps_during_lh >= 2
        finally:
            lh_release.set()
            await eng2.stop()

    asyncio.run(_run())
