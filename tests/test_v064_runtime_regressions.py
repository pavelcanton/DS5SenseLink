"""Wave 4A Builder 2 — v0.6.4 core runtime, auto-chains, Easy/Prefs & DSU regressions."""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import pathlib
import struct
import zlib
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio._session_probe import ActiveAudioSession
from dualsense_bridge.core._runtime._auto_chains import (
    AutoAutomationChains,
    filter_hotplug_candidates,
    on_engine_start,
)
from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
from dualsense_bridge.core._runtime._easy_preset import EasyPresetController
from dualsense_bridge.core._runtime._power_events import BatteryAlertTracker, DockSleepTracker
from dualsense_bridge.core._runtime._process_follow import (
    AutoFollowConfig,
    ProcessLoopbackAutoFollower,
)
from dualsense_bridge.core.audio_trigger import AudioToTriggerEngine
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import (
    WindowsProcessProbe,
    list_running_process_candidates,
)
from dualsense_bridge.core.health_bench import ControllerHealthBench, format_passport_markdown
from dualsense_bridge.core.multi_pad import MultiControllerHub
from dualsense_bridge.core.profiles import ProfileStore
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry.dsu_server import (
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_VIRTUAL_SLOT_MACS,
    DsuMotionServer,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

_DSU_MAGIC_CLIENT = b"DSUC"
_DSU_MAGIC_SERVER = b"DSUS"


def _make_engine(tmp_path: pathlib.Path, **kw: Any) -> DualSenseWorkbenchEngine:
    return DualSenseWorkbenchEngine(
        MockDualSenseTransport(), profile_dir=tmp_path / "profiles", **kw
    )


def _dsu_client_packet(msg_type: int, payload: bytes, client_id: int = 77) -> bytes:
    header_wo_crc = struct.pack("<4sHHII", _DSU_MAGIC_CLIENT, 1001, len(payload) + 4, 0, client_id)
    body = struct.pack("<I", msg_type) + payload
    crc = zlib.crc32(header_wo_crc + body) & 0xFFFFFFFF
    return struct.pack("<4sHHII", _DSU_MAGIC_CLIENT, 1001, len(payload) + 4, crc, client_id) + body


def _make_fake_toolhelp_libs(
    entries: list[tuple[int, str]], fg_pid: int, counter: dict[str, int]
) -> tuple[Any, Any]:
    """Build pure-Python fake (user32, kernel32) implementing Toolhelp32 (zero OpenProcess)."""
    state: dict[str, int] = {"idx": 0}

    def _get_fg_pid(_hwnd: int, pid_ptr: Any) -> int:
        ctypes.cast(pid_ptr, ctypes.POINTER(ctypes.c_ulong))[0] = fg_pid
        return 1

    def _create_snap(_flags: int, _pid: int) -> int:
        counter["snapshots"] += 1
        state["idx"] = 0
        return 99

    def _fill(_snap: int, entry_ptr: Any) -> int:
        idx = state["idx"]
        if idx >= len(entries):
            return 0
        pid, exe = entries[idx]
        state["idx"] = idx + 1
        entry = entry_ptr._obj
        entry.th32ProcessID = pid
        entry.szExeFile = exe
        return 1

    user32 = SimpleNamespace(
        GetForegroundWindow=lambda: 1234,
        GetWindowThreadProcessId=_get_fg_pid,
    )
    kernel32 = SimpleNamespace(
        CreateToolhelp32Snapshot=_create_snap,
        Process32FirstW=_fill,
        Process32NextW=_fill,
        CloseHandle=lambda _h: 1,
    )
    return user32, kernel32


@allow_mock("WAIVER-074")
def test_cj02_explicit_mock_toggle_and_hardware_guard(tmp_path: pathlib.Path) -> None:
    eng = _make_engine(tmp_path)
    assert eng.get_snapshot()["explicit_mock"] is False
    assert eng.set_explicit_mock(True) == {"is_mock": True, "explicit_mock": True}
    assert eng.get_snapshot()["explicit_mock"] is True
    assert eng.set_explicit_mock(False) == {"is_mock": True, "explicit_mock": False}

    hw_tx = MagicMock()
    hw_tx.is_connected = True
    hw_tx.device_info = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#hw",
        vid=0x054C, pid=0x0CE6, product_name="DualSense", connection_mode="usb",
    )
    eng_hw = DualSenseWorkbenchEngine(hw_tx, profile_dir=tmp_path / "profiles_hw")
    with pytest.raises(RuntimeError, match="Mock transport"):
        eng_hw.set_explicit_mock(True)


def test_cj06_multi_pad_secondary_polling_and_4slot_dsu() -> None:
    tx1 = MockDualSenseTransport()
    tx1.open()
    tx1.set_simulated_input(lx=210, ly=40, l2=120, r2=180, gyro=(300, 0, 0))
    dev1 = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad2",
        vid=0x054C, pid=0x0CE6, product_name="DualSense", connection_mode="usb",
    )
    hub = MultiControllerHub(transport_factory=lambda _dev: tx1)
    hub.sync_discovered_devices([dev1], primary_device_path=r"\\?\hid#primary")
    polled = hub.poll_secondary_inputs(timeout_ms=1)
    assert 1 in polled and polled[1].lx == 210 and polled[1].r2 == 180
    dsu_states = hub.get_dsu_slot_states()
    assert 1 in dsu_states and dsu_states[1][2] is True

    srv = DsuMotionServer()
    for slot in range(4):
        st = InputState(
            lx=100 + slot * 10, gyro=(100 * (slot + 1), 0, 0), sensor_timestamp=1000 + slot
        )
        srv.push_input_state(st, connection_mode="usb", connected=True, slot_id=slot)
    req = _dsu_client_packet(DSU_MSG_PORTS_INFO, struct.pack("<I4B", 4, 0, 1, 2, 3))
    replies = srv._handle_datagram(req, ("127.0.0.1", 40000))
    assert len(replies) == 4
    for slot, pkt in enumerate(replies):
        assert pkt[:4] == _DSU_MAGIC_SERVER
        assert pkt[20] == slot
        assert pkt[21] == 2
        assert pkt[24:30] == DSU_VIRTUAL_SLOT_MACS[slot]

    sub_req = _dsu_client_packet(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 1, 2, b"\x00" * 6))
    sub_replies = srv._handle_datagram(sub_req, ("127.0.0.1", 40001))
    assert len(sub_replies) == 1
    assert sub_replies[0][20] == 2
    assert sub_replies[0][24:30] == DSU_VIRTUAL_SLOT_MACS[2]
    hub.close_all()


@allow_mock("WAIVER-074")
def test_cj09_single_f7_arbiter_defers_when_autofollow_enabled(tmp_path: pathlib.Path) -> None:
    eng = _make_engine(tmp_path)
    eng._fw3._auto_follow.set_enabled(True)
    session = ActiveAudioSession(pid=4242, exe_name="cyberpunk2077.exe", peak=0.4, muted=False)
    chains = AutoAutomationChains(
        eng,
        prefs_path=tmp_path / "prefs.json",
        session_lister=lambda **_kw: (session,),
        allow_mock=True,
    )
    attached: list[int | None] = []

    def _cfg_loopback(pid: int | None = None, **_kw: Any) -> dict[str, Any]:
        attached.append(pid)
        return {}

    eng_any: Any = eng
    eng_any.configure_process_loopback = _cfg_loopback
    eng_any._live_haptics = MagicMock()
    eng_any._live_haptics.get_status.return_value = SimpleNamespace(running=True)
    pid = chains.evaluate_p2_audio_session(
        active_game=None, fg_pid=4242, fg_exe="cyberpunk2077.exe",
        yield_active=False, is_mock=False, now=100.0, auto_adapt=True,
    )
    assert pid is None
    assert attached == []
    chains.sync_f7_pid(7777)
    assert chains._last_f7_pid == 7777

    eng._fw3._auto_follow.set_enabled(False)
    pid2 = chains.evaluate_p2_audio_session(
        active_game=None, fg_pid=4242, fg_exe="cyberpunk2077.exe",
        yield_active=False, is_mock=False, now=105.0, auto_adapt=True,
    )
    assert pid2 == 4242
    assert attached == [4242]


@allow_mock("WAIVER-074")
def test_cj10_manual_haptics_override_and_failed_start_no_auto_claim(
    tmp_path: pathlib.Path,
) -> None:
    eng = _make_engine(tmp_path)
    chains = AutoAutomationChains(eng, prefs_path=tmp_path / "prefs.json", allow_mock=True)
    eng_any: Any = eng
    eng_any._auto_chains = chains
    eng.stop_live_haptics()
    action = chains.evaluate_p1_haptics(
        active_game=object(), yield_active=False, connected=True,
        is_mock=False, idle_s=0.0, auto_adapt=True, eco_active=False,
    )
    assert action == "skipped"
    assert chains._manual_haptics_override is True

    chains.reset_manual_haptics_override()
    fail_status = MagicMock(running=False)
    eng.start_live_haptics = MagicMock(return_value=fail_status)  # type: ignore[method-assign]
    action2 = chains.evaluate_p1_haptics(
        active_game=object(), yield_active=False, connected=True,
        is_mock=False, idle_s=0.0, auto_adapt=True, eco_active=False,
    )
    assert action2 == "start_failed"
    assert chains._haptics_auto_owned is False


def test_cj11_bt_to_usb_identity_match_and_candidate_filter() -> None:
    usb_same = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#usb_same",
        vid=0x054C, pid=0x0CE6, product_name="DualSense", connection_mode="usb",
        serial="AA:BB:CC:11:22:33", mac_address="AA:BB:CC:11:22:33",
    )
    usb_other = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#usb_other",
        vid=0x054C, pid=0x0CE6, product_name="DualSense", connection_mode="usb",
        serial="DD:EE:FF:44:55:66", mac_address="DD:EE:FF:44:55:66",
    )
    assert AutoAutomationChains.should_promote_bt_to_usb(
        "bluetooth", [usb_other],
        current_serial="AA:BB:CC:11:22:33", current_mac="AA:BB:CC:11:22:33",
    ) is False
    assert AutoAutomationChains.should_promote_bt_to_usb(
        "bluetooth", [usb_same],
        current_serial="AA:BB:CC:11:22:33", current_mac="AA:BB:CC:11:22:33",
    ) is True
    assert AutoAutomationChains.should_promote_bt_to_usb(
        "bluetooth", [usb_same],
        current_serial="AA:BB:CC:11:22:33", current_mac="AA:BB:CC:11:22:33",
        secondary_paths=(usb_same.path,),
    ) is False
    filtered = filter_hotplug_candidates(
        [usb_other, usb_same],
        require_mode="usb",
        exclude_paths=(usb_other.path,),
        preferred_mac="AA:BB:CC:11:22:33",
    )
    assert [d.path for d in filtered] == [usb_same.path]


@allow_mock("WAIVER-074")
def test_cj12_cold_standby_starts_watchers_while_explicit_mock_skips(
    tmp_path: pathlib.Path,
) -> None:
    eng = _make_engine(tmp_path)
    started = {"count": 0}
    with patch.object(
        AutoAutomationChains, "start_watchers",
        side_effect=lambda: started.__setitem__("count", started["count"] + 1),
    ):
        on_engine_start(eng)
        assert started["count"] == 1
        eng.set_explicit_mock(True)
        on_engine_start(eng)
        assert started["count"] == 1


def test_cj30_cj36_toolhelp32_ttl_cache_and_running_candidates() -> None:
    counter = {"snapshots": 0}
    now = [10.0]
    entries = [(101, "svchost.exe"), (202, "EldenRing.exe"), (303, "MyGame.exe")]
    libs = _make_fake_toolhelp_libs(entries, fg_pid=202, counter=counter)

    probe = WindowsProcessProbe(libs=libs, cache_ttl_s=1.5, clock=lambda: now[0])
    assert probe.get_foreground_exe() == "eldenring.exe"
    assert counter["snapshots"] == 1
    now[0] = 11.0
    assert probe.get_foreground_exe() == "eldenring.exe"
    assert counter["snapshots"] == 1
    now[0] = 12.0
    assert probe.get_foreground_exe() == "eldenring.exe"
    assert counter["snapshots"] == 2

    cands = list_running_process_candidates(libs=libs, _platform="win32")
    exes = [c["exe_name"] for c in cands]
    assert "svchost.exe" not in exes
    assert "eldenring.exe" in exes
    assert "mygame.exe" in exes
    assert all("\\" not in c["exe_name"] and "/" not in c["exe_name"] for c in cands)


def test_cj38_health_bench_insufficient_data_and_board_revision() -> None:
    bench = ControllerHealthBench()
    for i in range(10):
        bench.record_sample(
            InputState(sensor_timestamp=i * 1000), host_monotonic_s=float(i) * 0.004
        )
    passport = bench.export_passport(
        device_model="DualSense",
        connection_mode="usb",
        firmware_hex="0x0402",
        calibration=None,
        battery_percent=85,
        battery_status="discharging",
        board_revision={"bdm_revision": "BDM-050", "is_edge": False},
    )
    assert passport["grade"] == "insufficient_data"
    assert passport["controller"]["bdm_revision"] == "BDM-050"
    assert "**Board Revision**: `BDM-050`" in format_passport_markdown(passport)
    assert any(
        "50" in note or "мало" in note.lower() or "insufficient" in note.lower()
        for note in passport.get("advice", ())
    )


@allow_mock("WAIVER-074")
def test_cj39_feel_test_mock_error_and_hid_rumble_fallback(tmp_path: pathlib.Path) -> None:
    eng = _make_engine(tmp_path)
    ctrl = EasyPresetController(eng, prefs_store=EasyPrefsStore(tmp_path / "prefs.json"))
    res = ctrl.run_feel_test(now=100.0)
    assert res["ok"] is False
    assert res.get("error_code") or res.get("reason")

    hw_tx = MagicMock()
    hw_tx.is_connected = True
    hw_tx.device_info = DeviceInfo(
        path=r"\\?\hid#bt_pad", vid=0x054C, pid=0x0CE6,
        product_name="DualSense", connection_mode="bluetooth",
    )
    eng_bt = DualSenseWorkbenchEngine(hw_tx, profile_dir=tmp_path / "profiles_bt")
    ctrl_bt = EasyPresetController(eng_bt, prefs_store=EasyPrefsStore(tmp_path / "prefs_bt.json"))
    res_bt = ctrl_bt.run_feel_test(now=200.0)
    assert res_bt["ok"] is True
    assert res_bt.get("reason") == "hid_rumble_fallback"
    assert hw_tx.send_output.called


def test_cj40_ppl_access_denied_cache_clears_autofollow_and_stops_retry_storm() -> None:
    follower = ProcessLoopbackAutoFollower(
        supported=True, os_build=26100, config=AutoFollowConfig(enabled=True),
    )
    follower.mark_pid_access_denied(9999, now=50.0)
    assert follower.is_pid_denied(9999, now=51.0) is True
    assert follower.is_pid_denied(9999, now=400.0) is False
    st = follower.get_status()
    assert st["auto_follow_attached_pid"] is None
    assert st["auto_follow_active"] is False


def test_w2_bug03_headphones_routing_mutes_mono_speaker(tmp_path: pathlib.Path) -> None:
    eng = _make_engine(tmp_path)
    tx = eng._transport
    assert isinstance(tx, MockDualSenseTransport)
    tx.open()
    before = len(tx.sent_reports)
    eng._audio.mute_usb_speaker_for_haptics(
        tx, connection_mode="usb", yield_active=False, headphones_connected=True,
    )
    assert len(tx.sent_reports) > before
    eng._audio.sync_headphones_routing(
        eng._live_haptics, tx, headphones_connected=True,
        connection_mode="usb", yield_active=False,
    )
    assert len(tx.sent_reports) > before


def test_w2_bug04_a2t_gear_safe_gate_and_ads_l2() -> None:
    a2t = AudioToTriggerEngine()
    a2t.update_config(
        {
            "enabled": True, "threshold": 0.2, "transient_delta": 0.05,
            "release_safe_gate": True, "require_ads_l2": False,
        },
        connection_mode="usb", now=1.0,
    )
    a2t.evaluate_sample(0.05, 0.05, connection_mode="usb", now=1.1, l2=0, r2=0)
    cmd_gated, _, st_gated = a2t.evaluate_sample(
        0.8, 0.9, connection_mode="usb", now=1.2, l2=0, r2=20,
    )
    assert cmd_gated is None
    assert st_gated["gear_gated_count"] >= 1

    cmd_ok, _, _ = a2t.evaluate_sample(
        0.85, 0.95, connection_mode="usb", now=1.3, l2=0, r2=5,
    )
    assert cmd_ok is not None

    a2t.reset()
    a2t.update_config(
        {
            "enabled": True, "threshold": 0.2, "transient_delta": 0.05,
            "release_safe_gate": True, "require_ads_l2": True,
        },
        connection_mode="usb", now=5.0,
    )
    a2t.evaluate_sample(0.05, 0.05, connection_mode="usb", now=5.1, l2=0, r2=0)
    cmd_no_ads, _, _ = a2t.evaluate_sample(
        0.85, 0.95, connection_mode="usb", now=5.2, l2=0, r2=0,
    )
    assert cmd_no_ads is None
    cmd_ads, _, _ = a2t.evaluate_sample(
        0.85, 0.95, connection_mode="usb", now=5.4, l2=128, r2=0,
    )
    assert cmd_ads is not None


def test_w2_bug07_easy_prefs_partial_update_eco_restore_and_playground(
    tmp_path: pathlib.Path,
) -> None:
    prefs_path = tmp_path / "easy_prefs.json"
    store = EasyPrefsStore(prefs_path)
    store.save_easy_mode(
        preset="fps", trigger_strength_pct=70, haptics_strength_pct=85,
        auto_adapt=True, prev_eco_throttle=False,
    )
    store.add_ignored_exe("Discord.exe")
    store.save_direct_hid_yield_games({"rdr2"})
    store.save_dismissed_mod_suggestions({"gta5"})
    loaded = store.load()
    assert loaded["easy_mode"]["preset"] == "fps"
    assert loaded["easy_mode"]["haptics_strength_pct"] == 85
    assert store.get_ignored_exes() == ("discord.exe",)
    assert store.get_direct_hid_yield_games() == frozenset({"rdr2"})
    assert store.get_dismissed_mod_suggestions() == frozenset({"gta5"})
    store.remove_ignored_exe("discord.exe")
    assert store.get_ignored_exes() == ()

    eng = _make_engine(tmp_path)
    eng._transport.open()
    eng.update_power_guardian_config({"auto_eco_throttle_enabled": False})
    ctrl = EasyPresetController(eng, prefs_store=EasyPrefsStore(tmp_path / "ctrl_prefs.json"))
    custom_r2 = TriggerEffect(mode="weapon", position=3, end_position=6, strength=7)
    eng.apply_manual_command(OutputCommand(right_trigger=custom_r2))
    # Partial haptics-only update MUST preserve Pro Trigger Lab custom R2 effect
    ctrl.apply_preset(None, haptics_strength_pct=65)
    assert eng.get_snapshot()["output"]["right_trigger"]["mode"] == "weapon"

    # Entering Eco saves _prev_eco_throttle=False and exiting restores False
    ctrl.apply_preset("eco")
    assert eng.get_power_guardian_status()["config"]["auto_eco_throttle_enabled"] is True
    ctrl.apply_preset("auto")
    assert eng.get_power_guardian_status()["config"]["auto_eco_throttle_enabled"] is False

    # Feel Playground: rejected in Cold Standby, active in Demo-Mock with 6s TTL + r2>=16 defer
    res_standby = ctrl.run_feel_playground("weapon", now=99.0)
    assert res_standby["active"] is False and res_standby["reason"] == "no_controller"
    eng.set_explicit_mock(True)
    tx = eng._transport
    assert isinstance(tx, MockDualSenseTransport)
    tx.set_simulated_input(r2=0)
    eng._latest_input = InputState(r2=0)
    res = ctrl.run_feel_playground("weapon", now=100.0)
    assert res["active"] is True and res["ttl_s"] == 6.0 and res["r2_deferred"] is False
    tx.set_simulated_input(r2=120)
    eng._latest_input = InputState(r2=120)
    res_stop = ctrl.run_feel_playground("stop", now=101.0)
    assert res_stop["r2_deferred"] is True and ctrl._pending_r2 is not None
    tx.set_simulated_input(r2=4)
    eng._latest_input = InputState(r2=4)
    assert ctrl.poll_pending_release(now=101.2) is True
    assert ctrl._pending_r2 is None


def test_t1_lib03_profile_store_origin_delete_reset_clone(tmp_path: pathlib.Path) -> None:
    store = ProfileStore(tmp_path / "profiles")
    assert store.profile_origin("default") == "builtin"
    with pytest.raises(PermissionError):
        store.delete_custom("default")

    p = store.get("default")
    assert p is not None
    store.save(p.model_copy(update={"name": "Custom Default Override"}))
    assert store.profile_origin("default") == "builtin_override"
    restored = store.reset_builtin("default")
    assert store.profile_origin("default") == "builtin"
    assert restored.name != "Custom Default Override"

    cloned = store.clone("default", "my_custom_clone", name="My Clone")
    assert store.profile_origin(cloned.id) == "custom"
    with pytest.raises(FileExistsError):
        store.clone("default", "MY_CUSTOM_CLONE")
    assert store.delete_custom("my_custom_clone") is True
    with pytest.raises(KeyError):
        store.get("my_custom_clone")


@allow_mock("WAIVER-074")
def test_t1_hw04_hw06_dock_sleep_battery_alerts_and_usb_after_bt(
    tmp_path: pathlib.Path,
) -> None:
    dock = DockSleepTracker(debounce_s=2.0, auto_dock_bt_disconnect=True)
    docked: Any = SimpleNamespace(dock_detected=True)
    lifted: Any = SimpleNamespace(dock_detected=False)
    d1 = dock.evaluate(docked, connected=True, connection_mode="bluetooth", now=10.0)
    assert d1.active is False
    d2 = dock.evaluate(docked, connected=True, connection_mode="bluetooth", now=12.1)
    assert d2.active is True and d2.changed is True and d2.should_disconnect_bt is True
    d3 = dock.evaluate(lifted, connected=True, connection_mode="bluetooth", now=12.5)
    assert d3.active is False and d3.changed is True

    bat = BatteryAlertTracker()
    s15 = InputState(battery_percent=15, battery_status="discharging")
    s10 = InputState(battery_percent=10, battery_status="discharging")
    s05 = InputState(battery_percent=5, battery_status="discharging")
    s25 = InputState(battery_percent=25, battery_status="charging")
    s100 = InputState(battery_percent=100, battery_status="full")
    a15 = bat.evaluate(s15, connected=True)
    assert a15 is not None and a15[0] == "battery:15"
    assert bat.evaluate(s15, connected=True) is None
    a10 = bat.evaluate(s10, connected=True)
    assert a10 is not None and a10[0] == "battery:10"
    a5 = bat.evaluate(s05, connected=True)
    assert a5 is not None and a5[0] == "battery:5"
    assert bat.evaluate(s25, connected=True) is None
    afull = bat.evaluate(s100, connected=True)
    assert afull is not None and afull[0] == "battery:full"
    assert bat.evaluate(s100, connected=True) is None

    notes: list[tuple[str, str]] = []

    def _notify(title: str, msg: str, **_kw: Any) -> bool:
        notes.append((title, msg))
        return True

    eng = _make_engine(tmp_path)
    chains = AutoAutomationChains(
        eng, prefs_path=tmp_path / "hw06_prefs.json", tray_notifier=_notify, allow_mock=True,
    )
    chains.mark_bt_promoted_to_usb(now=100.0)
    assert chains.evaluate_usb_after_bt_audio(
        connection_mode="usb", connected=True, is_mock=False, now=105.0,
    ) is False
    with patch(
        "dualsense_bridge.audio.wasapi_com.inspect_audio_routing",
        return_value=SimpleNamespace(
            probe_available=True,
            dualsense_render_endpoints=(
                SimpleNamespace(is_dualsense=True, channels=2),
            ),
        ),
    ):
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=109.0,
        ) is True
        assert any("Bluetooth" in t for t, _ in notes)
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=120.0,
        ) is False


def test_easy_prefs_rejects_corrupt_json_safely(tmp_path: pathlib.Path) -> None:
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-valid-json", encoding="utf-8")
    store = EasyPrefsStore(corrupt)
    data = store.load()
    assert data["easy_mode"] is None
    assert data["ignored_exes"] == []
    payload = {"preset": "unknown_xyz", "haptics_strength_pct": 999}
    corrupt.write_text(json.dumps(payload), encoding="utf-8")
    assert store.load()["easy_mode"] is None
    assert os.path.exists(corrupt)


def test_cj36_async_foreground_probe_offload_single_flight(tmp_path: pathlib.Path) -> None:
    import threading
    import time

    eng = _make_engine(tmp_path)
    eng.set_auto_profile_enabled(True)
    main_tid = threading.get_ident()
    worker_tids: list[int] = []
    release = threading.Event()

    @allow_mock("WAIVER-074")
    async def _run() -> None:
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()

        def _slow_probe(_detector: Any) -> tuple[None, None, None]:
            worker_tids.append(threading.get_ident())
            loop.call_soon_threadsafe(entered.set)
            release.wait(timeout=2.0)
            return (None, None, None)

        with patch(
            "dualsense_bridge.core._runtime._process_follow._probe_foreground_snapshot",
            side_effect=_slow_probe,
        ):
            t1 = asyncio.create_task(eng._poll_game_step_async())
            await asyncio.wait_for(entered.wait(), timeout=2.0)
            t2 = asyncio.create_task(eng._poll_game_step_async())
            await asyncio.sleep(0.02)
            release.set()
            r1, r2 = await asyncio.gather(t1, t2)
            assert r1 == (False, False) and r2 == (False, False)

    t0 = time.monotonic()
    asyncio.run(_run())
    assert (time.monotonic() - t0) < 3.0
    assert len(worker_tids) == 1
    assert worker_tids[0] != main_tid


@allow_mock("WAIVER-074")
def test_b3_block04_headphones_startup_and_start_live_haptics_routing(
    tmp_path: pathlib.Path,
) -> None:
    from dualsense_bridge.core._runtime._power_events import handle_engine_fw2_side_effects

    hw_tx = MagicMock()
    hw_tx.is_connected = True
    hw_tx.device_info = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#hp_usb",
        vid=0x054C, pid=0x0CE6, product_name="DualSense", connection_mode="usb",
    )
    eng = DualSenseWorkbenchEngine(hw_tx, profile_dir=tmp_path / "profiles_hp")
    hp_calls: list[bool] = []
    mute_hp_args: list[bool] = []
    eng_any: Any = eng
    eng_any._live_haptics.set_headphones_connected = lambda v: hp_calls.append(bool(v))
    orig_mute = eng._audio.mute_usb_speaker_for_haptics

    def _spy_mute(*a: Any, **kw: Any) -> Any:
        mute_hp_args.append(bool(kw.get("headphones_connected", False)))
        return orig_mute(*a, **kw)

    with patch.object(eng._audio, "mute_usb_speaker_for_haptics", side_effect=_spy_mute):
        # 1. First frame with headphones ALREADY connected (prev_hp is None -> hp=True)
        first_inp = InputState(headphones_connected=True)
        eng._latest_input = first_inp
        handle_engine_fw2_side_effects(eng, hw_tx, first_inp, SimpleNamespace())
        assert hp_calls == [True]
        # 2. start_live_haptics forwards headphones_connected=True to mute + live worker
        with patch.object(
            eng._live_haptics, "start", return_value=eng._live_haptics.get_status()
        ):
            eng.start_live_haptics("auto")
        assert hp_calls == [True, True]
        assert mute_hp_args == [True]


def test_j1b_profile_clone_validates_name_and_shared_easy_prefs_path_and_lock(
    tmp_path: pathlib.Path,
) -> None:
    store = ProfileStore(tmp_path / "profiles_j1b")
    # 1. ProfileStore.clone MUST reject NUL/BiDi/CRLF and non-str names via Pydantic validation
    for bad_name in ("Bad\x00Name", "Bad\u202eName", "Bad\r\nName"):
        with pytest.raises(ValueError):
            store.clone("default", "evil_clone", name=bad_name)
    with pytest.raises(ValueError):
        store.clone("default", "evil_clone_type", name=123)  # type: ignore[arg-type]
    # Reload from disk must not have any corrupt evil_clone.json
    assert not (tmp_path / "profiles_j1b" / "evil_clone.json").exists()

    # 2. EasyPrefsStore default path == AutoAutomationChains._prefs_file() (no split-brain)
    eng_default = DualSenseWorkbenchEngine(MockDualSenseTransport())
    chains_default = AutoAutomationChains(eng_default, allow_mock=True)
    assert EasyPrefsStore().path == chains_default._prefs_file()
    assert chains_default._prefs_store() is chains_default._prefs_store()

    # 3. engine.get_easy_prefs_store() shares exact path & process-wide lock with chains
    eng = _make_engine(tmp_path)
    s_before = eng.get_easy_prefs_store()
    chains = AutoAutomationChains(eng, prefs_path=s_before.path, allow_mock=True)
    s_chains = chains._prefs_store()
    assert s_before.path == s_chains.path
    assert s_before._lock is s_chains._lock
