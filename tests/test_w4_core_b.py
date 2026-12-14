"""Wave 4.2A Disjoint Parallel TDD Suite for lane42d2_core_b (12 Spec IDs)."""

from __future__ import annotations

import asyncio
import ctypes
import logging
import math
import pathlib
import threading
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
from dualsense_bridge.core._runtime import _win32_clipboard as clip_mod
from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
from dualsense_bridge.core._runtime._fw2_runtime import Fw2RuntimeCoordinator
from dualsense_bridge.core._runtime._fw3_runtime import Fw3RuntimeCoordinator
from dualsense_bridge.core._runtime._trigger_rules import (
    ReactiveTriggerConfig,
    ReactiveTriggerEngine,
)
from dualsense_bridge.core._runtime._yield_policy import (
    YieldPolicyController,
    validate_direct_hid_yield_games,
)
from dualsense_bridge.core.game_detector import GameCatalogEntry, GameDetector
from dualsense_bridge.core.health_bench import ControllerHealthBench, format_passport_markdown
from dualsense_bridge.core.led_effects import DynamicLightbarConfig, DynamicLightbarController
from dualsense_bridge.core.multi_pad import MultiControllerHub
from dualsense_bridge.core.power_guardian import PowerGuardian, PowerGuardianConfig
from dualsense_bridge.core.profiles import (
    BUILTIN_PROFILES,
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
    TriggerConfigModel,
    merge_output_commands,
)
from dualsense_bridge.core.recipes import encode_profile_recipe
from dualsense_bridge.core.recorder import RecordingFrame, RecordingReplayer, TriggerRecording
from dualsense_bridge.core.trigger_detents import TriggerDetentConfig, TriggerVcmDetentSynthesizer
from dualsense_bridge.core.win32_tray import (
    MENU_OPEN_UI,
    NIF_SHOWTIP,
    NIM_ADD,
    NIM_DELETE,
    NIM_MODIFY,
    NIM_SETVERSION,
    WM_CONTEXTMENU,
    WM_RBUTTONUP,
    WM_TRAY_CALLBACK,
    TrayCallbacks,
    TrayState,
    Win32TrayBackend,
    Win32TrayLibs,
)
from dualsense_bridge.protocol.constants import DUALSENSE_PID, SONY_VID, MuteControl, ValidFlag1
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError
from dualsense_bridge.transport.base import ControllerTransport, DeviceInfo

pytestmark = pytest.mark.unit


# ---------------------------------------------------------------------------
# BUG-038: merge_output_commands mute_control/haptic_lpf & extended opcodes
# ---------------------------------------------------------------------------


def test_bug038_merge_and_arbiter_preserve_mute_control_and_haptic_lpf_to_wire() -> None:
    base = OutputCommand(
        mute_control=MuteControl.MIC_MUTE,
        haptic_lpf=True,
        lightbar_rgb=(10, 20, 30),
    )
    partial_override = OutputCommand(lightbar_rgb=(40, 50, 60))
    merged_keep = merge_output_commands(base, partial_override)
    assert merged_keep.mute_control == MuteControl.MIC_MUTE
    assert merged_keep.haptic_lpf is True

    explicit_override = OutputCommand(
        mute_control=MuteControl.SPEAKER_MUTE,
        haptic_lpf=True,
    )
    merged_set = merge_output_commands(OutputCommand(), explicit_override)
    assert merged_set.mute_control == MuteControl.SPEAKER_MUTE
    assert merged_set.haptic_lpf is True

    arb = CommandArbiter()
    arb.set_layer("DEFAULT", OutputCommand(mute_control=MuteControl.MIC_MUTE), now=1.0)
    arb.set_layer(
        "MANUAL_LAB",
        OutputCommand(mute_control=MuteControl.HEADPHONE_MUTE, haptic_lpf=True),
        now=1.0,
    )
    resolved = arb.resolve(now=1.0).command
    assert resolved.mute_control == MuteControl.HEADPHONE_MUTE
    assert resolved.haptic_lpf is True

    usb_wire = build_usb_output_report(resolved)
    assert (usb_wire[2] & int(ValidFlag1.POWER_SAVE_MUTE)) != 0
    assert (usb_wire[2] & int(ValidFlag1.HAPTIC_LPF)) != 0
    assert usb_wire[10] == int(MuteControl.HEADPHONE_MUTE)
    assert usb_wire[40] == 0x01


def test_bug038_official_layer_overlaying_extended_profile_encodes_safely() -> None:
    bow_profile = BUILTIN_PROFILES["bow_adventure"]
    cp_profile = BUILTIN_PROFILES["cyberpunk_2077"]
    feedback = TriggerEffect(mode="feedback", position=2, strength=4)
    bow = TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=7)

    # 1. Partial official-only MANUAL_LAB overlaying bow_adventure & cyberpunk_2077
    for prof in (bow_profile, cp_profile):
        arb = CommandArbiter(default_profile=prof)
        arb.set_layer(
            "MANUAL_LAB",
            OutputCommand(left_trigger=feedback, allow_unofficial_triggers=False),
            now=1.0,
        )
        cmd = arb.resolve(now=1.0).command
        assert cmd.allow_unofficial_triggers is True
        usb_pkt = build_usb_output_report(cmd)
        bt_pkt = build_bt_output_report(cmd)
        assert len(usb_pkt) == 48 and len(bt_pkt) == 78

    # 2. update_layer with official-only patch on layer holding authorized extended trigger
    arb2 = CommandArbiter()
    arb2.set_layer(
        "MANUAL_LAB",
        OutputCommand(right_trigger=bow, allow_unofficial_triggers=True),
        now=2.0,
    )
    arb2.update_layer(
        "MANUAL_LAB",
        OutputCommand(motor_left=90, enable_rumble=True, allow_unofficial_triggers=False),
        now=2.1,
    )
    cmd2 = arb2.resolve(now=2.1).command
    assert cmd2.motor_left == 90 and cmd2.right_trigger == bow
    assert len(build_usb_output_report(cmd2)) == 48

    # 3. Negative criteria: official-only layer directly supplying unofficial opcode MUST fail
    arb3 = CommandArbiter()
    with pytest.raises(UnsafeTriggerOpcodeError):
        arb3.set_layer(
            "MANUAL_LAB",
            OutputCommand(right_trigger=bow, allow_unofficial_triggers=False),
            now=3.0,
        )
    with pytest.raises(UnsafeTriggerOpcodeError):
        arb3.update_layer(
            "MANUAL_LAB",
            OutputCommand(right_trigger=bow, allow_unofficial_triggers=False),
            now=3.1,
        )


# ---------------------------------------------------------------------------
# BUG-042: recorder cleanup flush, BiDi chars, PowerGuardian disable, health None
# ---------------------------------------------------------------------------


def test_bug042_recorder_cleanup_flushes_trigger_only_replay_and_respects_yield() -> None:
    trig_only_rec = TriggerRecording(
        name="trigger_only",
        frames=(
            RecordingFrame(
                offset_ms=0,
                left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=6),
                motor_left=0,
                motor_right=0,
                lightbar_rgb=(255, 0, 0),
            ),
        ),
    )

    async def _run(*, yielding: bool) -> list[str]:
        replayer = RecordingReplayer()
        flushes: list[str] = []
        active_label: list[str | None] = [None]
        yield_flag = [False]

        def _set_manual(_cmd: OutputCommand, label: str) -> None:
            active_label[0] = label

        def _clear_if(label: str) -> bool:
            if active_label[0] == label:
                active_label[0] = None
                return True
            return False

        async def _flush_async(note: str) -> bytes:
            flushes.append(f"apply:{note}")
            if yielding:
                yield_flag[0] = True
            return b"\x02"

        async def _flush_safe(note: str) -> bytes:
            flushes.append(f"cleanup:{note}")
            return b"\x02"

        def _flush_sync(note: str) -> bytes:
            flushes.append(f"sync:{note}")
            return b"\x02"

        played = await replayer.replay(
            trig_only_rec,
            speed=1.0,
            is_yielding=lambda: yield_flag[0],
            set_manual_layer=_set_manual,
            clear_manual_if_label=_clear_if,
            are_motors_active=lambda: False,
            flush_async=_flush_async,
            flush_async_safe=_flush_safe,
            flush_sync_safe=_flush_sync,
        )
        assert played == 1
        return flushes

    normal_flushes = asyncio.run(_run(yielding=False))
    assert any(item.startswith("cleanup:") for item in normal_flushes)

    yield_flushes = asyncio.run(_run(yielding=True))
    assert not any(item.startswith("cleanup:") for item in yield_flushes)


def test_bug042_bidi_invisible_chars_rejected_by_profiles_and_recorder() -> None:
    disallowed = ("\u061c", "\u200b", "\u200e", "\u200f", "\ufeff")
    for ch in disallowed:
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bidi_test", name=f"Bad{ch}Name")
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bidi_test", name="GoodName", description=f"Bad{ch}Desc")
        with pytest.raises(ValidationError):
            TriggerRecording(name=f"Rec{ch}Name", frames=())
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, note=f"Note{ch}Bad")

    # Negative criteria: valid ASCII & Cyrillic names remain accepted and recipe-encodable
    cyr = ProfileConfigModel(id="cyr_ok", name="Тактический Профиль", description="Кириллица OK")
    code = encode_profile_recipe(cyr)
    assert code.startswith("DSB1:")


def test_bug042_power_guardian_disable_resets_heartbeat_and_last_decision() -> None:
    pg = PowerGuardian(
        PowerGuardianConfig(
            enabled=True,
            auto_eco_throttle_enabled=True,
            eco_battery_threshold_pct=20,
            low_battery_heartbeat_enabled=True,
        )
    )
    low_bat = InputState(battery_percent=5, battery_status="discharging")
    d1 = pg.evaluate(low_bat, connection_mode="bluetooth", connected=True, now=10.0)
    assert d1.eco_active is True
    assert d1.low_battery_heartbeat_tier == 5

    st_disabled = pg.update_config({"enabled": False})
    assert st_disabled["eco_active"] is False
    last_dec = st_disabled["last_decision"]
    assert last_dec is None or last_dec["eco_active"] is False

    # Re-enable without intermediate evaluate -> heartbeat latches MUST have been reset!
    pg.update_config({"enabled": True})
    d2 = pg.evaluate(low_bat, connection_mode="bluetooth", connected=True, now=20.0)
    assert d2.low_battery_heartbeat_tier == 5


def test_bug042_health_bench_omits_none_instead_of_literal_none_string() -> None:
    bench = ControllerHealthBench()
    passport = bench.export_passport(
        device_model="DualSense",
        connection_mode="usb",
        firmware_hex="0x0100",
        calibration=None,
        battery_percent=80,
        battery_status="discharging",
        board_revision={"bdm_revision": None},
    )
    assert "bdm_revision" not in passport["controller"]
    md = format_passport_markdown(passport)
    assert "`None`" not in md and "Board Revision" not in md

    md_none = format_passport_markdown(
        {
            "grade": None,
            "controller": {
                "model": None,
                "connection_mode": None,
                "firmware_hex": None,
                "battery_status": None,
                "bdm_revision": None,
            },
            "imu_calibration": {"available": False, "source": None},
            "metrics": {},
            "advice": [None, "Keep cable snug"],
        }
    )
    assert "`None`" not in md_none
    assert "- None" not in md_none
    assert "Board Revision" not in md_none
    assert "Keep cable snug" in md_none


# ---------------------------------------------------------------------------
# MATH-005: Reject precision-lost host_monotonic_s in ControllerHealthBench
# ---------------------------------------------------------------------------


def test_math005_health_bench_rejects_precision_lost_host_monotonic_s() -> None:
    bench = ControllerHealthBench()
    for bad_ts in (1e20, -1e20, 1e16):
        with pytest.raises(ValueError):
            bench.record_sample(InputState(sensor_timestamp=3000), host_monotonic_s=bad_ts)

    # Normal monotonic timestamps remain accepted and compute jitter accurately
    for i in range(60):
        bench.record_sample(
            InputState(sensor_timestamp=i * 12_000),
            host_monotonic_s=100.0 + i * 0.004,
        )
    metrics = bench.get_metrics()
    assert metrics["polling"]["intervals"] == 59
    assert metrics["polling"]["os_jitter_p95_ms"] < 0.05


# ---------------------------------------------------------------------------
# BUG-036: Win32TrayBackend init fallback/diagnostics & V4 right-click dedup
# ---------------------------------------------------------------------------


def _make_fake_tray_env(
    *,
    reentrant_ctx: bool = False,
    taskbar_hwnd: int = 1,
    reject_showtip: bool = False,
    fail_all: bool = False,
) -> tuple[Win32TrayLibs, dict[str, Any], list[tuple[int, int, int]]]:
    st: dict[str, Any] = {
        "wndproc": None,
        "track_calls": 0,
        "create_menu_calls": 0,
        "destroy_menu_calls": 0,
        "in_track": False,
        "reentrant_seen": False,
    }
    s32_calls: list[tuple[int, int, int]] = []

    def _reg_class(wc_ptr: Any) -> int:
        st["wndproc"] = wc_ptr._obj.lpfnWndProc
        return 0xA001

    def _create_popup() -> int:
        st["create_menu_calls"] += 1
        return 0x7000 + int(st["create_menu_calls"])

    def _destroy_menu(_hmenu: Any) -> int:
        st["destroy_menu_calls"] += 1
        return 1

    def _get_cursor(pt_ptr: Any) -> int:
        pt_ptr._obj.x, pt_ptr._obj.y = 100, 200
        return 1

    def _track_popup(*_args: Any) -> int:
        if st["in_track"]:
            st["reentrant_seen"] = True
        st["in_track"] = True
        st["track_calls"] += 1
        try:
            if reentrant_ctx and st["track_calls"] == 1 and st["wndproc"] is not None:
                st["wndproc"](0x5001, WM_TRAY_CALLBACK, 0, WM_CONTEXTMENU)
            return MENU_OPEN_UI
        finally:
            st["in_track"] = False

    def _notify_icon(msg: int, nid_ptr: Any) -> int:
        nid = nid_ptr._obj
        s32_calls.append((msg, int(nid.uFlags), int(nid.uVersion)))
        if msg == NIM_ADD:
            if fail_all:
                return 0
            if reject_showtip and (int(nid.uFlags) & NIF_SHOWTIP):
                return 0
        return 1

    u32 = SimpleNamespace(
        RegisterWindowMessageW=lambda _n: 0xC100,
        RegisterClassExW=_reg_class,
        UnregisterClassW=lambda _c, _h: 1,
        CreateWindowExW=lambda *_a: 0x5001,
        DestroyWindow=lambda _h: 1,
        FindWindowW=lambda _c, _t: taskbar_hwnd,
        LoadIconW=lambda _h, _r: 0x6001,
        DestroyIcon=lambda _h: 1,
        DefWindowProcW=lambda _h, _m, _w, _l: 0,
        CreatePopupMenu=_create_popup,
        AppendMenuW=lambda *_a: 1,
        SetMenuDefaultItem=lambda *_a: 1,
        GetCursorPos=_get_cursor,
        SetForegroundWindow=lambda _h: 1,
        TrackPopupMenuEx=_track_popup,
        PostMessageW=lambda *_a: 1,
        DestroyMenu=_destroy_menu,
    )
    s32 = SimpleNamespace(Shell_NotifyIconW=_notify_icon)
    k32 = SimpleNamespace(GetModuleHandleW=lambda _n: 0x400000)
    return Win32TrayLibs(user32=u32, shell32=s32, kernel32=k32), st, s32_calls


def test_bug036_right_click_dedup_and_reentrancy_guard() -> None:
    # 1. Sequential NOTIFYICON_VERSION_4 pair (WM_RBUTTONUP + WM_CONTEXTMENU) -> 1 popup!
    libs_seq, st_seq, _ = _make_fake_tray_env(reentrant_ctx=False)
    opened_seq: list[str] = []
    be_seq = Win32TrayBackend(libs=libs_seq)
    assert be_seq.initialize(
        TrayState(), TrayCallbacks(on_open_ui=lambda: opened_seq.append("open")), TrayState
    )
    be_seq._wndproc(0x5001, WM_TRAY_CALLBACK, 0, WM_RBUTTONUP)
    be_seq._wndproc(0x5001, WM_TRAY_CALLBACK, 0, WM_CONTEXTMENU)
    assert st_seq["track_calls"] == 1
    assert len(opened_seq) == 1
    assert st_seq["destroy_menu_calls"] == 1
    be_seq.cleanup()

    # 2. Re-entrant WM_CONTEXTMENU dispatched inside TrackPopupMenuEx -> strictly 1 popup!
    libs_re, st_re, _ = _make_fake_tray_env(reentrant_ctx=True)
    be_re = Win32TrayBackend(libs=libs_re)
    assert be_re.initialize(TrayState(), TrayCallbacks(), TrayState)
    be_re._wndproc(0x5001, WM_TRAY_CALLBACK, 0, WM_RBUTTONUP)
    assert st_re["reentrant_seen"] is False
    assert st_re["track_calls"] == 1
    assert st_re["destroy_menu_calls"] == 1
    be_re.cleanup()

    # 3. Standalone WM_CONTEXTMENU (keyboard Shift+F10) still opens menu
    libs_kbd, st_kbd, _ = _make_fake_tray_env()
    be_kbd = Win32TrayBackend(libs=libs_kbd)
    assert be_kbd.initialize(TrayState(), TrayCallbacks(), TrayState)
    be_kbd._wndproc(0x5001, WM_TRAY_CALLBACK, 0, WM_CONTEXTMENU)
    assert st_kbd["track_calls"] == 1
    be_kbd.cleanup()


def test_bug036_init_fallback_and_scrubbed_diagnostic_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # 1. When initial NIM_ADD with NIF_SHOWTIP fails, fallback NIM_ADD without NIF_SHOWTIP succeeds
    libs_fb, _, s32_fb_calls = _make_fake_tray_env(taskbar_hwnd=1234, reject_showtip=True)
    be_fb = Win32TrayBackend(libs=libs_fb)
    assert be_fb.initialize(TrayState(), TrayCallbacks(), TrayState) is True
    assert any(msg == NIM_ADD and (flags & NIF_SHOWTIP) == 0 for msg, flags, _ in s32_fb_calls)
    assert any(msg == NIM_SETVERSION for msg, _, _ in s32_fb_calls)
    assert any(msg in (NIM_MODIFY, NIM_DELETE, NIM_SETVERSION) for msg, _, _ in s32_fb_calls)
    be_fb.cleanup()

    # 2. When NIM_ADD fails completely, exact failure step & error code are logged & stored
    caplog.set_level(logging.WARNING)
    libs_fail, _, _ = _make_fake_tray_env(taskbar_hwnd=0, fail_all=True)
    be_fail = Win32TrayBackend(libs=libs_fail)
    assert be_fail.initialize(TrayState(), TrayCallbacks(), TrayState) is False
    fail_err = getattr(be_fail, "last_init_error", None)
    assert isinstance(fail_err, str)
    assert "Shell_NotifyIconW(NIM_ADD)" in fail_err
    assert "winerr=" in fail_err
    assert any("Shell_NotifyIconW(NIM_ADD)" in rec.message for rec in caplog.records)

    # 3. Live Win32 desktop probe: succeeds when Shell_TrayWnd exists; degrades cleanly otherwise
    u32_live = ctypes.WinDLL("user32", use_last_error=True)
    u32_live.FindWindowW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
    u32_live.FindWindowW.restype = ctypes.c_void_p
    has_taskbar = bool(u32_live.FindWindowW("Shell_TrayWnd", None))
    be_live = Win32TrayBackend()
    live_ok = be_live.initialize(TrayState(), TrayCallbacks(), TrayState)
    try:
        if has_taskbar:
            assert live_ok is True
            assert be_live._hwnd is not None
        else:
            assert live_ok is False
            live_err = getattr(be_live, "last_init_error", None)
            assert isinstance(live_err, str)
            assert "taskbar=absent" in live_err
    finally:
        be_live.cleanup()


# ---------------------------------------------------------------------------
# BUG-024: Fw2RuntimeCoordinator dock_sleep disarm & on_enter_yield _reset_gen
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-096", "WAIVER-097")
def test_bug024_dock_sleep_disarm_preserved_and_yield_bumps_reset_gen() -> None:
    fw2 = Fw2RuntimeCoordinator(MockAudioEndpointController())
    docked = InputState(dock_detected=True, usb_power=True, battery_status="charging")
    fw2.on_input_sample(docked, pid=DUALSENSE_PID, connection_mode="usb", connected=True, now=10.0)
    fw2.on_input_sample(docked, pid=DUALSENSE_PID, connection_mode="usb", connected=True, now=15.0)
    assert fw2.dock_sleep_active is True

    # Toggle PowerGuardian flags while dock_sleep=True -> triggers MUST remain disarmed!
    fw2.update_power_guardian_config({"idle_trigger_disarm_enabled": False})
    weapon = TriggerEffect(mode="weapon", position=2, end_position=6, strength=7)
    out1 = fw2.apply_output_overlays(OutputCommand(left_trigger=weapon, right_trigger=weapon))
    assert out1.left_trigger == TriggerEffect(mode="off")
    assert out1.right_trigger == TriggerEffect(mode="off")

    fw2.update_power_guardian_config({"enabled": False})
    out2 = fw2.apply_output_overlays(OutputCommand(left_trigger=weapon, right_trigger=weapon))
    assert out2.left_trigger == TriggerEffect(mode="off")
    assert out2.right_trigger == TriggerEffect(mode="off")

    # Barrier race: pre-yield on_input_sample vs on_enter_yield -> 0 stale overlays/BT off
    bt_disc_calls: list[int] = []

    class _RecordingBtOps:
        def find_first_radio(self) -> tuple[int | None, int | None, int]:
            return (1, 1, 0)

        def find_next_radio(self, _fh: int) -> tuple[int | None, int]:
            return (None, 259)

        def find_radio_close(self, _fh: int) -> None:
            return None

        def disconnect_acl(self, _rh: int, _addr: int) -> tuple[bool, int]:
            bt_disc_calls.append(1)
            return (True, 0)

        def close_handle(self, _h: int) -> None:
            return None

    fw2_race = Fw2RuntimeCoordinator(
        MockAudioEndpointController(),
        power_guardian_config=PowerGuardianConfig(
            enabled=True,
            idle_disarm_seconds=10.0,
            auto_bt_disconnect_minutes=5,
        ),
        bt_disconnect_ops=_RecordingBtOps(),
    )
    gen_before = fw2_race.reset_gen
    fw2_race.on_input_sample(
        InputState(),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        mac_address="AA:BB:CC:DD:EE:FF",
        now=100.0,
    )
    entered_eval = threading.Event()
    release_eval = threading.Event()
    orig_eval = fw2_race._power_guardian.evaluate

    def _blocked_eval(*args: Any, **kwargs: Any) -> Any:
        res = orig_eval(*args, **kwargs)
        entered_eval.set()
        release_eval.wait(timeout=3.0)
        return res

    with patch.object(fw2_race._power_guardian, "evaluate", side_effect=_blocked_eval):
        eff_holder: list[Any] = []

        def _worker() -> None:
            eff_holder.append(
                fw2_race.on_input_sample(
                    InputState(),
                    pid=DUALSENSE_PID,
                    connection_mode="bluetooth",
                    connected=True,
                    mac_address="AA:BB:CC:DD:EE:FF",
                    now=500.0,
                )
            )

        t = threading.Thread(target=_worker)
        t.start()
        assert entered_eval.wait(timeout=3.0)
        fw2_race.on_enter_yield()
        assert fw2_race.reset_gen > gen_before
        release_eval.set()
        t.join(timeout=3.0)

    assert eff_holder and eff_holder[0].needs_flush is False
    assert eff_holder[0].bt_disconnect_triggered is False
    out_after = fw2_race.apply_output_overlays(OutputCommand(right_trigger=weapon))
    assert out_after.right_trigger == weapon
    time.sleep(0.05)
    assert bt_disc_calls == []


# ---------------------------------------------------------------------------
# BUG-025: Fw3RuntimeCoordinator _on_process_access_denied & configure atomic
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-096", "WAIVER-097")
def test_bug025_access_denied_serialization_manual_pin_clear_and_atomic_configure() -> None:
    fw3 = Fw3RuntimeCoordinator(os_build=22621, _platform="win32")
    applied_factories: list[Any] = []

    # 1. Manual pin access denied clears _manual_pin_pid so auto-follow is not wedged
    st1, _ = fw3.configure_process_loopback(
        1111, apply_factory_cb=lambda f: applied_factories.append(f)
    )
    assert st1["target_pid"] == 1111
    assert st1["auto_follow_manual_override"] is True
    gen1 = fw3._pgen
    fw3._on_process_access_denied(gen1, 1111, lambda f: applied_factories.append(f))
    st_after_deny = fw3.get_process_loopback_status()
    assert st_after_deny["target_pid"] is None
    assert st_after_deny["auto_follow_manual_override"] is False
    assert 1111 in st_after_deny["auto_follow_denied_pids"]

    # 2. Barrier race: stale gen=A _on_process_access_denied vs configure_process_loopback(2222)
    fw3_race = Fw3RuntimeCoordinator(os_build=22621, _platform="win32")
    cb_events: list[tuple[str, Any]] = []
    fw3_race.configure_process_loopback(
        1111, apply_factory_cb=lambda f: cb_events.append(("1111", f))
    )
    stale_gen = fw3_race._pgen

    in_mark = threading.Event()
    release_mark = threading.Event()
    orig_mark = fw3_race._auto_follow.mark_pid_access_denied

    def _slow_mark(pid: int | None, **kw: Any) -> None:
        in_mark.set()
        release_mark.wait(timeout=3.0)
        orig_mark(pid, **kw)

    with patch.object(fw3_race._auto_follow, "mark_pid_access_denied", side_effect=_slow_mark):
        t_deny = threading.Thread(
            target=fw3_race._on_process_access_denied,
            args=(stale_gen, 1111, lambda f: cb_events.append(("deny_cb", f))),
        )
        t_cfg = threading.Thread(
            target=fw3_race.configure_process_loopback,
            args=(2222,),
            kwargs={"apply_factory_cb": lambda f: cb_events.append(("2222", f))},
        )
        t_deny.start()
        assert in_mark.wait(timeout=3.0)
        t_cfg.start()
        time.sleep(0.03)
        release_mark.set()
        t_deny.join(timeout=3.0)
        t_cfg.join(timeout=3.0)

    # Final capture factory applied MUST be 2222 (never clobbered by deny_cb(None)!)
    assert cb_events[-1][0] == "2222" and cb_events[-1][1] is not None
    assert fw3_race.get_process_loopback_status()["target_pid"] == 2222

    # 3. configure_process_loopback validates target_pid/OS BEFORE mutating auto_follow,
    #    rolls back auto_follow if apply_factory_cb raises, and never rewinds _pgen
    fw3_val = Fw3RuntimeCoordinator(os_build=22621, _platform="win32")
    assert fw3_val.get_process_loopback_status()["auto_follow"] is False
    with pytest.raises(ValueError):
        fw3_val.configure_process_loopback(0, auto_follow=True)
    assert fw3_val.get_process_loopback_status()["auto_follow"] is False

    gen_before_fail = fw3_val._pgen

    def _boom(_f: Any) -> None:
        raise RuntimeError("audio swap failed")

    with pytest.raises(RuntimeError, match="audio swap failed"):
        fw3_val.configure_process_loopback(3333, auto_follow=True, apply_factory_cb=_boom)
    st_rolled = fw3_val.get_process_loopback_status()
    assert st_rolled["auto_follow"] is False
    assert st_rolled["target_pid"] is None
    assert fw3_val._pgen > gen_before_fail


# ---------------------------------------------------------------------------
# BUG-028: ReactiveTriggerConfig whitespace normalization & backward clock
# ---------------------------------------------------------------------------


def test_bug028_reactive_trigger_whitespace_preset_and_backward_timestamp() -> None:
    cfg = ReactiveTriggerConfig(enabled=True, armed_r2_preset="  heavy_rifle  ")
    assert cfg.armed_r2_preset == "heavy_rifle"

    eng = ReactiveTriggerEngine()
    st, _ = eng.update_config({"enabled": True, "armed_r2_preset": "  heavy_rifle  "})
    assert st["config"]["armed_r2_preset"] == "heavy_rifle"

    s1 = eng.evaluate(InputState(l2=200, r2=0), now=1000.0)
    assert s1.changed is True and s1.armed is True and s1.right_effect is not None

    # Backward timestamp (clock reset) MUST NOT permanently rate-limit!
    s2 = eng.evaluate(InputState(l2=0, r2=0), now=500.0)
    assert s2.changed is True and s2.armed is False and s2.rate_limited is False

    # Forward rate-limiting within min_bt_interval_s remains intact
    s3 = eng.evaluate(InputState(l2=200, r2=0), now=500.02)
    assert s3.rate_limited is True and s3.changed is False

    # Invalid preset still raises ValueError/UnsafeTriggerOpcodeError
    with pytest.raises(ValueError):
        ReactiveTriggerConfig(armed_r2_preset="nonexistent_preset")


# ---------------------------------------------------------------------------
# BUG-030: Case-insensitive Direct-HID yield persistence across restarts
# ---------------------------------------------------------------------------


def test_bug030_mixed_case_custom_game_id_persists_direct_hid_yield(
    tmp_path: pathlib.Path,
) -> None:
    entry = GameCatalogEntry(
        id="CyberPunk2077_Custom",
        title="Cyberpunk Custom",
        exe_names=("CyberCustom.exe",),
        profile_id="default",
    )
    meta = entry.to_metadata()
    detector = GameDetector(catalog=(meta,))
    assert detector.get_by_id("cyberpunk2077_custom") == meta
    assert detector.get_by_id("CyberPunk2077_Custom") == meta

    prefs = EasyPrefsStore(tmp_path / "easy_prefs.json")
    store = ProfileStore(tmp_path / "profiles")
    arb = CommandArbiter()

    def _make_policy() -> YieldPolicyController:
        return YieldPolicyController(
            flush_lock=threading.Lock(),
            profiles=store,
            arbiter=arb,
            on_enter_yield=lambda: None,
            set_live_paused=lambda _p, _r: None,
            is_live_running=lambda: False,
            mute_usb_speaker=lambda: None,
        )

    pol1 = _make_policy()
    pol1.toggle_direct_hid_yield_game(entry.id, True)
    prefs.save_direct_hid_yield_games(pol1.direct_hid_yield_games)

    # Restart: reload from EasyPrefsStore and seed into fresh YieldPolicyController
    reloaded = EasyPrefsStore(tmp_path / "easy_prefs.json").get_direct_hid_yield_games()
    assert validate_direct_hid_yield_games([entry.id]) == reloaded

    pol2 = _make_policy()
    pol2._direct_hid_yield_games = validate_direct_hid_yield_games(reloaded)
    should_yield, reason = pol2.compute_yield_decision(meta, connection_mode="bluetooth")
    assert (should_yield, reason) == (True, "direct_hid_mod_yield")


# ---------------------------------------------------------------------------
# BUG-037: _win32_clipboard GlobalFree on memmove failure & lone surrogates
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-097")
def test_bug037_clipboard_frees_hglobal_on_memmove_error_and_handles_surrogates() -> None:
    freed: list[int] = []
    unlocked: list[int] = []

    def _unlock(h: int) -> int:
        unlocked.append(h)
        return 1

    def _free(h: int) -> int:
        freed.append(h)
        return 0

    k32 = SimpleNamespace(
        GlobalAlloc=lambda _fl, _sz: 0xABCD,
        GlobalLock=lambda _h: 0xDEAD,
        GlobalUnlock=_unlock,
        GlobalFree=_free,
    )
    with (
        patch.object(ctypes, "memmove", side_effect=OSError("memmove boom")),
        pytest.raises(OSError, match="memmove boom"),
    ):
        clip_mod._alloc_utf16_handle(k32, b"ab\x00\x00")
    assert unlocked == [0xABCD]
    assert freed == [0xABCD]

    # Lone UTF-16 surrogate must NOT crash with UnicodeEncodeError
    buf = ctypes.create_string_buffer(256)
    addr = ctypes.addressof(buf)
    freed2: list[int] = []

    def _free2(h: int) -> int:
        freed2.append(h)
        return 0

    k32_ok = SimpleNamespace(
        GlobalAlloc=lambda _fl, _sz: addr,
        GlobalLock=lambda _h: addr,
        GlobalUnlock=lambda _h: 1,
        GlobalFree=_free2,
    )
    u32_ok = SimpleNamespace(
        OpenClipboard=lambda _h: 1,
        EmptyClipboard=lambda: 1,
        SetClipboardData=lambda _fmt, h: h,
        CloseClipboard=lambda: 1,
    )
    ok = clip_mod.copy_text_to_clipboard("Report \ud800 end", _user32=u32_ok, _kernel32=k32_ok)
    assert ok is True
    assert freed2 == []
    expected_bytes = "Report ? end\x00".encode("utf-16-le")
    decoded = buf.raw[: len(expected_bytes)].decode("utf-16-le")
    assert decoded == "Report ? end\x00"


# ---------------------------------------------------------------------------
# BUG-039: DynamicLightbarController flash rate/delta guard & ms precision
# ---------------------------------------------------------------------------


def test_bug039_led_flash_respects_bt_rate_limit_delta_and_ms_precision() -> None:
    led = DynamicLightbarController(
        DynamicLightbarConfig(mode="battery", bt_max_hz=10.0, min_channel_delta=4)
    )
    res = led.trigger_mode_flash("auto", duration_s=0.4, now=10.0)
    assert res.active is True

    emits: list[tuple[float, tuple[int, int, int]]] = []
    for i in range(100):
        t = 10.0 + i * 0.004  # 250 Hz over 0.4s
        tick = led.tick(
            battery_percent=80,
            battery_status="discharging",
            connection_mode="bluetooth",
            now=t,
        )
        if tick.should_emit and tick.rgb is not None:
            emits.append((t, tick.rgb))

    # Onset displays immediately at t=10.0; total emits over 0.4s at 10 Hz <= 5 (never 100!)
    assert emits and emits[0][0] == pytest.approx(10.0)
    assert len(emits) <= 5
    for (_, prev_rgb), (_, cur_rgb) in zip(emits, emits[1:], strict=False):
        max_delta = max(abs(cur_rgb[c] - prev_rgb[c]) for c in range(3))
        assert max_delta >= 4

    # Precision-lost timestamps MUST raise ValueError
    for bad_now in (1e20, -1e20, 1e16):
        with pytest.raises(ValueError):
            led.trigger_mode_flash("fps", now=bad_now)
        with pytest.raises(ValueError):
            led.has_active_flash(now=bad_now)
        with pytest.raises(ValueError):
            led.tick(battery_percent=50, battery_status="discharging", now=bad_now)


# ---------------------------------------------------------------------------
# BUG-040: MultiControllerHub stale eviction & select_slot_profile ordering
# ---------------------------------------------------------------------------


class _BarrierTransport(ControllerTransport):
    def __init__(
        self,
        info: DeviceInfo,
        *,
        open_enter: threading.Event | None = None,
        open_release: threading.Event | None = None,
        open_exc: OSError | None = None,
        send_hook: Any = None,
    ) -> None:
        self._info = info
        self._open_enter = open_enter
        self._open_release = open_release
        self._open_exc = open_exc
        self._send_hook = send_hook
        self._connected = False
        self.sent: list[OutputCommand] = []

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def open(self) -> None:
        if self._open_enter is not None:
            self._open_enter.set()
        if self._open_release is not None:
            self._open_release.wait(timeout=3.0)
        if self._open_exc is not None:
            raise self._open_exc
        self._connected = True

    def close(self) -> None:
        self._connected = False

    def read_input(self, timeout_ms: int = 10) -> InputState | None:
        _ = timeout_ms
        return InputState()

    def read_latest_input(self, timeout_ms: int = 10, max_drain: int = 8) -> InputState | None:
        _ = (timeout_ms, max_drain)
        return InputState()

    def send_output(self, command: OutputCommand) -> bytes:
        if self._send_hook is not None:
            self._send_hook(command)
        self.sent.append(command)
        return b"\x02"

    def get_feature_report(self, report_id: int, size: int) -> bytes:
        return bytes([report_id]) + bytes(max(0, size - 1))


@allow_mock("WAIVER-096")
def test_bug040_stale_evicted_open_does_not_clobber_newer_reservation_and_profile_order() -> None:
    p0 = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad0",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="Pad0",
        connection_mode="usb",
    )
    p1 = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad1",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="Pad1",
        connection_mode="usb",
    )

    # Part A: T1 open(p1) -> evict_secondary_path(p1) -> T2 open(p1) fails -> T1 unblocks
    t1_entered = threading.Event()
    t1_release = threading.Event()
    t2_entered = threading.Event()
    t2_release = threading.Event()
    open_calls = [0]

    def _factory(dev: DeviceInfo) -> ControllerTransport:
        open_calls[0] += 1
        if open_calls[0] == 1:
            return _BarrierTransport(dev, open_enter=t1_entered, open_release=t1_release)
        return _BarrierTransport(
            dev,
            open_enter=t2_entered,
            open_release=t2_release,
            open_exc=OSError("t2 open failed"),
        )

    hub = MultiControllerHub(transport_factory=_factory)
    hub.update_primary_slot(device_info=p0, connected=True, input_state=None, profile_id="default")

    t1 = threading.Thread(target=hub.sync_discovered_devices, args=([p0, p1],))
    t1.start()
    assert t1_entered.wait(timeout=3.0)

    hub.evict_secondary_path(p1.path)

    t2 = threading.Thread(target=hub.sync_discovered_devices, args=([p0, p1],))
    t2.start()
    assert t2_entered.wait(timeout=3.0)

    # Unblock stale T1 WHILE T2 is still opening
    t1_release.set()
    t1.join(timeout=3.0)
    # T2's device_info must NOT have been wiped by stale T1!
    mid_slot1 = hub.get_status()["slots"][1]
    assert mid_slot1["device_key"] != ""

    # Now let T2 fail -> T2's error MUST be recorded on Slot 1!
    t2_release.set()
    t2.join(timeout=3.0)
    final_slot1 = hub.get_status()["slots"][1]
    assert final_slot1["device_key"] != ""
    assert final_slot1["last_error"] is not None and "t2 open failed" in final_slot1["last_error"]

    # Part B: Concurrent select_slot_profile calls converge hardware output to final slot.profile_id
    fps_started = threading.Event()
    fps_release = threading.Event()
    tx_holder: list[_BarrierTransport] = []
    fps_rgb = BUILTIN_PROFILES["fps_shooter"].lightbar_rgb

    def _send_hook(cmd: OutputCommand) -> None:
        if cmd.lightbar_rgb == fps_rgb and not fps_started.is_set():
            fps_started.set()
            fps_release.wait(timeout=3.0)

    def _factory2(dev: DeviceInfo) -> ControllerTransport:
        tx = _BarrierTransport(dev, send_hook=_send_hook)
        tx_holder.append(tx)
        return tx

    hub2 = MultiControllerHub(transport_factory=_factory2)
    hub2.update_primary_slot(device_info=p0, connected=True, input_state=None, profile_id="default")
    hub2.sync_discovered_devices([p0, p1])

    ta = threading.Thread(target=hub2.select_slot_profile, args=(1, "fps_shooter"))
    tb = threading.Thread(target=hub2.select_slot_profile, args=(1, "racing_sim"))
    ta.start()
    assert fps_started.wait(timeout=3.0)
    tb.start()
    time.sleep(0.03)
    fps_release.set()
    ta.join(timeout=3.0)
    tb.join(timeout=3.0)

    final_profile = hub2.get_status()["slots"][1]["profile_id"]
    expected_rgb = BUILTIN_PROFILES[final_profile].lightbar_rgb
    assert tx_holder and tx_holder[0].sent[-1].lightbar_rgb == expected_rgb


# ---------------------------------------------------------------------------
# MATH-001: Zero cross-channel tanh attenuation on untouched VCM channel
# ---------------------------------------------------------------------------


def test_math001_single_trigger_detent_preserves_untouched_vcm_channel_exactly() -> None:
    # 1. L2-only fire -> R channel untouched (0.0 error), L channel mixed & bounded in [-1, 1]
    synth_l = TriggerVcmDetentSynthesizer(TriggerDetentConfig(enabled=True, detent_positions=(96,)))
    res_l = synth_l.ingest_input(InputState(l2=120, r2=0), now=1.0)
    assert res_l.left_fired == (96,) and res_l.right_fired == ()

    vcm_frames = [(0.25, 0.90) for _ in range(64)]
    mixed = synth_l.mix_into_vcm(vcm_frames)
    max_r_err = max(abs(r_out - 0.90) for _, r_out in mixed)
    assert max_r_err == 0.0
    assert all(-1.0 <= l_out <= 1.0 and math.isfinite(l_out) for l_out, _ in mixed)

    # Planar API: R2-only fire -> L channel untouched (0.0 error) + out-of-range clamped cleanly
    synth_r = TriggerVcmDetentSynthesizer(TriggerDetentConfig(enabled=True, detent_positions=(96,)))
    res_r = synth_r.ingest_input(InputState(l2=0, r2=120), now=2.0)
    assert res_r.right_fired == (96,) and res_r.left_fired == ()

    vl = [0.90] * 60 + [2.5, -2.5, float("nan"), float("inf")]
    vr = [0.20] * 64
    out_l, out_r = synth_r.mix_into_vcm_planar(vl, vr)
    assert max(abs(out_l[i] - 0.90) for i in range(60)) == 0.0
    assert all(-1.0 <= v <= 1.0 and math.isfinite(v) for v in out_l)
    assert all(-1.0 <= v <= 1.0 and math.isfinite(v) for v in out_r)
