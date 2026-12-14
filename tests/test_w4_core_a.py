"""Wave 4.2A Disjoint TDD suite for lane42d1_core_a (13 Spec IDs)."""

from __future__ import annotations

import asyncio
import ctypes
import gc
import os
import pathlib
import sys
import threading
import time
import types
import weakref
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import _session_probe as _sp_mod
from dualsense_bridge.audio import wasapi_com as _wcom
from dualsense_bridge.audio._session_probe import ActiveAudioSession
from dualsense_bridge.audio.endpoint_volume import (
    EndpointVolumeStatus,
    MockAudioEndpointController,
)
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.core import game_scanner as _gs
from dualsense_bridge.core._launcher_scanners import (
    _match_dir_to_catalog,
    _scan_dirs_as_launcher,
    _scan_steam_common_fallback,
)
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _hid_async as _ha
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core._runtime._easy_preset import EasyPresetController
from dualsense_bridge.core._runtime._snapshot import SnapshotOutputCache
from dualsense_bridge.core.audio_trigger import AudioToTriggerEngine, AudioTriggerConfig
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameMetadata
from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID, DUALSENSE_PID, MuteControl
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport, SentReportRecord

pytestmark = pytest.mark.unit


def _make_engine(
    tmp_path: pathlib.Path,
    *,
    wire_mode: ConnectionMode = "usb",
    explicit_mock: bool = True,
    os_build: int = 26100,
) -> tuple[DualSenseWorkbenchEngine, MockDualSenseTransport]:
    tx = MockDualSenseTransport(wire_mode="bluetooth" if wire_mode == "bluetooth" else "usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(
        tx,
        profile_dir=tmp_path / "profiles",
        explicit_mock=explicit_mock,
        os_build=os_build,
    )
    return eng, tx


def _wire_ops(rec: SentReportRecord) -> tuple[int, int]:
    """Extract (left_opcode, right_opcode) directly from USB 48B wire report bytes."""
    raw = rec.raw_bytes
    assert len(raw) == 48 and raw[0] == 0x02
    return int(raw[22]), int(raw[11])


class _StubPhysicalTx:
    """Minimal non-Mock physical transport double for USB/BT runtime tests."""

    def __init__(
        self, mode: ConnectionMode, *, path: str = r"\\?\hid#vid_054c&pid_0ce6#phys"
    ) -> None:
        self.device_info = DeviceInfo(
            path=path,
            vid=0x054C,
            pid=DUALSENSE_PID,
            product_name="DualSense",
            connection_mode=mode,
            serial="AABBCCDDEEFF",
        )
        self.is_connected = True
        self.sent: list[OutputCommand] = []
        self.dongle_polls: list[float] = []

    def open(self) -> None:
        self.is_connected = True

    def close(self) -> None:
        self.is_connected = False

    def read_input(self, timeout_ms: int = 4) -> InputState | None:
        _ = timeout_ms
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        self.sent.append(command)
        return b"\x02" + b"\x00" * 47

    def poll_ds5_dongle_telemetry(self, *, now: float | None = None) -> None:
        self.dongle_polls.append(0.0 if now is None else float(now))


class _RacingBytes(bytes):
    """Bytes subclass triggering a concurrent _wire_hex swap right after inequality check."""

    _hook: Any

    def __new__(cls, data: bytes, hook: Any) -> _RacingBytes:
        obj = super().__new__(cls, data)
        obj._hook = hook
        return obj

    def __ne__(self, other: object) -> bool:
        res = super().__ne__(other)
        if self._hook is not None:
            fn = self._hook
            self._hook = None
            fn()
        return res


# ---------------------------------------------------------------------------
# BUG-023: _DEFAULT_DONGLE_PUBLIC['warnings'] isolation + _wire_hex race
# ---------------------------------------------------------------------------


def test_bug023_default_dongle_warnings_isolated_and_wire_hex_race_free(
    tmp_path: pathlib.Path,
) -> None:
    eng1, _ = _make_engine(tmp_path / "e1")
    eng2, _ = _make_engine(tmp_path / "e2")

    s1 = eng1.get_snapshot()
    s1["ds5_dongle"]["warnings"].append("leaked_warning")

    s2 = eng1.get_snapshot()
    s3 = eng2.get_snapshot()
    assert s2["ds5_dongle"]["warnings"] == []
    assert s3["ds5_dongle"]["warnings"] == []

    cache = SnapshotOutputCache()
    cmd = OutputCommand()
    raw_a = b"\xaa" * 12
    raw_b = b"\xbb" * 12
    cache.serialize_output(cmd, tx_count=1, last_raw_tx=raw_a)

    racing_a = _RacingBytes(
        raw_a, lambda: setattr(cache, "_wire_hex", (raw_b, raw_b.hex()))
    )
    out = cache.serialize_output(cmd, tx_count=2, last_raw_tx=racing_a)
    assert out["last_wire_hex"] == raw_a.hex()

    errors: list[str] = []
    barrier = threading.Barrier(4)

    def _worker(tag: int) -> None:
        raw = bytes([0x10 + tag]) * 16
        expected = raw.hex()
        barrier.wait(timeout=2.0)
        for idx in range(200):
            res = cache.serialize_output(cmd, tx_count=idx, last_raw_tx=raw)
            if res["last_wire_hex"] != expected:
                errors.append(f"{res['last_wire_hex']} != {expected}")
                return

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=5.0)
    assert errors == []


# ---------------------------------------------------------------------------
# BUG-026: _swap_transport/disconnect headset resync & disarm_for_suspend
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_bug026_transport_swap_disconnect_resyncs_headset_and_disarm_stops_rumble(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bt_tx: Any = _StubPhysicalTx("bluetooth", path=r"\\?\hid#vid_054c&pid_0ce6#bt")
    usb_tx: Any = _StubPhysicalTx("usb", path=r"\\?\hid#vid_054c&pid_0ce6#usb")
    eng = DualSenseWorkbenchEngine(bt_tx, profile_dir=tmp_path / "p1", explicit_mock=False)

    hp_events: list[bool] = []
    orig_set_hp = eng._live_haptics.set_headphones_connected

    def _track_hp(flag: bool) -> None:
        hp_events.append(flag)
        orig_set_hp(flag)

    monkeypatch.setattr(eng._live_haptics, "set_headphones_connected", _track_hp)
    eng.start_live_haptics("mock")
    try:
        # 1. BT input with headphones_connected=True sets _last_headphones_connected = True
        eng._on_fw2_input_sample(bt_tx, InputState(headphones_connected=True), now=1.0)
        assert eng._last_headphones_connected is True

        # 2. Swap BT -> USB MUST reset _last_headphones_connected=None and live_haptics hp=False
        eng._swap_transport(usb_tx)
        assert eng._last_headphones_connected is None
        assert hp_events and hp_events[-1] is False

        # 3. First USB input with headphones_connected=True re-syncs headphone_volume=0x7F + MUTE
        usb_tx.sent.clear()
        eng._on_fw2_input_sample(usb_tx, InputState(headphones_connected=True), now=2.0)
        assert len(usb_tx.sent) == 1
        assert usb_tx.sent[0].headphone_volume == 0x7F
        assert usb_tx.sent[0].mute_control == MuteControl.SPEAKER_MUTE
        assert hp_events[-1] is True

        # 4. Steady-state second USB input emits zero redundant audio-routing writes
        eng._on_fw2_input_sample(usb_tx, InputState(headphones_connected=True), now=3.0)
        assert len(usb_tx.sent) == 1

        # 5. Physical disconnect via maybe_handle_hotplug resets _last_headphones_connected=None
        eng._was_connected = True
        usb_tx.is_connected = False
        eng._explicit_mock = True
        asyncio.run(_ha.maybe_handle_hotplug(eng))
        assert eng._last_headphones_connected is None
        assert hp_events[-1] is False
    finally:
        eng.stop_live_haptics()

    # 6. disarm_for_suspend() stops active rumble and updates _last_sent_command so resume re-arms
    eng2, mock_tx = _make_engine(tmp_path / "p2")
    weapon = TriggerEffect(mode="weapon", position=2, end_position=6, strength=7)
    eng2.apply_manual_command(
        OutputCommand(
            right_trigger=weapon, motor_left=150, motor_right=100, enable_rumble=True
        ),
        label="rumble_weapon",
    )
    assert eng2._motors_active is True
    before_len = len(mock_tx._history)
    assert eng2.disarm_for_suspend() is True
    assert len(mock_tx._history) == before_len + 1
    disarm_rec = mock_tx._history[-1]
    assert disarm_rec.command.enable_rumble is True
    assert disarm_rec.command.motor_left == 0 and disarm_rec.command.motor_right == 0
    assert disarm_rec.command.left_trigger == TriggerEffect(mode="off")
    assert disarm_rec.command.right_trigger == TriggerEffect(mode="off")
    assert eng2._motors_active is False
    assert eng2._last_sent_command is not None
    assert eng2._last_sent_command.right_trigger == TriggerEffect(mode="off")

    # Post-resume tick automatically re-arms the active weapon trigger on hardware
    eng2.tick(poll_game=False, read_transport=False)
    assert mock_tx._history[-1].command.right_trigger == weapon


# ---------------------------------------------------------------------------
# BUG-027: Synchronized _haptics_baseline reads/writes without deadlock
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_bug027_haptics_baseline_concurrent_sync_and_update_no_crash(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, _ = _make_engine(tmp_path / "p27")

    # Deterministic race: clear baseline via update_haptics_config right BEFORE
    # override.apply_to(self._haptics_baseline) reads the second self._haptics_baseline!
    prof_fps = eng._profiles.get("fps_shooter")
    assert prof_fps.haptics_dsp is not None
    real_ov = prof_fps.haptics_dsp
    race_threads: list[threading.Thread] = []

    class _RacyOverride:
        @property
        def apply_to(self) -> Any:
            th = threading.Thread(
                target=eng.update_haptics_config,
                args=(HapticsConfig(haptics_gain=1.75),),
            )
            race_threads.append(th)
            th.start()
            th.join(timeout=0.05)
            return real_ov.apply_to

    fake_prof = types.SimpleNamespace(haptics_dsp=_RacyOverride())
    eng._sync_profile_haptics_dsp(fake_prof)
    for th in race_threads:
        th.join(timeout=2.0)
    monkeypatch.undo()

    # Concurrent stress across select_profile, update_haptics_config, configure_haptics
    errors: list[BaseException] = []
    stop_evt = threading.Event()

    def _run_profiles() -> None:
        try:
            for i in range(120):
                eng.select_profile("fps_shooter" if i % 2 == 0 else "default")
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop_evt.set()

    def _run_manual_updates() -> None:
        try:
            i = 0
            while not stop_evt.is_set() and i < 200:
                if i % 2 == 0:
                    eng.update_haptics_config(HapticsConfig(haptics_gain=1.0 + (i % 5) * 0.1))
                else:
                    eng.configure_haptics(haptics_gain=1.25)
                i += 1
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_run_profiles)
    t2 = threading.Thread(target=_run_manual_updates)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert not t1.is_alive() and not t2.is_alive(), "Deadlock detected in haptics config lock"
    assert errors == []

    # Verify manual override & profile restore semantics remain intact
    eng.select_profile("default")
    custom = eng.update_haptics_config(HapticsConfig(haptics_gain=2.2))
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(custom.haptics_gain)
    eng.select_profile("fps_shooter")
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(1.35)
    eng.select_profile("default")
    assert eng._audio.haptics_config.haptics_gain == pytest.approx(2.2)


# ---------------------------------------------------------------------------
# BUG-029: A2T policy_lock serialization + secondary DSU polling on mock Slot 0
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-094", "WAIVER-095")
def test_bug029_a2t_update_policy_lock_and_secondary_dsu_polling_when_primary_mock(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, _ = _make_engine(tmp_path / "p29")
    eng.update_audio_trigger_config({"enabled": True, "threshold": 0.2, "transient_delta": 0.05})

    entered = threading.Event()
    proceed = threading.Event()
    orig_eval = eng._audio.evaluate_live_status_for_a2t

    def _paused_eval(*args: Any, **kwargs: Any) -> Any:
        res = orig_eval(*args, **kwargs)
        entered.set()
        proceed.wait(timeout=1.5)
        return res

    monkeypatch.setattr(eng._audio, "evaluate_live_status_for_a2t", _paused_eval)
    live_st = LiveHapticsStatus(
        running=True,
        paused=False,
        reconnecting=False,
        frames_processed=10,
        rms_left=0.8,
        peak_left=0.9,
    )

    feed_done = threading.Event()

    def _feed_worker() -> None:
        eng._audio.feed_live_audio_trigger(
            eng._arbiter,
            live_st,
            connection_mode="usb",
            yield_active=False,
            now=100.0,
            is_yielding=eng._policy.is_yielding,
            policy_lock=eng._policy.lock,
        )
        feed_done.set()

    def _disable_worker() -> None:
        eng.update_audio_trigger_config({"enabled": False}, now=100.01)

    t_feed = threading.Thread(target=_feed_worker)
    t_feed.start()
    assert entered.wait(timeout=2.0)

    t_dis = threading.Thread(target=_disable_worker)
    t_dis.start()
    time.sleep(0.05)
    proceed.set()
    t_feed.join(timeout=2.0)
    t_dis.join(timeout=2.0)
    assert feed_done.is_set()
    # Disable MUST serialize with policy_lock so AUDIO_TRIGGER is NEVER resurrected
    assert "AUDIO_TRIGGER" not in eng._arbiter.resolve(now=100.02).active_layers

    # Part 2: FastHidInputPump._step() polls secondary slots even when Slot 0 is Mock/disconnected
    sec_calls: list[int] = []
    monkeypatch.setattr(eng, "_poll_secondary_slots_for_dsu", lambda: sec_calls.append(1))
    pump = _ha.FastHidInputPump(eng)
    stop_evt = threading.Event()
    pump._step(stop_evt)
    assert len(sec_calls) == 1

    # Yield active MUST still suppress secondary-slot polling
    eng._yield_active = True
    pump._last_sec_poll = 0.0
    pump._step(stop_evt)
    assert len(sec_calls) == 1


# ---------------------------------------------------------------------------
# BUG-033: AutoAutomationChains 6 invariants
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_bug033_auto_chains_battery_watchers_f7_dongle_init_stop_and_wasapi_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    phys_tx: Any = _StubPhysicalTx("usb")
    eng = DualSenseWorkbenchEngine(
        phys_tx, profile_dir=tmp_path / "p33", explicit_mock=False, os_build=26100
    )
    chains = _ac.AutoAutomationChains(eng, prefs_path=tmp_path / "prefs33.json")
    cast(Any, eng)._auto_chains = chains

    # (1) Battery alerts re-emit after recharge/reset + _notify_tray dedup only on True
    delivered: list[tuple[str, str]] = []
    allow_deliver = [False]

    def _tray_cb(title: str, msg: str, *, level: str = "info") -> bool:
        _ = level
        if not allow_deliver[0]:
            return False
        delivered.append((title, msg))
        return True

    chains.set_tray_notifier(_tray_cb)
    assert chains._notify_tray("mod:test", "Title", "Body") is False
    assert "mod:test" not in chains._notified_keys
    allow_deliver[0] = True
    assert chains._notify_tray("mod:test", "Title", "Body") is True
    assert chains._notify_tray("mod:test", "Title", "Body") is False
    assert len(delivered) == 1

    # BatteryAlertTracker recharge cycle delivers both 15% alerts through _notify_tray
    tracker = _pe.BatteryAlertTracker()
    a1 = tracker.evaluate(
        InputState(battery_percent=15, battery_status="discharging"), connected=True, is_mock=False
    )
    assert a1 is not None
    _pe.handle_engine_fw2_side_effects(
        eng, phys_tx, InputState(), types.SimpleNamespace(battery_alert=a1)
    )
    assert len(delivered) == 2
    tracker.evaluate(
        InputState(battery_percent=60, battery_status="charging"), connected=True, is_mock=False
    )
    a2 = tracker.evaluate(
        InputState(battery_percent=15, battery_status="discharging"), connected=True, is_mock=False
    )
    assert a2 is not None
    _pe.handle_engine_fw2_side_effects(
        eng, phys_tx, InputState(), types.SimpleNamespace(battery_alert=a2)
    )
    assert len(delivered) == 3

    # (2) start_watchers() rolls back first watcher if second raises, without holding _lock
    dw_stopped = [0]
    lock_held_in_start = [False]

    class _FakeDw:
        def start(self, _cb: Any) -> bool:
            if not chains._lock.acquire(blocking=False):
                lock_held_in_start[0] = True
            else:
                chains._lock.release()
            return True

        def stop(self) -> None:
            dw_stopped[0] += 1

    class _FailHw:
        def start(self, _cb: Any) -> bool:
            raise RuntimeError("hijack watcher failed")

        def stop(self) -> None:
            return None

    monkeypatch.setattr(_ac, "DeviceArrivalWatcher", _FakeDw)
    monkeypatch.setattr(_sp_mod, "DefaultAudioHijackWatcher", _FailHw)
    with pytest.raises(RuntimeError, match="hijack watcher failed"):
        chains.start_watchers()
    assert dw_stopped == [1]
    assert lock_held_in_start == [False]
    assert chains._watchers == []
    monkeypatch.undo()

    # (3) evaluate_p2_audio_session: unsupported upfront, no premature commit, clear on deny
    eng_w10, _ = _make_engine(tmp_path / "p33_w10", os_build=19045)
    eng_w10.start_live_haptics("mock")
    sess_calls = [0]

    def _count_sessions(**_kw: Any) -> tuple[ActiveAudioSession, ...]:
        sess_calls[0] += 1
        return (ActiveAudioSession(pid=5555, exe_name="game.exe", peak=0.8, muted=False),)

    chains_w10 = _ac.AutoAutomationChains(
        eng_w10,
        prefs_path=tmp_path / "prefs_w10.json",
        session_lister=_count_sessions,
        allow_mock=True,
    )
    try:
        res_w10 = chains_w10.evaluate_p2_audio_session(
            active_game=None, fg_pid=5555, fg_exe="game.exe",
            yield_active=False, is_mock=True, now=10.0, auto_adapt=True,
        )
        assert res_w10 is None
        assert sess_calls == [0]
        assert chains_w10._last_f7_pid is None
    finally:
        eng_w10.stop_live_haptics()

    eng_f7, _ = _make_engine(tmp_path / "p33_f7", os_build=26100)
    eng_f7.start_live_haptics("mock")
    chains_f7 = _ac.AutoAutomationChains(
        eng_f7,
        prefs_path=tmp_path / "prefs_f7.json",
        session_lister=lambda **_kw: (
            ActiveAudioSession(pid=6666, exe_name="hero.exe", peak=0.8, muted=False),
        ),
        pid_alive_fn=lambda _pid: True,
        allow_mock=True,
    )
    try:
        monkeypatch.setattr(
            eng_f7,
            "configure_process_loopback",
            lambda *_a, **_k: (_ for _ in ()).throw(OSError("wasapi denied")),
        )
        out_fail = chains_f7.evaluate_p2_audio_session(
            active_game=None, fg_pid=6666, fg_exe="hero.exe",
            yield_active=False, is_mock=True, now=20.0, auto_adapt=True,
        )
        assert out_fail is None
        assert chains_f7._last_f7_pid is None
        monkeypatch.undo()

        out_ok = chains_f7.evaluate_p2_audio_session(
            active_game=None, fg_pid=6666, fg_exe="hero.exe",
            yield_active=False, is_mock=True, now=30.0, auto_adapt=True,
        )
        assert out_ok == 6666 and chains_f7._last_f7_pid == 6666
        eng_f7._fw3._auto_follow.mark_pid_access_denied(6666)
        out_den = chains_f7.evaluate_p2_audio_session(
            active_game=None, fg_pid=6666, fg_exe="hero.exe",
            yield_active=False, is_mock=True, now=40.0, auto_adapt=True,
        )
        assert out_den is None and chains_f7._last_f7_pid is None
    finally:
        eng_f7.stop_live_haptics()

    # (4) on_engine_tick: skip dongle poll in yield, gate to 1Hz, run conflicts on real HW 30-tick
    conflict_calls: list[float] = []

    def _rec_conflicts(
        *, now: float, force: bool = False, catalog_games: Any = None
    ) -> dict[str, object]:
        _ = (force, catalog_games)
        conflict_calls.append(now)
        return {"ready": True, "ok_count": 0, "warn_count": 0, "items": []}

    monkeypatch.setattr(chains, "evaluate_debounced_conflicts", _rec_conflicts)
    phys_tx.dongle_polls.clear()
    eng._yield_active = False
    asyncio.run(_ac.on_engine_tick(eng, detect_counter=1))
    assert phys_tx.dongle_polls == []
    eng._yield_active = True
    asyncio.run(_ac.on_engine_tick(eng, detect_counter=30))
    assert phys_tx.dongle_polls == []
    eng._yield_active = False
    asyncio.run(_ac.on_engine_tick(eng, detect_counter=30))
    assert len(phys_tx.dongle_polls) == 1
    assert len(conflict_calls) >= 1
    monkeypatch.undo()

    # (5) Double-checked lock ensure_pnp_controllers + on_engine_stop resets auto-owned flags
    fresh_eng, _ = _make_engine(tmp_path / "p33_init")
    results: list[tuple[Any, Any]] = []
    init_barrier = threading.Barrier(6)

    def _init_worker() -> None:
        init_barrier.wait(timeout=2.0)
        results.append(_ac.ensure_pnp_controllers(fresh_eng))

    init_threads = [threading.Thread(target=_init_worker) for _ in range(6)]
    for th in init_threads:
        th.start()
    for th in init_threads:
        th.join(timeout=5.0)
    assert len(results) == 6
    assert len({id(e) for e, _ in results}) == 1
    assert len({id(c) for _, c in results}) == 1

    _, fresh_chains = results[0]
    fresh_chains._haptics_auto_owned = True
    fresh_chains._dsu_auto_started = True
    fresh_chains._telemetry_auto_source = "forza"
    fresh_chains._last_f7_pid = 1234
    _ac.on_engine_stop(fresh_eng)
    assert fresh_chains._haptics_auto_owned is False
    assert fresh_chains._dsu_auto_started is False
    assert fresh_chains._telemetry_auto_source is None
    assert fresh_chains._last_f7_pid is None

    # (6) evaluate_usb_after_bt_audio treats COM/WASAPI OSError as inconclusive
    chains.mark_bt_promoted_to_usb(now=100.0)
    monkeypatch.setattr(
        _wcom, "inspect_audio_routing", lambda: (_ for _ in ()).throw(OSError("COM busy"))
    )
    assert (
        chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=110.0
        )
        is False
    )
    assert chains._usb_after_bt_locked is False


# ---------------------------------------------------------------------------
# BUG-034: Sleep/Resume yield isolation, headset resync after yield, timer race
# ---------------------------------------------------------------------------


def test_bug034_suspend_resume_yield_isolation_headset_after_yield_and_timer_race(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _make_engine(tmp_path / "p34")
    eng.start_live_haptics("mock")
    try:
        # (1a) Suspend/resume during manual_pause preserves pause_reason and stays paused
        eng.set_manual_pause(True)
        assert eng.get_live_haptics_status().pause_reason == "manual_pause"
        _pe.apply_engine_suspend(eng)
        assert eng.get_live_haptics_status().pause_reason == "manual_pause"
        _pe.apply_engine_resume(eng)
        assert eng.get_live_haptics_status().paused is True
        eng.set_manual_pause(False)

        # (1b) Resume NEVER unpauses if yield_active or dock_sleep_active became True
        _pe.apply_engine_suspend(eng)
        assert eng.get_live_haptics_status().pause_reason == "system_suspend"
        eng._yield_active = True
        _pe.apply_engine_resume(eng)
        assert eng.get_live_haptics_status().paused is True
        eng._yield_active = False
        _pe.apply_engine_resume(eng)
        assert eng.get_live_haptics_status().paused is False

        # (1c) evaluate_p1_haptics enforces yield_active even under manual haptics override
        chains = _ac.AutoAutomationChains(
            eng, prefs_path=tmp_path / "prefs34.json", allow_mock=True
        )
        chains.notify_manual_haptics(running=True)
        act = chains.evaluate_p1_haptics(
            active_game=None, yield_active=True, connected=True, is_mock=True,
            idle_s=0.0, auto_adapt=True, eco_active=False,
        )
        assert act == "yield_paused"
        assert eng.get_live_haptics_status().paused is True
    finally:
        eng.stop_live_haptics()

    # (2) Headset plugged during yield does NOT advance _last_headphones_connected
    usb_tx: Any = _StubPhysicalTx("usb")
    eng_hp = DualSenseWorkbenchEngine(usb_tx, profile_dir=tmp_path / "p34_hp", explicit_mock=False)
    eng_hp.start_live_haptics("mock")
    try:
        eng_hp._yield_active = True
        _pe.handle_engine_fw2_side_effects(
            eng_hp, usb_tx, InputState(headphones_connected=True), types.SimpleNamespace()
        )
        assert eng_hp._last_headphones_connected is None
        assert usb_tx.sent == []

        eng_hp._yield_active = False
        _pe.handle_engine_fw2_side_effects(
            eng_hp, usb_tx, InputState(headphones_connected=True), types.SimpleNamespace()
        )
        assert eng_hp._last_headphones_connected is True
        assert len(usb_tx.sent) == 1 and usb_tx.sent[0].headphone_volume == 0x7F
    finally:
        eng_hp.stop_live_haptics()

    # (3) _fire_resume() skips superseded timers and never orphans a newer _resume_timer
    resumes: list[int] = []
    watcher = _pe.Win32PowerEventsWatcher(
        on_resume=lambda: resumes.append(1), resume_debounce_s=0.05
    )
    newer = threading.Timer(10.0, lambda: None)
    newer.daemon = True
    watcher._resume_timer = newer
    watcher._fire_resume()
    assert watcher._resume_timer is newer
    assert resumes == []
    watcher.handle_power_event(_pe.PBT_APMSUSPEND)
    assert watcher._resume_timer is None
    newer.cancel()


# ---------------------------------------------------------------------------
# BUG-035: AutoFollow commit_decision TOCTOU & off-event-loop async poll
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_bug035_auto_follow_commit_toctou_and_off_loop_async_poll(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (1) commit_decision drops stale attach after deny, manual pin, or disable
    af_cfg = _pf.AutoFollowConfig(
        enabled=True, match_mode="all_non_ignored", focus_debounce_s=0.0
    )
    af = _pf.ProcessLoopbackAutoFollower(
        supported=True,
        os_build=26100,
        config=af_cfg,
        pid_alive_fn=lambda _pid: True,
    )
    fg = ForegroundProcess(pid=4242, exe_name="eldenring.exe")
    dec = af.evaluate(fg, None, now=10.0, commit=False)
    assert dec.action == "attach" and dec.target_pid == 4242

    af.mark_pid_access_denied(4242, now=10.1)
    af.commit_decision(dec)
    assert af.get_status()["auto_follow_attached_pid"] is None

    af2 = _pf.ProcessLoopbackAutoFollower(
        supported=True,
        os_build=26100,
        config=af_cfg,
        pid_alive_fn=lambda _pid: True,
    )
    dec2 = af2.evaluate(fg, None, now=20.0, commit=False)
    af2.on_manual_configure(9999)
    af2.commit_decision(dec2)
    assert af2.get_status()["auto_follow_attached_pid"] is None

    af3 = _pf.ProcessLoopbackAutoFollower(
        supported=True,
        os_build=26100,
        config=af_cfg,
        pid_alive_fn=lambda _pid: True,
    )
    dec3 = af3.evaluate(fg, None, now=30.0, commit=False)
    af3.set_enabled(False)
    af3.commit_decision(dec3)
    assert af3.get_status()["auto_follow_attached_pid"] is None

    # (2) _poll_game_step_async runs pid_alive, ignored_exes, and loopback config off-loop
    eng, _ = _make_engine(tmp_path / "p35", os_build=26100)
    eng._fw3._auto_follow.update_config(
        {"enabled": True, "match_mode": "all_non_ignored", "focus_debounce_s": 0.0}
    )
    eng._fw3._auto_follow.sync_external_attach(1111, "prev_game.exe")

    seen_tids: dict[str, int] = {}

    def _rec_alive(_pid: int) -> bool:
        seen_tids["pid_alive"] = threading.get_ident()
        return True

    def _rec_ignored() -> frozenset[str]:
        seen_tids["ignored_exes"] = threading.get_ident()
        return frozenset()

    orig_cfg = eng._fw3.configure_process_loopback

    def _rec_cfg(*args: Any, **kwargs: Any) -> Any:
        seen_tids["configure_loopback"] = threading.get_ident()
        return orig_cfg(*args, **kwargs)

    eng._fw3._auto_follow._pid_alive_fn = _rec_alive
    eng._fw3._auto_follow.set_ignored_exes_provider(_rec_ignored)
    monkeypatch.setattr(eng._fw3, "configure_process_loopback", _rec_cfg)
    monkeypatch.setattr(
        eng._detector,
        "detect_active_game_process",
        lambda: (ForegroundProcess(pid=7777, exe_name="new_game.exe"), None),
    )

    async def _run() -> int:
        loop_tid = threading.get_ident()
        await eng._poll_game_step_async(now=100.0)
        return loop_tid

    loop_tid = asyncio.run(_run())
    assert set(seen_tids) == {"pid_alive", "ignored_exes", "configure_loopback"}
    for key, tid in seen_tids.items():
        assert tid != loop_tid, f"{key} executed on asyncio event loop thread!"

    # (3) kernel32 WinDLL caching in is_win32_pid_alive
    if sys.platform == "win32":
        load_count = [0]
        real_windll: Any = ctypes.WinDLL

        def _counting_windll(name: str, **kw: Any) -> Any:
            load_count[0] += 1
            return real_windll(name, **kw)

        monkeypatch.setattr(ctypes, "WinDLL", _counting_windll)
        assert _pf.is_win32_pid_alive(os.getpid()) is True
        assert _pf.is_win32_pid_alive(os.getpid()) is True
        assert load_count == [1]


# ---------------------------------------------------------------------------
# HW-001 (P0): EasyPresetController L2/R2>=16 guard + Feel Playground restore
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_hw001_easy_preset_mid_pull_l2_r2_guard_and_playground_restore(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, tx = _make_engine(tmp_path / "hw001")
    ctrl = EasyPresetController(eng, clock=lambda: 100.0)
    monkeypatch.setattr(eng, "_easy_ctrl", ctrl, raising=False)

    # Activate FPS preset: L2=0x21 (feedback), R2=0x25 (weapon), RGB=(230, 57, 70)
    ctrl.apply_preset("fps", now=100.0)
    assert _wire_ops(tx._history[-1]) == (0x21, 0x25)
    assert tx._history[-1].command.lightbar_rgb == (230, 57, 70)

    # [2D] Pull R2=200 -> run_feel_playground("abs_brake") MUST NOT wipe R2 to 0x05 or swap to 0x26
    eng.set_mock_input(l2=0, r2=200)
    start_idx = len(tx._history)
    res_abs = ctrl.run_feel_playground("abs_brake", now=101.0)
    assert res_abs["r2_deferred"] is True
    for rec in list(tx._history)[start_idx:]:
        _, r_op = _wire_ops(rec)
        assert r_op == 0x25, f"Mid-pull R2 opcode swapped to 0x{r_op:02X}"

    # Release R2=0 -> engine.tick() flushes deferred R2 to 0x26
    eng.set_mock_input(l2=0, r2=0)
    eng.tick(now=102.0, poll_game=False, read_transport=False)
    assert _wire_ops(tx._history[-1]) == (0x26, 0x26)

    # Restore FPS at rest
    ctrl.apply_preset("fps", now=103.0)
    assert _wire_ops(tx._history[-1]) == (0x21, 0x25)

    # [2E] Pull R2=200 -> rain_vcm HID rumble fallback MUST preserve (0x21, 0x25), NEVER 0x05
    eng.set_mock_input(l2=0, r2=200)
    start_idx = len(tx._history)
    ctrl.run_feel_playground("rain_vcm", now=104.0)
    for rec in list(tx._history)[start_idx:]:
        l_op, r_op = _wire_ops(rec)
        assert (l_op, r_op) == (0x21, 0x25), f"rain_vcm wiped triggers: ({l_op:#x}, {r_op:#x})"

    # [2F] Pull L2=220, R2=0 -> abs_brake & apply_preset("eco") MUST preserve L2=0x21 mid-pull
    eng.set_mock_input(l2=220, r2=0)
    start_idx = len(tx._history)
    ctrl.run_feel_playground("abs_brake", now=105.0)
    ctrl.apply_preset("eco", now=106.0)
    for rec in list(tx._history)[start_idx:]:
        l_op, _ = _wire_ops(rec)
        assert l_op == 0x21, f"Mid-pull L2 opcode swapped to 0x{l_op:02X}"

    # Release L2=0 -> tick flushes eco L2=0x05 cleanly
    eng.set_mock_input(l2=0, r2=0)
    eng.tick(now=107.0, poll_game=False, read_transport=False)
    assert _wire_ops(tx._history[-1]) == (0x05, 0x05)

    # [2G] Playground stop MUST restore active FPS preset (triggers + red lightbar), NOT DEFAULT
    ctrl.apply_preset("fps", now=110.0)
    ctrl.run_feel_playground("abs_brake", now=111.0)
    assert _wire_ops(tx._history[-1]) == (0x26, 0x26)
    ctrl.run_feel_playground("stop", now=112.0)
    assert _wire_ops(tx._history[-1]) == (0x21, 0x25)
    assert tx._history[-1].command.lightbar_rgb == (230, 57, 70)


# ---------------------------------------------------------------------------
# HW-002 (P0): Defer A2T TTL, A2T disable & Feel Playground 6s TTL while >=16
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_hw002_defer_a2t_ttl_a2t_disable_and_playground_ttl_while_pulled(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, tx = _make_engine(tmp_path / "hw002")
    ctrl = EasyPresetController(eng, clock=lambda: 200.0)
    monkeypatch.setattr(eng, "_easy_ctrl", ctrl, raising=False)

    # [2A] A2T TTL expiry while R2=200 MUST NOT flush 0x05 mid-pull
    eng.update_audio_trigger_config(
        {
            "enabled": True,
            "target": "r2",
            "effect_style": "recoil_kick",
            "threshold": 0.2,
            "transient_delta": 0.05,
            "pulse_ms": 200,
            "release_safe_gate": True,
        },
        now=10.0,
    )
    res = eng.evaluate_audio_trigger_sample(0.6, 0.9, now=10.0, l2=0, r2=0)
    assert res["triggered"] is True
    assert _wire_ops(tx._history[-1])[1] == 0x25

    eng.set_mock_input(l2=0, r2=200)
    before = len(tx._history)
    eng.tick(now=11.0, poll_game=False, read_transport=False)
    for rec in list(tx._history)[before:]:
        assert _wire_ops(rec)[1] == 0x25, "A2T TTL expiry flushed 0x05 while R2>=16!"

    # Non-trigger LED update while held still flushes without swapping R2 off 0x25
    eng.update_led_effects_config({"mode": "battery"})
    eng._on_fw2_input_sample(tx, InputState(r2=200, battery_percent=50), now=11.1)
    eng.flush_output(now=11.1, note="led_check")
    assert _wire_ops(tx._history[-1])[1] == 0x25

    # Release R2=0 -> tick flushes 0x05 cleanly
    eng.set_mock_input(l2=0, r2=0)
    eng.tick(now=11.5, poll_game=False, read_transport=False)
    assert _wire_ops(tx._history[-1])[1] == 0x05

    # [2B] A2T disable while R2=210 MUST NOT flush 0x05 mid-pull
    eng.update_led_effects_config({"mode": "static"})
    res2 = eng.evaluate_audio_trigger_sample(0.6, 0.9, now=20.0, l2=0, r2=0)
    assert res2["triggered"] is True
    assert _wire_ops(tx._history[-1])[1] == 0x25

    eng.set_mock_input(l2=0, r2=210)
    before = len(tx._history)
    eng.update_audio_trigger_config({"enabled": False}, now=20.05)
    for rec in list(tx._history)[before:]:
        assert _wire_ops(rec)[1] == 0x25, "A2T disable flushed 0x05 while R2>=16!"

    eng.set_mock_input(l2=0, r2=0)
    eng.tick(now=20.1, poll_game=False, read_transport=False)
    assert _wire_ops(tx._history[-1])[1] == 0x05

    # [2C] Feel Playground 6s TTL expiry while L2=180, R2=220 MUST NOT flush 0x05 mid-pull
    ctrl.apply_preset("auto", now=200.0)
    ctrl.run_feel_playground("weapon", now=200.0)
    assert _wire_ops(tx._history[-1]) == (0x21, 0x25)

    eng.set_mock_input(l2=180, r2=220)
    before = len(tx._history)
    eng.tick(now=207.0, poll_game=False, read_transport=False)
    for rec in list(tx._history)[before:]:
        assert _wire_ops(rec) == (0x21, 0x25), "Playground TTL flushed 0x05 mid-pull!"

    eng.set_mock_input(l2=0, r2=0)
    eng.tick(now=208.0, poll_game=False, read_transport=False)
    assert _wire_ops(tx._history[-1]) == (0x05, 0x05)


# ---------------------------------------------------------------------------
# HW-008: Win32PowerEventsWatcher trampoline pin, GC finalizer, start/stop race
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-094")
def test_hw008_power_watcher_trampoline_pinning_gc_finalizer_and_start_stop_race() -> None:
    # (4A) GC without stop() unregisters handle cleanly with zero reference cycle
    active_handles: set[int] = set()
    unreg_calls: list[int] = []
    next_h = [100]

    def _reg_ok(_flags: int, _params_ref: Any, out_handle_ref: Any) -> int:
        next_h[0] += 1
        h = next_h[0]
        active_handles.add(h)
        ctypes.cast(out_handle_ref, ctypes.POINTER(ctypes.c_void_p)).contents.value = h
        return 0

    def _unreg_ok(handle: Any) -> int:
        h = int(handle.value if hasattr(handle, "value") else handle)
        unreg_calls.append(h)
        active_handles.discard(h)
        return 0

    fake_dll = types.SimpleNamespace(
        PowerRegisterSuspendResumeNotification=_reg_ok,
        PowerUnregisterSuspendResumeNotification=_unreg_ok,
    )
    w_gc: Any = _pe.Win32PowerEventsWatcher(_powrprof=fake_dll)
    assert w_gc.start() is True
    w_ref = weakref.ref(w_gc)
    del w_gc
    gc.collect()
    assert w_ref() is None
    assert len(unreg_calls) == 1
    assert active_handles == set()

    # (4B) Nonzero unregister rc=5 MUST keep callback trampoline pinned and is_registered=True
    fail_unreg_calls: list[int] = []

    def _unreg_fail(handle: Any) -> int:
        h = int(handle.value if hasattr(handle, "value") else handle)
        fail_unreg_calls.append(h)
        return 5  # ERROR_ACCESS_DENIED

    fake_fail_dll = types.SimpleNamespace(
        PowerRegisterSuspendResumeNotification=_reg_ok,
        PowerUnregisterSuspendResumeNotification=_unreg_fail,
    )
    w_fail = _pe.Win32PowerEventsWatcher(_powrprof=fake_fail_dll)
    assert w_fail.start() is True
    cb_ref = weakref.ref(w_fail._cb_ref)
    w_fail.stop()
    gc.collect()
    assert len(fail_unreg_calls) == 1
    assert cb_ref() is not None, "WINFUNCTYPE trampoline was freed while OS handle still active!"
    assert w_fail.is_registered is True

    # (4C) Concurrent stop() MUST wait for in-flight start() teardown before returning
    in_reg = threading.Event()
    release_reg = threading.Event()
    race_active: set[int] = set()
    race_unreg: list[int] = []

    def _slow_reg(_flags: int, _params_ref: Any, out_handle_ref: Any) -> int:
        in_reg.set()
        release_reg.wait(timeout=2.0)
        h = 9001
        race_active.add(h)
        ctypes.cast(out_handle_ref, ctypes.POINTER(ctypes.c_void_p)).contents.value = h
        return 0

    def _race_unreg(handle: Any) -> int:
        h = int(handle.value if hasattr(handle, "value") else handle)
        race_unreg.append(h)
        race_active.discard(h)
        return 0

    race_dll = types.SimpleNamespace(
        PowerRegisterSuspendResumeNotification=_slow_reg,
        PowerUnregisterSuspendResumeNotification=_race_unreg,
    )
    w_race = _pe.Win32PowerEventsWatcher(_powrprof=race_dll)
    start_res: list[bool] = []
    stop_returned = threading.Event()
    unreg_at_stop: list[int] = []

    t_start = threading.Thread(target=lambda: start_res.append(w_race.start()))
    t_start.start()
    assert in_reg.wait(timeout=2.0)

    def _do_stop() -> None:
        w_race.stop()
        unreg_at_stop.append(len(race_unreg))
        stop_returned.set()

    t_stop = threading.Thread(target=_do_stop)
    t_stop.start()
    time.sleep(0.05)
    assert not stop_returned.is_set(), "stop() returned while start() was still in flight!"
    release_reg.set()
    t_start.join(timeout=2.0)
    t_stop.join(timeout=2.0)
    assert stop_returned.is_set()
    assert unreg_at_stop == [1]
    assert race_active == set()
    assert start_res == [False]


# ---------------------------------------------------------------------------
# BUG-041: HardwareControlDeck yield edges, chords-only mute, controller swap
# ---------------------------------------------------------------------------


def test_bug041_hardware_deck_yield_edges_chords_only_mute_and_controller_swap_race() -> None:
    audio1 = MockAudioEndpointController(master_volume=0.5, mic_muted=False, master_muted=False)
    deck = HardwareControlDeck(
        audio1,
        HardwareDeckConfig(
            enabled=True,
            chords_enabled=False,
            edge_paddle_left_action="toggle_mic_mute",
        ),
    )

    # (a) Holding Mute + Edge paddle across yield exit MUST NOT fire phantom rising edges
    held_edge = InputState(buttons_2=0x04 | 0x40)  # Mute + Edge Left Paddle
    ry = deck.process_input(held_edge, pid=DUALSENSE_EDGE_PID, now=1.0, yield_active=True)
    assert ry.actions_fired == ()
    assert deck.get_status()["edge"]["paddle_left"] is True

    ra = deck.process_input(held_edge, pid=DUALSENSE_EDGE_PID, now=1.1, yield_active=False)
    assert ra.actions_fired == ()
    assert audio1.get_status().mic_muted is False

    # (b) Chords-only mode (enabled=False, chords_enabled=True) clears mute_button_held on release
    modes: list[int] = []
    deck_ch = HardwareControlDeck(
        audio1,
        HardwareDeckConfig(enabled=False, chords_enabled=True),
        on_cycle_easy_mode=modes.append,
    )
    r_ch = deck_ch.process_input(InputState(buttons_2=0x04, dpad=2), pid=DUALSENSE_PID, now=2.0)
    assert "chord_mode_next" in r_ch.actions_fired
    assert modes == [1]
    deck_ch.process_input(InputState(buttons_2=0x00, dpad=8), pid=DUALSENSE_PID, now=2.1)
    assert deck_ch.get_status()["mute_button_held"] is False

    # (c) Paused sync_audio_state() vs set_audio_controller() MUST NOT apply stale old status
    entered_poll = threading.Event()
    release_poll = threading.Event()

    class _SlowAudio(MockAudioEndpointController):
        def get_status(self) -> EndpointVolumeStatus:
            entered_poll.set()
            release_poll.wait(timeout=2.0)
            return super().get_status()

    old_audio = _SlowAudio(master_volume=0.11, mic_muted=True, master_muted=True)
    new_audio = MockAudioEndpointController(master_volume=0.88, mic_muted=False, master_muted=False)
    deck_sw = HardwareControlDeck(old_audio, HardwareDeckConfig(enabled=True))
    t_sync = threading.Thread(target=deck_sw.sync_audio_state)
    t_sync.start()
    assert entered_poll.wait(timeout=2.0)
    deck_sw.set_audio_controller(new_audio)
    release_poll.set()
    t_sync.join(timeout=2.0)
    st_after = deck_sw.get_status()
    assert st_after["master_volume"] is None
    assert st_after["mic_muted"] is None

    # (d) Concurrent set_chord_callbacks(None) during process_input MUST NOT raise TypeError
    errors: list[BaseException] = []
    cb_entered = threading.Event()
    cb_go = threading.Event()

    def _slow_gain(_delta: int) -> None:
        cb_entered.set()
        cb_go.wait(timeout=2.0)

    deck_cb = HardwareControlDeck(
        new_audio,
        HardwareDeckConfig(enabled=False, chords_enabled=True),
        on_adjust_haptics=_slow_gain,
    )

    def _run_chord() -> None:
        try:
            deck_cb.process_input(InputState(buttons_2=0x04, dpad=0), pid=DUALSENSE_PID, now=5.0)
        except BaseException as exc:
            errors.append(exc)

    tc = threading.Thread(target=_run_chord)
    tc.start()
    assert cb_entered.wait(timeout=2.0)
    deck_cb.set_chord_callbacks(
        on_cycle_easy_mode=None, on_adjust_haptics=None, on_request_bt_disconnect=None
    )
    cb_go.set()
    tc.join(timeout=2.0)
    assert errors == []
    assert deck_cb.get_status()["error_count"] == 0


# ---------------------------------------------------------------------------
# BUG-045: Scanner verified priority, co-located EXEs & bounded custom depth
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-095")
def test_bug045_scanner_verified_priority_colocated_exes_and_bounded_custom_depth(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    g_a = GameMetadata(
        game_id="game_alpha",
        title="Alpha Game",
        exe_names=("Alpha.exe",),
        profile_id="default",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        steam_app_id=1001,
    )
    g_b = GameMetadata(
        game_id="game_beta",
        title="Beta Game",
        exe_names=("Beta.exe",),
        profile_id="default",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        steam_app_id=1002,
    )
    cat = (g_a, g_b)

    # (a) Unverified Steam ACF (exe_found=None) replaced by verified custom install
    steam_ghost = tmp_path / "SteamGhost"
    (steam_ghost / "steamapps" / "common" / "AlphaEmpty").mkdir(parents=True)
    (steam_ghost / "steamapps" / "appmanifest_1001.acf").write_text(
        '"AppState"\n{\n  "appid" "1001"\n  "installdir" "AlphaEmpty"\n}\n',
        encoding="utf-8",
    )
    custom_real = tmp_path / "CustomReal"
    (custom_real / "AlphaGame").mkdir(parents=True)
    (custom_real / "AlphaGame" / "Alpha.exe").write_bytes(b"MZ")

    merged = _gs.scan_installed_games(
        cat,
        steam_roots=[steam_ghost],
        epic_manifests_dir=tmp_path / "no_epic",
        rockstar_folders={},
        xbox_roots=(),
        gog_dirs=(),
        ubisoft_dirs=(),
        ea_dirs=(),
        heroic_files=(),
        battlenet_dirs=(),
        user_scan_dirs=[custom_real],
    )
    by_id = {g.game_id: g for g in merged}
    assert by_id["game_alpha"].launcher == "custom"
    assert by_id["game_alpha"].exe_found == "Alpha.exe"

    # Verified Steam STILL keeps priority over verified custom
    (steam_ghost / "steamapps" / "common" / "AlphaEmpty" / "Alpha.exe").write_bytes(b"MZ")
    merged2 = _gs.scan_installed_games(
        cat,
        steam_roots=[steam_ghost],
        epic_manifests_dir=tmp_path / "no_epic",
        rockstar_folders={},
        xbox_roots=(),
        gog_dirs=(),
        ubisoft_dirs=(),
        ea_dirs=(),
        heroic_files=(),
        battlenet_dirs=(),
        user_scan_dirs=[custom_real],
    )
    by_id2 = {g.game_id: g for g in merged2}
    assert by_id2["game_alpha"].launcher == "steam"
    assert by_id2["game_alpha"].exe_found == "Alpha.exe"

    # (b) Two co-located catalog EXEs in the SAME folder are BOTH discovered everywhere
    coloc = tmp_path / "Colocated" / "Bundle"
    coloc.mkdir(parents=True)
    (coloc / "Alpha.exe").write_bytes(b"MZ")
    (coloc / "Beta.exe").write_bytes(b"MZ")
    by_exe = {"alpha.exe": g_a, "beta.exe": g_b}

    custom_hits = _gs.scan_custom_dirs([tmp_path / "Colocated"], cat)
    assert {g.game_id for g in custom_hits} == {"game_alpha", "game_beta"}

    steam_coloc = tmp_path / "SteamColoc" / "steamapps" / "common"
    (steam_coloc / "Bundle").mkdir(parents=True)
    (steam_coloc / "Bundle" / "Alpha.exe").write_bytes(b"MZ")
    (steam_coloc / "Bundle" / "Beta.exe").write_bytes(b"MZ")
    fb_hits = _scan_steam_common_fallback(steam_coloc, by_exe, set())
    assert {g.game_id for g in fb_hits} == {"game_alpha", "game_beta"}

    launcher_hits = _scan_dirs_as_launcher([coloc], cat, "gog")
    assert {g.game_id for g in launcher_hits} == {"game_alpha", "game_beta"}

    # _match_dir_to_catalog skips already-seen game_alpha and still discovers game_beta
    second_hit = _match_dir_to_catalog(coloc, ("Alpha.exe",), by_exe, "gog", {"game_alpha"})
    assert second_hit is not None and second_hit.game_id == "game_beta"

    # (c) max_depth=1 MUST NOT descend to depth 4..6 & scandir budget bounded on 20x10 tree
    deep_root = tmp_path / "DeepCheck"
    deep_ue = deep_root / "Cat" / "Title" / "Proj" / "Binaries" / "Win64"
    deep_ue.mkdir(parents=True)
    (deep_ue / "Alpha.exe").write_bytes(b"MZ")
    assert _gs.scan_custom_dirs([deep_root], cat, max_depth=1) == []
    assert {g.game_id for g in _gs.scan_custom_dirs([deep_root], cat)} == {"game_alpha"}

    wide_root = tmp_path / "WideTree"
    for i in range(20):
        for j in range(10):
            (wide_root / f"d1_{i:02d}" / f"d2_{j:02d}").mkdir(parents=True)
    scandir_calls = [0]
    real_scandir = os.scandir

    def _counting_scandir(path: Any = ".") -> Any:
        scandir_calls[0] += 1
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _counting_scandir)
    _gs.scan_custom_dirs([wide_root], cat)
    # 1 root + 20 d1 + 200 d2 = 221 dirs; zero 12x redundant rescans!
    assert scandir_calls[0] <= 260, f"Excessive redundant os.scandir calls: {scandir_calls[0]}"


# ---------------------------------------------------------------------------
# MATH-004: Strict finite non-bool validation for l2/r2 in AudioToTriggerEngine
# ---------------------------------------------------------------------------


def test_math004_audio_trigger_strict_l2_r2_validation() -> None:
    eng = AudioToTriggerEngine(
        AudioTriggerConfig(enabled=True, threshold=0.2, transient_delta=0.05)
    )
    invalid_values: tuple[Any, ...] = (
        True,
        False,
        None,
        "200",
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        -(10**400),
    )
    for bad in invalid_values:
        with pytest.raises(ValueError):
            eng.evaluate_sample(0.5, 0.8, now=1.0, l2=bad, r2=0)
        with pytest.raises(ValueError):
            eng.evaluate_sample(0.5, 0.8, now=1.0, l2=0, r2=bad)

    # Valid ints/floats succeed and clamp cleanly to [0, 255]
    valid_r2: Any = 0.4
    cmd, ttl_s, st = eng.evaluate_sample(0.5, 0.8, now=10.0, l2=-5, r2=valid_r2)
    assert cmd is not None and ttl_s > 0.0 and st["pulse_count"] == 1
    cmd2, _, st2 = eng.evaluate_sample(0.5, 0.9, now=20.0, l2=0, r2=300)
    assert cmd2 is None and st2["gear_gated_count"] == 1
