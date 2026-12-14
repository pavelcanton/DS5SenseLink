"""Branch-coverage remediation tests for core runtime and audio haptics modules."""

from __future__ import annotations

import _winapi
import asyncio
import ctypes
import gc
import json
import os
import pathlib
import threading
import weakref
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from dualsense_bridge.audio._com_primitives import AudioRoutingSnapshot
from dualsense_bridge.audio._session_probe import ActiveAudioSession
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    RumbleToVcmSynthesizer,
    _apply_vcm_planar_mixer,
    _apply_vcm_post_mixer,
    _compute_rms_peak_planar,
    _is_float_convertible_num,
    _is_valid_planar_channel,
    _run_planar_dsp_and_meters,
    _validate_live_haptics_config,
    _zip_planar_tail,
)
from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.core import audio_trigger as _at
from dualsense_bridge.core import power_guardian as _pg
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _easy_prefs as _eprefs
from dualsense_bridge.core._runtime import _easy_preset as _epreset
from dualsense_bridge.core._runtime import _engine_audio as _ea
from dualsense_bridge.core._runtime import _hid_async as _ha
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core._runtime import _profile_overrides as _po
from dualsense_bridge.core._runtime import _yield_policy as _yp
from dualsense_bridge.core._runtime._trigger_rules import ReactiveTriggerConfig
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameMetadata
from dualsense_bridge.core.profiles import CommandArbiter, ProfileStore
from dualsense_bridge.core.trigger_detents import TriggerDetentConfig
from dualsense_bridge.doctor.conflicts import BaseConflictProbe
from dualsense_bridge.doctor.models import DiagnosticItem
from dualsense_bridge.protocol.edge import EdgeTelemetryState
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

# === Local real test-double helpers (strictly typed, zero external mocking) ===


class _FakePhysicalTransport(ControllerTransport):
    """Minimal real ControllerTransport subclass representing a non-mock physical pad."""

    def __init__(
        self, *, mode: ConnectionMode = "usb", path: str = r"\\?\hid#vid_054c&pid_0ce6#fake1",
        serial: str = "AABBCCDDEEFF", mac: str = "AA:BB:CC:DD:EE:FF",
        connected: bool = True, on_close: Callable[[], None] | None = None,
    ) -> None:
        self._info = DeviceInfo(
            path=path, vid=0x054C, pid=0x0CE6, product_name="DualSense Wireless Controller",
            connection_mode=mode, serial=serial, mac_address=mac,
        )
        self._connected, self._on_close, self._hid_open_blocked = connected, on_close, False
        self.sent: list[OutputCommand] = []
        self.opened = self.closed = False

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
        self.opened = self._connected = True

    def close(self) -> None:
        self.closed, self._connected = True, False
        if self._on_close is not None:
            self._on_close()

    def read_input(self, timeout_ms: int = 20) -> InputState | None:
        del timeout_ms
        return None

    def read_latest_input(self, timeout_ms: int = 20, max_drain: int = 64) -> InputState | None:
        del timeout_ms, max_drain
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        self.sent.append(command)
        return b"\x02" + bytes(47)


class _StubLiveHapticsBasic:
    """Minimal LiveHaptics test double without optional headset or reconfig hooks."""

    def __init__(
        self, *, running: bool = True, paused: bool = False, pause_reason: str = "",
        legacy_start: bool = False, fail_start: bool = False, return_none_status: bool = False,
    ) -> None:
        self._status = LiveHapticsStatus(running=running, paused=paused, pause_reason=pause_reason)
        self._legacy_start, self._fail_start = legacy_start, fail_start
        self._return_none_status = return_none_status
        self.pause_calls: list[tuple[bool, str]] = []
        self.start_calls, self.stopped = 0, False

    def get_status(self) -> Any:
        return None if self._return_none_status else self._status

    def set_paused(self, paused: bool, reason: str = "") -> LiveHapticsStatus:
        self.pause_calls.append((paused, reason))
        self._status = LiveHapticsStatus(
            running=self._status.running, paused=paused, pause_reason=reason
        )
        return self._status

    def start(self, **kwargs: Any) -> LiveHapticsStatus:
        self.start_calls += 1
        if self._fail_start:
            raise RuntimeError("start boom")
        if self._legacy_start and "connected" in kwargs:
            raise TypeError("unexpected keyword argument 'connected'")
        self._status = LiveHapticsStatus(
            running=True, paused=self._status.paused, pause_reason=self._status.pause_reason
        )
        return self._status

    def stop(self) -> None:
        self.stopped, self._status = True, LiveHapticsStatus(running=False)


class _StubLiveHapticsWithReconfig(_StubLiveHapticsBasic):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.reconfig_calls: list[dict[str, Any]] = []

    def reconfigure_transport(self, **kwargs: Any) -> None:
        self.reconfig_calls.append(kwargs)


class _StubConflictProbe(BaseConflictProbe):
    def list_running_process_names(self) -> frozenset[str]:
        return frozenset()

    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        return AudioRoutingSnapshot(probe_available=False)

    def find_steam_root(self) -> pathlib.Path | None:
        return None


def _make_game(
    game_id: str = "test_game", profile_id: str = "fps_shooter", *,
    native_usb: bool = False, native_bt: bool = False, telemetry_source: str | None = None,
) -> GameMetadata:
    return GameMetadata(
        exe_names=(f"{game_id}.exe",), title=f"Title {game_id}", profile_id=profile_id,
        native_dualsense_usb=native_usb, native_dualsense_bt=native_bt,
        notes="test", game_id=game_id, telemetry_source=telemetry_source,
    )


def _new_phys_tx(dev: DeviceInfo) -> _FakePhysicalTransport:
    return _FakePhysicalTransport(mode=dev.connection_mode, path=dev.path, connected=False)


# === 1. src/dualsense_bridge/audio/haptics.py ===


def test_haptics_rumble_synth_validation_and_planar_errors() -> None:
    synth = RumbleToVcmSynthesizer(48_000)
    bad_frames: Any = True
    with pytest.raises(ValueError, match="num_frames"):
        synth._prepare_osc(bad_frames, 100, 100, 1.0)
    with pytest.raises(ValueError, match="num_frames"):
        synth._prepare_osc(-1, 100, 100, 1.0)
    synth._phase_heavy = float("nan")
    with pytest.raises(ValueError, match="non-finite oscillator phase"):
        synth._prepare_osc(16, 100, 100, 1.0)
    synth.reset()
    bad_clip: Any = "yes"
    with pytest.raises(ValueError, match="soft_clip"):
        synth.synthesize(16, 100, 100, soft_clip=bad_clip)
    proc = AudioToHapticsProcessor(HapticsConfig())
    with pytest.raises(ValueError, match="equal length"):
        proc.process_to_vcm_planar([0.1, 0.2], [0.1])
    assert proc.process_to_vcm_planar([], []) == ([], [])


def test_haptics_fused_general_zero_gain_envelope_and_biquad_overflow() -> None:
    cfg = HapticsConfig(
        haptics_mode="transient_center_duck",
        speaker_passthrough_gain=0.0,
        center_duck_strength=0.5,
        transient_boost=1.0,
    )
    proc = AudioToHapticsProcessor(cfg)
    pcm_zero = proc.process_to_4ch_pcm16([(2.0, -2.0), (0.25, -0.25)])
    assert len(pcm_zero) == 16
    proc._env_fast = 1e200
    proc._env_slow = 1e200
    pcm_env = proc.process_to_4ch_pcm16([(0.5, -0.5), (0.2, 0.2)])
    assert len(pcm_env) == 16 and abs(proc._env_fast) < 1e100
    proc._lpf_left.set_state(1e101, 0.0)
    pcm_ovf = proc.process_to_4ch_pcm16([(0.4, 0.4), (0.3, 0.3)])
    assert len(pcm_ovf) == 16


def test_haptics_rms_planar_fallbacks_mixers_and_helpers() -> None:
    assert _compute_rms_peak_planar([2.0, -0.5], [0.5, 0.25])[2] == 1.0
    assert _compute_rms_peak_planar([0.5, float("nan")], [0.5, 0.5])[0] >= 0.0
    bad_cfg: Any = "not_a_config"
    with pytest.raises(TypeError, match="HapticsConfig"):
        _validate_live_haptics_config(bad_cfg)
    assert _is_float_convertible_num(True) is False
    assert _is_float_convertible_num("abc") is False
    assert _is_float_convertible_num(10**400) is False
    assert _is_float_convertible_num(7) is True
    assert _is_valid_planar_channel([1, 2], 2) is True
    assert _apply_vcm_planar_mixer(None, [0.25], [-0.25]) == ([0.25], [-0.25])
    proc = AudioToHapticsProcessor(HapticsConfig())
    out_l, out_r, rms_l, rms_r, peak_l, peak_r = _run_planar_dsp_and_meters(
        proc, [0.3, -0.3], [0.2, -0.2], None
    )
    assert len(out_l) == 2 and len(out_r) == 2 and min(rms_l, rms_r, peak_l, peak_r) >= 0.0

    def _int_mixer(_vcm: Any) -> Any:
        return [(1, 0), (0, -1)]

    assert _apply_vcm_post_mixer(_int_mixer, [(0.1, 0.2), (0.3, 0.4)]) == [(1, 0), (0, -1)]
    tail_in, tail_vcm = _zip_planar_tail([0.1, 0.2], [0.3, 0.4], [0.5, 0.6], [0.7, 0.8], 1, 2)
    assert tail_in == [(0.2, 0.4)] and tail_vcm == [(0.6, 0.8)]


# === 2. src/dualsense_bridge/core/audio_trigger.py ===


def test_audio_trigger_patch_validation_rebase_and_ungated_fire() -> None:
    bad_patch: Any = ["not", "mapping"]
    with pytest.raises(ValueError, match="mapping"):
        _at.AudioTriggerConfig().with_patch(bad_patch)
    eng = _at.AudioToTriggerEngine(
        _at.AudioTriggerConfig(enabled=True, release_safe_gate=False, threshold=0.2)
    )
    cmd, ttl_s, st = eng.evaluate_sample(0.5, 0.8, connection_mode="usb", now=10.0, l2=200, r2=200)
    assert cmd is not None and ttl_s > 0.0 and st["pulse_count"] == 1
    eng._pulse_timestamps = deque([10.0])
    eng._last_pulse_ts = 10.8
    eng._prune_window_locked(10.4, eng.config, "usb")
    assert eng._last_pulse_ts == 10.0


def test_audio_trigger_release_hold_gate_full_branches() -> None:
    gate = _at.A2TReleaseHoldGate()
    eff_l = TriggerEffect(mode="feedback", position=2, strength=5)
    eff_r = TriggerEffect(mode="weapon", position=2, end_position=6, strength=6)
    cmd_both = OutputCommand(left_trigger=eff_l, right_trigger=eff_r)
    cmd_right = OutputCommand(left_trigger=None, right_trigger=eff_r)
    cmd_left = OutputCommand(left_trigger=eff_l, right_trigger=None)

    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_both, release_safe_gate=False)
    assert not gate.has_hold()

    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_right, release_safe_gate=True, l2=40)
    assert gate.has_hold()
    gate.clear()
    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_right, release_safe_gate=True, l2=4)
    assert not gate.has_hold()

    gate.clear()
    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_left, release_safe_gate=True, r2=None)
    assert gate.sync_gate(["AUDIO_TRIGGER"], l2=0, r2=40, yield_active=False) is False
    assert gate.has_hold()

    gate.clear()
    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_left, release_safe_gate=True, r2=None)
    assert gate.sync_gate(["AUDIO_TRIGGER"], l2=0, r2=0, yield_active=False) is False
    assert not gate.has_hold()

    gate.clear()
    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_right, release_safe_gate=True, l2=None)
    assert gate.sync_gate(["AUDIO_TRIGGER"], l2=0, r2=0, yield_active=False) is False
    assert not gate.has_hold()

    gate.clear()
    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_left, release_safe_gate=True, r2=50)
    assert gate.has_hold()
    gate.clear()
    gate.record_fire(cmd_both, release_safe_gate=True)
    gate.record_fire(cmd_left, release_safe_gate=True, r2=2)
    assert not gate.has_hold()

    gate.clear()
    gate.record_fire(cmd_left, release_safe_gate=True)
    assert gate.sync_gate([], l2=50, r2=0, yield_active=False) is False
    assert gate.has_hold()

    gate.clear()
    gate.record_fire(cmd_left, release_safe_gate=True)
    assert gate.defer_on_disable(had_layer=True, eff_gate=True, l2=50, r2=0) is True
    assert gate.has_hold()
    assert gate.defer_on_disable(had_layer=False, eff_gate=False, l2=0, r2=0) is False
    assert not gate.has_hold()


# === 3. src/dualsense_bridge/core/_runtime/_engine_audio.py ===


def test_engine_audio_burst_runner_stop_timeout_and_base_exc() -> None:
    runner = _ea._CoalescedBurstRunner()
    started = threading.Event()
    release = threading.Event()

    def _quick_job(cancel: threading.Event) -> None:
        started.set()
        cancel.wait(2.0)

    assert runner.submit(_quick_job) is True
    assert started.wait(2.0)
    runner.begin_stop()
    runner.finish_stop(timeout_s=1.0)
    assert runner._thread is None

    started.clear()
    release.clear()
    captured: list[threading.Thread] = []

    def _slow_job(_cancel: threading.Event) -> None:
        captured.append(threading.current_thread())
        started.set()
        release.wait(2.0)

    try:
        assert runner.submit(_slow_job) is True
        assert started.wait(2.0)
        runner.begin_stop()
        runner.finish_stop(timeout_s=0.01)
        assert runner._thread is None
    finally:
        release.set()
        for th in captured:
            th.join(timeout=2.0)

    class _AbortBurst(BaseException):
        pass

    sync_runner = _ea._CoalescedBurstRunner()
    sync_runner._thread = threading.current_thread()
    sync_runner._pending_job = lambda _evt: (_ for _ in ()).throw(_AbortBurst())
    with pytest.raises(_AbortBurst):
        sync_runner._run_loop()
    assert sync_runner._thread is None


def test_engine_audio_coordinator_branches() -> None:
    coord = _ea.EngineAudioCoordinator(os_build=22621)
    assert coord.audio_trigger_enabled is False
    lh_any: Any = _StubLiveHapticsBasic(running=True, paused=False)
    tx = _FakePhysicalTransport(mode="usb", connected=True)
    coord.sync_headphones_routing(
        lh_any, tx, headphones_connected=True, connection_mode="usb", yield_active=False
    )
    assert len(tx.sent) == 1

    usb_job = coord._make_usb_burst_job([(0.1, 0.1)], [(0.1, 0.1)], None, lambda: True)
    assert usb_job(threading.Event()) is None
    bt_sink_stub: Any = object()
    bt_job = coord._make_bt_burst_job([(0.1, 0.1)], bt_sink_stub, lambda: True)
    assert bt_job(threading.Event()) is None

    assert coord._dispatch_type10_playback(
        [(0.1, 0.1)], [(0.1, 0.1)], connected=True, yield_active=False,
        connection_mode="usb", is_mock=True, bt_sink=None,
    ) == (False, "mock", 0)
    assert coord._dispatch_type10_playback(
        [(0.1, 0.1)], [(0.1, 0.1)], connected=True, yield_active=False,
        connection_mode="bluetooth", is_mock=True, bt_sink=None,
    ) == (False, "mock", 0)
    assert coord._dispatch_type10_playback(
        [(0.1, 0.1)], [(0.1, 0.1)], connected=True, yield_active=False,
        connection_mode="bluetooth", is_mock=False, bt_sink=None,
    ) == (False, "bt_0x32_unavailable", 0)

    coord.begin_stop()
    try:
        res_stop = coord.run_channel_test(
            "vcm_both", connection_mode="mock", connected=True,
            yield_active=False, is_mock=True, bt_sink=None,
        )
        assert res_stop["played"] is False and res_stop["backend"] == "stopping"
    finally:
        coord.clear_stop()

    cmd, ttl_s, st = coord.evaluate_audio_trigger_sample(
        0.5, 0.8, connection_mode="mock", yield_active=True, now=5.0, l2=10, r2=10
    )
    assert cmd is None and ttl_s == 0.0 and isinstance(st, dict)


# === 4. src/dualsense_bridge/core/_runtime/_yield_policy.py ===


def test_yield_policy_validators_and_controller_branches(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ValueError, match="now"):
        _yp.validate_now("bad")
    with pytest.raises(ValueError, match="exceeds float range"):
        _yp.validate_now(10**400)
    with pytest.raises(ValueError, match="exceeds float range"):
        _yp.validate_ttl(10**400)
    with pytest.raises(ValueError, match="exceeds float range"):
        _yp.validate_poll_hz(10**400)
    with pytest.raises(ValueError, match="strings"):
        _yp.validate_direct_hid_yield_games([123])
    assert _yp.validate_direct_hid_yield_games(["  ", "alpha_game"]) == frozenset({"alpha_game"})
    with pytest.raises(ValueError, match="numeric"):
        _yp.validate_focus_debounce_s("bad")
    with pytest.raises(ValueError, match="exceeds float range"):
        _yp.validate_focus_debounce_s(10**400)
    with pytest.raises(ValueError, match="finite"):
        _yp.validate_focus_debounce_s(25.0)

    profiles = ProfileStore(tmp_path / "profiles")
    arbiter = CommandArbiter(profiles.get("default"))
    ctrl = _yp.YieldPolicyController(
        flush_lock=threading.Lock(),
        profiles=profiles,
        arbiter=arbiter,
        on_enter_yield=lambda: None,
        set_live_paused=lambda _p, _r: None,
        is_live_running=lambda: False,
        mute_usb_speaker=lambda: None,
        pid_alive_fn=lambda _pid: True,
    )
    tx = MockDualSenseTransport()
    tx.open()
    try:
        ctrl.set_manual_pause(True, connection_mode="usb", now=1.0)
        assert ctrl.compute_yield_decision(None, connection_mode="usb") == (True, "manual_pause")
        ctrl.set_manual_pause(False, connection_mode="usb", now=2.0)

        game = _make_game("alpha_game", "fps_shooter", native_usb=True)
        ctrl.update_connection_policy(
            tx, force_override_native=None, simulated_connection_mode=None,
            direct_hid_yield_games=None, sticky_on_alt_tab=False, focus_debounce_s=0.0,
        )
        ctrl.sync_foreground_game(
            "alpha_game.exe", game, connection_mode="bluetooth", now=10.0, fg_pid=55
        )
        assert ctrl.active_game == game
        changed, _ = ctrl.sync_foreground_game(
            "alpha_game.exe", game, connection_mode="usb", now=11.0, fg_pid=55
        )
        assert changed is True and ctrl.yield_active is True

        ctrl.sync_foreground_game(
            "explorer.exe", None, connection_mode="usb", now=12.0, fg_pid=10
        )
        assert ctrl.active_game is None

        ctrl.update_connection_policy(
            tx, force_override_native=None, simulated_connection_mode=None,
            direct_hid_yield_games=None, sticky_on_alt_tab=False, focus_debounce_s=2.0,
        )
        ctrl.sync_foreground_game(
            "alpha_game.exe", game, connection_mode="bluetooth", now=20.0, fg_pid=55
        )
        ctrl.sync_foreground_game(
            "explorer.exe", None, connection_mode="bluetooth", now=21.0, fg_pid=10
        )
        ctrl.sync_foreground_game(
            "explorer.exe", None, connection_mode="bluetooth", now=22.0, fg_pid=10
        )
        assert ctrl.active_game == game

        bad_gid: Any = 999
        with pytest.raises(ValueError, match="game_id"):
            ctrl.toggle_direct_hid_yield_game(bad_gid, True)
        with pytest.raises(ValueError, match="game_id"):
            ctrl.toggle_force_profile_game(bad_gid, True)
        ctrl.toggle_force_profile_game("   ", True)
        ctrl.toggle_force_profile_game("alpha_game", True)
        assert "alpha_game" in ctrl.force_profile_games
        ctrl.toggle_force_profile_game("alpha_game", False)
        assert "alpha_game" not in ctrl.force_profile_games

        full_ids = [f"game_{i:03d}" for i in range(256)]
        ctrl.update_connection_policy(
            tx, force_override_native=None, simulated_connection_mode=None,
            direct_hid_yield_games=full_ids, force_profile_games=full_ids,
        )
        with pytest.raises(ValueError, match="cannot exceed 256"):
            ctrl.toggle_direct_hid_yield_game("overflow_game", True)
        with pytest.raises(ValueError, match="cannot exceed 256"):
            ctrl.toggle_force_profile_game("overflow_game", True)
    finally:
        tx.close()


def test_yield_policy_coalesced_async_flusher_edge_branches() -> None:
    async def _run() -> None:
        loop = asyncio.get_running_loop()
        done_fut: asyncio.Future[bytes] = loop.create_future()
        done_fut.set_result(b"ok")
        _yp._cancel_waiters([done_fut])
        assert done_fut.result() == b"ok"

        pending_fut: asyncio.Future[bytes] = loop.create_future()
        _yp._resolve_waiters([pending_fut], raw=None, exc=None)
        assert not pending_fut.done()
        pending_fut.cancel()

        flusher = _yp.CoalescedAsyncFlusher(lambda **_kw: b"\x01")
        completed_task: asyncio.Task[None] = asyncio.create_task(asyncio.sleep(0.0))
        await completed_task
        flusher._task = completed_task
        assert await flusher.flush(note="after_done") == b"\x01"

        w2: asyncio.Future[bytes] = loop.create_future()

        class _RequeueFuture(asyncio.Future[bytes]):
            def cancel(self, msg: Any = None) -> bool:
                if not w2.done():
                    flusher._waiters.append(w2)
                return super().cancel(msg)

        w1 = _RequeueFuture(loop=loop)
        flusher._waiters.append(w1)
        flusher._task = None
        await flusher.cancel_all()
        assert w1.cancelled() and w2.cancelled()

        sleeper: asyncio.Task[None] = asyncio.create_task(asyncio.sleep(60.0))
        flusher._task = sleeper
        await flusher.cancel_all()
        assert flusher._task is None and sleeper.cancelled()

    asyncio.run(_run())


# === 5. src/dualsense_bridge/core/_runtime/_power_events.py ===


class _StubPowrProf:
    """Deterministic powrprof.dll test double for Win32PowerEventsWatcher."""

    def __init__(
        self, *, reg_rc: int = 0, unreg_rc: int = 0, on_unreg: Callable[[], None] | None = None
    ) -> None:
        self.reg_rc = reg_rc
        self.unreg_rc = unreg_rc
        self.on_unreg = on_unreg
        self.unreg_calls = 0
        self.PowerRegisterSuspendResumeNotification = self._register
        self.PowerUnregisterSuspendResumeNotification = self._unregister

    def _register(self, flags: int, params_ptr: Any, handle_ptr: Any) -> int:
        del flags, params_ptr
        if self.reg_rc == 0:
            ctypes.cast(handle_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x5555
        return self.reg_rc

    def _unregister(self, handle: Any) -> int:
        del handle
        self.unreg_calls += 1
        if self.on_unreg is not None:
            self.on_unreg()
        return self.unreg_rc


def test_power_events_watcher_reg_callback_and_stop_races() -> None:
    dll = _StubPowrProf()
    reg = _pe._ActivePowerReg(dll, ctypes.c_void_p(0x1111), object(), object())
    assert reg.unregister() is True and reg.unregister() is True

    events: list[str] = []
    w1 = _pe.Win32PowerEventsWatcher(
        on_suspend=lambda: events.append("suspend"), resume_debounce_s=0.0, _powrprof=dll
    )
    native_cb = _pe._make_power_native_callback(weakref.ref(w1))
    assert native_cb(None, _pe.PBT_APMSUSPEND, None) == 0 and events == ["suspend"]
    del w1
    gc.collect()
    assert native_cb(None, _pe.PBT_APMSUSPEND, None) == 0

    w2 = _pe.Win32PowerEventsWatcher(on_resume=None, resume_debounce_s=0.5, _powrprof=dll)
    cur_th: Any = threading.current_thread()
    w2._resume_timer = cur_th
    w2._stopped = True
    w2._fire_resume()
    assert w2._resume_timer is None
    w2._resume_timer = cur_th
    w2._stopped = False
    w2._fire_resume()
    assert w2._resume_timer is None

    w3 = _pe.Win32PowerEventsWatcher(_powrprof=dll)
    assert w3.start() is True
    if w3._finalizer is not None:
        w3._finalizer.detach()
        w3._finalizer = None
    w3.stop()
    assert w3.is_registered is False

    sentinel = _pe._ActivePowerReg(_StubPowrProf(), ctypes.c_void_p(0x2222), object(), object())
    w4_box: list[_pe.Win32PowerEventsWatcher] = []

    def _repopulate() -> None:
        if w4_box:
            w4_box[0]._active_reg = sentinel

    fail_dll = _StubPowrProf(unreg_rc=1, on_unreg=_repopulate)
    w4 = _pe.Win32PowerEventsWatcher(_powrprof=fail_dll)
    w4_box.append(w4)
    assert w4.start() is True
    orig_reg = w4._active_reg
    try:
        w4.stop()
        assert w4._active_reg is sentinel
    finally:
        fail_dll.unreg_rc = 0
        fail_dll.on_unreg = None
        if orig_reg is not None:
            orig_reg.unregister()
        sentinel.unregister()


def test_power_events_tx_suppression_suspend_side_effects_and_bt_disconnect() -> None:
    @dataclass
    class _PolicyManual:
        yield_active: bool = False
        manual_pause: bool = True

        def is_yielding(self) -> bool:
            return False

    assert _pe.is_engine_tx_suppressed(type("_E", (), {"_policy": None, "_suspended": True})())
    assert _pe.is_engine_tx_suppressed(
        type("_E", (), {"_policy": _PolicyManual(), "_suspended": False})()
    )

    none_lh = _StubLiveHapticsBasic(return_none_status=True)
    assert (
        _pe.reconcile_engine_live_haptics_pause_locked(
            type("_E", (), {"_live_haptics": none_lh})(), st=None
        )
        is None
    )

    tx = _FakePhysicalTransport(mode="usb", connected=True)

    class _FallbackSuspendEngine:
        def __init__(self) -> None:
            self._policy = None
            self._flush_lock = threading.Lock()
            self._suspended = False
            self._transport = tx
            self._motors_active = True
            self._last_sent_command: OutputCommand | None = None

    f_eng = _FallbackSuspendEngine()
    _pe.apply_engine_suspend(f_eng)
    assert f_eng._suspended is True and f_eng._motors_active is False
    assert f_eng._last_sent_command is not None and len(tx.sent) == 1

    class _SuspendingAudio:
        def __init__(self, target_eng: Any) -> None:
            self._target = target_eng

        def sync_headphones_routing(self, *_args: Any, **_kwargs: Any) -> None:
            self._target._suspended = True

    class _SideEffectHost:
        def __init__(self) -> None:
            self._policy = type(
                "_P",
                (),
                {
                    "yield_active": False,
                    "manual_pause": False,
                    "effective_connection_mode": staticmethod(lambda _t: "usb"),
                },
            )()
            self._suspended = False
            self._flush_lock = threading.Lock()
            self._live_haptics = _StubLiveHapticsBasic()
            self._audio = _SuspendingAudio(self)
            self._last_headphones_connected: bool | None = None
            self.is_mock = False

    se_host = _SideEffectHost()
    tick_fx = _pe.Fw2TickEffect(False, False, False, False)
    _pe.handle_engine_fw2_side_effects(se_host, tx, InputState(headphones_connected=True), tick_fx)
    assert se_host._last_headphones_connected is None

    class _BtCoord:
        def __init__(self, *, stopping: bool = False) -> None:
            self._lock = threading.Lock()
            self._stopping = stopping
            self._bt_disconnect_in_flight = False
            self._last_bt_disconnect: dict[str, Any] = {}
            self._bt_disconnect_ops: Any = None

    r_stop = _pe.run_guarded_bt_disconnect(
        _BtCoord(stopping=True),
        _pg,
        "AA:BB:CC:DD:EE:FF",
        connection_mode="bluetooth",
        connected=True,
    )
    assert r_stop["ok"] is False and r_stop["error_code"] == 1115

    class _RaisingPgMod:
        BtDisconnectResult = _pg.BtDisconnectResult

        @staticmethod
        def mask_mac_address(mac: str) -> str:
            return mac

        @staticmethod
        def disconnect_bluetooth_device(_mac: str, ops: Any = None) -> Any:
            del ops
            raise RuntimeError("radio failure")

    c_err = _BtCoord(stopping=False)
    with pytest.raises(RuntimeError, match="radio failure"):
        _pe.run_guarded_bt_disconnect(
            c_err, _RaisingPgMod(), "AA:BB:CC:DD:EE:FF", connection_mode="bluetooth", connected=True
        )
    assert c_err._bt_disconnect_in_flight is False and c_err._last_bt_disconnect == {}


def test_power_events_live_haptics_start_flow_legacy_and_rollback() -> None:
    tx_off = _FakePhysicalTransport(mode="usb", connected=False)
    lh1 = _StubLiveHapticsBasic(running=False, legacy_start=True)
    assert (
        _pe._call_live_haptics_start(
            lh1, tx_off, sink_mode="mock", eff_mode="mock", bt_sink=None, connected_arg=True
        ).running
        is True
    )

    lh2 = _StubLiveHapticsWithReconfig(running=False, legacy_start=True)
    _pe._call_live_haptics_start(
        lh2, tx_off, sink_mode="auto", eff_mode="usb", bt_sink=None, connected_arg=False
    )
    assert len(lh2.reconfig_calls) == 1 and lh2.reconfig_calls[0]["connected"] is False

    lh3 = _StubLiveHapticsBasic(running=False, legacy_start=True)
    assert (
        _pe._call_live_haptics_start(
            lh3, tx_off, sink_mode="auto", eff_mode="usb", bt_sink=None, connected_arg=False
        ).running
        is True
    )

    coord = _ea.EngineAudioCoordinator(os_build=22621)
    lh_fail = _StubLiveHapticsBasic(running=False, paused=False, fail_start=True)
    yield_seq = iter([True, True, False])
    with pytest.raises(RuntimeError, match="start boom"):
        _pe.start_live_haptics_flow(
            coord, lh_fail, tx_off, sink_mode="mock", connection_mode="mock",
            yield_active=True, yield_reason="native_usb_yield", is_mock=True,
            is_yielding=lambda: next(yield_seq, False), bt_sink_cls=type("_NeverSink", (), {}),
        )
    assert lh_fail.pause_calls == [(True, "native_usb_yield"), (False, "")]


# === 6. src/dualsense_bridge/core/_runtime/_hid_async.py ===


class _StubPolicyMinimal:
    def __init__(self) -> None:
        self.lock, self.yield_active, self.active_game = threading.RLock(), False, None
        self.on_reapply: Callable[[], None] | None = None

    def effective_connection_mode(self, tx: ControllerTransport) -> ConnectionMode:
        return tx.device_info.connection_mode

    def compute_yield_decision(
        self, _game: Any, *, connection_mode: ConnectionMode
    ) -> tuple[bool, str]:
        del connection_mode
        return False, ""

    def reapply_active_game(
        self, *, connection_mode: ConnectionMode, now: float | None,
        defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]:
        del connection_mode, now, defer_speaker_mute
        if self.on_reapply is not None:
            self.on_reapply()
        return False, False


class _StubFw2Minimal:
    def begin_stop(self) -> None:
        return None

    def clear_stop(self) -> None:
        return None

    async def stop(self) -> None:
        return None


class _StubHidHost:
    """Minimal EngineLifecycleHost test double for deterministic _hid_async branch tests."""

    def __init__(self, tx: ControllerTransport) -> None:
        self._transport, self._explicit_mock = tx, True
        self._flush_lock, self._hid_read_lock = threading.Lock(), threading.Lock()
        self._running, self._stopping, self._was_connected = True, False, tx.is_connected
        self._hid_open_blocked = self._bt_seen_enhanced_rx = False
        self._bt_wake_followup_at: float | None = None
        self._bt_last_feature05_recovery_ts: float | None = None
        self._last_sent_command: Any = None
        self._last_headphones_connected: bool | None = None
        self._latest_input = InputState()
        self._loop_task: asyncio.Task[None] | None = None
        self._lifecycle_lock = asyncio.Lock()
        self._active_hotplug_cancels: set[threading.Event] = set()
        self._discovery_interval_s, self._last_discovery_monotonic = 1.0, 0.0
        self._wake_resync_silence_s = 3.0
        self._last_input_rx_monotonic: float | None = None
        self._async_flusher = _yp.CoalescedAsyncFlusher(lambda **_kw: b"")
        host_ref: Any = self
        self._fast_hid_pump = _ha.FastHidInputPump(host_ref)
        self._broadcaster: list[Any] = []
        self._replayer = self._telemetry = self
        self._live_haptics = _StubLiveHapticsBasic(running=False)
        self._audio = _ea.EngineAudioCoordinator(os_build=22621)
        self._policy, self._fw2 = _StubPolicyMinimal(), _StubFw2Minimal()
        self._profiles: ProfileStore | None = None
        self.muted_calls = 0
        self.swap_override: Callable[[ControllerTransport], ControllerTransport] | None = None
        self.on_notify_transport: Callable[[], None] | None = None

    @property
    def is_mock(self) -> bool:
        return isinstance(self._transport, MockDualSenseTransport)

    def _swap_transport(self, new_transport: ControllerTransport) -> ControllerTransport:
        if self.swap_override is not None:
            return self.swap_override(new_transport)
        old, self._transport = self._transport, new_transport
        return old

    def _notify_live_haptics_transport(self) -> None:
        if self.on_notify_transport is not None:
            self.on_notify_transport()

    def _mute_usb_speaker_for_haptics(self) -> None:
        self.muted_calls += 1

    def _sync_arbiter_step_ex(
        self, *, poll_game: bool = True, read_transport: bool = True,
        defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]:
        del poll_game, read_transport, defer_speaker_mute
        self._running = False
        return False, True

    def _flush_output_safe(self, *, note: str = "") -> bytes:
        del note
        return b""

    async def _flush_output_async_safe(self, *, note: str = "") -> bytes:
        del note
        return b""

    def _on_fw2_input_sample(
        self, tx: ControllerTransport, inp: InputState, *, now: float | None = None
    ) -> bool:
        del tx, inp, now
        return False

    def _on_fw2_transport_reset(self, tx: ControllerTransport) -> None:
        del tx

    def _broadcast(self, snapshot: dict[str, Any], *, owned: bool = False) -> None:
        del snapshot, owned

    def get_snapshot(
        self, *, now: float | None = None, _pre_resolved: Any = None
    ) -> dict[str, Any]:
        del now, _pre_resolved
        return {}

    async def _run_loop(self, interval_s: float) -> None:
        del interval_s
        await asyncio.sleep(0.0)

    async def _try_hotplug_reconnect(self) -> bool:
        return False

    async def _poll_physical_input(self) -> None:
        return None

    async def _maybe_handle_hotplug(self) -> None:
        return None

    async def cancel_all(self) -> None:
        return None

    async def stop(self) -> None:
        return None


def test_hid_async_discovery_pump_and_lifecycle_branches(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        dev = DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0ce6#u1",
            vid=0x054C,
            pid=0x0CE6,
            product_name="DualSense",
            connection_mode="usb",
        )
        cancels: set[threading.Event] = set()
        tx_found, _ = await _ha.discover_hid_cancellable(
            lambda: [dev], _new_phys_tx, cancels, require_mode="usb", exclude_paths=("other_path",)
        )
        assert tx_found is not None and tx_found.is_connected
        tx_found.close()

        tx1 = _FakePhysicalTransport(mode="usb", path="p1")
        tx2 = _FakePhysicalTransport(mode="usb", path="p2")
        host = _StubHidHost(tx1)
        host_any: Any = host

        assert _ha._record_rx_locked(host_any, tx2, InputState(), 1.0) is None
        assert (
            _ha._finalize_physical_input(
                host_any, tx1, InputState(), 1.0, None, sync_flush=False, rx_seq=None
            )
            is None
        )

        pump = host._fast_hid_pump
        quick_th = threading.Thread(target=lambda: None, daemon=True)
        quick_th.start()
        quick_th.join(timeout=1.0)
        pump._thread = quick_th
        pump._stop_evt = threading.Event()
        pump.stop(timeout_s=1.0)
        assert pump._thread is None

        already_set = threading.Event()
        already_set.set()
        assert pump._read_sample_locked(already_set) is None
        pump._last_sec_poll = 0.0
        pump._maybe_poll_secondary_slots()
        pump._thread = None
        pump._run(already_set)
        assert pump._thread is None

        c_evt = threading.Event()
        host._active_hotplug_cancels.add(c_evt)
        _ha._signal_non_wedging_cancels(host_any)
        assert c_evt.is_set()
        host._active_hotplug_cancels.clear()

        _ha._stop_fallback(host_any, None)
        assert host._stopping is False

        done_t: asyncio.Task[None] = asyncio.create_task(asyncio.sleep(0.0))
        await done_t
        host._loop_task = done_t
        host._running = False
        await _ha.start_engine_lifecycle(host_any, 30.0)
        assert host._running is True
        await _ha.stop_engine_lifecycle(host_any)
        assert host._stopping is False

        host._transport = tx1
        host.swap_override = lambda _new: tx1
        _ha._commit_hotplug_swap(host_any, tx2)
        assert host._transport is tx1
        host.swap_override = None

        found2, _ = await _ha._discover_hotplug_candidate(
            host_any, lambda: [dev], _new_phys_tx, require_mode="usb",
            exclude_paths=(), preferred_serial="", preferred_mac="",
        )
        assert found2 is not None
        found2.close()
        none_cand, _ = await _ha._discover_hotplug_candidate(
            host_any, lambda: [], _new_phys_tx, require_mode="usb",
            exclude_paths=(), preferred_serial="", preferred_mac="",
        )
        assert none_cand is None

        host._running = True
        host._transport = tx1

        def _install_then_fail(ntx: ControllerTransport) -> ControllerTransport:
            host._transport = ntx
            raise RuntimeError("swap post-install boom")

        host.swap_override = _install_then_fail
        with pytest.raises(RuntimeError, match="swap post-install boom"):
            await _ha.try_hotplug_reconnect(host_any, lambda: [dev], _new_phys_tx)
        host.swap_override = None
        host._transport.close()

        host._running = True
        host._transport = _FakePhysicalTransport(
            mode="usb", path="old1", on_close=lambda: setattr(host, "_running", False)
        )
        assert await _ha.try_hotplug_reconnect(host_any, lambda: [dev], _new_phys_tx) is False
        host._transport.close()

        host._running = True
        host._transport = _FakePhysicalTransport(mode="usb", path="old2")
        host.on_notify_transport = lambda: setattr(host, "_running", False)
        assert await _ha.try_hotplug_reconnect(host_any, lambda: [dev], _new_phys_tx) is False
        host.on_notify_transport = None
        host._transport.close()

        host._running = True
        host._transport = _FakePhysicalTransport(mode="usb", path="old3")
        host._policy.on_reapply = lambda: setattr(host, "_running", False)
        assert await _ha.try_hotplug_reconnect(host_any, lambda: [dev], _new_phys_tx) is False
        host._policy.on_reapply = None
        host._transport.close()

        host._running = True
        host._transport = MockDualSenseTransport()
        host._profiles = ProfileStore(tmp_path / "profiles")
        host.muted_calls = 0
        await _ha.run_engine_loop(host_any, 0.01)
        assert host.muted_calls == 1

    asyncio.run(_run())


# === 7. src/dualsense_bridge/core/_runtime/_profile_overrides.py ===


def test_profile_overrides_models_sync_fallbacks_and_teardown(tmp_path: pathlib.Path) -> None:
    rt_ov = _po.ReactiveTriggersOverrideModel(disarmed_r2_mode="off")
    assert rt_ov.disarmed_r2_mode == "off"
    with pytest.raises(ValueError, match="exceeds float range"):
        _po.validate_loop_interval_s(10**400)

    class _FailingReactive:
        config = ReactiveTriggerConfig()

        def update_config(self, _cfg: dict[str, Any], *, current_r2: int = 0) -> None:
            del current_r2
            raise ValueError("reactive reject")

    class _DetHolder:
        config = TriggerDetentConfig()

    class _FailingDetentsFw3:
        def __init__(self) -> None:
            self._detents = _DetHolder()
            self.fail_first = True

        def update_trigger_detents_config(self, _cfg: dict[str, Any]) -> None:
            if self.fail_first:
                self.fail_first = False
                raise ValueError("detents reject")

    class _LedCfg:
        mode = "static"

    class _LedHolder:
        config = _LedCfg()

    class _FailingLedFw2:
        def __init__(self) -> None:
            self._led_effects = _LedHolder()
            self.fail_first = True

        def update_led_effects_config(self, _cfg: dict[str, Any]) -> None:
            if self.fail_first:
                self.fail_first = False
                raise ValueError("led reject")

    @dataclass
    class _FakeProfile:
        reactive_triggers: Any = None
        trigger_detents: Any = None
        led_mode: Any = None

    class _OvHost:
        def __init__(self) -> None:
            self._reactive_triggers = _FailingReactive()
            self._reactive_baseline: Any = None
            self._fw3 = _FailingDetentsFw3()
            self._detents_baseline: Any = None
            self._fw2 = _FailingLedFw2()
            self._led_mode_baseline: Any = None
            self._latest_input = InputState()

    h = _OvHost()
    prof = _FakeProfile(
        reactive_triggers=_po.ReactiveTriggersOverrideModel(enabled=True),
        trigger_detents=_po.TriggerDetentsOverrideModel(enabled=True),
        led_mode="battery",
    )
    _po.sync_profile_behavioral_overrides(h, prof)
    assert h._reactive_baseline is None and h._detents_baseline is None
    assert h._led_mode_baseline is None

    h._fw3.fail_first = True
    h._fw2.fail_first = True
    h._detents_baseline = TriggerDetentConfig()
    h._led_mode_baseline = "static"
    _po.sync_profile_behavioral_overrides(h, prof)
    assert h._detents_baseline is None and h._led_mode_baseline is None

    class _NoProfilesHost:
        _default_profile_id = "default"
        _profiles: Any = None
        _policy = type(
            "_P", (), {"yield_active": False, "active_game": _make_game("g1", "fps_shooter")}
        )()

    np_host = _NoProfilesHost()
    assert _po.resolve_effective_profile_id(np_host) == "fps_shooter"
    _po.sync_effective_profile_overrides(np_host)

    class _FallbackProfilesHost:
        _default_profile_id = "nonexistent_default"
        _profiles = ProfileStore(tmp_path / "profiles_fb")
        _policy = type(
            "_P", (), {"yield_active": False, "active_game": _make_game("g1", "nonexistent_game")}
        )()

    _po.sync_effective_profile_overrides(_FallbackProfilesHost())

    class _SimpleArb:
        def resolve(self, *, now: float | None = None) -> Any:
            del now
            return type("_Res", (), {"active_source": "MANUAL_LAB", "label": "replay:test"})()

    assert _po._is_transient_manual_slot(_SimpleArb(), now=10.0) is True
    real_arb = CommandArbiter(ProfileStore(tmp_path / "profiles_arb").get("default"))
    real_arb.set_layer(
        "MANUAL_LAB", OutputCommand(), label="health_bench:l2", ttl_seconds=1.0, now=10.0
    )
    assert _po._is_transient_manual_slot(real_arb, now=20.0) is False
    assert _po._fatal_rank(SystemExit(2)) == 3

    async def _run_teardown() -> None:
        def _step_kbi() -> None:
            raise KeyboardInterrupt()

        def _step_sysexit() -> None:
            raise SystemExit(7)

        with pytest.raises(SystemExit) as exc_info:
            await _po.run_teardown_steps_ordered([_step_kbi, _step_sysexit])
        assert exc_info.value.code == 7

    asyncio.run(_run_teardown())


def test_profile_overrides_disconnect_disarm_and_bt_wake_branches() -> None:
    tx = _FakePhysicalTransport(mode="usb", connected=True)

    class _MinDisarmHost:
        def __init__(self) -> None:
            self._flush_lock = threading.Lock()
            self._transport = tx
            self._was_connected = True
            self._policy = _StubPolicyMinimal()
            self._last_sent_command: OutputCommand | None = None

    closed_list: list[ControllerTransport] = []
    _po.disarm_and_close_host_transport(_MinDisarmHost(), closed_list.append)
    assert len(tx.sent) == 1 and closed_list == [tx]

    tx_disc = _FakePhysicalTransport(mode="usb", connected=False)

    class _MinDiscHost:
        def __init__(self) -> None:
            self._flush_lock = threading.Lock()
            self._transport = tx_disc
            self._was_connected = True
            self._last_sent_command: OutputCommand | None = OutputCommand()
            self._latest_input = InputState()

    _, conn, did = _po.handle_physical_disconnect_locked(_MinDiscHost(), tx_disc, False)
    assert conn is False and did is True

    bt_tx = _FakePhysicalTransport(mode="bluetooth", connected=True)
    mock_tx = MockDualSenseTransport()
    mock_tx.open()
    try:
        class _WakeHost:
            def __init__(self, cur_tx: ControllerTransport) -> None:
                self._flush_lock = threading.Lock()
                self._transport = cur_tx
                self._policy = _StubPolicyMinimal()
                self._suspended = False
                self._bt_seen_enhanced_rx = False
                self._bt_wake_followup_at: float | None = None
                self._bt_last_feature05_recovery_ts: float | None = None
                self._last_sent_command: OutputCommand | None = OutputCommand()
                self._wake_resync_silence_s = 3.0

        wh = _WakeHost(mock_tx)
        assert _po._perform_bt_wake_recovery(wh, mock_tx, 100.0, schedule_followup=True) is False
        wh._transport = bt_tx
        assert _po._perform_bt_wake_recovery(wh, bt_tx, 100.0, schedule_followup=False) is True
        assert wh._bt_wake_followup_at is None
        assert (
            _po._perform_bt_wake_recovery(
                wh, bt_tx, 100.5, schedule_followup=False, allow_cooldown_bypass=True
            )
            is True
        )
        other_bt = _FakePhysicalTransport(mode="bluetooth", connected=True, path="bt2")
        assert _po._perform_bt_wake_recovery(wh, other_bt, 110.0, schedule_followup=False) is False

        usb_tx = _FakePhysicalTransport(mode="usb", connected=True, path="u_other")
        assert (
            _po.evaluate_physical_wake_recovery(
                wh, usb_tx, InputState(), 120.0, 100.0, fw2_flush=False
            )
            is None
        )
        wh._bt_wake_followup_at = 200.0
        assert _po.maybe_run_bt_wake_followup(wh, 150.0) is False
        wh._transport = mock_tx
        assert _po.maybe_run_bt_wake_followup(wh, 250.0) is False
    finally:
        mock_tx.close()


# === 8. src/dualsense_bridge/core/_runtime/_easy_preset.py ===


class _StubLegacyArbiter:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[tuple[str, str]] = []

    def set_layer(
        self, source: str, command: OutputCommand, *,
        label: str = "", ttl_seconds: float | None = None, now: float | None = None,
    ) -> None:
        del command, ttl_seconds, now
        if self.fail:
            raise RuntimeError("arbiter fail")
        self.calls.append((source, label))


class _StubEasyEngine:
    def __init__(self) -> None:
        self._transport = _FakePhysicalTransport(mode="usb", connected=True)
        self.is_mock = self._explicit_mock = self.is_yielding_hid = False
        self.effective_connection_mode = "usb"
        self._arbiter: Any = None
        self._last_sent_command: OutputCommand | None = None
        self._latest_input = InputState()
        self._channel_test_result: dict[str, Any] | None = None
        self.manual_applied: list[str] = []
        self.manual_cleared = 0
        self.pg_updates: list[dict[str, Any]] = []
        self.channel_tests: list[tuple[str, int, float]] = []
        self.flushes: list[str] = []

    def apply_manual_command(
        self, _cmd: OutputCommand, *, label: str = "", now: float | None = None
    ) -> None:
        del now
        self.manual_applied.append(label)

    def clear_manual_override(self, *, now: float | None = None) -> None:
        del now
        self.manual_cleared += 1

    def update_power_guardian_config(self, cfg: dict[str, Any]) -> None:
        self.pg_updates.append(cfg)

    def configure_haptics(self, **_kwargs: Any) -> None:
        return None

    def set_auto_profile_enabled(self, enabled: bool) -> None:
        del enabled

    def run_channel_test(
        self, target: str, *, duration_ms: int = 160, gain: float = 0.5
    ) -> dict[str, Any]:
        self.channel_tests.append((target, duration_ms, gain))
        res = self._channel_test_result
        return dict(res) if res is not None else {"played": True, "reason": "ok"}

    def _flush_output_safe(self, *, now: float | None = None, note: str = "") -> bytes:
        del now
        self.flushes.append(note)
        return b""


def test_easy_preset_controller_fallback_and_playground_branches() -> None:
    eng = _StubEasyEngine()
    bad_cd: Any = None
    with pytest.raises(ValueError, match="feel_test_cooldown_s"):
        _epreset.EasyPresetController(eng, feel_test_cooldown_s=bad_cd)
    ctrl = _epreset.EasyPresetController(eng, clock=lambda: 10.0)
    assert ctrl._current_wire_triggers() == (_epreset._OFF, _epreset._OFF, None)
    assert ctrl._needs_unofficial(None) is False
    ctrl._write_manual_layer(OutputCommand(), label="lbl", ttl_seconds=None, now=1.0)
    ctrl._clear_manual_layer(now=1.0)
    assert eng.manual_applied == ["lbl"] and eng.manual_cleared == 1
    assert ctrl._read_current_eco_throttle() is True

    class _BadPgEngine(_StubEasyEngine):
        def get_power_guardian_status(self) -> dict[str, Any]:
            return {"config": "invalid"}

    ctrl_pg = _epreset.EasyPresetController(_BadPgEngine(), clock=lambda: 10.0)
    assert ctrl_pg._read_current_power_guardian() == (True, True)
    ctrl._prev_pg_enabled, ctrl._prev_eco_throttle = False, None
    ctrl._sync_eco_power_guardian(_epreset._PRESET_SPECS["eco"], prev_preset="auto")
    assert ctrl._prev_pg_enabled is False and ctrl._prev_eco_throttle is True
    ctrl._prev_pg_enabled, ctrl._prev_eco_throttle = None, False
    ctrl._sync_eco_power_guardian(_epreset._PRESET_SPECS["eco"], prev_preset="auto")
    assert ctrl._prev_pg_enabled is True and ctrl._prev_eco_throttle is False
    ctrl._trigger_mode_flash("fps", yield_active=False, r2=0)
    ctrl._playground_active, ctrl._playground_expires_at = "weapon", 5.0
    assert not ctrl._apply_pending_playground(
        "weapon", 5.0, rem_l=None, rem_r=None, ts=6.0, clean_now=6.0, flush=True
    )
    assert ctrl._playground_active is None
    ctrl._playground_active = "bow_ramp"
    assert not ctrl._apply_pending_playground(
        "weapon", 5.0, rem_l=None, rem_r=None, ts=6.0, clean_now=6.0, flush=True
    )
    assert ctrl._playground_active == "bow_ramp"
    ctrl._playground_active = ctrl._playground_expires_at = None
    ctrl._rumble_expires_at = 5.0
    assert ctrl.poll_pending_release(now=6.0, flush=False) is True and eng.flushes == []
    assert ctrl._fire_hid_rumble_fallback(0.5, now=10.0) is False
    leg_arb = _StubLegacyArbiter(fail=False)
    eng._arbiter = leg_arb
    assert ctrl._fire_hid_rumble_fallback(0.5, now=10.0) is True
    assert leg_arb.calls == [("MANUAL_LAB", "easy:feel_rumble")]
    eng._arbiter = _StubLegacyArbiter(fail=True)
    assert ctrl._fire_hid_rumble_fallback(0.5, now=11.0) is False
    eng._arbiter = leg_arb
    eng._channel_test_result = {"played": False, "reason": "no dualsense audio endpoint"}
    ft_res = ctrl.run_feel_test(now=50.0)
    assert ft_res["ok"] is True and ft_res["reason"] == "hid_rumble_fallback"
    bad_sens: Any = "invalid_sensation"
    with pytest.raises(ValueError, match="Unsupported feel playground"):
        ctrl.run_feel_playground(bad_sens, now=60.0)

    eng.is_yielding_hid = True
    y_res = ctrl.run_feel_playground("weapon", now=61.0)
    assert y_res["active"] is False and y_res["reason"] == "yield_active"

    eng.is_yielding_hid = False
    eng.channel_tests.clear()
    rain_res = ctrl.run_feel_playground("rain_vcm", now=62.0)
    assert rain_res["active"] is True and eng.channel_tests == [("vcm_both", 240, 0.45)]


def test_easy_preset_chords_and_autostart_audit_branches(tmp_path: pathlib.Path) -> None:
    @dataclass
    class _ChordState:
        chord_opt_at: float | None = None
        chord_opt_fired: bool = False
        chord_touch: bool = False
        chord_rep_ts: float | None = None
        chord_dpad: int = 8
        mute_long_fired: bool = False
        mute_at: float | None = None

    cst = _ChordState()
    ops: list[tuple[str, float]] = []
    _epreset.plan_p10_chords(
        cst, InputState(dpad=0), EdgeTelemetryState(is_edge=True, fn_left=True),
        False, 1.0, 0.2, ops,
    )
    assert ops == [] and cst.chord_dpad == 0

    assert _epreset._extract_autostart_exe_and_port(r"C:\Tools\app.exe --port 8765") == (
        r"C:\Tools\app.exe", 8765
    )
    assert _epreset._extract_autostart_exe_and_port(r'"C:\Tools\app.exe" serve') == (
        r"C:\Tools\app.exe", None
    )
    assert _epreset._extract_autostart_exe_and_port(r'"C:\Tools\app.exe" --port 3240') == (
        r"C:\Tools\app.exe", None
    )
    assert _epreset.get_autostart_audit(_platform="linux")["enabled"] is False

    class _StubKey:
        def __init__(self, path: str) -> None:
            self.path = path

        def __enter__(self) -> _StubKey:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    class _StubWinReg:
        HKEY_CURRENT_USER = 1
        KEY_READ = 1

        def __init__(self, values: dict[str, Any]) -> None:
            self._values = values
            self.OpenKey = self._open_key
            self.QueryValueEx = self._query_value_ex

        def _open_key(self, _hive: int, subkey: str, _res: int, _access: int) -> _StubKey:
            if subkey not in self._values:
                raise FileNotFoundError(subkey)
            return _StubKey(subkey)

        def _query_value_ex(self, key: _StubKey, _name: str) -> tuple[Any, int]:
            return self._values[key.path], 1

    wr_blank = _StubWinReg({_epreset.AUTOSTART_REG_PATH: "   "})
    assert _epreset.get_autostart_audit(_platform="win32", _winreg_mod=wr_blank)["enabled"] is False

    fake_exe = tmp_path / "dummy.exe"
    fake_exe.write_bytes(b"MZ")
    wr_empty_sa = _StubWinReg(
        {
            _epreset.AUTOSTART_REG_PATH: f'"{fake_exe}" serve --port 8765',
            _epreset.STARTUP_APPROVED_REG_PATH: b"",
        }
    )
    audit_ok = _epreset.get_autostart_audit(
        executable=str(fake_exe), _platform="win32", _winreg_mod=wr_empty_sa
    )
    assert audit_ok["enabled"] is True and audit_ok["disabled_in_task_manager"] is False


# === 9. src/dualsense_bridge/core/_runtime/_process_follow.py ===


def test_process_follow_auto_follower_and_helpers() -> None:
    denied_seen: list[int] = []
    af = _pf.ProcessLoopbackAutoFollower(
        supported=True,
        os_build=22621,
        config=_pf.AutoFollowConfig(
            enabled=True,
            match_mode="all_non_ignored",
            focus_debounce_s=0.0,
            sticky_on_alt_tab=False,
        ),
        pid_alive_fn=lambda _p: True,
    )
    af.set_on_pid_denied_callback(denied_seen.append)

    bad_pid: Any = True
    af.mark_pid_access_denied(0)
    af.mark_pid_access_denied(bad_pid)
    assert af.is_pid_denied(0) is False and af.is_pid_denied(bad_pid) is False

    for idx in range(1, 258):
        af.mark_pid_access_denied(idx, now=float(idx))
    assert 1 not in af._denied_pids and 257 in af._denied_pids and len(denied_seen) == 257

    af.set_supported(True, os_build=None)
    af.mark_pid_access_denied(500, now=100.0)
    assert af.evaluate(ForegroundProcess(500, "hero.exe"), None, now=200.0).action == "noop"
    d_exp = af.evaluate(ForegroundProcess(500, "hero.exe"), None, now=450.0)
    assert d_exp.action == "attach" and d_exp.target_pid == 500

    af.set_ignored_exes_provider(lambda: ["blocked_app.exe"])
    d_fb = af.evaluate(ForegroundProcess(600, "blocked_app.exe"), None, now=460.0, commit=False)
    assert d_fb.action == "fallback_system" and af.get_status()["auto_follow_attached_pid"] == 500

    assert af.can_commit_decision(_pf.AutoFollowDecision("attach", target_pid=None)) is False
    af.mark_pid_access_denied(777, now=500.0)
    assert (
        af.can_commit_decision(_pf.AutoFollowDecision("attach", target_pid=777), now=900.0) is True
    )
    assert 777 not in af._denied_pids

    assert _pf.resolve_os_build(22621, "win32") == 22621
    assert _pf.resolve_os_build(None, "win32") >= 0
    assert _pf.resolve_os_build(None, "linux") == 0

    class _DeniedCapture:
        endpoint_name = "denied_cap"

        def open(self) -> None:
            raise PermissionError("access denied")

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            return []

        def close(self) -> None:
            return None

    denied_gens: list[int] = []
    tracked = _pf.TrackedProcessCapture(
        _DeniedCapture(), 7, lambda _g, _e: None, lambda e: str(e), on_denied=denied_gens.append
    )
    with pytest.raises(PermissionError):
        tracked.open()
    assert denied_gens == [7]
    class _WinAccessDeniedError(Exception):
        winerror = 5

    assert _pf.is_access_denied_error(_WinAccessDeniedError("denied")) is True


def test_process_follow_host_helpers_and_engine_profile_ops(tmp_path: pathlib.Path) -> None:
    synced_pids: list[int | None] = []

    class _ChainsStub:
        def sync_f7_pid(self, pid: int | None) -> None:
            synced_pids.append(pid)

    _pf._sync_chains_f7_pid(type("_H", (), {"_auto_chains": _ChainsStub()})(), 42)
    assert synced_pids == [42]

    g = _make_game("legacy_g", "fps_shooter")

    class _LegacyDetector:
        def detect_active_game(self) -> tuple[str | None, GameMetadata | None]:
            return "legacy_g.exe", g

    fg, exe, game = _pf._probe_foreground_snapshot(_LegacyDetector())
    assert fg is None and exe == "legacy_g.exe" and game == g

    tx = MockDualSenseTransport()
    tx.open()
    try:
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
        eng_any: Any = eng
        assert _pf._apply_foreground_snapshot(
            eng_any, None, None, None, need_profile=False, need_follow=True,
            now=10.0, defer_speaker_mute=True,
        ) == (False, False)

        phys_tx = _FakePhysicalTransport(mode="usb", connected=True)
        bare_any: Any = type("_H", (), {"_transport": phys_tx, "_policy": _StubPolicyMinimal()})()
        _pf._disarm_host_for_manual_pause(bare_any)
        assert len(phys_tx.sent) == 1

        class _FakeCoord:
            def __init__(self) -> None:
                self._lock = threading.Lock()
                self._active_pgen = 99
                self._ppid = 123
                self._auto_follow = _pf.ProcessLoopbackAutoFollower(supported=True, os_build=22621)

        fc = _FakeCoord()
        _pf.finalize_pl_auto_follow_state(fc, 1, 123, None, False, None, None, None)
        assert fc._auto_follow.get_status()["auto_follow_manual_override"] is False

        class _LegacyEasy:
            def poll_pending_release(self, *, now: float | None = None) -> bool:
                del now
                return True

        class _MinimalMixinHost:
            is_mock = True
            _explicit_mock = False
            _profiles: Any = None
            _last_discovery_monotonic = 5.0
            _easy_ctrl = _LegacyEasy()

        mh_any: Any = _MinimalMixinHost()
        assert _pf._ProcessFollowEngineMixin.set_explicit_mock(mh_any, True)["explicit_mock"]
        assert (
            _pf._ProcessFollowEngineMixin.get_easy_prefs_store(mh_any).path.name
            == "easy_prefs.json"
        )
        assert _pf._ProcessFollowEngineMixin._poll_easy_pending_no_flush(mh_any, now=1.0) is True

        eng.clone_profile("default", "custom_active", name="Custom Active")
        g_custom = _make_game("custom_g", "custom_active")
        eng._policy.sync_foreground_game("custom_g.exe", g_custom, connection_mode="mock", now=1.0)
        assert eng.delete_custom_profile("custom_active") is True

        g_fps = _make_game("fps_g", "fps_shooter")
        eng._policy.sync_foreground_game("fps_g.exe", g_fps, connection_mode="mock", now=2.0)
        assert eng.reset_builtin_profile("fps_shooter").id == "fps_shooter"
    finally:
        tx.close()


# === 10. src/dualsense_bridge/core/_runtime/_easy_prefs.py ===


def test_easy_prefs_helpers_store_and_hydration_branches(tmp_path: pathlib.Path) -> None:
    dp = _eprefs._extract_desktop_prefs(
        {
            "desktop_prefs": {
                "global_hotkey_bindings": {
                    "pause": "Ctrl+Alt+F9",
                    "cycle_preset": "Ctrl+Alt+F9",
                }
            }
        }
    )
    assert dp["global_hotkey_bindings"]["pause"] == "Ctrl+Alt+F9"
    assert dp["global_hotkey_bindings"]["cycle_preset"] != "Ctrl+Alt+F9"

    compact_doc: dict[str, Any] = {"items": [[i, i + 1] for i in range(2500)]}
    indented_len = len(json.dumps(compact_doc, indent=2, sort_keys=True).encode("utf-8"))
    serialized = _eprefs._serialize_bounded_prefs(compact_doc)
    assert indented_len > _eprefs._MAX_PREFS_BYTES
    assert len(serialized.encode("utf-8")) <= _eprefs._MAX_PREFS_BYTES

    with pytest.raises(ValueError, match="surrogate"):
        _eprefs._serialize_bounded_prefs({"bad": "\ud800"})

    bad_exe_int: Any = 123
    with pytest.raises(ValueError, match="string"):
        _eprefs._sanitize_exe_name(bad_exe_int)
    with pytest.raises(ValueError, match="Invalid executable"):
        _eprefs._sanitize_exe_name("../bad.exe")
    with pytest.raises(ValueError, match="int in"):
        _eprefs._require_pct("x", 101)

    many_exes = ["a.exe", "A.EXE"] + [f"app{i:03d}.exe" for i in range(135)]
    extracted_exes = _eprefs._extract_valid_exes({"ignored_exes": many_exes})
    assert len(extracted_exes) == _eprefs._MAX_IGNORED_EXES

    prefs_file = tmp_path / "easy_prefs.json"
    store = _eprefs.EasyPrefsStore(prefs_file)
    store.clear_easy_mode()
    assert not prefs_file.exists()

    with pytest.raises(ValueError, match="Unsupported easy preset"):
        store.save_easy_mode(
            preset="bogus", trigger_strength_pct=50, haptics_strength_pct=50, auto_adapt=True
        )
    store.save_easy_mode(
        preset="fps", trigger_strength_pct=50, haptics_strength_pct=50, auto_adapt=True
    )
    store.clear_easy_mode()
    assert store.load()["easy_mode"] is None

    prefs_file.write_text(json.dumps({"easy_mode": {"preset": "nope"}}), encoding="utf-8")
    assert store.load()["easy_mode"] is None
    prefs_file.write_text(
        json.dumps({"easy_mode": {"preset": "fps", "trigger_strength_pct": 999}}), encoding="utf-8"
    )
    assert store.load()["easy_mode"] is None

    with pytest.raises(ValueError, match="Unsupported pro feature"):
        store.save_pro_feature_config("unknown_sec", {})
    bad_cfg_dict: Any = "not_dict"
    with pytest.raises(ValueError, match="must be a dict"):
        store.save_pro_feature_config("led_effects", bad_cfg_dict)

    assert prefs_file.exists()
    store.restore_raw_bytes(None)
    assert not prefs_file.exists()

    prefs_file.write_text(
        json.dumps({"ignored_exes": [f"x{i:03d}.exe" for i in range(128)]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="cap reached"):
        store.add_ignored_exe("overflow.exe")

    with pytest.raises(ValueError, match="not str"):
        store.save_direct_hid_yield_games("abc")
    with pytest.raises(ValueError, match="not str"):
        store.save_force_profile_games("abc")
    with pytest.raises(ValueError, match="not str"):
        store.save_dismissed_mod_suggestions("abc")

    store.save_force_profile_games(["  ", "game_one", "bad id!"])
    assert store.get_force_profile_games() == frozenset({"game_one"})
    store.save_dismissed_mod_suggestions(["  ", "mod_one"])
    assert store.get_dismissed_mod_suggestions() == frozenset({"mod_one"})

    mig_root = tmp_path / "mig_nondict"
    mig_cat = mig_root / "catalogs"
    mig_cat.mkdir(parents=True)
    default_store = _eprefs.EasyPrefsStore(None)
    (mig_root / "easy_prefs.json").write_text("[]", encoding="utf-8")
    assert default_store._maybe_migrate_legacy_locked(mig_cat / "easy_prefs.json") is None
    (mig_root / "easy_prefs.json").write_text("{corrupt", encoding="utf-8")
    assert default_store._maybe_migrate_legacy_locked(mig_cat / "easy_prefs.json") is None

    class _NonDictStore:
        def load(self) -> Any:
            return "not_a_dict"

    class _ErrStore:
        def load(self) -> Any:
            raise OSError("disk err")

    nd_host = type("_E", (), {"get_easy_prefs_store": lambda _s: _NonDictStore()})()
    err_host = type("_E", (), {"get_easy_prefs_store": lambda _s: _ErrStore()})()
    _eprefs.hydrate_engine_prefs(nd_host)
    _eprefs.hydrate_engine_prefs(err_host)

    pol_calls: list[dict[str, Any]] = []

    class _ForceStore:
        def load(self) -> dict[str, Any]:
            return {"pro_features": None, "force_profile_games": ["game_one"]}

    class _HydrateHost:
        def get_easy_prefs_store(self) -> _ForceStore:
            return _ForceStore()

        def set_connection_policy(self, **kwargs: Any) -> None:
            pol_calls.append(kwargs)

    _eprefs.hydrate_engine_prefs(_HydrateHost())
    assert pol_calls == [{"force_profile_games": frozenset({"game_one"})}]


def test_easy_prefs_reparse_junction_guards(tmp_path: pathlib.Path) -> None:
    mig_root = tmp_path / "mig_junc"
    mig_root.mkdir()
    real_dir = tmp_path / "real_target"
    real_dir.mkdir()
    junc_cat = mig_root / "catalogs"
    _winapi.CreateJunction(str(real_dir), str(junc_cat))
    try:
        (mig_root / "easy_prefs.json").write_text(
            json.dumps({"chords_enabled": True}), encoding="utf-8"
        )
        junc_prefs = junc_cat / "easy_prefs.json"
        doc = _eprefs.EasyPrefsStore(None)._maybe_migrate_legacy_locked(junc_prefs)
        assert doc == {"chords_enabled": True}
        assert not (real_dir / "easy_prefs.json").exists()

        j_store = _eprefs.EasyPrefsStore(junc_prefs)
        assert j_store.load()["chords_enabled"] is None
        with pytest.raises(OSError, match="symlink or mount"):
            j_store.save_chords_enabled(True)
    finally:
        if os.path.lexists(junc_cat):
            os.rmdir(junc_cat)


# === 11. src/dualsense_bridge/core/_runtime/_auto_chains.py ===


def test_auto_chains_pure_helpers_and_sync_branches(tmp_path: pathlib.Path) -> None:
    g_tel = _make_game("custom_sim", "racing_sim", telemetry_source="forza")
    assert _ac.resolve_telemetry_source(g_tel, None) == "forza"

    with pytest.raises(ValueError, match="exceeds float range"):
        _ac._req_finite_float("x", 10**400)
    with pytest.raises(ValueError, match=">="):
        _ac._req_finite_float("x", -1.0, min_v=0.0)
    with pytest.raises(ValueError, match="<="):
        _ac._req_finite_float("x", 10.0, max_v=5.0)

    class _OneArgAf:
        def is_pid_denied(self, pid: int) -> bool:
            return pid == 7

    assert _ac._is_af_pid_denied(_OneArgAf(), 7, 1.0) is True

    steam_item = DiagnosticItem(
        code="STEAM_INPUT_CONFLICT",
        title="Steam",
        level="warn",
        summary="summary",
        details={"conflicts": [{"steam_app_id": True}, {"steam_app_id": 0}]},
    )
    assert "action_uri" not in _ac._serialize_conflict_item(steam_item)

    d1 = DiagnosticItem(code="A", title="t", level="ok", summary="s")
    d2 = DiagnosticItem(code="A", title="t2", level="ok", summary="s2")
    d3 = DiagnosticItem(code="", title="t3", level="ok", summary="s3")
    assert len(_ac._dedupe_conflict_items([d1, d2, d3])) == 2

    class _ChainsEngine:
        def __init__(self) -> None:
            self._live_haptics = _StubLiveHapticsBasic(running=False)
            self._policy = _StubPolicyMinimal()
            self._suspended = True
            self.is_mock = True
            self._explicit_mock = False
            self._transport = _FakePhysicalTransport(mode="usb", connected=True)
            self._hid_open_blocked = True
            self.pl_status: Any = "not_a_dict"
            self.cleared_pl: list[int | None] = []
            self.start_raises = False

        def start_live_haptics(self, mode: str) -> Any:
            if self.start_raises:
                raise RuntimeError("haptics start err")
            return LiveHapticsStatus(running=(mode == "auto"))

        def get_process_loopback_status(self) -> Any:
            return self.pl_status

        def configure_process_loopback(self, target_pid: int | None, **_kwargs: Any) -> None:
            self.cleared_pl.append(target_pid)

    ce = _ChainsEngine()
    chains = _ac.AutoAutomationChains(
        ce, prefs_path=tmp_path / "easy_prefs.json", session_lister=lambda **_kw: (),
        conflict_probe=_StubConflictProbe(), pid_alive_fn=lambda _p: False, allow_mock=False,
    )
    assert chains._start_live_haptics_auto(False).running is True
    chains.sync_f7_pid(42)
    chains._on_f7_pid_denied(99)
    assert chains._last_f7_pid == 42
    chains._on_f7_pid_denied(42)
    assert chains._last_f7_pid is None
    assert chains._evaluate_p1_locked(
        active_game=g_tel, yield_active=False, connected=True, clean_idle_s=0.0,
        auto_adapt=True, eco_active=False, manual_override=False, owned=False,
    ) == "steady"
    assert chains.evaluate_p1_haptics(
        active_game=g_tel, yield_active=False, connected=True, is_mock=True,
        idle_s=0.0, auto_adapt=True, eco_active=False,
    ) == "skipped"
    ce._suspended, ce.start_raises = False, True
    assert chains.evaluate_p1_haptics(
        active_game=g_tel, yield_active=False, connected=True, is_mock=False,
        idle_s=0.0, auto_adapt=True, eco_active=False,
    ) == "steady"
    assert chains._is_manual_loopback_pinned() is False
    ce.pl_status = {"supported": False}
    assert chains._is_process_loopback_supported() is False
    chains.sync_f7_pid(88)
    assert chains._maybe_clear_stale_f7(None, now=1.0) is None and ce.cleared_pl == [None]
    assert chains._is_hid_open_blocked() is True
    raw_conf: dict[str, object] = {"ready": False, "items": [{"code": "HID_OPEN_BLOCKED"}]}
    assert chains._filter_cached_conflicts(raw_conf) is raw_conf
    del ce._hid_open_blocked
    ce._transport._hid_open_blocked = True
    assert chains._is_hid_open_blocked() is True
    chains._set_flag(_usb_after_bt_locked=True)
    summary = chains.evaluate_debounced_conflicts(now=100.0, force=True)
    items = summary["items"]
    assert isinstance(items, list) and any(
        isinstance(it, dict) and it.get("code") == "USB_AFTER_BT_AUDIO_LOCKED" for it in items
    )
    chains._dismissed_mod_suggestions = {f"g_{i:03d}" for i in range(256)}
    with pytest.raises(ValueError, match="cannot exceed 256"):
        chains.dismiss_mod_suggestion("overflow_mod")
    chains._watchers_wanted, chains._watchers_starting = False, True
    chains._run_start_watchers_loop()
    assert chains._watchers_starting is False


def test_auto_chains_async_p3_races_and_hotplug_helpers(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        stopped_tel, stopped_dsu = 0, 0
        chains_ref: list[_ac.AutoAutomationChains] = []

        class _RacingP3Engine:
            def __init__(self) -> None:
                self._telemetry = self
                self.reset_on_tel_start = self.reset_on_tel_stop = self.reset_on_dsu_stop = False

            def get_telemetry_status(self) -> dict[str, bool]:
                return {"running": False}

            def get_dsu_status(self) -> dict[str, bool]:
                return {"running": False}

            async def start(self, *, sources: frozenset[str]) -> None:
                del sources
                if self.reset_on_tel_start and chains_ref:
                    chains_ref[0].reset_runtime_flags()

            async def stop_telemetry(self) -> None:
                nonlocal stopped_tel
                stopped_tel += 1
                if self.reset_on_tel_stop and chains_ref:
                    chains_ref[0].reset_runtime_flags()

            async def start_dsu(self, *, host: str, port: int) -> None:
                del host, port

            async def stop_dsu(self) -> None:
                nonlocal stopped_dsu
                stopped_dsu += 1
                if self.reset_on_dsu_stop and chains_ref:
                    chains_ref[0].reset_runtime_flags()

        p3_eng = _RacingP3Engine()
        chains = _ac.AutoAutomationChains(p3_eng, prefs_path=tmp_path / "p3_prefs.json")
        chains_ref.append(chains)
        p3_eng.reset_on_tel_start = True
        await chains._sync_p3_telemetry("forza", chains._runtime_gen, None)
        assert stopped_tel == 1 and chains._telemetry_auto_source is None
        p3_eng.reset_on_tel_start, p3_eng.reset_on_tel_stop = False, True
        chains._telemetry_auto_source = "forza"
        await chains._sync_p3_telemetry(None, chains._runtime_gen, "forza")
        assert stopped_tel == 2
        p3_eng.reset_on_dsu_stop, chains._dsu_auto_started = True, True
        await chains._sync_p3_dsu(False, chains._runtime_gen, True, 26760)
        assert stopped_dsu == 1
        mp_host = type("_H", (), {"_fw3": type("_F3", (), {"_multi_pad": object()})()})()
        assert _ac._secondary_slot_paths(mp_host) == set()
        assert _ac._resolve_host_prefs_path(type("_H", (), {"_profiles": object()})()) is None

        class _MinPnpHost:
            def __init__(self) -> None:
                self._profiles = ProfileStore(tmp_path / "pnp_profiles")
                self._fw3 = type("_F3", (), {"_auto_follow": object()})()

        easy_c, chains_c = _ac.ensure_pnp_controllers(_MinPnpHost())
        assert easy_c is not None and chains_c is not None

        class _UnplugHost:
            def __init__(self, tx: ControllerTransport) -> None:
                self._transport, self._flush_lock = tx, threading.Lock()

        uh_empty = _UnplugHost(_FakePhysicalTransport(path=""))
        _ac._check_yield_unplug_sync(uh_empty, chains)
        assert uh_empty._transport.is_connected is True
        tx_ok = _FakePhysicalTransport(path="p_keep")
        uh_err = _UnplugHost(tx_ok)
        chains_err = _ac.AutoAutomationChains(
            uh_err, prefs_path=tmp_path / "err_prefs.json",
            hid_enumerator=lambda: (_ for _ in ()).throw(OSError("enum boom")),
        )
        _ac._check_yield_unplug_sync(uh_err, chains_err)
        assert tx_ok.is_connected is True
        tx_swap = _FakePhysicalTransport(path="p_swap")
        uh_swap = _UnplugHost(tx_swap)

        def _enum_that_swaps() -> list[DeviceInfo]:
            uh_swap._transport = _FakePhysicalTransport(path="p_new")
            return []

        chains_swap = _ac.AutoAutomationChains(
            uh_swap, prefs_path=tmp_path / "swap_prefs.json", hid_enumerator=_enum_that_swaps
        )
        _ac._check_yield_unplug_sync(uh_swap, chains_swap)
        assert tx_swap.closed is False

        class _PromoteHost:
            def __init__(self) -> None:
                self._transport = _FakePhysicalTransport(mode="bluetooth", path="bt_path")

            async def _try_hotplug_reconnect(self, **_kwargs: Any) -> bool:
                return False

        ph = _PromoteHost()
        chains_no_usb = _ac.AutoAutomationChains(
            ph, prefs_path=tmp_path / "no_usb.json", hid_enumerator=lambda: []
        )
        await _ac._try_promote_bt_to_usb(ph, chains_no_usb, 50.0)
        assert chains_no_usb._bt_promoted_ts is None
        usb_dev = DeviceInfo(
            path="usb_path", vid=0x054C, pid=0x0CE6, product_name="DualSense",
            connection_mode="usb", serial="AABBCCDDEEFF", mac_address="AA:BB:CC:DD:EE:FF",
        )
        chains_fail_rec = _ac.AutoAutomationChains(
            ph, prefs_path=tmp_path / "fail_rec.json", hid_enumerator=lambda: [usb_dev]
        )
        await _ac._try_promote_bt_to_usb(ph, chains_fail_rec, 50.0)
        assert chains_fail_rec._bt_promoted_ts is None

    asyncio.run(_run())


def test_auto_chains_p2_session_type_sanity() -> None:
    """Verify ActiveAudioSession picking respects extra_ignored and muted sessions."""
    sessions = (
        ActiveAudioSession(pid=10, exe_name="discord.exe", peak=0.8, muted=False),
        ActiveAudioSession(pid=20, exe_name="custom_ign.exe", peak=0.8, muted=False),
        ActiveAudioSession(pid=30, exe_name="game.exe", peak=0.5, muted=False),
    )
    picked = _ac.AutoAutomationChains._pick_session(
        sessions, fg_pid=30, fg_exe="game.exe", extra_ignored=("custom_ign.exe",)
    )
    assert picked is not None and picked.pid == 30
