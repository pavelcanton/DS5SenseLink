"""Batch E1 v0.8.4 regression & concurrency tests covering all 19 assigned defects."""
from __future__ import annotations

import asyncio
import json
import pathlib
import threading
import time
from typing import Any

import pytest

from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _easy_prefs as _eprefs
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _hid_async as _ha
from dualsense_bridge.core._runtime import _pro_settings as _ps
from dualsense_bridge.core._runtime import _snapshot as _snap
from dualsense_bridge.core._runtime import _trigger_rules as _tr
from dualsense_bridge.core._runtime import _yield_policy as _yp
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameDetector, GameMetadata
from dualsense_bridge.core.profiles import ProfileConfigModel, TriggerConfigModel
from dualsense_bridge.protocol.constants import DUALSENSE_PID, SONY_VID
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry.models import TelemetryFrame
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport


class _FakePhysicalTransport:
    """Deterministic physical transport stub for slow-IO, cancel, and USB yield tests."""

    def __init__(
        self,
        mode: ConnectionMode = "usb",
        *,
        connected: bool = False,
        open_delay_s: float = 0.0,
        send_delay_s: float = 0.0,
    ) -> None:
        self._info = DeviceInfo(
            path=f"hid://{mode}/fake0",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            product_name="DualSense Wireless Controller",
            connection_mode=mode,
            serial="FAKE-0001",
            mac_address="AA:BB:CC:DD:EE:FF",
        )
        self._connected = connected
        self._open_delay_s = open_delay_s
        self._send_delay_s = send_delay_s
        self.open_entered = threading.Event()
        self.send_entered = threading.Event()
        self.sent_commands: list[OutputCommand] = []
        self.active_sends = 0
        self.max_concurrent_sends = 0
        self._state_lock = threading.Lock()
        self.close_calls = 0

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
        self.open_entered.set()
        if self._open_delay_s > 0.0:
            time.sleep(self._open_delay_s)
        self._connected = True

    def close(self) -> None:
        self.close_calls += 1
        self._connected = False

    def read_input(self, timeout_ms: int = 4) -> InputState | None:
        del timeout_ms
        return None

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del timeout_ms, max_drain
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        self.send_entered.set()
        with self._state_lock:
            self.active_sends += 1
            self.max_concurrent_sends = max(self.max_concurrent_sends, self.active_sends)
        try:
            if self._send_delay_s > 0.0:
                time.sleep(self._send_delay_s)
            with self._state_lock:
                self.sent_commands.append(command)
            return b"\x02" + bytes(47)
        finally:
            with self._state_lock:
                self.active_sends -= 1


class _StubDetector(GameDetector):
    def __init__(self, game: GameMetadata | None = None) -> None:
        super().__init__(catalog=(game,) if game else ())
        self.game = game

    def detect_active_game_process(self) -> tuple[ForegroundProcess | None, GameMetadata | None]:
        if self.game is None:
            self._last_foreground = None
            return None, None
        fg = ForegroundProcess(pid=4242, exe_name=self.game.exe_names[0])
        self._last_foreground = fg
        return fg, self.game


def _make_usb_native_game() -> GameMetadata:
    return GameMetadata(
        game_id="native_usb_test",
        title="Native USB Test",
        exe_names=("native_usb_test.exe",),
        profile_id="fps_tactical",
        native_dualsense_usb=True,
        native_dualsense_bt=False,
        notes="",
        passthrough_mode="native_usb_yield",
    )


# ---------------------------------------------------------------------------
# 1. CONCURRENCY-001 (P0): Negative idle_s clamp & no global ValueError swallow
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_001_negative_idle_s_never_crashes_loop(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        tx = _FakePhysicalTransport("usb", connected=True)
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p1", explicit_mock=False)
        _, chains = _ac.ensure_pnp_controllers(eng)
        seen_idle: list[float] = []

        orig_p1 = chains.evaluate_p1_haptics

        def _spy_p1(**kw: Any) -> str:
            seen_idle.append(float(kw["idle_s"]))
            return orig_p1(**kw)

        chains.evaluate_p1_haptics = _spy_p1  # type: ignore[method-assign]
        # Simulate concurrent FastHidInputPump updating _last_input_rx_monotonic ahead of `now`
        eng._last_input_rx_monotonic = time.monotonic() + 5.0
        await _ac.on_engine_tick(eng, 0)
        assert seen_idle and seen_idle[-1] == 0.0

        # Negative criterion: genuine ValueError in loop is NOT swallowed globally
        async def _boom_hotplug() -> None:
            raise ValueError("real validation bug")

        eng._running = True
        eng._maybe_handle_hotplug = _boom_hotplug  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="real validation bug"):
            await _ha.run_engine_loop(eng, 0.02)
        assert eng._running is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. BUG-008 (P1): Easy Mode preset changes during yield reconcile on exit
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug_008_easy_preset_changes_during_yield_reconcile_on_exit(
    tmp_path: pathlib.Path,
) -> None:
    game = _make_usb_native_game()
    det = _StubDetector(game)
    tx = _FakePhysicalTransport("usb", connected=True)
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "p8", game_detector=det, explicit_mock=False
    )
    easy = eng.get_easy_controller()

    # Case A: auto -> fps while yield_active=True
    eng.tick(now=1.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    writes_before = len(tx.sent_commands)
    easy.apply_preset("fps", now=2.0)
    assert len(tx.sent_commands) == writes_before  # ZERO HID writes during yield!

    det.game = None
    eng.tick(now=3.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is False
    res = eng._arbiter.resolve(now=3.0)
    assert res.active_source == "MANUAL_LAB" and res.label == "easy:fps"
    assert len(tx.sent_commands) > writes_before
    assert tx.sent_commands[-1].right_trigger is not None
    assert tx.sent_commands[-1].right_trigger.mode == "weapon"

    # Case B: fps -> auto while yield_active=True clears stale easy:fps on exit
    det.game = game
    eng.tick(now=4.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is True
    writes_before_b = len(tx.sent_commands)
    easy.apply_preset("auto", now=5.0)
    assert len(tx.sent_commands) == writes_before_b  # ZERO HID writes during yield!

    det.game = None
    eng.tick(now=6.0, poll_game=True, read_transport=False)
    assert eng.is_yielding_hid is False
    res_b = eng._arbiter.resolve(now=6.0)
    assert res_b.active_source == "DEFAULT"
    assert tx.sent_commands[-1].right_trigger is not None
    assert tx.sent_commands[-1].right_trigger.mode == "off"


# ---------------------------------------------------------------------------
# 3. BUG-010 (P1): Cold-start hydration order & zero premature HID writes
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug_010_cold_start_hydration_preserves_easy_mode_zero_init_hid(
    tmp_path: pathlib.Path,
) -> None:
    prof_dir = tmp_path / "profiles"
    # Write stale settings.json with conflicting Pro defaults
    settings_store = _ps.ProSettingsStore(tmp_path / "settings.json")
    settings_store.save_snapshot(
        {
            "schema_version": 1,
            "default_profile_id": "default",
            "haptics": {"crossover_hz": 120.0, "haptics_gain": 1.0, "haptics_mode": "standard"},
            "hardware_deck": {"chords_enabled": False},
            "power_guardian": {"enabled": False, "auto_eco_throttle_enabled": False},
            "connection_policy": {"auto_profile_enabled": True},
        }
    )
    # Write easy_prefs.json with Easy Mode FPS, auto_adapt=False, chords=True, yield game
    easy_store = _eprefs.EasyPrefsStore(tmp_path / "easy_prefs.json")
    easy_store.save_chords_enabled(True)
    easy_store.save_direct_hid_yield_games(["tlou_part_1"])
    easy_store.save_easy_mode(
        preset="fps",
        trigger_strength_pct=70,
        haptics_strength_pct=65,
        auto_adapt=False,
    )

    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=prof_dir, explicit_mock=True)

    # Zero premature HID reports emitted inside __init__ before start()!
    assert len(tx.sent_reports) == 0
    assert eng.get_easy_controller().get_state().preset == "fps"
    res = eng._arbiter.resolve()
    assert res.active_source == "MANUAL_LAB" and res.label == "easy:fps"
    assert eng._audio.haptics_config.crossover_hz == 180.0
    assert eng._audio.haptics_config.haptics_mode == "transient_center_duck"
    assert eng.is_auto_profile_enabled is False
    assert eng.get_hardware_deck_status()["config"]["chords_enabled"] is True
    assert "tlou_part_1" in eng._direct_hid_yield_games

    # Eco preset also survives restart over stale settings.json with zero __init__ HID writes
    easy_store.save_easy_mode(
        preset="eco",
        trigger_strength_pct=80,
        haptics_strength_pct=80,
        auto_adapt=True,
        prev_eco_throttle=False,
        prev_pg_enabled=False,
    )
    tx2 = MockDualSenseTransport(wire_mode="usb")
    tx2.open()
    eng2 = DualSenseWorkbenchEngine(tx2, profile_dir=prof_dir, explicit_mock=True)
    assert len(tx2.sent_reports) == 0
    assert eng2.get_easy_controller().get_state().preset == "eco"
    pg_cfg = eng2.get_power_guardian_status()["config"]
    assert pg_cfg["enabled"] is True and pg_cfg["auto_eco_throttle_enabled"] is True


# ---------------------------------------------------------------------------
# 4. BUG-014 (P1): Graceful fallback on locked easy_prefs read, raise on write
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug_014_locked_easy_prefs_read_fallback_and_write_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    prefs_file = tmp_path / "easy_prefs.json"
    prefs_file.write_text(json.dumps({"chords_enabled": True}), encoding="utf-8")

    def _raise_win32_lock(*_a: Any, **_kw: Any) -> str:
        raise PermissionError(13, "The process cannot access the file", str(prefs_file), 32)

    monkeypatch.setattr(_eprefs, "read_bounded_regular_text", _raise_win32_lock)

    tx = MockDualSenseTransport()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p14", explicit_mock=True)
    with caplog.at_level("WARNING"):
        chains = _ac.AutoAutomationChains(eng, prefs_path=prefs_file)
    assert chains.get_dismissed_mod_suggestions() == frozenset()
    assert chains.get_persisted_direct_hid_yield_games() == frozenset()
    store = _eprefs.EasyPrefsStore(prefs_file)
    assert store.load()["easy_mode"] is None
    assert store.get_ignored_exes() == ()
    assert any("easy_prefs" in rec.message for rec in caplog.records)

    # Negative criterion: explicit write mutations MUST still propagate PermissionError!
    with pytest.raises(PermissionError):
        store.save_chords_enabled(False)
    with pytest.raises(PermissionError):
        store.add_ignored_exe("notepad.exe")
    with pytest.raises(PermissionError):
        chains.dismiss_mod_suggestion("returnal")


# ---------------------------------------------------------------------------
# 5. BUG-029 (P2): AutoAutomationChains._prefs_store legacy root migration
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug_029_auto_chains_prefs_store_migrates_legacy_root(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_root = tmp_path / "appdata"
    cat_dir = data_root / "catalogs"
    cat_dir.mkdir(parents=True)
    legacy = data_root / "easy_prefs.json"
    legacy.write_text(
        json.dumps(
            {
                "dismissed_mod_suggestions": ["returnal"],
                "direct_hid_yield_games": ["tlou_part_1"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(_eprefs, "default_catalogs_dir", lambda: cat_dir)
    monkeypatch.setattr(_ac, "default_catalogs_dir", lambda: cat_dir)

    tx = MockDualSenseTransport()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p29", explicit_mock=True)
    chains = _ac.AutoAutomationChains(eng, prefs_path=None)
    assert "returnal" in chains.get_dismissed_mod_suggestions()
    assert "tlou_part_1" in chains.get_persisted_direct_hid_yield_games()
    assert (cat_dir / "easy_prefs.json").is_file()

    # Negative criterion: explicit prefs_path preserves custom location without migrating
    custom = tmp_path / "custom" / "my_prefs.json"
    chains_custom = _ac.AutoAutomationChains(eng, prefs_path=custom)
    assert chains_custom._prefs_store().path == custom
    assert chains_custom.get_dismissed_mod_suggestions() == frozenset()


# ---------------------------------------------------------------------------
# 6. BUG-015 (P1): Paused racing telemetry expires with finite TTL
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug_015_paused_telemetry_uses_finite_ttl_and_restores_profile(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p15", explicit_mock=True)
    paused_frame = TelemetryFrame(source="forza", is_race_on=False)
    paused_cmd = OutputCommand(
        left_trigger=TriggerEffect(mode="off"),
        right_trigger=TriggerEffect(mode="off"),
        motor_left=0,
        motor_right=0,
    )
    eng._handle_telemetry_frame(paused_frame, paused_cmd)
    now_t = time.monotonic()
    res_now = eng._arbiter.resolve(now=now_t)
    assert res_now.active_source == "TELEMETRY"
    assert res_now.label == "telemetry:forza:paused"

    # Continuous paused frames keep TELEMETRY active while transmitting
    eng._handle_telemetry_frame(paused_frame, paused_cmd)
    assert eng._arbiter.resolve(now=now_t + 0.5).active_source == "TELEMETRY"

    # After TTL (1.5s) without frames, TELEMETRY expires and select_profile takes effect!
    custom = ProfileConfigModel(
        id="custom_race",
        name="Custom Race",
        lightbar_rgb=(12, 34, 56),
    )
    eng.save_custom_profile(custom)
    eng.select_profile("custom_race", now=now_t + 2.5)
    res_after = eng._arbiter.resolve(now=now_t + 2.5)
    assert res_after.active_source == "DEFAULT"
    assert res_after.label == "custom_race"
    assert res_after.command.lightbar_rgb == (12, 34, 56)


# ---------------------------------------------------------------------------
# 7. BUG-018 (P1): Atomic panic_reset disarms all layers, live & Easy pending
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug_018_atomic_panic_reset_clears_all_layers_live_and_easy_pending(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p18", explicit_mock=True)
    easy = eng.get_easy_controller()

    # Arm sticky MOD_UDP, TELEMETRY, AUDIO_TRIGGER, live haptics, and deferred Easy Mode swaps
    eng.start_live_haptics("mock")
    assert eng.get_live_haptics_status().running is True
    eng.apply_mod_command(
        OutputCommand(
            left_trigger=TriggerEffect(mode="feedback", position=2, strength=7),
            right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=8),
            motor_left=200,
            motor_right=200,
            enable_rumble=True,
        ),
        ttl_seconds=0.0,
    )
    eng._arbiter.set_layer(
        "TELEMETRY",
        OutputCommand(right_trigger=TriggerEffect(mode="vibration", position=2, strength=5)),
        label="telemetry:forza",
        ttl_seconds=5.0,
    )
    eng._arbiter.set_layer(
        "AUDIO_TRIGGER",
        OutputCommand(right_trigger=TriggerEffect(mode="feedback", position=2, strength=6)),
        label="audio_trigger:recoil_kick",
        ttl_seconds=5.0,
    )
    eng.set_mock_input(l2=200, r2=200)
    easy.apply_preset("fps")
    assert easy.get_status()["r2_deferred"] is True
    assert easy.get_status()["l2_deferred"] is True

    # Execute atomic panic_reset
    res = eng.panic_reset()
    assert res["disarmed"] is True
    assert res["live_haptics_running"] is False
    assert res["easy_pending_cleared"] is True
    assert eng.get_live_haptics_status().running is False

    resolved = eng._arbiter.resolve()
    assert "MOD_UDP" not in resolved.active_layers
    assert "TELEMETRY" not in resolved.active_layers
    assert "AUDIO_TRIGGER" not in resolved.active_layers
    assert resolved.active_source == "MANUAL_LAB"
    assert resolved.command.left_trigger is not None
    assert resolved.command.right_trigger is not None
    assert resolved.command.left_trigger.mode == "off"
    assert resolved.command.right_trigger.mode == "off"
    assert resolved.command.motor_left == 0 and resolved.command.motor_right == 0

    # Releasing L2 & R2 after panic_reset MUST NOT re-arm previously deferred Easy Mode triggers!
    eng.set_mock_input(l2=0, r2=0)
    assert easy.poll_pending_release() is False
    resolved_after = eng._arbiter.resolve()
    assert resolved_after.label == "panic_reset"
    assert resolved_after.command.left_trigger is not None
    assert resolved_after.command.right_trigger is not None
    assert resolved_after.command.left_trigger.mode == "off"
    assert resolved_after.command.right_trigger.mode == "off"

    # async_panic_reset also succeeds cleanly
    async def _run_async() -> dict[str, Any]:
        return await eng.async_panic_reset()

    ares = asyncio.run(_run_async())
    assert ares["disarmed"] is True


# ---------------------------------------------------------------------------
# 8. CONCURRENCY-007 (P1): Mid-I/O cancellation of start_engine_lifecycle
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_007_start_cancel_mid_open_and_mid_pump_no_leaks(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        # Case A: Cancel while tx.open() is in flight
        tx_a = _FakePhysicalTransport("usb", connected=False, open_delay_s=0.08)
        eng_a = DualSenseWorkbenchEngine(tx_a, profile_dir=tmp_path / "c7a", explicit_mock=True)
        task_a = asyncio.create_task(eng_a.start(poll_hz=30.0))
        assert await asyncio.to_thread(tx_a.open_entered.wait, 2.0)
        task_a.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task_a
        assert tx_a.is_connected is False
        assert eng_a._fast_hid_pump.is_running is False
        assert eng_a.is_running is False

        # Case B: Cancel while fast_hid_pump.start() is in flight
        tx_b = _FakePhysicalTransport("usb", connected=False)
        eng_b = DualSenseWorkbenchEngine(tx_b, profile_dir=tmp_path / "c7b", explicit_mock=True)
        pump_entered = threading.Event()
        orig_pump_start = eng_b._fast_hid_pump.start

        def _slow_pump_start(*, join_timeout_s: float = 1.5) -> None:
            pump_entered.set()
            time.sleep(0.08)
            orig_pump_start(join_timeout_s=join_timeout_s)

        eng_b._fast_hid_pump.start = _slow_pump_start  # type: ignore[method-assign]
        task_b = asyncio.create_task(eng_b.start(poll_hz=30.0))
        assert await asyncio.to_thread(pump_entered.wait, 2.0)
        task_b.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task_b
        assert tx_b.is_connected is False
        assert eng_b._fast_hid_pump.is_running is False
        assert eng_b.is_running is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 9. CONCURRENCY-010 (P1): on_engine_tick offloads HID flush & PnP init (<50ms)
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_010_on_engine_tick_nonblocking_under_slow_hid(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        tx = _FakePhysicalTransport("usb", connected=True, send_delay_s=0.14)
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "c10", explicit_mock=True)
        easy = eng.get_easy_controller()
        eng._latest_input = InputState(r2=200)
        easy.apply_preset("fps")
        assert easy.get_status()["r2_deferred"] is True
        eng._latest_input = InputState(r2=0)

        max_gap = 0.0
        stop_hb = asyncio.Event()

        async def _hb() -> None:
            nonlocal max_gap
            prev = time.perf_counter()
            while not stop_hb.is_set():
                await asyncio.sleep(0.01)
                now_t = time.perf_counter()
                max_gap = max(max_gap, now_t - prev)
                prev = now_t

        hb_task = asyncio.create_task(_hb())
        try:
            await _ac.on_engine_tick(eng, 1)
        finally:
            stop_hb.set()
            await hb_task

        assert easy.get_status()["r2_deferred"] is False
        assert max_gap < 0.05, f"Loop stalled {max_gap * 1000:.1f}ms during on_engine_tick"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 10. CONCURRENCY-012 (P1): _cancel_task_safely respects base_canc in finally
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_012_cancel_task_safely_in_cancelled_finally() -> None:
    async def _run() -> None:
        finally_completed = False
        child_started = asyncio.Event()

        async def _child() -> None:
            child_started.set()
            await asyncio.sleep(10.0)

        async def _outer() -> None:
            nonlocal finally_completed
            child = asyncio.create_task(_child())
            await child_started.wait()
            try:
                await asyncio.sleep(10.0)
            finally:
                # Outer task is already cancelling (cancelling() == 1): MUST NOT spuriously re-raise
                await _yp._cancel_task_safely(child)
                finally_completed = True

        outer = asyncio.create_task(_outer())
        await child_started.wait()
        await asyncio.sleep(0.01)
        outer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await outer
        assert finally_completed is True

        # Negative criterion: second external cancel during await DOES re-raise
        child2_in_finally = asyncio.Event()
        release_child2 = asyncio.Event()
        reraised = False

        async def _slow_cancel_child() -> None:
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                child2_in_finally.set()
                await release_child2.wait()
                raise

        async def _outer2() -> None:
            nonlocal reraised
            c2 = asyncio.create_task(_slow_cancel_child())
            await asyncio.sleep(0.01)
            try:
                await _yp._cancel_task_safely(c2)
            except asyncio.CancelledError:
                reraised = True
                release_child2.set()
                await asyncio.gather(c2, return_exceptions=True)
                raise

        o2 = asyncio.create_task(_outer2())
        await child2_in_finally.wait()
        o2.cancel()
        with pytest.raises(asyncio.CancelledError):
            await o2
        assert reraised is True

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 11. CONCURRENCY-013 (P1): Yield exit defers live unpause until after 0x08 mute
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_013_yield_exit_mutes_speaker_before_unpausing_live_haptics(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        events: list[str] = []

        class _SpyLiveWorker:
            def __init__(self) -> None:
                self._paused = False
                self._reason = ""

            def set_vcm_post_mixer(self, *_a: Any, **_kw: Any) -> None:
                return None

            def set_headphones_connected(self, _v: bool) -> None:
                return None

            def get_status(self) -> LiveHapticsStatus:
                return LiveHapticsStatus(
                    running=True, paused=self._paused, pause_reason=self._reason
                )

            def set_paused(self, paused: bool, *, reason: str = "") -> LiveHapticsStatus:
                self._paused, self._reason = paused, reason
                events.append(f"live_paused:{paused}")
                return self.get_status()

            def stop(self) -> LiveHapticsStatus:
                return LiveHapticsStatus(running=False)

        game = _make_usb_native_game()
        det = _StubDetector(game)
        tx = _FakePhysicalTransport("usb", connected=True)
        spy_live = _SpyLiveWorker()
        eng = DualSenseWorkbenchEngine(
            tx,
            profile_dir=tmp_path / "c13",
            game_detector=det,
            live_haptics=spy_live,  # type: ignore[arg-type]
            explicit_mock=False,
        )

        # Enter yield first
        eng.tick(now=1.0, poll_game=True, read_transport=False)
        assert eng.is_yielding_hid is True
        assert spy_live.get_status().paused is True
        events.clear()

        def _slow_mute() -> None:
            events.append("mute_start")
            time.sleep(0.03)
            events.append("mute_end")

        eng._mute_usb_speaker_for_haptics = _slow_mute  # type: ignore[method-assign]
        det.game = None

        # Simulate run_engine_loop yield exit with defer_speaker_mute=True
        changed, needs_mute = await eng._poll_game_step_async(now=2.0, defer_speaker_mute=True)
        assert changed is True and needs_mute is True
        # Before speaker mute runs, live haptics MUST STILL be paused!
        assert spy_live.get_status().paused is True
        assert "live_paused:False" not in events

        await asyncio.to_thread(_ha._mute_then_unpause, eng)
        assert spy_live.get_status().paused is False
        assert events == ["mute_start", "mute_end", "live_paused:False"]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 12. CONCURRENCY-015 (P1): EasyPresetController serialized atomic mutations
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_015_easy_preset_serialized_under_concurrent_threads(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "c15", explicit_mock=True)
    prefs = _eprefs.EasyPrefsStore(tmp_path / "c15" / "easy_prefs.json")
    easy = _ep.EasyPresetController(eng, prefs_store=prefs)

    # Part A: 16 concurrent cycle_preset(1) across 4 threads must lose ZERO increments
    barrier = threading.Barrier(4)
    errs: list[BaseException] = []

    def _cycler() -> None:
        try:
            barrier.wait(timeout=2.0)
            for _ in range(4):
                easy.cycle_preset(1)
        except BaseException as exc:
            errs.append(exc)

    threads = [threading.Thread(target=_cycler) for _ in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=5.0)
    assert errs == []
    expected_preset = _ep.EASY_PRESET_ORDER[16 % len(_ep.EASY_PRESET_ORDER)]
    assert easy.get_state().preset == expected_preset

    # Part B: Concurrent eco / fps / auto writes never diverge memory vs arbiter vs PG vs disk
    eng.update_power_guardian_config({"enabled": False, "auto_eco_throttle_enabled": False})
    easy.apply_preset("auto")
    barrier2 = threading.Barrier(4)
    presets_seq: tuple[_ep.EasyPresetId, ...] = ("eco", "fps", "race", "auto")

    def _racer(idx: int) -> None:
        try:
            barrier2.wait(timeout=2.0)
            for step in range(8):
                easy.apply_preset(presets_seq[(idx + step) % len(presets_seq)])
        except BaseException as exc:
            errs.append(exc)

    threads2 = [threading.Thread(target=_racer, args=(i,)) for i in range(4)]
    for th in threads2:
        th.start()
    for th in threads2:
        th.join(timeout=5.0)
    assert errs == []

    mem_preset = easy.get_state().preset
    disk_doc = prefs.load()["easy_mode"]
    assert disk_doc is not None and disk_doc["preset"] == mem_preset
    arb = eng._arbiter.resolve()
    if mem_preset == "auto":
        assert arb.active_source == "DEFAULT"
    else:
        assert arb.active_source == "MANUAL_LAB" and arb.label == f"easy:{mem_preset}"
    pg_cfg = eng.get_power_guardian_status()["config"]
    assert pg_cfg["auto_eco_throttle_enabled"] is (mem_preset == "eco")


# ---------------------------------------------------------------------------
# 13. CONCURRENCY-020 (P1): _flush_lock decoupled from blocking HID send_output
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_020_slow_hid_write_does_not_stall_event_loop_or_reorder(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        tx = _FakePhysicalTransport("usb", connected=True, send_delay_s=0.22)
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "c20", explicit_mock=False)

        flush_task = asyncio.create_task(eng.flush_output_async(note="slow_io"))
        assert await asyncio.to_thread(tx.send_entered.wait, 2.0)

        # While 220ms HID write is in flight, snapshot, arbiter step, and telemetry dispatch
        # MUST complete without waiting on the HID write (lag < 50ms)!
        t0 = time.perf_counter()
        snap = eng.get_snapshot()
        eng._sync_arbiter_step_ex(poll_game=False, read_transport=False)
        eng._handle_telemetry_frame(
            TelemetryFrame(source="forza", is_race_on=True),
            OutputCommand(lightbar_rgb=(10, 20, 30)),
        )
        elapsed_s = time.perf_counter() - t0
        assert snap["connected"] is True
        assert elapsed_s < 0.05, f"Event-loop reads stalled for {elapsed_s * 1000:.1f}ms"

        await flush_task
        await eng._async_flusher.cancel_all()
        assert tx.max_concurrent_sends == 1  # Strictly serialized wire writes

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 14. CONCURRENCY-024 (P2): CoalescedAsyncFlusher harvests task exceptions
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency_024_coalesced_flusher_no_unretrieved_task_exception() -> None:
    unhandled: list[dict[str, Any]] = []

    async def _run_loop_a() -> _yp.CoalescedAsyncFlusher:
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _lp, ctx: unhandled.append(ctx))
        flusher = _yp.CoalescedAsyncFlusher(lambda **_kw: b"ok")

        async def _fatal_invoke(*_a: Any, **_kw: Any) -> bytes:
            raise BaseException("synthetic drain failure")

        flusher._invoke_flush = _fatal_invoke  # type: ignore[method-assign]
        flusher.schedule_background(note="bg_fail")
        await asyncio.sleep(0.03)
        return flusher

    flusher = asyncio.run(_run_loop_a())
    # Re-use flusher on a fresh event loop (foreign-loop cleanup + normal flush)
    flusher._invoke_flush = _yp.CoalescedAsyncFlusher._invoke_flush.__get__(  # type: ignore[method-assign]
        flusher, _yp.CoalescedAsyncFlusher
    )

    async def _run_loop_b() -> bytes:
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _lp, ctx: unhandled.append(ctx))
        return await flusher.flush(note="fresh_loop")

    assert asyncio.run(_run_loop_b()) == b"ok"
    assert unhandled == []


# ---------------------------------------------------------------------------
# 15. HW-001 (P1): auto_adapt=False guards BOTH L2 >= 16 and R2 >= 16
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_hw_001_auto_adapt_false_guards_l2_and_partial_release(tmp_path: pathlib.Path) -> None:
    game = GameMetadata(
        game_id="shooter_l2_test",
        title="Shooter L2 Test",
        exe_names=("shooter_l2.exe",),
        profile_id="fps_l2_test",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
    )
    det = _StubDetector(game)
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "hw1", game_detector=det, explicit_mock=True
    )
    eng.save_custom_profile(
        ProfileConfigModel(
            id="fps_l2_test",
            name="FPS L2 Test",
            left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
            right_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
        )
    )
    easy = eng.get_easy_controller()
    eng.tick(now=1.0, poll_game=True, read_transport=False)
    assert eng._arbiter.resolve().active_source == "GAME_PROFILE"
    assert eng._last_sent_command is not None
    assert eng._last_sent_command.left_trigger is not None
    assert eng._last_sent_command.left_trigger.mode == "feedback"

    # Case A: ONLY L2 pulled (>= 16) -> auto_adapt=False MUST defer with zero HID writes!
    eng.set_mock_input(l2=200, r2=0)
    writes_a = len(tx.sent_reports)
    res_a = easy.apply_preset(auto_adapt=False)
    assert len(tx.sent_reports) == writes_a
    assert res_a["l2_deferred"] is True
    assert easy.get_status()["l2_deferred"] is True
    assert eng.is_auto_profile_enabled is True
    assert easy.poll_pending_release() is False

    # Case B: BOTH L2=200 and R2=200 -> release ONLY R2 -> MUST stay deferred until L2 < 16!
    eng.set_mock_input(l2=200, r2=200)
    easy.apply_preset(auto_adapt=False)
    eng.set_mock_input(l2=200, r2=0)
    assert easy.poll_pending_release() is False
    assert eng.is_auto_profile_enabled is True
    assert easy.get_status()["l2_deferred"] is True
    assert len(tx.sent_reports) == writes_a

    # Release L2 too -> flushes auto_adapt=False cleanly
    eng.set_mock_input(l2=0, r2=0)
    assert easy.poll_pending_release() is True
    assert eng.is_auto_profile_enabled is False
    assert easy.get_status()["l2_deferred"] is False
    assert easy.get_status()["r2_deferred"] is False


# ---------------------------------------------------------------------------
# 16. HW-002 (P2): Deferred reactive config sync enforces min_bt_interval_s
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_hw_002_reactive_deferred_config_sync_enforces_bt_rate_guard() -> None:
    rt = _tr.ReactiveTriggerEngine(
        _tr.ReactiveTriggerConfig(
            enabled=True, min_bt_interval_s=0.20, armed_r2_preset="heavy_rifle"
        )
    )
    # Arm ADS at t=10.0 -> sets _last_emit_ts = 10.0
    s1 = rt.evaluate(InputState(l2=150, r2=0), now=10.0)
    assert s1.changed is True and s1.armed is True

    # Pull R2 and change preset -> deferred into _pending_config_sync
    rt.evaluate(InputState(l2=150, r2=120), now=10.02)
    _, needs_flush = rt.update_config({"armed_r2_preset": "racing_abs"}, current_r2=120)
    assert needs_flush is False and rt.get_status()["pending_release_gate"] is True

    # Release R2 at t=10.05 (dt=0.05 < 0.20) -> MUST rate-limit and keep _pending_config_sync!
    s2 = rt.evaluate(InputState(l2=150, r2=0), now=10.05)
    assert s2.changed is False and s2.rate_limited is True
    assert rt.get_status()["pending_release_gate"] is True

    # After interval (t=10.25) -> emits and updates _last_emit_ts = 10.25
    s3 = rt.evaluate(InputState(l2=150, r2=0), now=10.25)
    assert s3.changed is True and s3.rate_limited is False
    assert rt._last_emit_ts == 10.25

    # Now test _sync_disabled_locked rate limit right after t=10.25!
    rt.evaluate(InputState(l2=150, r2=120), now=10.26)
    rt.update_config({"enabled": False}, current_r2=120)
    s4 = rt.evaluate(InputState(l2=0, r2=0), now=10.30)  # dt=0.05 < 0.20
    assert s4.changed is False and s4.rate_limited is True
    assert rt._pending_config_sync is True

    s5 = rt.evaluate(InputState(l2=0, r2=0), now=10.50)  # dt=0.25 >= 0.20
    assert s5.changed is True and s5.rate_limited is False
    assert rt._last_emit_ts == 10.50 and rt._pending_config_sync is False


# ---------------------------------------------------------------------------
# 17. PERF-001 (P1): Idle WS snapshot coalescing + immediate dirty diffs
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_perf_001_ws_snapshot_coalesces_idle_and_emits_dirty_immediately(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        tx = MockDualSenseTransport(wire_mode="usb")
        tx.open()
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "perf1", explicit_mock=True)
        await eng.start(poll_hz=30.0)
        try:
            q = eng.subscribe()
            # Initial frame arrives immediately upon subscribe
            first = await asyncio.wait_for(q.get(), timeout=0.4)
            assert "input" in first

            # Stay completely idle for 1.15s at 30 Hz (~34 ticks) -> <= 2 heartbeat frames!
            await asyncio.sleep(1.15)
            idle_frames = 0
            while not q.empty():
                q.get_nowait()
                idle_frames += 1
            assert idle_frames <= 2, f"Expected <=2 idle frames in 1.15s, got {idle_frames}"

            # Mutating input triggers an immediate dirty frame well under 150ms!
            t0 = time.perf_counter()
            eng.set_mock_input(lx=240)
            dirty = await asyncio.wait_for(q.get(), timeout=0.25)
            assert (time.perf_counter() - t0) < 0.25
            assert dirty["input"]["lx"] == 240
            eng.unsubscribe(q)
        finally:
            await eng.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 18. PERF-006 (P2): Trusted snapshots bypass _sanitize_json_value; untrusted rejects NaN
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_perf_006_trusted_snapshot_bypasses_sanitize_and_untrusted_rejects_nan(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "perf6", explicit_mock=True)

    sanitize_calls = 0
    orig_sanitize = _snap._sanitize_json_value

    def _counting_sanitize(val: Any) -> Any:
        nonlocal sanitize_calls
        sanitize_calls += 1
        return orig_sanitize(val)

    monkeypatch.setattr(_snap, "_sanitize_json_value", _counting_sanitize)
    snap = eng.get_snapshot()
    assert sanitize_calls == 0
    assert json.dumps(snap, allow_nan=False)

    # Negative criterion: untrusted blocks still sanitize NaN/Inf cleanly
    bad_snap = _snap.build_engine_snapshot(
        timestamp=1.0,
        cache=eng._snapshot_cache,
        device_info=tx.device_info,
        connected=True,
        is_mock=True,
        latest_input=InputState(),
        resolved=eng._arbiter.resolve(),
        arbitration_meta=eng._policy.snapshot_meta(connection_mode="mock"),
        tx_count=0,
        last_raw_tx=b"",
        audio_snapshot={"v": float("nan")},
        audio_trigger={"k": float("inf")},
        telemetry={"t": float("-inf")},
        recorder=eng._recorder,
        _trusted_blocks=False,
    )
    assert sanitize_calls > 0
    dumped = json.dumps(bad_snap, allow_nan=False)
    assert "NaN" not in dumped and "Infinity" not in dumped


# ---------------------------------------------------------------------------
# 19. UX-004 (P2): Consistent l2_deferred / r2_deferred / trigger_deferred reasons
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_ux_004_feel_playground_consistent_l2_r2_deferral_reasons(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "ux4", explicit_mock=True)
    easy = eng.get_easy_controller()

    # None pulled
    eng.set_mock_input(l2=0, r2=0)
    r0 = easy.run_feel_playground("weapon", now=10.0)
    assert r0["reason"] == "ok" and r0["l2_deferred"] is False and r0["r2_deferred"] is False
    s0 = easy.run_feel_playground("stop", now=11.0)
    assert s0["reason"] == "stopped" and s0["l2_deferred"] is False and s0["r2_deferred"] is False

    # Only L2 pulled
    eng.set_mock_input(l2=200, r2=0)
    r_l2 = easy.run_feel_playground("weapon", now=12.0)
    assert r_l2["reason"] == "l2_deferred"
    assert r_l2["l2_deferred"] is True and r_l2["r2_deferred"] is False
    s_l2 = easy.run_feel_playground("stop", now=13.0)
    assert s_l2["reason"] == "l2_deferred"
    assert s_l2["l2_deferred"] is True and s_l2["r2_deferred"] is False

    # Only R2 pulled
    eng.set_mock_input(l2=0, r2=200)
    r_r2 = easy.run_feel_playground("weapon", now=14.0)
    assert r_r2["reason"] == "r2_deferred"
    assert r_r2["l2_deferred"] is False and r_r2["r2_deferred"] is True
    s_r2 = easy.run_feel_playground("stop", now=15.0)
    assert s_r2["reason"] == "r2_deferred"
    assert s_r2["l2_deferred"] is False and s_r2["r2_deferred"] is True

    # Both L2 and R2 pulled
    eng.set_mock_input(l2=200, r2=200)
    r_both = easy.run_feel_playground("weapon", now=16.0)
    assert r_both["reason"] == "trigger_deferred"
    assert r_both["l2_deferred"] is True and r_both["r2_deferred"] is True
    s_both = easy.run_feel_playground("stop", now=17.0)
    assert s_both["reason"] == "trigger_deferred"
    assert s_both["l2_deferred"] is True and s_both["r2_deferred"] is True
