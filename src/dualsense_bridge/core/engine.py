"""Deep application coordinator uniting transport, arbitration, DSP, recorder & telemetry."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import pathlib
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from typing import Any, TypeAlias

import dualsense_bridge.core._runtime._hid_async as _hid_async
import dualsense_bridge.core._runtime._power_events as _power_events
import dualsense_bridge.core._runtime._pro_settings as _ps
import dualsense_bridge.core._runtime._snapshot as _snap
import dualsense_bridge.core._runtime._trigger_rules as _tr
import dualsense_bridge.core._runtime._yield_policy as _yield_policy
import dualsense_bridge.core.profiles as _profiles_mod
from dualsense_bridge.audio import endpoint_volume as _ep_vol
from dualsense_bridge.audio import live_stream as _live_stream
from dualsense_bridge.audio.channel_test import ChannelTestTarget
from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.core._runtime._engine_audio import EngineAudioCoordinator
from dualsense_bridge.core._runtime._fw2_runtime import Fw2RuntimeCoordinator
from dualsense_bridge.core._runtime._fw3_runtime import Fw3RuntimeCoordinator, _Fw3EngineMixin
from dualsense_bridge.core._runtime._process_follow import _ProcessFollowEngineMixin
from dualsense_bridge.core._runtime._subscribers import SnapshotBroadcaster
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.core.health_bench import ActuatorBenchStep, build_actuator_bench_command
from dualsense_bridge.core.recorder import RecordingReplayer, SessionRecorder, TriggerRecording
from dualsense_bridge.paths import default_profiles_dir
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, TriggerSide
from dualsense_bridge.telemetry.models import TelemetryFrame, TelemetrySource
from dualsense_bridge.telemetry.receivers import TelemetryManager
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport, enumerate_dualsense_hid_devices

_HOTPLUG_DISCOVERY_INTERVAL_S, _WAKE_RESYNC_SILENCE_S = 1.0, 3.0
logger = logging.getLogger(__name__)
PrioritySource = _profiles_mod.PrioritySource
ProfileConfigModel = _profiles_mod.ProfileConfigModel
_Dict: TypeAlias = dict[str, Any]
_ResArb: TypeAlias = _profiles_mod.ResolvedArbitration
class DualSenseWorkbenchEngine(
    _ProcessFollowEngineMixin, _tr._TriggerRulesEngineMixin, _Fw3EngineMixin,
    _ps._ProSettingsEngineMixin, _snap._EngineAuxMixin,
):
    """Single narrow-interface coordinator owning controller I/O, profiles, DSP, and recorder."""
    def __init__(
        self, transport: ControllerTransport, *, profile_dir: pathlib.Path | None = None,
        game_detector: GameDetector | None = None, os_build: int | None = None,
        live_haptics: _live_stream.LiveAudioHapticsWorker | None = None,
        telemetry_manager: TelemetryManager | None = None, explicit_mock: bool = False,
        usb_render_factory: Callable[[], _live_stream.UsbRenderSink] | None = None,
        audio_endpoint_controller: _ep_vol.AudioEndpointController | None = None,
        multi_pad_transport_factory: Callable[[DeviceInfo], ControllerTransport] | None = None,
        multi_pad_enumerator: Callable[[], Sequence[DeviceInfo]] | None = None,
    ) -> None:
        self._transport, self._explicit_mock = transport, explicit_mock
        self._profiles = _profiles_mod.ProfileStore(profile_dir or default_profiles_dir())
        self._arbiter = _profiles_mod.CommandArbiter(self._profiles.get("default"))
        self._detector, self._recorder = game_detector or GameDetector(), SessionRecorder()
        self._audio = EngineAudioCoordinator(
            os_build=os_build, usb_render_factory=usb_render_factory)
        self._multi_pad_enumerator = multi_pad_enumerator
        self._fw3 = Fw3RuntimeCoordinator(
            os_build=os_build, transport_factory=multi_pad_transport_factory,
            profile_lookup=lambda pid: self._profiles.get(pid).to_output_command(),
            device_enumerator=multi_pad_enumerator)
        mv, mp = self._fw3.mix_detents_into_vcm, self._fw3.mix_detents_planar
        self._live_haptics = live_haptics or _live_stream.LiveAudioHapticsWorker(
            config=self._audio.haptics_config, vcm_post_mixer=mv,
            trusted_vcm_post_mixer=True, vcm_planar_mixer=mp)
        if isinstance(live_haptics, _live_stream.LiveAudioHapticsWorker):
            live_haptics.set_vcm_post_mixer(mv, trusted=True, planar_mixer=mp)
        elif live_haptics is not None and callable(
            set_mixer := getattr(live_haptics, "set_vcm_post_mixer", None)
        ):
            set_mixer(mv)
        self._telemetry = telemetry_manager or TelemetryManager(
            on_frame=self._handle_telemetry_frame)
        self._custom_ep = (ep := audio_endpoint_controller) is not None
        ep_ctrl = ep or (_ep_vol.MockAudioEndpointController() if (explicit_mock or self.is_mock)
                         else _ep_vol.create_default_audio_endpoint_controller())
        self._fw2 = Fw2RuntimeCoordinator(
            ep_ctrl, on_cycle_profile=self._cycle_profile_cb,
            on_toggle_live_haptics=self._toggle_live_haptics_cb)
        self._init_runtime_state()
    def _init_runtime_state(self) -> None:
        self._flush_lock, self._hid_read_lock = threading.Lock(), threading.Lock()
        self._policy = _yield_policy.YieldPolicyController(
            flush_lock=self._flush_lock, profiles=self._profiles, arbiter=self._arbiter,
            on_enter_yield=self._on_enter_yield,
            set_live_paused=lambda p, r: self._live_haptics.set_paused(p, reason=r),
            is_live_running=lambda: self._live_haptics.get_status().running,
            mute_usb_speaker=self._mute_usb_speaker_for_haptics)
        self._broadcaster, self._replayer = SnapshotBroadcaster(maxsize=16), RecordingReplayer()
        self._reactive_triggers = _tr.ReactiveTriggerEngine()
        self._snapshot_cache = _snap.SnapshotOutputCache()
        self._latest_input, self._last_raw_tx = InputState(), b""
        self._last_sent_command: OutputCommand | None = None
        self._step_resolved: _ResArb | None = None
        self._motors_active = self._running = self._stopping = self._probe_in_flight = False
        self._last_headphones_connected: bool | None = None
        self._tx_count, self._default_profile_id = 0, "default"
        self._haptics_baseline: HapticsConfig | None = None
        self._reactive_baseline = self._detents_baseline = self._led_mode_baseline = None
        self._loop_task: asyncio.Task[None] | None = None
        self._lifecycle_lock, self._active_hotplug_cancels = asyncio.Lock(), set[threading.Event]()
        self._async_flusher, self._fast_hid_pump = (
            _hid_async.CoalescedAsyncFlusher(self.flush_output), _hid_async.FastHidInputPump(self))
        self._discovery_interval_s, self._wake_resync_silence_s = (
            _HOTPLUG_DISCOVERY_INTERVAL_S, _WAKE_RESYNC_SILENCE_S)
        self._last_discovery_monotonic = time.monotonic()
        self._last_input_rx_monotonic: float | None = None
        self._was_connected = self._transport.is_connected
        self._sync_fw3_primary_slot(self._transport, self._latest_input)
        from dualsense_bridge.core._runtime._easy_prefs import hydrate_engine_prefs
        hydrate_engine_prefs(self)
        _ps.hydrate_pro_settings(self)
    @property
    def is_running(self) -> bool: return self._running
    @property
    def is_mock(self) -> bool: return isinstance(self._transport, MockDualSenseTransport)
    @property
    def effective_connection_mode(self) -> ConnectionMode:
        return self._policy.effective_connection_mode(self._transport)
    @property
    def is_yielding_hid(self) -> bool: return self._policy.yield_active
    @property
    def _yield_active(self) -> bool: return self._policy.yield_active
    @_yield_active.setter
    def _yield_active(self, value: bool) -> None:
        flag = bool(value)
        self._policy.force_set_yield_active(flag)
        if flag:
            self._fw3.on_enter_yield(primary_device_path=self._primary_path())
    @property
    def _yield_reason(self) -> str: return self._policy.yield_reason
    @property
    def _direct_hid_yield_games(self) -> frozenset[str]: return self._policy.direct_hid_yield_games
    @property
    def _subscribers(self) -> set[asyncio.Queue[dict[str, Any]]]:
        return self._broadcaster.queues_snapshot()
    def _tx_context(self) -> tuple[ControllerTransport, ConnectionMode, bool]:
        t = self._transport
        return t, self._policy.effective_connection_mode(t), isinstance(t, MockDualSenseTransport)
    def _needs_stop_rumble_locked(self, cmd: OutputCommand) -> bool:
        return (self._motors_active and not cmd.enable_rumble
                and cmd.motor_left == 0 and cmd.motor_right == 0)
    async def start(self, poll_hz: float = 30.0) -> None:
        """Open transport if needed and begin periodic polling + arbitration loop."""
        await _hid_async.start_engine_lifecycle(self, _yield_policy.validate_poll_hz(poll_hz))
    async def stop(self) -> None:
        """Stop replay, live haptics, telemetry, poll loop, flushers, and transport cleanly."""
        sgen_before, cur = self._fw3.stop_gen, asyncio.current_task()
        try:
            await _hid_async.stop_engine_lifecycle(self)
        except BaseException:
            pre = _hid_async.consume_prelock_stop_cancel(cur)
            if not pre and self._fw3.stop_gen == sgen_before and not self._lifecycle_lock.locked():
                self._fw3.close_all()
            raise
    def _on_fw2_transport_reset(self, tx: ControllerTransport) -> None:
        self._reactive_triggers.reset()
        self._fw2.on_transport_reset(
            raw_imu_calibration=getattr(tx, "raw_imu_calibration", None),
            connection_mode=self._policy.effective_connection_mode(tx), connected=tx.is_connected)
        standby = (
            isinstance(tx, MockDualSenseTransport) and not self._explicit_mock
            and tx.device_info.path.startswith("mock://"))
        self._fw3.on_transport_reset(
            device_info=tx.device_info, connected=(False if standby else tx.is_connected),
            profile_id=self._default_profile_id)
    def _notify_live_haptics_transport(self) -> None:
        tx, mode, is_mock = self._tx_context()
        self._audio.notify_live_haptics_transport(
            self._live_haptics, tx, connection_mode=mode, is_mock=is_mock)
    def disarm_for_suspend(self) -> bool: return _power_events.disarm_engine_for_suspend(self)
    def _swap_transport(self, new_transport: ControllerTransport) -> ControllerTransport:
        self._audio.cancel_active_burst()
        with self._flush_lock:
            old_transport, self._transport = self._transport, new_transport
            self._last_sent_command, self._motors_active = None, False
            self._last_headphones_connected = None
            self._last_raw_tx, self._latest_input = b"", InputState()
            self._last_input_rx_monotonic = None
            self._snapshot_cache.invalidate_device()
        _power_events.reset_live_headphones(self._live_haptics)
        self._on_fw2_transport_reset(new_transport)
        return old_transport
    async def _try_hotplug_reconnect(self, **kw: Any) -> bool:
        return await _hid_async.try_hotplug_reconnect(
            self, enumerate_dualsense_hid_devices, Win32HidTransport, **kw)
    async def _poll_physical_input(self) -> None: await _hid_async.poll_physical_input(self)
    async def _maybe_handle_hotplug(self) -> None: await _hid_async.maybe_handle_hotplug(self)
    async def _run_loop(self, interval_s: float) -> None:
        await _hid_async.run_engine_loop(self, interval_s)
    def _mute_usb_speaker_for_haptics(self) -> None:
        tx, mode, is_mock = self._tx_context()
        self._audio.mute_usb_speaker_for_haptics(
            tx, connection_mode=("mock" if is_mock else mode),
            yield_active=self._policy.yield_active, is_yielding=self._policy.is_yielding,
            flush_lock=self._flush_lock,
            headphones_connected=self._latest_input.headphones_connected)
    def _apply_yield_and_game_layer(
        self, game: GameMetadata | None, *, now: float | None, defer_speaker_mute: bool = False
    ) -> bool:
        return self._policy.apply_yield_and_game_layer(
            game, connection_mode=self.effective_connection_mode,
            now=now, defer_speaker_mute=defer_speaker_mute)[0]
    def set_connection_policy(
        self, *, force_override_native: bool | None = None,
        simulated_connection_mode: ConnectionMode | None = None,
        direct_hid_yield_games: Sequence[str] | None = None, now: float | None = None,
    ) -> dict[str, Any]:
        """Configure native-game yield override, direct-HID mod games, or Mock USB/BT mode."""
        clean_now = _yield_policy.validate_now(now)
        if self._policy.apply_connection_policy(
            self._transport, force_override_native=force_override_native,
            simulated_connection_mode=simulated_connection_mode,
            direct_hid_yield_games=direct_hid_yield_games, now=clean_now):
            self._notify_live_haptics_transport()
        if self._policy.yield_active:
            self._record_yield_wiretap(now=clean_now)
        else:
            self._flush_output_safe(now=clean_now, note="connection_policy")
        arb: dict[str, Any] = self.get_snapshot(now=clean_now)["arbitration"]
        return arb
    def toggle_direct_hid_yield_game(self, game_id: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable Direct-HID mod yield for a game ID and return updated snapshot."""
        self._policy.apply_toggle_direct_hid_yield_game(game_id, enabled, transport=self._transport)
        if self._policy.yield_active:
            self._record_yield_wiretap()
        else:
            self._flush_output_safe(note="toggle_direct_hid_yield")
        return self.get_snapshot()
    def _cycle_profile_cb(self) -> None:
        if self._stopping or not (profiles := self._profiles.list_profiles()):
            return
        ids, cur = [p.id for p in profiles], self._default_profile_id
        nxt = ids[(ids.index(cur) + 1) % len(ids)] if cur in ids else ids[0]
        with contextlib.suppress(OSError, RuntimeError, KeyError):
            self.select_profile(nxt)
    def _toggle_live_haptics_cb(self) -> None:
        if self._stopping:
            return
        if self._live_haptics.get_status().running:
            self.stop_live_haptics()
        elif not self._policy.yield_active:
            self.start_live_haptics("auto")
    def _on_fw2_input_sample(
        self, tx: ControllerTransport, inp: InputState, *, now: float | None = None
    ) -> bool:
        with self._flush_lock:
            if self._transport is not tx:
                return False
            expected_gen = self._fw2.reset_gen
        yield_active = self._policy.yield_active
        self._sync_fw3_primary_slot(tx, inp)
        self._fw3.ingest_trigger_input(inp, yield_active=yield_active, now=now)
        rt_hit = self._reactive_triggers.evaluate(inp, yield_active=yield_active, now=now).changed
        live = self._live_haptics.get_status()
        active_audio = live.running and not live.paused
        eff = self._fw2.on_input_sample(
            inp,
            raw_imu_calibration=getattr(tx, "raw_imu_calibration", None), pid=tx.device_info.pid,
            connection_mode=self._policy.effective_connection_mode(tx), connected=tx.is_connected,
            audio_rms=max(live.rms_left, live.rms_right) if active_audio else 0.0,
            audio_peak=max(live.peak_left, live.peak_right) if active_audio else 0.0,
            yield_active=yield_active, is_mock=isinstance(tx, MockDualSenseTransport),
            mac_address=tx.device_info.mac_address, now=now, expected_gen=expected_gen)
        _power_events.handle_engine_fw2_side_effects(self, tx, inp, eff)
        a2t_rel = not yield_active and self._audio.a2t_hold.should_flush_release(inp.l2, inp.r2)
        return rt_hit or eff.needs_flush or a2t_rel
    def _apply_output_overlays(
        self, cmd: OutputCommand, *, active_source: str = "DEFAULT"
    ) -> OutputCommand:
        base = super()._apply_output_overlays(cmd, active_source=active_source)
        return self._audio.a2t_hold.apply_hold(
            base, active_source=active_source, yield_active=self._policy.yield_active)
    def _read_transport_for_step(self) -> tuple[ControllerTransport, InputState | None]:
        tx = self._transport
        is_mock = isinstance(tx, MockDualSenseTransport)
        if not is_mock and self._policy.yield_active:
            return tx, None
        with (contextlib.nullcontext() if is_mock else self._hid_read_lock):
            if not is_mock:
                tx = self._transport
                if not isinstance(tx, MockDualSenseTransport) and self._policy.yield_active:
                    return tx, None
            inp = _hid_async.read_transport_latest(tx, 4)
            if inp is not None:
                with self._flush_lock:
                    if self._transport is not tx:
                        return tx, None
                    self._latest_input = inp
        return tx, inp
    def _sync_arbiter_step_ex(
        self, *, now: float | None = None, poll_game: bool = True,
        read_transport: bool = True, defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]:
        fw2_flush = False
        if read_transport:
            tx, inp = self._read_transport_for_step()
            if inp is not None:
                fw2_flush = self._on_fw2_input_sample(tx, inp, now=now)
        changed, needs_mute = self._poll_game_and_auto_follow(
            now=now, poll_game=poll_game, defer_speaker_mute=defer_speaker_mute)
        li = self._latest_input
        self._poll_easy_pending_no_flush(now=now)
        a2t_fired = self._audio.feed_live_audio_trigger(
            self._arbiter, self._live_haptics.get_status(),
            connection_mode=self.effective_connection_mode, yield_active=self._policy.yield_active,
            now=now, is_yielding=self._policy.is_yielding, policy_lock=self._policy.lock,
            l2=li.l2, r2=li.r2)
        resolved = self._arbiter.resolve(now=now)
        a2t_rel = self._audio.a2t_hold.sync_gate(
            resolved.active_layers, l2=li.l2, r2=li.r2, yield_active=self._policy.yield_active)
        eff_cmd = self._apply_output_overlays(
            resolved.command, active_source=resolved.active_source)
        self._step_resolved = replace(resolved, command=eff_cmd)
        if self._fw3.wiretap_enabled and changed:
            self._fw3.record_arbitration_state(
                resolved, eff_cmd, yield_active=self._policy.yield_active, now=now)
        with self._flush_lock:
            last_cmd = self._last_sent_command
        return (changed or a2t_fired or a2t_rel or fw2_flush
                or (last_cmd is not None and eff_cmd != last_cmd), needs_mute)
    def _consume_step_resolved(self) -> _ResArb | None:
        res, self._step_resolved = self._step_resolved, None
        return res
    def tick(
        self, *, now: float | None = None, poll_game: bool = True, read_transport: bool = True
    ) -> _Dict:
        """Execute one deterministic poll + game detection + TTL expiry sync + broadcast step."""
        clean_now = _yield_policy.validate_now(now)
        flushed = self._sync_arbiter_step_ex(
            now=clean_now, poll_game=poll_game, read_transport=read_transport)[0]
        if flushed:
            self._step_resolved = None
            self._flush_output_safe(now=clean_now, note="arbiter_sync")
        snapshot = self.get_snapshot(
            now=clean_now, _pre_resolved=None if flushed else self._consume_step_resolved())
        self._broadcast(snapshot)
        return snapshot
    def _flush_output_safe(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes:
        try:
            return self.flush_output(now=now, note=note, record=record)
        except (OSError, RuntimeError) as exc:
            logger.debug("Flush (%s) skipped: %s", note or "output", type(exc).__name__)
            return b""
    async def _flush_output_async_safe(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes:
        try:
            return await self.flush_output_async(now=now, note=note, record=record)
        except (OSError, RuntimeError) as exc:
            logger.debug("Async flush (%s) skipped: %s", note or "output", type(exc).__name__)
            return b""
    def flush_output(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes:
        """Resolve arbitration layers, send wire report (unless yielded), and record."""
        clean_now = _yield_policy.validate_now(now)
        if self._policy.yield_active:
            self._record_yield_wiretap(now=clean_now)
            return b""
        self._poll_easy_pending_no_flush(now=clean_now)
        with self._flush_lock:
            if self._policy.yield_active:
                self._record_yield_wiretap(now=clean_now)
                return b""
            resolved = self._arbiter.resolve(now=clean_now)
            self._audio.a2t_hold.sync_gate(
                resolved.active_layers, l2=self._latest_input.l2, r2=self._latest_input.r2,
                yield_active=self._policy.yield_active)
            eff_cmd = self._apply_output_overlays(
                resolved.command, active_source=resolved.active_source)
            wire_cmd = (replace(eff_cmd, enable_rumble=True)
                        if self._needs_stop_rumble_locked(eff_cmd) else eff_cmd)
            raw = self._transport.send_output(wire_cmd)
            unlatched = self._fw2.on_output_flushed(wire_cmd)
            self._last_raw_tx, self._tx_count = raw, self._tx_count + 1
            self._last_sent_command = (
                replace(eff_cmd, motor_power_reduction=resolved.command.motor_power_reduction)
                if unlatched else eff_cmd)
            self._motors_active = wire_cmd.motor_left > 0 or wire_cmd.motor_right > 0
            self._record_fw3_flush_wiretap(resolved, wire_cmd, raw, note=note, now=clean_now)
            if record and self._recorder.is_recording:
                self._recorder.capture(wire_cmd, note=note or resolved.active_source, now=clean_now)
            return raw
    async def flush_output_async(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes:
        """Non-blocking single-slot coalesced HID flush (zero thread overhead in Mock mode)."""
        clean_now = _yield_policy.validate_now(now)
        if self._policy.yield_active:
            self._record_yield_wiretap(now=clean_now)
            return b""
        if self.is_mock:
            return self.flush_output(now=clean_now, note=note, record=record)
        return await self._async_flusher.flush(now=clean_now, note=note, record=record)
    def _schedule_bg_flush(self, *, note: str) -> None:
        if not self._policy.yield_active and (
            self.is_mock or not self._async_flusher.schedule_background(note=note)
        ):
            self._flush_output_safe(note=note)
    def apply_trigger(
        self, side: TriggerSide, effect: TriggerEffect, *, source: PrioritySource = "MANUAL_LAB",
        ttl_seconds: float | None = None, now: float | None = None,
    ) -> bytes:
        if not isinstance(effect, TriggerEffect):
            raise TypeError(f"Expected TriggerEffect, got {type(effect).__name__}")
        clean_side = _yield_policy.validate_trigger_side(side)
        clean_src = _yield_policy.validate_priority_source(source)
        ttl, ts = _yield_policy.validate_ttl(ttl_seconds), _yield_policy.validate_now(now)
        effect.encode()
        patch = (OutputCommand(left_trigger=effect) if clean_side == "left"
                 else OutputCommand(right_trigger=effect))
        self._arbiter.update_layer(clean_src, patch, ttl_seconds=ttl, now=ts)
        return self.flush_output(now=ts, note=f"{clean_side}:{effect.mode}")
    def apply_manual_command(
        self, command: OutputCommand, *, label: str = "manual_lab",
        explicit_led_brightness: bool | None = None, now: float | None = None,
    ) -> bytes:
        ts = _yield_policy.validate_now(now)
        self._arbiter.update_layer(
            "MANUAL_LAB", command, label=label,
            explicit_led_brightness=explicit_led_brightness, now=ts)
        return self.flush_output(now=ts, note=label)
    def clear_manual_override(self, *, now: float | None = None) -> bytes:
        ts = _yield_policy.validate_now(now)
        self._arbiter.clear_layer("MANUAL_LAB")
        return self.flush_output(now=ts, note="clear_manual")
    def apply_mod_command(
        self, command: OutputCommand, *, ttl_seconds: float = 5.0, label: str = "dsx_udp",
        explicit_led_brightness: bool | None = None, now: float | None = None,
    ) -> bytes:
        ttl, ts = _yield_policy.validate_ttl(ttl_seconds), _yield_policy.validate_now(now)
        self._arbiter.update_layer(
            "MOD_UDP", command, label=label, ttl_seconds=ttl,
            explicit_led_brightness=explicit_led_brightness, now=ts)
        return self.flush_output(now=ts, note=label)
    def reset_mod_override(self, *, now: float | None = None) -> bytes:
        ts = _yield_policy.validate_now(now)
        self._arbiter.clear_layer("MOD_UDP")
        return self.flush_output(now=ts, note="dsx_reset")
    def select_profile(self, profile_id: str, *, now: float | None = None) -> ProfileConfigModel:
        ts, profile = _yield_policy.validate_now(now), self._profiles.get(profile_id)
        with self._policy.lock:
            self._arbiter.select_default_profile(
                profile.to_output_command(), label=profile.id, now=ts)
            self._default_profile_id = profile.id
            self._fw3.sync_primary_slot_profile(profile.id)
            self._sync_profile_haptics_dsp(profile)
        self.flush_output(now=ts, note=f"profile:{profile.id}")
        return profile
    def save_custom_profile(self, profile: ProfileConfigModel) -> ProfileConfigModel:
        return self._profiles.save(profile)
    def list_profiles(self) -> list[ProfileConfigModel]: return self._profiles.list_profiles()
    def set_auto_profile_enabled(self, enabled: bool) -> None:
        if self._policy.set_auto_profile_enabled(enabled):
            self._restore_default_profile_haptics_dsp()
            self._flush_output_safe(note="auto_profile_disabled")
    def start_live_haptics(
        self, sink_mode: _live_stream.LiveSinkMode = "auto", *, _auto: bool = False
    ) -> _live_stream.LiveHapticsStatus:
        with self._policy.lock:
            tx, mode, is_mock = self._tx_context()
            st = self._audio.start_live_haptics(
                self._live_haptics, tx, sink_mode=sink_mode, connection_mode=mode,
                yield_active=self._policy.yield_active, yield_reason=self._policy.yield_reason,
                is_mock=is_mock, is_yielding=self._policy.is_yielding, flush_lock=self._flush_lock,
                headphones_connected=bool(self._latest_input.headphones_connected))
        if not _auto and (chains := getattr(self, "_auto_chains", None)) is not None:
            chains.notify_manual_haptics(running=bool(st.running))
        return st
    def stop_live_haptics(self, *, _auto: bool = False) -> _live_stream.LiveHapticsStatus:
        self._audio.reset_live_a2t_cursor()
        st = self._live_haptics.stop()
        if not _auto and (chains := getattr(self, "_auto_chains", None)) is not None:
            chains.notify_manual_haptics(running=False)
        return st
    def get_live_haptics_status(self) -> _live_stream.LiveHapticsStatus:
        return self._live_haptics.get_status()
    def _handle_telemetry_frame(self, frame: TelemetryFrame, cmd: OutputCommand) -> None:
        with self._policy.lock:
            if self._policy.yield_active:
                return
            label = f"telemetry:{frame.source}" + ("" if frame.is_race_on else ":paused")
            self._arbiter.set_layer(
                "TELEMETRY", cmd, label=label, ttl_seconds=(1.5 if frame.is_race_on else None)
            )
            t_res = self._arbiter.resolve()
            rc = self._apply_output_overlays(t_res.command, active_source=t_res.active_source)
        with self._flush_lock:
            unchanged = (
                self._last_sent_command is not None and rc == self._last_sent_command
                and not self._needs_stop_rumble_locked(rc)
            )
        if not unchanged:
            self._schedule_bg_flush(note=label)
    async def start_telemetry(self) -> dict[str, Any]: return await self._telemetry.start()
    async def stop_telemetry(self) -> dict[str, Any]:
        await self._telemetry.stop()
        self._arbiter.clear_layer("TELEMETRY")
        await self._flush_output_async_safe(note="telemetry_stop")
        return self._telemetry.get_status()
    def simulate_telemetry(
        self, source: TelemetrySource = "forza", **kwargs: Any
    ) -> dict[str, Any]:
        return {"frame": self._telemetry.simulate_frame(source, **kwargs)[0].to_dict(),
                "status": self._telemetry.get_status()}
    def get_telemetry_status(self) -> dict[str, Any]: return self._telemetry.get_status()
    def update_mic_dsp_config(self, config: MicDspConfig) -> MicDspConfig:
        return self._audio.update_mic_dsp_config(config)
    def process_base64_haptic_audio(self, b64_payload: str) -> dict[str, Any]:
        tx, mode, is_mock = self._tx_context()
        return self._audio.process_type10_for_transport(
            b64_payload, tx, connection_mode=mode, yield_active=self._policy.yield_active,
            is_mock=is_mock, is_yielding=self._policy.is_yielding)
    def run_haptics_pipeline(
        self, stereo_frames: Sequence[tuple[float, float]],
        *, rumble_left: int = 0, rumble_right: int = 0,
    ) -> dict[str, Any]:
        return self._audio.run_haptics_pipeline(
            stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right)
    def run_mic_dsp_test(self, samples: Sequence[float]) -> _Dict:
        return self._audio.run_mic_dsp_test(samples)
    def run_channel_test(
        self, target: ChannelTestTarget, *, duration_ms: int = 350,
        gain: float = 0.6, frequency_hz: float | None = None,
    ) -> dict[str, Any]:
        tx, mode, is_mock = self._tx_context()
        return self._audio.run_channel_test_for_transport(
            target, tx, connection_mode=mode, yield_active=self._policy.yield_active,
            is_mock=is_mock, duration_ms=duration_ms, gain=gain, frequency_hz=frequency_hz,
            is_yielding=self._policy.is_yielding)
    def get_audio_trigger_status(self, *, now: float | None = None) -> _Dict:
        return self._audio.get_audio_trigger_status(
            connection_mode=self.effective_connection_mode, now=now)
    def update_audio_trigger_config(self, patch: _Dict, *, now: float | None = None) -> _Dict:
        li = self._latest_input
        return self._audio.update_audio_trigger_layer(
            self._arbiter, patch, connection_mode=self.effective_connection_mode,
            flush_cb=lambda note: self._flush_output_safe(now=now, note=note), now=now,
            policy_lock=self._policy.lock, l2=li.l2, r2=li.r2)
    def evaluate_audio_trigger_sample(
        self, rms: float, peak: float, *, now: float | None = None,
        l2: int | None = None, r2: int | None = None,
    ) -> _Dict:
        li = self._latest_input
        return self._audio.evaluate_audio_trigger_layer(
            self._arbiter, rms, peak, connection_mode=self.effective_connection_mode,
            yield_active=self._policy.yield_active, now=now, is_yielding=self._policy.is_yielding,
            flush_cb=lambda note: self._flush_output_safe(now=now, note=note),
            policy_lock=self._policy.lock,
            l2=(li.l2 if l2 is None else l2), r2=(li.r2 if r2 is None else r2))
    def start_recording(self, name: str = "trigger_session") -> dict[str, Any]:
        sanitized = self._recorder.start(name)
        self._recorder.capture(self._arbiter.resolve().command, note="start")
        return {"recording": True, "name": sanitized}
    def stop_recording(self) -> TriggerRecording: return self._recorder.stop()
    def load_recording(self, recording: TriggerRecording) -> TriggerRecording:
        return self._recorder.load(recording)
    def get_last_recording(self) -> TriggerRecording | None: return self._recorder.last_recording
    def _are_motors_active(self) -> bool:
        with self._flush_lock:
            return self._motors_active
    async def replay_recording(self, *, speed: float = 1.0) -> int:
        return await self._replayer.replay(
            self._recorder.last_recording, speed=speed, is_yielding=self._policy.is_yielding,
            set_manual_layer=lambda c, lbl: self._arbiter.set_layer("MANUAL_LAB", c, label=lbl),
            clear_manual_if_label=lambda lbl: self._arbiter.clear_layer_if_label("MANUAL_LAB", lbl),
            are_motors_active=self._are_motors_active,
            flush_async=lambda lbl: self.flush_output_async(note=lbl, record=False),
            flush_async_safe=lambda lbl: self._flush_output_async_safe(note=lbl, record=False),
            flush_sync_safe=lambda lbl: self._flush_output_safe(note=lbl, record=False))
    def set_mock_input(self, **kwargs: Any) -> InputState:
        tx = self._transport
        if not isinstance(tx, MockDualSenseTransport):
            raise RuntimeError("Simulated input controls are only available in Mock mode")
        updated = tx.set_simulated_input(**kwargs)
        with self._flush_lock:
            if self._transport is tx:
                self._latest_input = updated
        return updated
    def subscribe(self) -> asyncio.Queue[_Dict]: return self._broadcaster.subscribe()
    def unsubscribe(self, q: asyncio.Queue[_Dict]) -> None: self._broadcaster.unsubscribe(q)
    def _broadcast(self, snapshot: _Dict, *, owned: bool = False) -> None:
        self._broadcaster.broadcast(snapshot, owned=owned)
    @property
    def game_catalog(self) -> tuple[GameMetadata, ...]: return self._detector.catalog
    def reload_game_catalog(self, catalog: tuple[GameMetadata, ...]) -> None:
        self._detector.update_catalog(catalog)
    def _finish_fw2_mutation(self, res: tuple[dict[str, Any], bool], note: str) -> dict[str, Any]:
        status, needs_flush = res
        if needs_flush and not self._policy.yield_active:
            self._flush_output_safe(note=note)
        return status
    def update_hardware_deck_config(self, patch: _Dict) -> _Dict:
        return self._finish_fw2_mutation(self._fw2.update_hardware_deck_config(patch), "fw2_deck")
    def execute_hardware_deck_action(self, action: str, *, level: float | None = None) -> _Dict:
        return self._finish_fw2_mutation(
            self._fw2.execute_hardware_deck_action(action, level=level), f"fw2_deck:{action}")
    def update_power_guardian_config(self, patch: _Dict) -> _Dict:
        return self._finish_fw2_mutation(self._fw2.update_power_guardian_config(patch), "fw2_power")
    def disconnect_bluetooth(self) -> _Dict:
        with self._flush_lock:
            tx = self._transport
            mac, conn = tx.device_info.mac_address, tx.is_connected
        mode: ConnectionMode = (
            "mock" if isinstance(tx, MockDualSenseTransport)
            else self._policy.effective_connection_mode(tx))
        return self._fw2.disconnect_bluetooth(mac, connection_mode=mode, connected=conn)
    def update_led_effects_config(self, patch: _Dict) -> _Dict:
        self._led_mode_baseline = None
        return self._finish_fw2_mutation(self._fw2.update_led_effects_config(patch), "fw2_led")
    def apply_actuator_bench(self, step: ActuatorBenchStep) -> bytes:
        cmd = build_actuator_bench_command(step)
        if step == "off":
            self._arbiter.clear_layer("MANUAL_LAB")
            return self.flush_output(note="health_bench:off")
        self._arbiter.set_layer("MANUAL_LAB", cmd, label=f"health_bench:{step}", ttl_seconds=3.0)
        return self.flush_output(note=f"health_bench:{step}")
    def export_health_passport(self) -> tuple[_Dict, str]:
        with self._flush_lock:
            tx, latest_input = self._transport, self._latest_input
        return self._fw2.export_health_passport(
            tx.device_info, self._policy.effective_connection_mode(tx), latest_input)
    async def start_dsu(self, host: str = "127.0.0.1", port: int = 26760) -> _Dict:
        return await self._fw2.start_dsu(host=host, port=port)
    async def stop_dsu(self) -> _Dict: return await self._fw2.stop_dsu()
    @property
    def dongle_telemetry(self) -> Any:
        with self._flush_lock:
            return getattr(self._transport, "ds5_dongle_snapshot", None)
    def get_snapshot(self, *, now: float | None = None,
                     _pre_resolved: _ResArb | None = None) -> _Dict:
        ts = _yield_policy.validate_now(now)
        with self._flush_lock:
            tx, inp = self._transport, self._latest_input
            tx_cnt, raw_tx, info = self._tx_count, self._last_raw_tx, tx.device_info
            conn, is_mock = tx.is_connected, isinstance(tx, MockDualSenseTransport)
        self._sync_fw3_primary_slot(tx, inp)
        with self._policy.lock:
            mode = self._policy.effective_connection_mode(tx)
            arb_meta = self._policy.snapshot_meta(connection_mode=mode)
            eff = _pre_resolved if _pre_resolved is not None else replace(
                (res := self._arbiter.resolve(now=ts)),
                command=self._apply_output_overlays(res.command, active_source=res.active_source))
        easy_block = ec.get_status() if (ec := getattr(self, "_easy_ctrl", None)) else None
        return _snap.build_engine_snapshot(
            timestamp=round(time.time(), 3), cache=self._snapshot_cache, device_info=info,
            connected=conn, is_mock=is_mock, explicit_mock=self._explicit_mock, latest_input=inp,
            resolved=eff, arbitration_meta=arb_meta, tx_count=tx_cnt, last_raw_tx=raw_tx,
            audio_snapshot=self._audio.serialize_audio_snapshot(
                self._snapshot_cache, self._live_haptics.get_status()),
            audio_trigger=self._audio.get_audio_trigger_snapshot(connection_mode=mode, now=ts),
            telemetry=self._telemetry.get_status(), recorder=self._recorder,
            hardware_deck=self._fw2.get_hardware_deck_status(),
            power_guardian=self._fw2.get_power_guardian_status(),
            led_effects=self._fw2.get_led_effects_status(), dsu=self._fw2.get_dsu_status(),
            health_lab=self._fw2.get_health_lab_summary(connection_mode=mode),
            process_loopback=self._fw3.get_process_loopback_status(),
            trigger_detents=self._fw3.get_trigger_detents_status(),
            wiretap=self._fw3.get_wiretap_status(), multi_pad=self._fw3.get_multi_pad_status(),
            reactive_triggers=self._reactive_triggers.get_status(), easy=easy_block,
            ds5_dongle=((ds := getattr(tx, "ds5_dongle_snapshot", None))
                        and ds.to_public_dict()),
            dock_sleep_active=self._fw2.dock_sleep_active, _trusted_blocks=True)
