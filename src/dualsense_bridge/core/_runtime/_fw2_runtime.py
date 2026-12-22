"""Feature Wave 2 runtime coordinator: Hardware Deck, Power Guardian, LED, Health Lab & DSU."""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

import dualsense_bridge.core.led_effects as _le
import dualsense_bridge.core.power_guardian as _pg
from dualsense_bridge.audio.endpoint_volume import AudioEndpointController
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _trigger_rules as _tr
from dualsense_bridge.core._runtime._fs_guard import CrossLoopAsyncGate
from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
from dualsense_bridge.core.health_bench import ControllerHealthBench, format_passport_markdown
from dualsense_bridge.core.led_effects import DynamicLightbarConfig, DynamicLightbarController
from dualsense_bridge.protocol import calibration as _cal
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry import dsu_server as _dsu
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo, decode_device_board_revision

logger = logging.getLogger(__name__)
LowBatteryHeartbeatPulse = _tr.LowBatteryHeartbeatPulse
_validate_level_opt = _tr._validate_level_opt
_coerce_mute_led = _pe.coerce_mute_led
_parse_imu_calibration_safe = _pe.parse_imu_calibration_safe
_format_imu_sample = _pe.format_imu_sample
_safe_call = _pe.safe_fw2_call
_Dict = dict[str, Any]
_Rgb = tuple[int, int, int]
_OptCb = Callable[[], Any] | None
_RawBuf = bytes | bytearray | memoryview | None
_OFF_TRIGGER = TriggerEffect(mode="off")
_DECK_ACTIONS = frozenset(
    {"toggle_mic_mute", "toggle_master_mute", "volume_up", "volume_down", "set_volume"})
Fw2TickEffect = _pe.Fw2TickEffect
_Overlays = _pe.Fw2Overlays
_NO_EFFECT = Fw2TickEffect(False, False, False, False)
class Fw2RuntimeCoordinator:
    """Thread-safe Layer 3 coordinator for FW2 runtime subsystems and output overlays."""
    def __init__(
        self, audio_endpoint: AudioEndpointController, *, on_cycle_profile: _OptCb = None,
        on_toggle_live_haptics: _OptCb = None,
        hardware_deck_config: HardwareDeckConfig | None = None,
        power_guardian_config: _pg.PowerGuardianConfig | None = None,
        led_effects_config: DynamicLightbarConfig | None = None,
        bt_disconnect_ops: _pg.BtDisconnectOps | None = None,
    ) -> None:
        self._lock, self._audio_endpoint = threading.Lock(), audio_endpoint
        self._hardware_deck = HardwareControlDeck(
            audio_endpoint, config=hardware_deck_config,
            on_cycle_profile=on_cycle_profile, on_toggle_live_haptics=on_toggle_live_haptics)
        self._power_guardian = _pg.PowerGuardian(config=power_guardian_config)
        self._dock_sleep, self._battery_alerts = _pe.DockSleepTracker(), _pe.BatteryAlertTracker()
        self._heartbeat = LowBatteryHeartbeatPulse()
        self._led_effects = DynamicLightbarController(config=led_effects_config)
        self._health_bench, self._bt_disconnect_ops = ControllerHealthBench(), bt_disconnect_ops
        self._raw_calib: tuple[bytes | None, ConnectionMode | None] = (None, None)
        self._imu_calibration = _cal.DEFAULT_IMU_CALIBRATION
        self._latest_imu_sample = _cal.calibrate_input_state(InputState(), self._imu_calibration)
        self._dsu = _dsu.DsuMotionServer(host=_dsu.DSU_DEFAULT_HOST, port=_dsu.DSU_DEFAULT_PORT)
        self._dsu_running = self._bt_disconnect_in_flight = self._stopping = False
        self._dsu_lock = CrossLoopAsyncGate()
        self._ov, self._reset_gen, self._stop_gen = _Overlays(), 0, 0
        self._bt_disconnect_thread: threading.Thread | None = None
        self._last_bt_disconnect: _Dict | None = None
    def _get_dsu_lock(self) -> CrossLoopAsyncGate: return self._dsu_lock
    @property
    def reset_gen(self) -> int:
        with self._lock:
            return self._reset_gen
    def begin_stop(self) -> bool:
        with self._lock:
            was, self._stopping, self._stop_gen = self._stopping, True, self._stop_gen + 1
            return was
    def clear_stop(self) -> None:
        with self._lock:
            self._stopping = False
    @property
    def dock_sleep_active(self) -> bool: return self._dock_sleep.is_active
    def _disconnect_dsu_slots(self, dsu: _dsu.DsuMotionServer, cal: _cal.ImuCalibration,
                              mode: ConnectionMode) -> None:
        for sid in tuple(dsu.get_status().get("connected_slots", ())):
            kw = {"calibration": cal, "connection_mode": mode} if sid == 0 else {
                "connection_mode": "usb"}
            _safe_call("DSU", dsu.push_input_state, None, InputState(),
                       connected=False, slot_id=sid, **kw)
    def on_enter_yield(self) -> None:
        with self._lock:
            self._reset_gen += 1
            self._heartbeat.reset()
            ov = self._ov
            ov.disarm, ov.mute_led, ov.eco_mpr_clear = False, None, ov.eco_mpr_clear or ov.eco
            ov.eco, ov.eco_mpr, ov.eco_lb, ov.dock_sleep = False, None, None, False
            dsu, cal = self._dsu, self._imu_calibration
            mode: ConnectionMode = self._raw_calib[1] or "usb"
        self._hardware_deck.reset()
        self._power_guardian.reset()
        self._dock_sleep.reset()
        self._led_effects.clear_flash()
        self._disconnect_dsu_slots(dsu, cal, mode)
        with self._lock:
            self._heartbeat.reset()
    def on_transport_reset(self, *, raw_imu_calibration: bytes | None,
                           connection_mode: ConnectionMode, connected: bool) -> None:
        self.on_enter_yield()
        self._battery_alerts.reset()
        self._led_effects.reset()
        cal = _parse_imu_calibration_safe(raw_imu_calibration, mode=(m := connection_mode))
        with self._lock:
            self._reset_gen, self._ov, self._imu_calibration = self._reset_gen + 1, _Overlays(), cal
            self._raw_calib = (raw_imu_calibration, m)
            self._latest_imu_sample = _cal.calibrate_input_state(InputState(), cal)
            dsu = self._dsu if self._dsu_running else None
        if dsu is not None and not connected:
            dsu.push_input_state(InputState(), calibration=cal, connection_mode=m, connected=False)
    def _refresh_imu_calib(self, raw: bytes | None, mode: ConnectionMode,
                           gen: int) -> _cal.ImuCalibration | None:
        parsed = _parse_imu_calibration_safe(raw, mode=mode)
        with self._lock:
            if gen != self._reset_gen:
                return None
            self._raw_calib, self._imu_calibration = (raw, mode), parsed
            return parsed
    def _clear_bt_flight(self, th: threading.Thread, res: _pg.BtDisconnectResult | None) -> None:
        with self._lock:
            if res is not None:
                self._last_bt_disconnect = res.to_dict()
            self._bt_disconnect_in_flight = False
            if self._bt_disconnect_thread is th:
                self._bt_disconnect_thread = None
    def _bt_worker(self, mac: str) -> None:
        res: _pg.BtDisconnectResult | None = None
        try:
            res = _pg.disconnect_bluetooth_device(mac, ops=self._bt_disconnect_ops)
        except Exception as exc:
            logger.warning("Background BT disconnect failed (%s)", type(exc).__name__)
            res = _pg.BtDisconnectResult(False, _pg.mask_mac_address(mac), 0, 1, "BT disconnect")
        finally:
            self._clear_bt_flight(threading.current_thread(), res)
    def _trigger_bt_disconnect_async(self, mac: str, *, expected_gen: int | None = None) -> bool:
        with self._lock:
            if (self._stopping or self._bt_disconnect_in_flight
                    or (expected_gen is not None and expected_gen != self._reset_gen)):
                return False
            th = threading.Thread(target=self._bt_worker, args=(mac,),
                                  name="dualsense-bt-disconnect", daemon=True)
            self._bt_disconnect_in_flight, self._bt_disconnect_thread = True, th
        try:
            th.start()
        except BaseException:
            self._clear_bt_flight(th, None)
            raise
        return True
    def _commit_tick_overlays(
        self, pg: _pg.PowerGuardianDecision, mute_led: MuteLedMode | None, lb_mode: str | None,
        lb_rgb: _Rgb | None, *, gen: int | None = None, dk_ok: bool = True, dock: bool = False,
    ) -> bool | None:
        with self._lock:
            if gen is not None and gen != self._reset_gen:
                return None
            ov, p, d = self._ov, self._power_guardian.config, self._hardware_deck.config
            disarm = dock or (pg.disarm_triggers and p.enabled and p.idle_trigger_disarm_enabled)
            eco = pg.eco_active and p.enabled and p.auto_eco_throttle_enabled
            eco_clr = False if eco else (ov.eco_mpr_clear or ov.eco)
            eco_mpr, eco_lb = (pg.motor_power_reduction, pg.led_brightness) if eco else (None, None)
            fuel = pg.player_leds_fuel_bar if p.enabled and p.battery_fuel_bar_enabled else None
            m_led = None if not (d.enabled and d.sync_mute_led) else (
                mute_led if dk_ok else ov.mute_led)
            static = self._led_effects.config.mode == "static" or lb_mode == "static"
            rgb = (None if (static and not self._led_effects.has_active_flash())
                   else (lb_rgb if lb_rgb is not None else ov.rgb))
            nxt = _Overlays(disarm, eco, eco_clr, eco_mpr, eco_lb, fuel, m_led, rgb, dock)
            if ov == nxt:
                return False
            self._ov = nxt
            return True
    def _finish_input_overlays(
        self, state: InputState, pid: int, raw_report: _RawBuf, m: ConnectionMode,
        connected: bool, audio_rms: float, audio_peak: float, is_mock: bool,
        mac_address: str, now: float | None, gen: int,
    ) -> Fw2TickEffect:
        dk = _safe_call("deck", self._hardware_deck.process_input, None, state,
                        pid=pid, raw_report=raw_report, now=now)
        pg = self._power_guardian.evaluate(state, connection_mode=m, connected=connected, now=now)
        dock = self._dock_sleep.evaluate(state, connected=connected, connection_mode=m, now=now)
        balert = self._battery_alerts.evaluate(state, connected=connected, is_mock=is_mock)
        lb = _safe_call("LED", self._led_effects.tick, None, battery_percent=state.battery_percent,
                        battery_status=state.battery_status, audio_rms=audio_rms,
                        audio_peak=audio_peak, connection_mode=m, now=now)
        changed = self._commit_tick_overlays(
            pg, dk.desired_mute_led if dk else None, lb.mode if lb else None,
            lb.rgb if lb else None, gen=gen, dk_ok=(dk is not None), dock=dock.active)
        if changed is None:
            return _NO_EFFECT
        pc = self._power_guardian.config
        with self._lock:
            if gen != self._reset_gen:
                return _NO_EFFECT
            hb = self._heartbeat.tick(
                pg.low_battery_heartbeat_tier, now=now, yield_active=False,
                enabled=pc.enabled and pc.low_battery_heartbeat_enabled)
        chord_bt = m == "bluetooth" and bool(dk and "chord_bt_disconnect" in dk.actions_fired)
        bt = bool((pg.should_disconnect_bt or dock.should_disconnect_bt or chord_bt)
                  and not is_mock and mac_address
                  and self._trigger_bt_disconnect_async(mac_address, expected_gen=gen))
        return Fw2TickEffect(
            (emit := bool(lb and lb.should_emit)) or changed or hb, changed or hb, emit, bt,
            dock.active, dock.changed, balert)
    def on_input_sample(
        self, state: InputState, *, raw_report: _RawBuf = None,
        raw_imu_calibration: bytes | None = None, pid: int, connection_mode: ConnectionMode,
        connected: bool, audio_rms: float = 0.0, audio_peak: float = 0.0,
        yield_active: bool = False, is_mock: bool = False, mac_address: str = "",
        now: float | None = None, expected_gen: int | None = None) -> Fw2TickEffect:
        m = connection_mode
        with self._lock:
            if expected_gen is not None and expected_gen != self._reset_gen:
                return _NO_EFFECT
            gen = self._reset_gen
            cal = self._imu_calibration if (raw_imu_calibration, m) == self._raw_calib else None
        if cal is None and (cal := self._refresh_imu_calib(raw_imu_calibration, m, gen)) is None:
            return _NO_EFFECT
        sample = _cal.calibrate_input_state(state, cal)
        _safe_call("health", self._health_bench.record_sample, None, state,
                   host_monotonic_s=now, connection_mode=m)
        with self._lock:
            if gen != self._reset_gen:
                return _NO_EFFECT
            self._latest_imu_sample, dsu = sample, (self._dsu if self._dsu_running else None)
        if yield_active:
            return _NO_EFFECT
        if dsu is not None:
            _safe_call("DSU", dsu.push_input_state, None, state, calibration=cal,
                       calibrated_sample=sample, connection_mode=m, connected=connected)
        return self._finish_input_overlays(
            state, pid, raw_report, m, connected, audio_rms, audio_peak, is_mock,
            mac_address, now, gen)
    def apply_output_overlays(self, cmd: OutputCommand) -> OutputCommand:
        with self._lock:
            ov = replace(self._ov)
            rgb = (ov.rgb if ov.rgb and (self._led_effects.config.mode != "static"
                                         or self._led_effects.has_active_flash()) else None)
        upd: _Dict = {}
        if ov.disarm:
            upd["left_trigger"] = upd["right_trigger"] = _OFF_TRIGGER
        if ov.eco:
            if cmd.motor_power_reduction is None and ov.eco_mpr is not None:
                upd["motor_power_reduction"] = ov.eco_mpr
            upd["led_brightness"] = LedBrightness.LOW if ov.eco_lb is None else ov.eco_lb
        elif ov.eco_mpr_clear and cmd.motor_power_reduction is None:
            upd["motor_power_reduction"] = 0
        if ov.dock_sleep:
            upd["led_brightness"] = LedBrightness.LOW
        for k, v in (("player_leds", ov.fuel), ("mute_led", ov.mute_led), ("lightbar_rgb", rgb)):
            if v is not None:
                upd[k] = v
        return self._heartbeat.apply_overlay(replace(cmd, **upd) if upd else cmd)
    def on_output_flushed(self, sent_cmd: OutputCommand) -> bool:
        with self._lock:
            if not self._ov.eco and self._ov.eco_mpr_clear and sent_cmd.motor_power_reduction == 0:
                self._ov.eco_mpr_clear = False
                return True
            return False
    def _sync_mute_led_cache(self, status: Mapping[str, Any]) -> bool:
        desired = _coerce_mute_led(status.get("desired_mute_led"))
        with self._lock:
            cfg = self._hardware_deck.config
            eff = desired if (cfg.enabled and cfg.sync_mute_led) else None
            changed, self._ov.mute_led = eff != self._ov.mute_led, eff
            return changed
    def get_hardware_deck_status(self) -> _Dict: return self._hardware_deck.get_status()
    def get_led_effects_status(self) -> _Dict: return self._led_effects.get_status()
    def trigger_mode_flash(self, mode_id: str, **kw: Any) -> _le.ModeFlashResult:
        return self._led_effects.trigger_mode_flash(mode_id, **kw)
    def bind_p10_chords(self, **kw: Any) -> None: self._hardware_deck.set_chord_callbacks(**kw)
    def set_audio_endpoint(self, controller: AudioEndpointController) -> None:
        self._hardware_deck.set_audio_controller(controller)
        with self._lock:
            self._audio_endpoint = controller
    def get_dsu_status(self) -> _Dict:
        with self._lock:
            return self._dsu.get_status()
    def reset_health_lab(self) -> _Dict:
        self._health_bench.reset()
        return self.get_health_lab_summary()
    def update_hardware_deck_config(self, patch: Mapping[str, Any]) -> tuple[_Dict, bool]:
        dk, was_on = self._hardware_deck, self._hardware_deck.config.enabled
        if dk.update_config(patch).enabled and (not was_on or "sync_mute_led" in patch):
            dk.sync_audio_state()
        return (st := dk.get_status()), self._sync_mute_led_cache(st)
    def execute_hardware_deck_action(self, action: str,
                                     *, level: float | None = None) -> tuple[_Dict, bool]:
        if not isinstance(action, str) or action not in _DECK_ACTIONS:
            raise ValueError(f"Unknown hardware deck action {action!r}")
        ep = self._audio_endpoint
        if action in ("toggle_mic_mute", "toggle_master_mute"):
            (ep.toggle_mic_mute if action == "toggle_mic_mute" else ep.toggle_master_mute)()
        elif action == "set_volume":
            ep.set_master_volume(_validate_level_opt(level, require=True) or 0.0)
        else:
            step = _validate_level_opt(level)
            if (d := self._hardware_deck.config.edge_fn_vol_step if step is None else step) <= 0.0:
                raise ValueError("Volume step level must be > 0.0")
            ep.step_master_volume(d if action == "volume_up" else -d)
        self._hardware_deck.sync_audio_state()
        return (st := self._hardware_deck.get_status()), self._sync_mute_led_cache(st)
    def get_power_guardian_status(self) -> _Dict:
        st = self._power_guardian.get_status()
        with self._lock:
            lb = self._last_bt_disconnect
        st["last_bt_disconnect"], st["heartbeat"] = (
            dict(lb) if lb else None, self._heartbeat.get_status())
        return st
    def update_power_guardian_config(self, patch: Mapping[str, Any]) -> tuple[_Dict, bool]:
        st, c = self._power_guardian.update_config(patch), self._power_guardian.config
        hb_clr = False if c.enabled and c.low_battery_heartbeat_enabled else self._heartbeat.reset()
        with self._lock:
            ov, before = self._ov, replace(self._ov)
            ov.disarm = ov.dock_sleep or (ov.disarm and c.enabled and c.idle_trigger_disarm_enabled)
            if not (c.enabled and c.auto_eco_throttle_enabled):
                ov.eco_mpr_clear, ov.eco, ov.eco_mpr, ov.eco_lb = (
                    ov.eco_mpr_clear or ov.eco, False, None, None)
            last_dec = st.get("last_decision")
            if not (c.enabled and c.battery_fuel_bar_enabled):
                ov.fuel = None
            elif isinstance(last_dec, Mapping) and isinstance(last_dec.get("battery_percent"), int):
                ov.fuel = _pg.battery_percent_to_fuel_bar(int(last_dec["battery_percent"]))
            changed, lb = (ov != before) or hb_clr, self._last_bt_disconnect
        st["last_bt_disconnect"], st["heartbeat"] = (
            dict(lb) if lb else None, self._heartbeat.get_status())
        return st, changed
    def disconnect_bluetooth(self, mac_address: str, *, connection_mode: ConnectionMode,
                             connected: bool) -> _Dict:
        return _pe.run_guarded_bt_disconnect(
            self, _pg, mac_address, connection_mode=connection_mode, connected=connected)
    def update_led_effects_config(self, patch: Mapping[str, Any]) -> tuple[_Dict, bool]:
        st = self._led_effects.update_config(patch)
        with self._lock:
            before, self._ov.rgb = self._ov.rgb, (
                None if self._led_effects.config.mode == "static" else self._ov.rgb)
            return st, self._ov.rgb != before
    def get_health_lab_summary(self, *, connection_mode: ConnectionMode | None = None) -> _Dict:
        with self._lock:
            cal, s = self._imu_calibration, self._latest_imu_sample
            mode: ConnectionMode = connection_mode or self._raw_calib[1] or "usb"
        m, grade, advice = self._health_bench.evaluate_summary(
            connection_mode=mode, calibration=cal)
        return {**m, "grade": grade, "advice": advice, "imu_calibrated": cal.is_valid,
                "imu_calibration_summary": cal.to_dict(), "imu_sample": _format_imu_sample(s)}
    def push_dsu_slot_states(
        self, slot_states: Mapping[int, tuple[InputState, ConnectionMode, bool]]
    ) -> None:
        with self._lock:
            dsu = self._dsu if self._dsu_running else None
        if dsu is not None:
            _pe.push_secondary_dsu_slots(dsu, slot_states)
    def export_health_passport(self, info: DeviceInfo, mode: ConnectionMode,
                               latest_input: InputState) -> tuple[_Dict, str]:
        with self._lock:
            cal = self._imu_calibration
        p = self._health_bench.export_passport(
            device_model=info.product_name, connection_mode=mode, calibration=cal,
            firmware_hex=info.firmware_version or info.update_version or "unknown",
            battery_percent=latest_input.battery_percent,
            battery_status=latest_input.battery_status,
            board_revision=decode_device_board_revision(info))
        return p, format_passport_markdown(p)
    async def start_dsu(self, host: str = _dsu.DSU_DEFAULT_HOST,
                        port: int = _dsu.DSU_DEFAULT_PORT) -> _Dict:
        if port == _dsu.DSU_FORBIDDEN_PORT:
            raise ValueError(f"Port {_dsu.DSU_FORBIDDEN_PORT} is forbidden (reserved)")
        cand = (cand_srv := _dsu.DsuMotionServer(host=host, port=port)).get_status()
        async with self._get_dsu_lock():
            with self._lock:
                if self._stopping:
                    raise RuntimeError("Stopping")
                sgen, cur_srv = self._stop_gen, self._dsu
            cur = cur_srv.get_status()
            if cur["running"] and (cur["host"], cur["port"]) == (cand["host"], cand["port"]):
                return cur
            await cand_srv.start()
            with self._lock:
                if not (stop_cand := self._stopping or self._stop_gen != sgen):
                    self._dsu, self._dsu_running = cand_srv, True
            if stop_cand:
                await cand_srv.stop()
                raise RuntimeError("Stopping")
            if cur["running"] and cur_srv is not cand_srv:
                await cur_srv.stop()
            return cand_srv.get_status()
    async def stop_dsu(self) -> _Dict:
        async with self._get_dsu_lock():
            with self._lock:
                self._dsu_running, cur_srv = False, self._dsu
            await cur_srv.stop()
            return cur_srv.get_status()
    async def stop(self) -> None:
        was = self.begin_stop()
        try:
            await self.stop_dsu()
        finally:
            with self._lock:
                th = self._bt_disconnect_thread
            try:
                if th is not None and th is not threading.current_thread() and th.is_alive():
                    await _pe.join_thread_async(th, 1.5)
            finally:
                if not was:
                    self.clear_stop()
__all__ = ["Fw2RuntimeCoordinator", "Fw2TickEffect"]
