"""Feature Wave 2 runtime coordinator: Hardware Deck, Power Guardian, LED, Health Lab & DSU."""

from __future__ import annotations

import asyncio
import logging
import math
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from dualsense_bridge.audio.endpoint_volume import AudioEndpointController
from dualsense_bridge.core import power_guardian as _pg
from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
from dualsense_bridge.core.health_bench import ControllerHealthBench, format_passport_markdown
from dualsense_bridge.core.led_effects import DynamicLightbarConfig, DynamicLightbarController
from dualsense_bridge.protocol import calibration as _cal
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry import dsu_server as _dsu
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo

logger = logging.getLogger(__name__)
_OFF_TRIGGER = TriggerEffect(mode="off")
_DECK_DIRECT_ACTIONS: frozenset[str] = frozenset(
    {"toggle_mic_mute", "toggle_master_mute", "volume_up", "volume_down", "set_volume"}
)
_OverlayState = tuple[
    bool, bool, int | None, LedBrightness | None, int | None, MuteLedMode | None,
    tuple[int, int, int] | None,
]


@dataclass(frozen=True, slots=True)
class Fw2TickEffect:
    """Outcome of evaluating one input frame across all FW2 runtime subsystems."""

    needs_flush: bool
    overlay_changed: bool
    lightbar_emitted: bool
    bt_disconnect_triggered: bool


def _coerce_mute_led(raw: object) -> MuteLedMode | None:
    if isinstance(raw, MuteLedMode):
        return raw
    return MuteLedMode(raw) if isinstance(raw, int) and not isinstance(raw, bool) else None


def _validate_level_opt(level: float | None, *, require: bool = False) -> float | None:
    if level is None:
        if require:
            raise ValueError("level is required for set_volume")
        return None
    if isinstance(level, bool) or not isinstance(level, (int, float)):
        raise ValueError(f"level must be numeric, got {type(level).__name__}")
    val = float(level)
    if not math.isfinite(val) or not 0.0 <= val <= 1.0:
        raise ValueError(f"level must be finite in [0.0, 1.0], got {level!r}")
    return val


def _parse_imu_calibration_safe(raw: bytes | None, *, mode: ConnectionMode) -> _cal.ImuCalibration:
    if raw is None:
        return _cal.DEFAULT_IMU_CALIBRATION
    try:
        return _cal.parse_feature_calibration(raw, verify_bt_crc=(mode == "bluetooth"))
    except (TypeError, ValueError) as exc:
        logger.debug("Feature 0x05 IMU calibration fallback (%s)", type(exc).__name__)
        return _cal.DEFAULT_IMU_CALIBRATION


def _format_imu_sample(sample: _cal.CalibratedImuSample) -> dict[str, Any]:
    return {
        "gyro_dps": [round(float(v), 3) for v in sample.gyro_dps],
        "accel_g": [round(float(v), 4) for v in sample.accel_g],
        "sensor_timestamp_us": int(sample.sensor_timestamp_us),
        "calibrated": bool(sample.calibrated),
    }


class Fw2RuntimeCoordinator:
    """Thread-safe Layer 3 coordinator for FW2 runtime subsystems and output overlays."""

    def __init__(
        self, audio_endpoint: AudioEndpointController, *,
        on_cycle_profile: Callable[[], Any] | None = None,
        on_toggle_live_haptics: Callable[[], Any] | None = None,
        hardware_deck_config: HardwareDeckConfig | None = None,
        power_guardian_config: _pg.PowerGuardianConfig | None = None,
        led_effects_config: DynamicLightbarConfig | None = None,
        bt_disconnect_ops: _pg.BtDisconnectOps | None = None,
    ) -> None:
        self._lock, self._audio_endpoint = threading.Lock(), audio_endpoint
        self._hardware_deck = HardwareControlDeck(
            audio_endpoint, config=hardware_deck_config,
            on_cycle_profile=on_cycle_profile, on_toggle_live_haptics=on_toggle_live_haptics,
        )
        self._power_guardian = _pg.PowerGuardian(config=power_guardian_config)
        self._led_effects = DynamicLightbarController(config=led_effects_config)
        self._health_bench, self._bt_disconnect_ops = ControllerHealthBench(), bt_disconnect_ops
        self._raw_calib_bytes: bytes | None = None
        self._raw_calib_mode: ConnectionMode | None = None
        self._imu_calibration: _cal.ImuCalibration = _cal.DEFAULT_IMU_CALIBRATION
        self._latest_imu_sample = _cal.calibrate_input_state(
            InputState(), _cal.DEFAULT_IMU_CALIBRATION
        )
        self._dsu = _dsu.DsuMotionServer(host=_dsu.DSU_DEFAULT_HOST, port=_dsu.DSU_DEFAULT_PORT)
        self._dsu_running = self._disarm_triggers = self._eco_active = False
        self._bt_disconnect_in_flight = False
        self._dsu_lock: asyncio.Lock | None = None
        self._dsu_lock_loop: asyncio.AbstractEventLoop | None = None
        self._eco_motor_power_reduction: int | None = None
        self._eco_led_brightness: LedBrightness | None = None
        self._player_leds_fuel_bar: int | None = None
        self._desired_mute_led: MuteLedMode | None = None
        self._dynamic_lightbar_rgb: tuple[int, int, int] | None = None
        self._bt_disconnect_thread: threading.Thread | None = None
        self._last_bt_disconnect: dict[str, Any] | None = None

    def _overlay_tuple_locked(self) -> _OverlayState:
        return (
            self._disarm_triggers, self._eco_active, self._eco_motor_power_reduction,
            self._eco_led_brightness, self._player_leds_fuel_bar, self._desired_mute_led,
            self._dynamic_lightbar_rgb,
        )

    def _get_dsu_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._dsu_lock is None or self._dsu_lock_loop is not loop:
            self._dsu_lock, self._dsu_lock_loop = asyncio.Lock(), loop
        return self._dsu_lock

    def _refresh_imu_calibration(
        self, raw_calib: bytes | None, mode: ConnectionMode
    ) -> _cal.ImuCalibration:
        with self._lock:
            if raw_calib == self._raw_calib_bytes and mode == self._raw_calib_mode:
                return self._imu_calibration
        parsed = _parse_imu_calibration_safe(raw_calib, mode=mode)
        with self._lock:
            self._raw_calib_bytes, self._raw_calib_mode, self._imu_calibration = (
                raw_calib, mode, parsed,
            )
            return parsed

    def _trigger_bt_disconnect_async(self, mac_address: str) -> bool:
        with self._lock:
            if self._bt_disconnect_in_flight:
                return False
            self._bt_disconnect_in_flight = True

        def _worker() -> None:
            try:
                res_dict = _pg.disconnect_bluetooth_device(
                    mac_address, ops=self._bt_disconnect_ops
                ).to_dict()
            except Exception as exc:
                logger.warning("Background BT disconnect failed (%s)", type(exc).__name__)
                res_dict = _pg.BtDisconnectResult(
                    False, _pg.mask_mac_address(mac_address), 0, 1, "Bluetooth disconnect failed"
                ).to_dict()
            with self._lock:
                self._last_bt_disconnect, self._bt_disconnect_in_flight = res_dict, False
                if self._bt_disconnect_thread is threading.current_thread():
                    self._bt_disconnect_thread = None

        th = threading.Thread(target=_worker, name="dualsense-bt-disconnect", daemon=True)
        with self._lock:
            self._bt_disconnect_thread = th
        th.start()
        return True

    def _commit_tick_overlays(
        self, pg_dec: _pg.PowerGuardianDecision, mute_led: MuteLedMode | None,
        lb_mode: str, lb_rgb: tuple[int, int, int] | None,
    ) -> bool:
        with self._lock:
            before = self._overlay_tuple_locked()
            self._disarm_triggers, self._eco_active = pg_dec.disarm_triggers, pg_dec.eco_active
            self._eco_motor_power_reduction = pg_dec.motor_power_reduction
            self._eco_led_brightness = pg_dec.led_brightness
            self._player_leds_fuel_bar, self._desired_mute_led = (
                pg_dec.player_leds_fuel_bar, mute_led,
            )
            if lb_mode == "static":
                self._dynamic_lightbar_rgb = None
            elif lb_rgb is not None:
                self._dynamic_lightbar_rgb = lb_rgb
            return self._overlay_tuple_locked() != before

    def on_input_sample(
        self, state: InputState, *, raw_report: bytes | bytearray | memoryview | None = None,
        raw_imu_calibration: bytes | None = None, pid: int, connection_mode: ConnectionMode,
        connected: bool, audio_rms: float = 0.0, audio_peak: float = 0.0,
        yield_active: bool = False, is_mock: bool = False, mac_address: str = "",
        now: float | None = None,
    ) -> Fw2TickEffect:
        """Process one controller input sample across IMU, Health Lab, DSU, Deck, Power & LED."""
        calib = self._refresh_imu_calibration(raw_imu_calibration, connection_mode)
        sample = _cal.calibrate_input_state(state, calib)
        self._health_bench.record_sample(
            state, host_monotonic_s=now, connection_mode=connection_mode
        )
        with self._lock:
            self._latest_imu_sample, dsu = sample, (self._dsu if self._dsu_running else None)
        if dsu is not None:
            dsu.push_input_state(
                state, calibration=calib, connection_mode=connection_mode, connected=connected
            )
        deck_res = self._hardware_deck.process_input(state, pid=pid, raw_report=raw_report, now=now)
        pg_dec = self._power_guardian.evaluate(
            state, connection_mode=connection_mode, connected=connected, now=now
        )
        lb_res = self._led_effects.tick(
            battery_percent=state.battery_percent, battery_status=state.battery_status,
            audio_rms=audio_rms, audio_peak=audio_peak, connection_mode=connection_mode, now=now,
        )
        changed = self._commit_tick_overlays(
            pg_dec, deck_res.desired_mute_led, lb_res.mode, lb_res.rgb
        )
        bt_triggered = bool(
            pg_dec.should_disconnect_bt and not yield_active and not is_mock and mac_address
            and self._trigger_bt_disconnect_async(mac_address)
        )
        return Fw2TickEffect(
            (not yield_active) and (changed or lb_res.should_emit),
            changed, lb_res.should_emit, bt_triggered,
        )

    def apply_output_overlays(self, cmd: OutputCommand) -> OutputCommand:
        """Apply active FW2 output overlays non-destructively (returns cmd unchanged by default)."""
        with self._lock:
            disarm, eco = self._disarm_triggers, self._eco_active
            eco_mpr, eco_lb = self._eco_motor_power_reduction, self._eco_led_brightness
            fuel, mute_led = self._player_leds_fuel_bar, self._desired_mute_led
            dyn_rgb = (
                self._dynamic_lightbar_rgb if self._led_effects.config.mode != "static" else None
            )
        updates: dict[str, Any] = {}
        if disarm:
            updates["left_trigger"] = updates["right_trigger"] = _OFF_TRIGGER
        if eco:
            if cmd.motor_power_reduction is None and eco_mpr is not None:
                updates["motor_power_reduction"] = eco_mpr
            updates["led_brightness"] = eco_lb if eco_lb is not None else LedBrightness.LOW
        if fuel is not None:
            updates["player_leds"] = fuel
        if mute_led is not None:
            updates["mute_led"] = mute_led
        if dyn_rgb is not None:
            updates["lightbar_rgb"] = dyn_rgb
        return replace(cmd, **updates) if updates else cmd

    def _sync_mute_led_cache(self, status: Mapping[str, Any]) -> bool:
        desired = _coerce_mute_led(status.get("desired_mute_led"))
        with self._lock:
            changed, self._desired_mute_led = desired != self._desired_mute_led, desired
            return changed

    def get_hardware_deck_status(self) -> dict[str, Any]: return self._hardware_deck.get_status()
    def get_led_effects_status(self) -> dict[str, Any]: return self._led_effects.get_status()
    def get_dsu_status(self) -> dict[str, Any]:
        with self._lock:
            return self._dsu.get_status()
    def reset_health_lab(self) -> dict[str, Any]:
        self._health_bench.reset()
        return self.get_health_lab_summary()

    def update_hardware_deck_config(self, patch: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        was_on = self._hardware_deck.config.enabled
        new_cfg = self._hardware_deck.update_config(patch)
        if new_cfg.enabled and (not was_on or "sync_mute_led" in patch):
            self._hardware_deck.sync_audio_state()
        status = self._hardware_deck.get_status()
        return status, self._sync_mute_led_cache(status)

    def execute_hardware_deck_action(
        self, action: str, *, level: float | None = None
    ) -> tuple[dict[str, Any], bool]:
        if not isinstance(action, str) or action not in _DECK_DIRECT_ACTIONS:
            raise ValueError(f"Unknown hardware deck action {action!r}")
        if action == "toggle_mic_mute":
            self._audio_endpoint.toggle_mic_mute()
        elif action == "toggle_master_mute":
            self._audio_endpoint.toggle_master_mute()
        elif action == "set_volume":
            val = _validate_level_opt(level, require=True)
            self._audio_endpoint.set_master_volume(0.0 if val is None else val)
        else:
            step = _validate_level_opt(level, require=False)
            delta = self._hardware_deck.config.edge_fn_vol_step if step is None else step
            if delta <= 0.0:
                raise ValueError("Volume step level must be > 0.0")
            self._audio_endpoint.step_master_volume(delta if action == "volume_up" else -delta)
        self._hardware_deck.sync_audio_state()
        status = self._hardware_deck.get_status()
        return status, self._sync_mute_led_cache(status)

    def get_power_guardian_status(self) -> dict[str, Any]:
        status = self._power_guardian.get_status()
        with self._lock:
            last_bt = self._last_bt_disconnect
        status["last_bt_disconnect"] = dict(last_bt) if last_bt else None
        return status

    def update_power_guardian_config(self, patch: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        status = self._power_guardian.update_config(patch)
        cfg, last_dec = self._power_guardian.config, status.get("last_decision")
        with self._lock:
            before = self._overlay_tuple_locked()
            if not cfg.enabled or not cfg.idle_trigger_disarm_enabled:
                self._disarm_triggers = False
            if not cfg.enabled or not cfg.auto_eco_throttle_enabled:
                self._eco_active = False
                self._eco_motor_power_reduction = self._eco_led_brightness = None
            if not cfg.enabled or not cfg.battery_fuel_bar_enabled:
                self._player_leds_fuel_bar = None
            elif isinstance(last_dec, Mapping) and isinstance(last_dec.get("battery_percent"), int):
                self._player_leds_fuel_bar = _pg.battery_percent_to_fuel_bar(
                    int(last_dec["battery_percent"])
                )
            changed, last_bt = self._overlay_tuple_locked() != before, self._last_bt_disconnect
        status["last_bt_disconnect"] = dict(last_bt) if last_bt else None
        return status, changed

    def disconnect_bluetooth(
        self, mac_address: str, *, connection_mode: ConnectionMode, connected: bool
    ) -> dict[str, Any]:
        masked = _pg.mask_mac_address(mac_address)
        if connection_mode != "bluetooth":
            res = _pg.BtDisconnectResult(
                False, masked, 0, 50, "Bluetooth disconnect requires an active Bluetooth link"
            )
        elif not connected:
            res = _pg.BtDisconnectResult(False, masked, 0, 1167, "No active Bluetooth connection")
        elif not mac_address.strip():
            res = _pg.BtDisconnectResult(
                False, masked, 0, 87, "Controller Bluetooth MAC unavailable (Feature 0x09 not read)"
            )
        else:
            res = _pg.disconnect_bluetooth_device(mac_address, ops=self._bt_disconnect_ops)
        res_dict = res.to_dict()
        with self._lock:
            self._last_bt_disconnect = dict(res_dict)
        return res_dict

    def update_led_effects_config(self, patch: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        status = self._led_effects.update_config(patch)
        with self._lock:
            before = self._dynamic_lightbar_rgb
            if self._led_effects.config.mode == "static":
                self._dynamic_lightbar_rgb = None
            return status, self._dynamic_lightbar_rgb != before

    def get_health_lab_summary(self) -> dict[str, Any]:
        metrics = self._health_bench.get_metrics()
        with self._lock:
            calib, sample = self._imu_calibration, self._latest_imu_sample
        metrics["imu_calibrated"] = calib.is_valid
        metrics["imu_calibration_summary"] = calib.to_dict()
        metrics["imu_sample"] = _format_imu_sample(sample)
        return metrics

    def export_health_passport(
        self, device_info: DeviceInfo, connection_mode: ConnectionMode, latest_input: InputState
    ) -> tuple[dict[str, Any], str]:
        with self._lock:
            calib = self._imu_calibration
        fw_hex = device_info.firmware_version or device_info.update_version or "unknown"
        passport = self._health_bench.export_passport(
            device_model=device_info.product_name, connection_mode=connection_mode,
            firmware_hex=fw_hex, calibration=calib, battery_percent=latest_input.battery_percent,
            battery_status=latest_input.battery_status,
        )
        return passport, format_passport_markdown(passport)

    async def start_dsu(
        self, host: str = _dsu.DSU_DEFAULT_HOST, port: int = _dsu.DSU_DEFAULT_PORT
    ) -> dict[str, Any]:
        if port == _dsu.DSU_FORBIDDEN_PORT:
            raise ValueError(f"Port {_dsu.DSU_FORBIDDEN_PORT} is forbidden (reserved)")
        candidate = _dsu.DsuMotionServer(host=host, port=port)
        cand = candidate.get_status()
        async with self._get_dsu_lock():
            with self._lock:
                current = self._dsu
            cur = current.get_status()
            if cur["running"] and cur["host"] == cand["host"] and cur["port"] == cand["port"]:
                return cur
            if cur["running"]:
                with self._lock:
                    self._dsu_running = False
                await current.stop()
            await candidate.start()
            with self._lock:
                self._dsu, self._dsu_running = candidate, True
            return candidate.get_status()

    async def stop_dsu(self) -> dict[str, Any]:
        async with self._get_dsu_lock():
            with self._lock:
                self._dsu_running, current = False, self._dsu
            await current.stop()
            return current.get_status()

    async def stop(self) -> None:
        await self.stop_dsu()
        with self._lock:
            th = self._bt_disconnect_thread
        if th is not None and th.is_alive():
            await asyncio.to_thread(th.join, 1.5)


__all__ = ["Fw2RuntimeCoordinator", "Fw2TickEffect"]
