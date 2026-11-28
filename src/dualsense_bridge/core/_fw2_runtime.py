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
_DECK_ACTIONS = frozenset(
    {"toggle_mic_mute", "toggle_master_mute", "volume_up", "volume_down", "set_volume"}
)


@dataclass(frozen=True, slots=True)
class Fw2TickEffect:
    """Outcome of evaluating one input frame across all FW2 runtime subsystems."""
    needs_flush: bool
    overlay_changed: bool
    lightbar_emitted: bool
    bt_disconnect_triggered: bool


@dataclass(slots=True)
class _Overlays:
    disarm: bool = False
    eco: bool = False
    eco_mpr_clear: bool = False
    eco_mpr: int | None = None
    eco_lb: LedBrightness | None = None
    fuel: int | None = None
    mute_led: MuteLedMode | None = None
    rgb: tuple[int, int, int] | None = None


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


def _format_imu_sample(s: _cal.CalibratedImuSample) -> dict[str, Any]:
    return {
        "gyro_dps": [round(float(v), 3) for v in s.gyro_dps],
        "accel_g": [round(float(v), 4) for v in s.accel_g],
        "sensor_timestamp_us": int(s.sensor_timestamp_us), "calibrated": bool(s.calibrated),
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
        self._raw_calib: tuple[bytes | None, ConnectionMode | None] = (None, None)
        self._imu_calibration: _cal.ImuCalibration = _cal.DEFAULT_IMU_CALIBRATION
        self._latest_imu_sample = _cal.calibrate_input_state(InputState(), self._imu_calibration)
        self._dsu = _dsu.DsuMotionServer(host=_dsu.DSU_DEFAULT_HOST, port=_dsu.DSU_DEFAULT_PORT)
        self._dsu_running = self._bt_disconnect_in_flight = self._stopping = False
        self._dsu_lock_pair: tuple[asyncio.Lock, asyncio.AbstractEventLoop] | None = None
        self._ov = _Overlays()
        self._bt_disconnect_thread: threading.Thread | None = None
        self._last_bt_disconnect: dict[str, Any] | None = None

    def _get_dsu_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._dsu_lock_pair is None or self._dsu_lock_pair[1] is not loop:
            self._dsu_lock_pair = (asyncio.Lock(), loop)
        return self._dsu_lock_pair[0]
    def begin_stop(self) -> None:
        with self._lock:
            self._stopping = True

    def on_transport_reset(
        self, *, raw_imu_calibration: bytes | None, connection_mode: ConnectionMode, connected: bool
    ) -> None:
        """Reset transient FW2 overlays/state & IMU calibration on start, swap, or disconnect."""
        self._power_guardian.reset()
        self._hardware_deck.reset()
        cal = _parse_imu_calibration_safe(raw_imu_calibration, mode=connection_mode)
        with self._lock:
            self._ov, self._imu_calibration = _Overlays(), cal
            self._raw_calib = (raw_imu_calibration, connection_mode)
            self._latest_imu_sample = _cal.calibrate_input_state(InputState(), cal)
            dsu = self._dsu if self._dsu_running else None
        if dsu is not None and not connected:
            dsu.push_input_state(
                InputState(), calibration=cal, connection_mode=connection_mode, connected=False
            )

    def _refresh_imu_calib(self, raw: bytes | None, mode: ConnectionMode) -> _cal.ImuCalibration:
        with self._lock:
            if (raw, mode) == self._raw_calib:
                return self._imu_calibration
        parsed = _parse_imu_calibration_safe(raw, mode=mode)
        with self._lock:
            self._raw_calib, self._imu_calibration = (raw, mode), parsed
            return parsed

    def _trigger_bt_disconnect_async(self, mac: str) -> bool:
        with self._lock:
            if self._stopping or self._bt_disconnect_in_flight:
                return False
            self._bt_disconnect_in_flight = True
        def _worker() -> None:
            try:
                res = _pg.disconnect_bluetooth_device(mac, ops=self._bt_disconnect_ops)
            except Exception as exc:
                logger.warning("Background BT disconnect failed (%s)", type(exc).__name__)
                res = _pg.BtDisconnectResult(
                    False, _pg.mask_mac_address(mac), 0, 1, "Bluetooth disconnect failed"
                )
            with self._lock:
                self._last_bt_disconnect, self._bt_disconnect_in_flight = res.to_dict(), False
                if self._bt_disconnect_thread is threading.current_thread():
                    self._bt_disconnect_thread = None
        th = threading.Thread(target=_worker, name="dualsense-bt-disconnect", daemon=True)
        with self._lock:
            self._bt_disconnect_thread = th
        th.start()
        return True

    def _commit_tick_overlays(
        self, pg: _pg.PowerGuardianDecision, mute_led: MuteLedMode | None,
        lb_mode: str, lb_rgb: tuple[int, int, int] | None,
    ) -> bool:
        with self._lock:
            ov, pg_cfg, dk_cfg = self._ov, self._power_guardian.config, self._hardware_deck.config
            before, was_eco = replace(ov), ov.eco
            ov.disarm = pg.disarm_triggers and pg_cfg.enabled and pg_cfg.idle_trigger_disarm_enabled
            ov.eco = pg.eco_active and pg_cfg.enabled and pg_cfg.auto_eco_throttle_enabled
            if ov.eco:
                ov.eco_mpr_clear = False
                ov.eco_mpr, ov.eco_lb = pg.motor_power_reduction, pg.led_brightness
            else:
                ov.eco_mpr_clear = ov.eco_mpr_clear or was_eco
                ov.eco_mpr = ov.eco_lb = None
            fuel_on = pg_cfg.enabled and pg_cfg.battery_fuel_bar_enabled
            ov.fuel = pg.player_leds_fuel_bar if fuel_on else None
            ov.mute_led = mute_led if (dk_cfg.enabled and dk_cfg.sync_mute_led) else None
            if self._led_effects.config.mode == "static" or lb_mode == "static":
                ov.rgb = None
            elif lb_rgb is not None:
                ov.rgb = lb_rgb
            return ov != before

    def on_input_sample(
        self, state: InputState, *, raw_report: bytes | bytearray | memoryview | None = None,
        raw_imu_calibration: bytes | None = None, pid: int, connection_mode: ConnectionMode,
        connected: bool, audio_rms: float = 0.0, audio_peak: float = 0.0,
        yield_active: bool = False, is_mock: bool = False, mac_address: str = "",
        now: float | None = None,
    ) -> Fw2TickEffect:
        """Process one controller input sample across IMU, Health Lab, DSU, Deck, Power & LED."""
        mode = connection_mode
        cal = self._refresh_imu_calib(raw_imu_calibration, mode)
        sample = _cal.calibrate_input_state(state, cal)
        self._health_bench.record_sample(state, host_monotonic_s=now, connection_mode=mode)
        with self._lock:
            self._latest_imu_sample, dsu = sample, (self._dsu if self._dsu_running else None)
        if dsu is not None:
            dsu.push_input_state(state, calibration=cal, connection_mode=mode, connected=connected)
        dk = self._hardware_deck.process_input(state, pid=pid, raw_report=raw_report, now=now)
        pg = self._power_guardian.evaluate(
            state, connection_mode=mode, connected=connected, now=now
        )
        lb = self._led_effects.tick(
            battery_percent=state.battery_percent, battery_status=state.battery_status,
            audio_rms=audio_rms, audio_peak=audio_peak, connection_mode=mode, now=now,
        )
        changed = self._commit_tick_overlays(pg, dk.desired_mute_led, lb.mode, lb.rgb)
        bt_hit = bool(
            pg.should_disconnect_bt and not yield_active and not is_mock and mac_address
            and self._trigger_bt_disconnect_async(mac_address)
        )
        return Fw2TickEffect(
            (not yield_active) and (changed or lb.should_emit), changed, lb.should_emit, bt_hit
        )

    def apply_output_overlays(self, cmd: OutputCommand) -> OutputCommand:
        """Apply active FW2 output overlays non-destructively (returns cmd unchanged by default)."""
        with self._lock:
            ov = replace(self._ov)
            dyn_rgb = ov.rgb if self._led_effects.config.mode != "static" else None
        upd: dict[str, Any] = {}
        if ov.disarm:
            upd["left_trigger"] = upd["right_trigger"] = _OFF_TRIGGER
        if ov.eco:
            if cmd.motor_power_reduction is None and ov.eco_mpr is not None:
                upd["motor_power_reduction"] = ov.eco_mpr
            upd["led_brightness"] = LedBrightness.LOW if ov.eco_lb is None else ov.eco_lb
        elif ov.eco_mpr_clear and cmd.motor_power_reduction is None:
            upd["motor_power_reduction"] = 0
        if ov.fuel is not None:
            upd["player_leds"] = ov.fuel
        if ov.mute_led is not None:
            upd["mute_led"] = ov.mute_led
        if dyn_rgb is not None:
            upd["lightbar_rgb"] = dyn_rgb
        return replace(cmd, **upd) if upd else cmd

    def on_output_flushed(self, sent_cmd: OutputCommand) -> None:
        with self._lock:
            if not self._ov.eco and self._ov.eco_mpr_clear and sent_cmd.motor_power_reduction == 0:
                self._ov.eco_mpr_clear = False
    def _sync_mute_led_cache(self, status: Mapping[str, Any]) -> bool:
        desired = _coerce_mute_led(status.get("desired_mute_led"))
        with self._lock:
            changed, self._ov.mute_led = desired != self._ov.mute_led, desired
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
        if not isinstance(action, str) or action not in _DECK_ACTIONS:
            raise ValueError(f"Unknown hardware deck action {action!r}")
        if action == "toggle_mic_mute":
            self._audio_endpoint.toggle_mic_mute()
        elif action == "toggle_master_mute":
            self._audio_endpoint.toggle_master_mute()
        elif action == "set_volume":
            self._audio_endpoint.set_master_volume(_validate_level_opt(level, require=True) or 0.0)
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
            ov, before = self._ov, replace(self._ov)
            if not cfg.enabled or not cfg.idle_trigger_disarm_enabled:
                ov.disarm = False
            if not cfg.enabled or not cfg.auto_eco_throttle_enabled:
                ov.eco_mpr_clear = ov.eco_mpr_clear or ov.eco
                ov.eco, ov.eco_mpr, ov.eco_lb = False, None, None
            if not cfg.enabled or not cfg.battery_fuel_bar_enabled:
                ov.fuel = None
            elif isinstance(last_dec, Mapping) and isinstance(last_dec.get("battery_percent"), int):
                ov.fuel = _pg.battery_percent_to_fuel_bar(int(last_dec["battery_percent"]))
            changed, last_bt = ov != before, self._last_bt_disconnect
        status["last_bt_disconnect"] = dict(last_bt) if last_bt else None
        return status, changed

    def disconnect_bluetooth(
        self, mac_address: str, *, connection_mode: ConnectionMode, connected: bool
    ) -> dict[str, Any]:
        masked = _pg.mask_mac_address(mac_address)
        if connection_mode != "bluetooth":
            res = _pg.BtDisconnectResult(False, masked, 0, 50, "Requires an active Bluetooth link")
        elif not connected:
            res = _pg.BtDisconnectResult(False, masked, 0, 1167, "No active Bluetooth connection")
        elif not mac_address.strip():
            res = _pg.BtDisconnectResult(False, masked, 0, 87, "Bluetooth MAC unavailable (0x09)")
        else:
            res = _pg.disconnect_bluetooth_device(mac_address, ops=self._bt_disconnect_ops)
        res_dict = res.to_dict()
        with self._lock:
            self._last_bt_disconnect = dict(res_dict)
        return res_dict

    def update_led_effects_config(self, patch: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        status = self._led_effects.update_config(patch)
        with self._lock:
            before = self._ov.rgb
            if self._led_effects.config.mode == "static":
                self._ov.rgb = None
            return status, self._ov.rgb != before

    def get_health_lab_summary(self) -> dict[str, Any]:
        metrics = self._health_bench.get_metrics()
        with self._lock:
            calib, sample = self._imu_calibration, self._latest_imu_sample
        metrics.update(
            imu_calibrated=calib.is_valid, imu_calibration_summary=calib.to_dict(),
            imu_sample=_format_imu_sample(sample),
        )
        return metrics
    def export_health_passport(
        self, info: DeviceInfo, mode: ConnectionMode, latest_input: InputState
    ) -> tuple[dict[str, Any], str]:
        with self._lock:
            calib = self._imu_calibration
        fw = info.firmware_version or info.update_version or "unknown"
        passport = self._health_bench.export_passport(
            device_model=info.product_name, connection_mode=mode, firmware_hex=fw,
            calibration=calib, battery_percent=latest_input.battery_percent,
            battery_status=latest_input.battery_status,
        )
        return passport, format_passport_markdown(passport)
    async def start_dsu(
        self, host: str = _dsu.DSU_DEFAULT_HOST, port: int = _dsu.DSU_DEFAULT_PORT
    ) -> dict[str, Any]:
        if port == _dsu.DSU_FORBIDDEN_PORT:
            raise ValueError(f"Port {_dsu.DSU_FORBIDDEN_PORT} is forbidden (reserved)")
        cand_srv = _dsu.DsuMotionServer(host=host, port=port)
        cand = cand_srv.get_status()
        async with self._get_dsu_lock():
            with self._lock:
                current = self._dsu
            cur = current.get_status()
            if cur["running"] and (cur["host"], cur["port"]) == (cand["host"], cand["port"]):
                return cur
            if cur["running"]:
                with self._lock:
                    self._dsu_running = False
                await current.stop()
            await cand_srv.start()
            with self._lock:
                self._dsu, self._dsu_running = cand_srv, True
            return cand_srv.get_status()
    async def stop_dsu(self) -> dict[str, Any]:
        async with self._get_dsu_lock():
            with self._lock:
                self._dsu_running, current = False, self._dsu
            await current.stop()
            return current.get_status()
    async def stop(self) -> None:
        self.begin_stop()
        try:
            await self.stop_dsu()
            with self._lock:
                th = self._bt_disconnect_thread
            if th is not None and th.is_alive():
                await asyncio.to_thread(th.join, 1.5)
        finally:
            with self._lock:
                self._stopping = False


__all__ = ["Fw2RuntimeCoordinator", "Fw2TickEffect"]
