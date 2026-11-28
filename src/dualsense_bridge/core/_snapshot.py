"""Fast direct dict serializers for engine telemetry snapshots (zero asdict/Pydantic overhead)."""

from __future__ import annotations

from typing import Any

from dualsense_bridge.audio.dsp import MicDspConfig, MicDspTelemetry
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.audio.playback import LoopbackCapability
from dualsense_bridge.core.game_detector import GameMetadata
from dualsense_bridge.core.profiles import ResolvedArbitration
from dualsense_bridge.core.recorder import SessionRecorder
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo

_DEFAULT_TRIGGER = TriggerEffect()


def device_info_to_dict(info: DeviceInfo) -> dict[str, Any]:
    """Serialize DeviceInfo directly (including optional 0x09/0x20 hardware metadata)."""
    return {
        "path": info.path,
        "vid": info.vid,
        "pid": info.pid,
        "product_name": info.product_name,
        "connection_mode": info.connection_mode,
        "serial": info.serial,
        "mac_address": getattr(info, "mac_address", ""),
        "firmware_version": getattr(info, "firmware_version", ""),
        "update_version": getattr(info, "update_version", ""),
        "hardware_info": getattr(info, "hardware_info", ""),
        "build_date": getattr(info, "build_date", ""),
    }


def input_state_to_dict(inp: InputState) -> dict[str, Any]:
    """Serialize InputState directly without recursive dataclasses.asdict()."""
    t0 = inp.touch_0
    t1 = inp.touch_1
    return {
        "lx": inp.lx,
        "ly": inp.ly,
        "rx": inp.rx,
        "ry": inp.ry,
        "l2": inp.l2,
        "r2": inp.r2,
        "seq": inp.seq,
        "dpad": inp.dpad,
        "buttons_0": inp.buttons_0,
        "buttons_1": inp.buttons_1,
        "buttons_2": inp.buttons_2,
        "gyro": inp.gyro,
        "accel": inp.accel,
        "sensor_timestamp": inp.sensor_timestamp,
        "temperature": inp.temperature,
        "touch_0": {
            "active": t0.active,
            "contact_id": t0.contact_id,
            "x": t0.x,
            "y": t0.y,
        },
        "touch_1": {
            "active": t1.active,
            "contact_id": t1.contact_id,
            "x": t1.x,
            "y": t1.y,
        },
        "r2_feedback_status": inp.r2_feedback_status,
        "l2_feedback_status": inp.l2_feedback_status,
        "battery_raw": inp.battery_raw,
        "battery_percent": inp.battery_percent,
        "battery_status": inp.battery_status,
        "headphones_connected": inp.headphones_connected,
        "mic_connected": inp.mic_connected,
        "mic_muted": inp.mic_muted,
        "usb_data": inp.usb_data,
        "usb_power": inp.usb_power,
    }


def trigger_effect_to_dict(eff: TriggerEffect) -> dict[str, Any]:
    """Serialize TriggerEffect directly (matches TriggerConfigModel.model_dump() schema)."""
    return {
        "mode": eff.mode,
        "position": eff.position,
        "end_position": eff.end_position,
        "strength": eff.strength,
        "snap_force": eff.snap_force,
        "frequency": eff.frequency,
        "first_foot": eff.first_foot,
        "second_foot": eff.second_foot,
        "amplitude_a": eff.amplitude_a,
        "amplitude_b": eff.amplitude_b,
        "period": eff.period,
        "zones": list(eff.zones) if eff.zones is not None else None,
    }


def loopback_to_dict(cap: LoopbackCapability) -> dict[str, Any]:
    """Serialize LoopbackCapability directly."""
    return {
        "os_build": cap.os_build,
        "mode": cap.mode,
        "process_loopback_supported": cap.process_loopback_supported,
        "warning": cap.warning,
    }


def haptics_config_to_dict(cfg: HapticsConfig) -> dict[str, Any]:
    """Serialize HapticsConfig directly."""
    return {
        "sample_rate": cfg.sample_rate,
        "crossover_hz": cfg.crossover_hz,
        "haptics_gain": cfg.haptics_gain,
        "speaker_passthrough_gain": cfg.speaker_passthrough_gain,
        "rumble_vcm_gain": cfg.rumble_vcm_gain,
        "audio_to_haptics_enabled": cfg.audio_to_haptics_enabled,
        "rumble_to_vcm_enabled": cfg.rumble_to_vcm_enabled,
    }


def mic_config_to_dict(cfg: MicDspConfig) -> dict[str, Any]:
    """Serialize MicDspConfig directly."""
    return {
        "sample_rate": cfg.sample_rate,
        "hpf_cutoff_hz": cfg.hpf_cutoff_hz,
        "hop_ms": cfg.hop_ms,
        "lookahead_ms": cfg.lookahead_ms,
        "attack_open_ms": cfg.attack_open_ms,
        "release_ms": cfg.release_ms,
        "open_threshold_db": cfg.open_threshold_db,
        "close_threshold_db": cfg.close_threshold_db,
        "closed_floor_db": cfg.closed_floor_db,
        "boost_db": cfg.boost_db,
        "enabled": cfg.enabled,
    }


def mic_telemetry_to_dict(tel: MicDspTelemetry) -> dict[str, Any]:
    """Serialize MicDspTelemetry directly."""
    return {
        "input_rms_db": tel.input_rms_db,
        "output_rms_db": tel.output_rms_db,
        "gate_gain_db": tel.gate_gain_db,
        "gate_open": tel.gate_open,
        "peak_level": tel.peak_level,
    }


def arbitration_to_dict(
    resolved: ResolvedArbitration,
    *,
    auto_profile_enabled: bool,
    foreground_exe: str | None,
    active_game: GameMetadata | None,
    connection_mode: ConnectionMode,
    yield_active: bool,
    yield_reason: str,
    force_override_native: bool,
    direct_hid_yield_games: set[str],
) -> dict[str, Any]:
    """Serialize arbitration & yield policy state directly."""
    return {
        "active_source": resolved.active_source,
        "label": resolved.label,
        "active_layers": list(resolved.active_layers),
        "auto_profile_enabled": auto_profile_enabled,
        "foreground_exe": foreground_exe,
        "active_game": active_game.title if active_game else None,
        "active_game_id": active_game.game_id if active_game else None,
        "active_game_mode": active_game.passthrough_mode if active_game else None,
        "connection_mode": connection_mode,
        "yield_active": yield_active,
        "yield_reason": yield_reason,
        "force_override_native": force_override_native,
        "direct_hid_yield_games": sorted(direct_hid_yield_games),
    }


def recorder_to_dict(recorder: SessionRecorder) -> dict[str, Any]:
    """Serialize session recorder status directly."""
    rec = recorder.last_recording
    return {
        "is_recording": recorder.is_recording,
        "frame_count": recorder.frame_count,
        "last_recording_name": rec.name if rec else None,
        "last_recording_frames": len(rec.frames) if rec else 0,
    }


class SnapshotOutputCache:
    """Memoizes immutable TriggerEffect curves, DeviceInfo, and LiveHapticsStatus dicts."""

    def __init__(self) -> None:
        self._device_cache: tuple[DeviceInfo | None, dict[str, Any]] = (None, {})
        self._live_cache: tuple[LiveHapticsStatus | None, dict[str, object]] = (None, {})
        self._left_curve: tuple[TriggerEffect | None, list[float]] = (None, [])
        self._right_curve: tuple[TriggerEffect | None, list[float]] = (None, [])

    def invalidate_device(self) -> None:
        self._device_cache = (None, {})

    def serialize_device(self, info: DeviceInfo) -> dict[str, Any]:
        cached_info, cached_dict = self._device_cache
        if info != cached_info:
            cached_dict = device_info_to_dict(info)
            self._device_cache = (info, cached_dict)
        return dict(cached_dict)

    def serialize_live_haptics(self, status: LiveHapticsStatus) -> dict[str, object]:
        cached_status, cached_dict = self._live_cache
        if status != cached_status:
            cached_dict = status.to_dict()
            self._live_cache = (status, cached_dict)
        return dict(cached_dict)

    def serialize_output(
        self, cmd: OutputCommand, *, tx_count: int, last_raw_tx: bytes
    ) -> dict[str, Any]:
        left_eff = cmd.left_trigger or _DEFAULT_TRIGGER
        right_eff = cmd.right_trigger or _DEFAULT_TRIGGER
        left_cached, left_pts = self._left_curve
        if left_cached != left_eff:
            left_pts = left_eff.sample_force_curve()
            self._left_curve = (left_eff, left_pts)
        right_cached, right_pts = self._right_curve
        if right_cached != right_eff:
            right_pts = right_eff.sample_force_curve()
            self._right_curve = (right_eff, right_pts)
        return {
            "left_trigger": trigger_effect_to_dict(left_eff),
            "right_trigger": trigger_effect_to_dict(right_eff),
            "left_curve": list(left_pts),
            "right_curve": list(right_pts),
            "motor_left": cmd.motor_left,
            "motor_right": cmd.motor_right,
            "enable_rumble": cmd.enable_rumble,
            "preserve_audio_haptics": cmd.preserve_audio_haptics is not False,
            "lightbar_rgb": list(cmd.lightbar_rgb) if cmd.lightbar_rgb else [0, 112, 243],
            "player_leds": cmd.player_leds if cmd.player_leds is not None else 0x04,
            "led_brightness": int(cmd.led_brightness),
            "mute_led": int(cmd.mute_led) if cmd.mute_led is not None else 0,
            "speaker_volume": cmd.speaker_volume,
            "headphone_volume": cmd.headphone_volume,
            "mic_volume": cmd.mic_volume,
            "audio_control": cmd.audio_control,
            "audio_control2": cmd.audio_control2,
            "motor_power_reduction": cmd.motor_power_reduction,
            "tx_count": tx_count,
            "last_wire_hex": last_raw_tx.hex(),
        }


def audio_trigger_status_copy(status: dict[str, Any]) -> dict[str, Any]:
    """Return an isolated JSON-serializable copy of an Audio-to-Trigger status dict."""
    copied = dict(status)
    cfg = status.get("config")
    if isinstance(cfg, dict):
        copied["config"] = dict(cfg)
    badges = status.get("badges")
    if isinstance(badges, list):
        copied["badges"] = list(badges)
    return copied


def build_engine_snapshot(
    *,
    timestamp: float,
    cache: SnapshotOutputCache,
    device_info: DeviceInfo,
    connected: bool,
    is_mock: bool,
    latest_input: InputState,
    resolved: ResolvedArbitration,
    arbitration_meta: dict[str, Any],
    tx_count: int,
    last_raw_tx: bytes,
    audio_snapshot: dict[str, Any],
    audio_trigger: dict[str, Any],
    telemetry: dict[str, Any],
    recorder: SessionRecorder,
) -> dict[str, Any]:
    """Assemble the complete JSON-serializable workbench state snapshot."""
    return {
        "timestamp": timestamp,
        "device": cache.serialize_device(device_info),
        "connected": connected,
        "is_mock": is_mock,
        "input": input_state_to_dict(latest_input),
        "arbitration": arbitration_to_dict(resolved, **arbitration_meta),
        "output": cache.serialize_output(
            resolved.command, tx_count=tx_count, last_raw_tx=last_raw_tx
        ),
        "audio": audio_snapshot,
        "audio_trigger": audio_trigger,
        "telemetry": telemetry,
        "recorder": recorder_to_dict(recorder),
    }
