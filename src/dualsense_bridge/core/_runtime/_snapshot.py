"""Fast direct dict serializers for engine telemetry snapshots (zero asdict/Pydantic overhead)."""

from __future__ import annotations

import copy
import math
from collections.abc import Collection, Sequence
from typing import Any, Protocol, cast

from dualsense_bridge.audio.dsp import MicDspConfig, MicDspTelemetry
from dualsense_bridge.audio.haptics import HapticsConfig, HapticsMode
from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.audio.playback import LoopbackCapability
from dualsense_bridge.core.game_detector import GameMetadata
from dualsense_bridge.core.profiles import ResolvedArbitration
from dualsense_bridge.core.recorder import SessionRecorder
from dualsense_bridge.core.wiretap import WiretapChannel
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, decode_trigger_feedback_pair
from dualsense_bridge.transport.base import (
    ConnectionMode,
    DeviceInfo,
    decode_device_board_revision,
)

_DEFAULT_TRIGGER = TriggerEffect()
_SCALAR_TYPES: frozenset[type[object]] = frozenset((int, float, str, bool, type(None), bytes))
_SAFE_JSON_SCALARS: frozenset[type[object]] = frozenset((int, str, bool, type(None)))
_DEFAULT_DONGLE_PUBLIC: dict[str, object] = {
    "detected": False, "feature_0xf7_supported": False, "feature_0xf8_supported": False,
    "feature_0xf9_supported": False, "firmware_version": "", "config_version": None,
    "rssi_dbm": None, "lock_volume": None, "trigger_reduce": None, "mic_select": None,
    "speaker_select": None, "mic_active": False, "speaker_active": False, "warnings": [],
}
def fast_copy_json_tree(value: Any) -> Any:
    """Fast recursive copy of JSON-primitive trees (avoids copy.deepcopy memo overhead)."""
    t = type(value)
    if t is dict:
        return {k: fast_copy_json_tree(v) for k, v in value.items()}
    if t is list:
        return [fast_copy_json_tree(v) for v in value]
    if t in _SCALAR_TYPES:
        return value
    if isinstance(value, dict):
        return {k: fast_copy_json_tree(v) for k, v in value.items()}
    if isinstance(value, list):
        return [fast_copy_json_tree(v) for v in value]
    if isinstance(value, tuple):
        return tuple(fast_copy_json_tree(v) for v in value)
    return copy.deepcopy(value)
def _finite_float(val: object, default: float = 0.0) -> float:
    """Normalize any numeric value to a strict-JSON finite float (rejecting bool/NaN/Inf)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default
    try:
        num = float(val)
    except OverflowError:
        return default
    if not math.isfinite(num):
        return default
    return 0.0 if num == 0.0 else num
def _sanitize_json_value(value: Any) -> Any:
    t = type(value)
    if t in _SAFE_JSON_SCALARS:
        return value
    if t is float:
        return 0.0 if (not math.isfinite(value) or value == 0.0) else value
    if t is dict:
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if t is list or t is tuple:
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        return _finite_float(value)
    if isinstance(value, dict):
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item) for item in value]
    return value
def device_info_to_dict(info: DeviceInfo) -> dict[str, Any]:
    """Serialize DeviceInfo via its Zero-PII public dict representation."""
    return info.to_public_dict()
def input_state_to_dict(inp: InputState) -> dict[str, Any]:
    """Serialize InputState directly without recursive dataclasses.asdict()."""
    t0, t1 = inp.touch_0, inp.touch_1
    return {
        "lx": inp.lx, "ly": inp.ly, "rx": inp.rx, "ry": inp.ry, "l2": inp.l2, "r2": inp.r2,
        "seq": inp.seq, "dpad": inp.dpad, "buttons_0": inp.buttons_0, "buttons_1": inp.buttons_1,
        "buttons_2": inp.buttons_2, "gyro": inp.gyro, "accel": inp.accel,
        "sensor_timestamp": inp.sensor_timestamp, "temperature": inp.temperature,
        "touch_0": {"active": t0.active, "contact_id": t0.contact_id, "x": t0.x, "y": t0.y},
        "touch_1": {"active": t1.active, "contact_id": t1.contact_id, "x": t1.x, "y": t1.y},
        "r2_feedback_status": inp.r2_feedback_status, "l2_feedback_status": inp.l2_feedback_status,
        "battery_raw": inp.battery_raw, "battery_percent": inp.battery_percent,
        "battery_status": inp.battery_status, "headphones_connected": inp.headphones_connected,
        "mic_connected": inp.mic_connected, "mic_muted": inp.mic_muted,
        "usb_data": inp.usb_data, "usb_power": inp.usb_power,
        "usb_power_on_bt": bool(getattr(inp, "usb_power_on_bt", False)),
        "dock_detected": bool(getattr(inp, "dock_detected", False)),
        "external_mic_active": bool(getattr(inp, "external_mic_active", False)),
        "haptic_lpf_active": bool(getattr(inp, "haptic_lpf_active", False)),
    }


def trigger_effect_to_dict(eff: TriggerEffect) -> dict[str, Any]:
    """Serialize TriggerEffect directly (matches TriggerConfigModel.model_dump() schema)."""
    return {
        "mode": eff.mode, "position": eff.position, "end_position": eff.end_position,
        "strength": eff.strength, "snap_force": eff.snap_force, "frequency": eff.frequency,
        "first_foot": eff.first_foot, "second_foot": eff.second_foot,
        "amplitude_a": eff.amplitude_a, "amplitude_b": eff.amplitude_b, "period": eff.period,
        "zones": list(eff.zones) if eff.zones is not None else None,
    }
def loopback_to_dict(cap: LoopbackCapability) -> dict[str, Any]:
    """Serialize LoopbackCapability directly."""
    return {
        "os_build": cap.os_build, "mode": cap.mode,
        "process_loopback_supported": cap.process_loopback_supported, "warning": cap.warning,
    }
def haptics_config_to_dict(cfg: HapticsConfig) -> dict[str, Any]:
    """Serialize HapticsConfig directly with strict finite-float normalization."""
    return {
        "sample_rate": cfg.sample_rate, "crossover_hz": _finite_float(cfg.crossover_hz, 160.0),
        "haptics_gain": _finite_float(cfg.haptics_gain, 1.0),
        "speaker_passthrough_gain": _finite_float(cfg.speaker_passthrough_gain, 0.0),
        "rumble_vcm_gain": _finite_float(cfg.rumble_vcm_gain, 0.7),
        "audio_to_haptics_enabled": bool(cfg.audio_to_haptics_enabled),
        "rumble_to_vcm_enabled": bool(cfg.rumble_to_vcm_enabled),
        "haptics_mode": cfg.haptics_mode,
        "center_duck_strength": _finite_float(cfg.center_duck_strength, 0.65),
        "transient_boost": _finite_float(cfg.transient_boost, 0.50),
    }


def mic_config_to_dict(cfg: MicDspConfig) -> dict[str, Any]:
    """Serialize MicDspConfig directly with strict finite-float normalization."""
    return {
        "sample_rate": cfg.sample_rate, "hpf_cutoff_hz": _finite_float(cfg.hpf_cutoff_hz, 85.0),
        "hop_ms": _finite_float(cfg.hop_ms, 5.0),
        "lookahead_ms": _finite_float(cfg.lookahead_ms, 10.0),
        "attack_open_ms": _finite_float(cfg.attack_open_ms, 8.0),
        "release_ms": _finite_float(cfg.release_ms, 120.0),
        "open_threshold_db": _finite_float(cfg.open_threshold_db, -42.0),
        "close_threshold_db": _finite_float(cfg.close_threshold_db, -48.0),
        "closed_floor_db": _finite_float(cfg.closed_floor_db, -30.0),
        "boost_db": _finite_float(cfg.boost_db, 6.0), "enabled": bool(cfg.enabled),
    }


def mic_telemetry_to_dict(tel: MicDspTelemetry) -> dict[str, Any]:
    """Serialize MicDspTelemetry directly with strict finite-float normalization."""
    return {
        "input_rms_db": _finite_float(tel.input_rms_db, -120.0),
        "output_rms_db": _finite_float(tel.output_rms_db, -120.0),
        "gate_gain_db": _finite_float(tel.gate_gain_db, -30.0),
        "gate_open": bool(tel.gate_open), "peak_level": _finite_float(tel.peak_level, 0.0),
    }
def arbitration_to_dict(
    resolved: ResolvedArbitration, *, auto_profile_enabled: bool, foreground_exe: str | None,
    active_game: GameMetadata | None, connection_mode: ConnectionMode, yield_active: bool,
    yield_reason: str, force_override_native: bool, direct_hid_yield_games: Collection[str],
    manual_pause: bool = False, force_profile_games: Collection[str] = (),
    sticky_on_alt_tab: bool = True, focus_debounce_s: float = 1.5,
) -> dict[str, Any]:
    """Serialize arbitration & yield policy state directly."""
    return {
        "active_source": resolved.active_source, "label": resolved.label,
        "active_layers": list(resolved.active_layers), "auto_profile_enabled": auto_profile_enabled,
        "foreground_exe": foreground_exe, "active_game": active_game.title if active_game else None,
        "active_game_id": active_game.game_id if active_game else None,
        "active_game_mode": active_game.passthrough_mode if active_game else None,
        "connection_mode": connection_mode, "yield_active": yield_active,
        "yield_reason": yield_reason, "force_override_native": force_override_native,
        "manual_pause": bool(manual_pause), "sticky_on_alt_tab": bool(sticky_on_alt_tab),
        "focus_debounce_s": _finite_float(focus_debounce_s, 1.5),
        "direct_hid_yield_games": sorted(direct_hid_yield_games),
        "force_profile_games": sorted(force_profile_games),
    }
def recorder_to_dict(recorder: SessionRecorder) -> dict[str, Any]:
    """Serialize session recorder status directly."""
    rec = recorder.last_recording
    return {
        "is_recording": recorder.is_recording, "frame_count": recorder.frame_count,
        "last_recording_name": rec.name if rec else None,
        "last_recording_frames": len(rec.frames) if rec else 0,
    }
class SnapshotOutputCache:
    """Memoizes immutable TriggerEffect curves, DeviceInfo, and LiveHapticsStatus dicts."""
    def __init__(self) -> None:
        self._device_cache: tuple[DeviceInfo | None, dict[str, Any]] = (None, {})
        self._board_rev_cache: tuple[DeviceInfo | None, dict[str, Any] | None] = (None, None)
        self._live_cache: tuple[LiveHapticsStatus | None, dict[str, object]] = (None, {})
        self._left_curve: tuple[TriggerEffect | None, list[float], dict[str, Any]] = (None, [], {})
        self._right_curve: tuple[TriggerEffect | None, list[float], dict[str, Any]] = (None, [], {})
        self._wire_hex: tuple[bytes, str] = (b"", "")
    def invalidate_device(self) -> None:
        self._device_cache = (None, {})
        self._board_rev_cache = (None, None)
    def serialize_device(self, info: DeviceInfo) -> dict[str, Any]:
        cached_info, cached_dict = self._device_cache
        if info != cached_info:
            cached_dict = device_info_to_dict(info)
            self._device_cache = (info, cached_dict)
        return dict(cached_dict)
    def serialize_board_revision(self, info: DeviceInfo) -> dict[str, Any] | None:
        cached_info, cached_rev = self._board_rev_cache
        if info != cached_info:
            cached_rev = decode_device_board_revision(info)
            self._board_rev_cache = (info, cached_rev)
        return dict(cached_rev) if cached_rev is not None else None
    def serialize_live_haptics(self, status: LiveHapticsStatus) -> dict[str, object]:
        cached_status, cached_dict = self._live_cache
        if status != cached_status:
            raw = status.to_dict()
            cached_dict = {
                **raw, "rms_left": _finite_float(raw.get("rms_left")),
                "rms_right": _finite_float(raw.get("rms_right")),
                "peak_left": _finite_float(raw.get("peak_left")),
                "peak_right": _finite_float(raw.get("peak_right")),
            }
            self._live_cache = (status, cached_dict)
        return dict(cached_dict)

    def serialize_output(
        self, cmd: OutputCommand, *, tx_count: int, last_raw_tx: bytes
    ) -> dict[str, Any]:
        left_eff = cmd.left_trigger or _DEFAULT_TRIGGER
        right_eff = cmd.right_trigger or _DEFAULT_TRIGGER
        left_cached, left_pts, left_dict = self._left_curve
        if left_cached != left_eff:
            left_pts = [_finite_float(p) for p in left_eff.sample_force_curve()]
            left_dict = trigger_effect_to_dict(left_eff)
            self._left_curve = (left_eff, left_pts, left_dict)
        right_cached, right_pts, right_dict = self._right_curve
        if right_cached != right_eff:
            right_pts = [_finite_float(p) for p in right_eff.sample_force_curve()]
            right_dict = trigger_effect_to_dict(right_eff)
            self._right_curve = (right_eff, right_pts, right_dict)
        cached_raw, wire_hex = self._wire_hex
        if last_raw_tx != cached_raw:
            wire_hex = last_raw_tx.hex()
            self._wire_hex = (last_raw_tx, wire_hex)
        ld = dict(left_dict)
        if ld["zones"] is not None:
            ld["zones"] = list(ld["zones"])
        rd = dict(right_dict)
        if rd["zones"] is not None:
            rd["zones"] = list(rd["zones"])
        return {
            "left_trigger": ld, "right_trigger": rd,
            "left_curve": list(left_pts), "right_curve": list(right_pts),
            "motor_left": cmd.motor_left, "motor_right": cmd.motor_right,
            "enable_rumble": cmd.enable_rumble,
            "preserve_audio_haptics": cmd.preserve_audio_haptics is not False,
            "lightbar_rgb": list(cmd.lightbar_rgb) if cmd.lightbar_rgb else [0, 112, 243],
            "player_leds": cmd.player_leds if cmd.player_leds is not None else 0x04,
            "led_brightness": int(cmd.led_brightness),
            "mute_led": int(cmd.mute_led) if cmd.mute_led is not None else 0,
            "speaker_volume": cmd.speaker_volume, "headphone_volume": cmd.headphone_volume,
            "mic_volume": cmd.mic_volume, "audio_control": cmd.audio_control,
            "audio_control2": cmd.audio_control2,
            "motor_power_reduction": cmd.motor_power_reduction,
            "tx_count": tx_count, "last_wire_hex": wire_hex,
        }
def audio_trigger_status_copy(status: dict[str, Any]) -> dict[str, Any]:
    """Return an isolated strict-JSON copy of an Audio-to-Trigger status dict."""
    copied: dict[str, Any] = _sanitize_json_value(status)
    return copied
def _attach_optional_blocks(
    snap: dict[str, Any], blocks: Sequence[tuple[str, dict[str, Any] | None]], trusted: bool
) -> dict[str, Any]:
    for key, block in blocks:
        if block is not None:
            snap[key] = block if trusted else _sanitize_json_value(block)
    return snap
def build_engine_snapshot(
    *, timestamp: float, cache: SnapshotOutputCache, device_info: DeviceInfo, connected: bool,
    is_mock: bool, latest_input: InputState, resolved: ResolvedArbitration,
    arbitration_meta: dict[str, Any], tx_count: int, last_raw_tx: bytes,
    audio_snapshot: dict[str, Any], audio_trigger: dict[str, Any], telemetry: dict[str, Any],
    recorder: SessionRecorder, hardware_deck: dict[str, Any] | None = None,
    power_guardian: dict[str, Any] | None = None, led_effects: dict[str, Any] | None = None,
    health_lab: dict[str, Any] | None = None, dsu: dict[str, Any] | None = None,
    process_loopback: dict[str, Any] | None = None, trigger_detents: dict[str, Any] | None = None,
    wiretap: dict[str, Any] | None = None, multi_pad: dict[str, Any] | None = None,
    reactive_triggers: dict[str, Any] | None = None, easy: dict[str, Any] | None = None,
    ds5_dongle: dict[str, Any] | None = None, board_revision: dict[str, Any] | None = None,
    dock_sleep_active: bool = False, explicit_mock: bool = True, _trusted_blocks: bool = False,
) -> dict[str, Any]:
    """Assemble the complete strict-JSON-serializable workbench state snapshot."""
    l_mode = resolved.command.left_trigger.mode if resolved.command.left_trigger else "off"
    r_mode = resolved.command.right_trigger.mode if resolved.command.right_trigger else "off"
    brev = cache.serialize_board_revision(device_info) if board_revision is None else board_revision
    dongle = (
        ds5_dongle if ds5_dongle is not None else {**_DEFAULT_DONGLE_PUBLIC, "warnings": []}
    )
    snap: dict[str, Any] = {
        "timestamp": _finite_float(timestamp), "device": cache.serialize_device(device_info),
        "connected": connected, "is_mock": is_mock, "explicit_mock": bool(explicit_mock),
        "manual_pause": bool(arbitration_meta.get("manual_pause", False)),
        "dock_sleep_active": bool(dock_sleep_active),
        "ds5_dongle": dongle if _trusted_blocks else _sanitize_json_value(dongle),
        "board_revision": brev if (_trusted_blocks or brev is None) else _sanitize_json_value(brev),
        "input": input_state_to_dict(latest_input),
        "trigger_feedback": decode_trigger_feedback_pair(
            latest_input.l2_feedback_status, latest_input.r2_feedback_status,
            l2_mode=l_mode, r2_mode=r_mode),
        "arbitration": arbitration_to_dict(resolved, **arbitration_meta),
        "output": cache.serialize_output(
            resolved.command, tx_count=tx_count, last_raw_tx=last_raw_tx),
        "audio": audio_snapshot if _trusted_blocks else _sanitize_json_value(audio_snapshot),
        "audio_trigger": (
            audio_trigger if _trusted_blocks else audio_trigger_status_copy(audio_trigger)),
        "telemetry": telemetry if _trusted_blocks else _sanitize_json_value(telemetry),
        "recorder": recorder_to_dict(recorder),
    }
    return _attach_optional_blocks(snap, (
        ("hardware_deck", hardware_deck), ("power_guardian", power_guardian),
        ("led_effects", led_effects), ("health_lab", health_lab), ("dsu", dsu),
        ("process_loopback", process_loopback), ("trigger_detents", trigger_detents),
        ("wiretap", wiretap), ("multi_pad", multi_pad), ("reactive_triggers", reactive_triggers),
        ("easy", easy)), _trusted_blocks)


class _AuxHost(Protocol):
    _audio: Any
    _fw2: Any
    _fw3: Any
    _detents_baseline: Any
    def update_haptics_config(self, config: HapticsConfig) -> HapticsConfig: ...
class _EngineAuxMixin:
    """Thin stateless audio/FW3 read & config delegators mixed into DualSenseWorkbenchEngine."""
    def configure_haptics(
        self: _AuxHost, *, crossover_hz: float | None = None, haptics_gain: float | None = None,
        speaker_passthrough_gain: float | None = None, rumble_vcm_gain: float | None = None,
        audio_to_haptics_enabled: bool | None = None, rumble_to_vcm_enabled: bool | None = None,
        haptics_mode: HapticsMode | None = None, center_duck_strength: float | None = None,
        transient_boost: float | None = None,
    ) -> HapticsConfig:
        cfg: HapticsConfig = self._audio.configure_haptics(
            crossover_hz=crossover_hz, haptics_gain=haptics_gain, haptics_mode=haptics_mode,
            speaker_passthrough_gain=speaker_passthrough_gain, rumble_vcm_gain=rumble_vcm_gain,
            audio_to_haptics_enabled=audio_to_haptics_enabled, transient_boost=transient_boost,
            rumble_to_vcm_enabled=rumble_to_vcm_enabled, center_duck_strength=center_duck_strength,
            apply_fn=self.update_haptics_config,
        )
        return cfg
    def list_audio_processes(self: _AuxHost, *, limit: int = 128) -> list[dict[str, Any]]:
        return cast(list[dict[str, Any]], self._fw3.list_audio_processes(limit=limit))
    def get_process_loopback_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw3.get_process_loopback_status())
    def get_trigger_detents_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw3.get_trigger_detents_status())
    def update_trigger_detents_config(self: _AuxHost, patch: dict[str, Any]) -> dict[str, Any]:
        res = cast(dict[str, Any], self._fw3.update_trigger_detents_config(patch))
        self._detents_baseline = None
        return res
    def is_wiretap_enabled(self: _AuxHost) -> bool: return bool(self._fw3.wiretap_enabled)
    def get_wiretap_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw3.get_wiretap_status())
    def set_wiretap_enabled(self: _AuxHost, enabled: bool) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw3.set_wiretap_enabled(enabled))
    def clear_wiretap(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw3.clear_wiretap())
    def get_wiretap_events(
        self: _AuxHost, *, channel: WiretapChannel | None = None, since_seq: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        return cast(
            list[dict[str, Any]],
            self._fw3.get_wiretap_events(channel=channel, since_seq=since_seq, limit=limit),
        )
    def record_dsx_wiretap_packet(
        self: _AuxHost, *, instruction_count: int, instruction_types: Sequence[int], applied: int,
        errors: int, note: str = "", now: float | None = None,
    ) -> None:
        self._fw3.record_dsx_packet(
            instruction_count=instruction_count, instruction_types=instruction_types,
            applied=applied, errors=errors, note=note, now=now,
        )
    def set_active_controller_slot(self: _AuxHost, slot_id: int) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw3.set_active_slot(slot_id))
    def get_hardware_deck_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw2.get_hardware_deck_status())
    def get_power_guardian_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw2.get_power_guardian_status())
    def get_led_effects_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw2.get_led_effects_status())
    def get_health_lab_summary(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw2.get_health_lab_summary())
    def reset_health_lab(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw2.reset_health_lab())
    def get_dsu_status(self: _AuxHost) -> dict[str, Any]:
        return cast(dict[str, Any], self._fw2.get_dsu_status())
