"""Per-profile DSP & behavioral override schemas and baseline sync helpers (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dualsense_bridge.audio.haptics import HapticsConfig, HapticsMode
from dualsense_bridge.core._runtime._trigger_rules import (
    DisarmedR2Mode,
    ReactiveTriggerConfig,
)
from dualsense_bridge.core.health_bench import ActuatorBenchStep, build_actuator_bench_command
from dualsense_bridge.core.led_effects import (
    VALID_DYNAMIC_LIGHTBAR_MODES,
    DynamicLightbarMode,
)
from dualsense_bridge.core.trigger_detents import (
    TriggerDetentConfig,
    _validate_detent_positions,
)
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
)
from dualsense_bridge.transport.base import ConnectionMode
from dualsense_bridge.transport.mock import MockDualSenseTransport as _MockTx

logger = logging.getLogger(__name__)
_OFF_TRIGGER = TriggerEffect(mode="off")
_TRANSIENT_MANUAL_PREFIXES: tuple[str, ...] = (
    "replay:", "health_bench:", "easy:playground:", "easy:feel_rumble",
)


def _val_opt_finite_float(name: str, value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric or None, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value out of range") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return val


def _val_opt_strict_int(name: str, value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int or None, got {type(value).__name__}")
    return value


def _val_opt_strict_bool(name: str, value: object) -> bool | None:
    if value is not None and type(value) is not bool:
        raise ValueError(f"{name} must be bool or None, got {type(value).__name__}")
    return value


def validate_opt_led_mode(value: object) -> DynamicLightbarMode | None:
    """Strictly validate optional per-profile DynamicLightbarMode override."""
    if value is None:
        return None
    if type(value) is not str or value not in VALID_DYNAMIC_LIGHTBAR_MODES:
        raise ValueError(
            f"led_mode must be one of {sorted(VALID_DYNAMIC_LIGHTBAR_MODES)} or None, got {value!r}"
        )
    if value == "static":
        return "static"
    if value == "battery":
        return "battery"
    if value == "charging_pulse":
        return "charging_pulse"
    return "audio_reactive"


class HapticsDspOverrideModel(BaseModel):
    """Optional per-profile override of existing HapticsConfig fields (0% extra audio CPU)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    crossover_hz: float | None = Field(default=None, ge=40.0, le=500.0)
    haptics_gain: float | None = Field(default=None, ge=0.0, le=4.0)
    speaker_passthrough_gain: float | None = Field(default=None, ge=0.0, le=16.0)
    rumble_vcm_gain: float | None = Field(default=None, ge=0.0, le=16.0)
    audio_to_haptics_enabled: bool | None = None
    rumble_to_vcm_enabled: bool | None = None
    haptics_mode: HapticsMode | None = None
    center_duck_strength: float | None = Field(default=None, ge=0.0, le=1.0)
    transient_boost: float | None = Field(default=None, ge=0.0, le=2.0)

    @field_validator(
        "crossover_hz",
        "haptics_gain",
        "speaker_passthrough_gain",
        "rumble_vcm_gain",
        "center_duck_strength",
        "transient_boost",
        mode="before",
    )
    @classmethod
    def _val_opt_float(cls, value: object) -> float | None:
        return _val_opt_finite_float("Haptics DSP field", value)

    @field_validator("audio_to_haptics_enabled", "rumble_to_vcm_enabled", mode="before")
    @classmethod
    def _val_opt_bool(cls, value: object) -> bool | None:
        return _val_opt_strict_bool("Boolean DSP field", value)

    def apply_to(self, base: HapticsConfig) -> HapticsConfig:
        """Return a validated HapticsConfig overlaying only non-None fields onto base."""
        updates = self.model_dump(exclude_none=True)
        return replace(base, **updates) if updates else base


class ReactiveTriggersOverrideModel(BaseModel):
    """Optional per-profile override for release-gated ADS L2->R2 reactive triggers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool | None = None
    ads_l2_threshold: int | None = Field(default=None, ge=20, le=250)
    ads_l2_release_threshold: int | None = Field(default=None, ge=0, le=249)
    r2_release_gate: int | None = Field(default=None, ge=1, le=64)
    armed_r2_preset: str | None = None
    disarmed_r2_mode: DisarmedR2Mode | None = None
    min_bt_interval_s: float | None = Field(default=None, ge=0.10, le=2.0)

    @field_validator("enabled", mode="before")
    @classmethod
    def _val_enabled(cls, value: object) -> bool | None:
        return _val_opt_strict_bool("enabled", value)

    @field_validator(
        "ads_l2_threshold", "ads_l2_release_threshold", "r2_release_gate", mode="before"
    )
    @classmethod
    def _val_int(cls, value: object) -> int | None:
        return _val_opt_strict_int("Reactive trigger field", value)

    @field_validator("min_bt_interval_s", mode="before")
    @classmethod
    def _val_interval(cls, value: object) -> float | None:
        return _val_opt_finite_float("min_bt_interval_s", value)

    @field_validator("armed_r2_preset", mode="before")
    @classmethod
    def _val_preset(cls, value: object) -> str | None:
        if value is None:
            return None
        if type(value) is not str:
            raise UnsafeTriggerOpcodeError("armed_r2_preset must be a string")
        key = value.strip()
        if key not in TRIGGER_PRESETS:
            raise UnsafeTriggerOpcodeError(f"Unknown or unsafe armed_r2_preset: {value!r}")
        TRIGGER_PRESETS[key].encode(allow_unofficial=False)
        return key

    @field_validator("disarmed_r2_mode", mode="before")
    @classmethod
    def _val_disarmed(cls, value: object) -> str | None:
        if value is None:
            return None
        if type(value) is not str or value not in ("off", "inherit"):
            raise ValueError(f"disarmed_r2_mode must be 'off' or 'inherit', got {value!r}")
        return value

    @model_validator(mode="after")
    def _val_hysteresis(self) -> ReactiveTriggersOverrideModel:
        lo, hi = self.ads_l2_release_threshold, self.ads_l2_threshold
        if lo is not None and hi is not None and lo >= hi:
            raise ValueError("ads_l2_release_threshold must be < ads_l2_threshold")
        return self

    def apply_to(self, base: ReactiveTriggerConfig) -> ReactiveTriggerConfig:
        """Overlay non-None fields onto base and validate cross-field hysteresis."""
        updates = self.model_dump(exclude_none=True)
        if not updates:
            return base
        merged = base.to_dict() | updates
        if (
            "ads_l2_threshold" in updates
            and "ads_l2_release_threshold" not in updates
            and int(merged["ads_l2_release_threshold"]) >= int(merged["ads_l2_threshold"])
        ):
            merged["ads_l2_release_threshold"] = max(0, int(merged["ads_l2_threshold"]) - 16)
        elif (
            "ads_l2_release_threshold" in updates
            and "ads_l2_threshold" not in updates
            and int(merged["ads_l2_release_threshold"]) >= int(merged["ads_l2_threshold"])
        ):
            merged["ads_l2_threshold"] = min(250, int(merged["ads_l2_release_threshold"]) + 16)
        return ReactiveTriggerConfig(**merged)


class TriggerDetentsOverrideModel(BaseModel):
    """Optional per-profile override for Trigger-Synchronized VCM Micro-Detents."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool | None = None
    detent_positions: tuple[int, ...] | None = None
    hysteresis: int | None = Field(default=None, ge=2, le=32)
    strength: float | None = Field(default=None, ge=0.05, le=1.0)
    pulse_ms: float | None = Field(default=None, ge=4.0, le=30.0)
    pulse_hz: float | None = Field(default=None, ge=60.0, le=320.0)
    fire_on_release: bool | None = None
    cooldown_ms: float | None = Field(default=None, ge=10.0, le=250.0)

    @field_validator("enabled", "fire_on_release", mode="before")
    @classmethod
    def _val_bool(cls, value: object) -> bool | None:
        return _val_opt_strict_bool("Detents bool field", value)

    @field_validator("hysteresis", mode="before")
    @classmethod
    def _val_hyst(cls, value: object) -> int | None:
        return _val_opt_strict_int("hysteresis", value)

    @field_validator("strength", "pulse_ms", "pulse_hz", "cooldown_ms", mode="before")
    @classmethod
    def _val_float(cls, value: object) -> float | None:
        return _val_opt_finite_float("Detents float field", value)

    @field_validator("detent_positions", mode="before")
    @classmethod
    def _val_positions(cls, value: object) -> tuple[int, ...] | None:
        if value is None:
            return None
        return _validate_detent_positions(value)

    def apply_to(self, base: TriggerDetentConfig) -> TriggerDetentConfig:
        """Overlay non-None fields onto base TriggerDetentConfig."""
        updates = self.model_dump(exclude_none=True)
        return base.with_patch(updates) if updates else base


def _sync_reactive_override(host: Any, profile: Any) -> None:
    override = getattr(profile, "reactive_triggers", None)
    rt_eng = getattr(host, "_reactive_triggers", None)
    if rt_eng is None:
        return
    cur_r2 = getattr(getattr(host, "_latest_input", None), "r2", 0)
    prev_base = getattr(host, "_reactive_baseline", None)
    if override is not None:
        base = rt_eng.config if prev_base is None else prev_base
        try:
            rt_eng.update_config(override.apply_to(base).to_dict(), current_r2=cur_r2)
        except (ValueError, UnsafeTriggerOpcodeError):
            if prev_base is not None:
                host._reactive_baseline = None
                with contextlib.suppress(ValueError, UnsafeTriggerOpcodeError):
                    rt_eng.update_config(prev_base.to_dict(), current_r2=cur_r2)
            return
        if prev_base is None:
            host._reactive_baseline = base
    elif prev_base is not None:
        host._reactive_baseline = None
        with contextlib.suppress(ValueError, UnsafeTriggerOpcodeError):
            rt_eng.update_config(prev_base.to_dict(), current_r2=cur_r2)


def _sync_detents_override(host: Any, profile: Any) -> None:
    override = getattr(profile, "trigger_detents", None)
    fw3 = getattr(host, "_fw3", None)
    if fw3 is None or not hasattr(fw3, "_detents"):
        return
    prev_base = getattr(host, "_detents_baseline", None)
    if override is not None:
        base = fw3._detents.config if prev_base is None else prev_base
        try:
            fw3.update_trigger_detents_config(override.apply_to(base).to_dict())
        except ValueError:
            if prev_base is not None:
                host._detents_baseline = None
                with contextlib.suppress(ValueError):
                    fw3.update_trigger_detents_config(prev_base.to_dict())
            return
        if prev_base is None:
            host._detents_baseline = base
    elif prev_base is not None:
        host._detents_baseline = None
        with contextlib.suppress(ValueError):
            fw3.update_trigger_detents_config(prev_base.to_dict())


def _sync_led_mode_override(host: Any, profile: Any) -> None:
    override = getattr(profile, "led_mode", None)
    fw2 = getattr(host, "_fw2", None)
    if fw2 is None or not hasattr(fw2, "_led_effects"):
        return
    prev_base = getattr(host, "_led_mode_baseline", None)
    if override is not None:
        base = fw2._led_effects.config.mode if prev_base is None else prev_base
        try:
            fw2.update_led_effects_config({"mode": override})
        except ValueError:
            if prev_base is not None:
                host._led_mode_baseline = None
                with contextlib.suppress(ValueError):
                    fw2.update_led_effects_config({"mode": prev_base})
            return
        if prev_base is None:
            host._led_mode_baseline = base
    elif prev_base is not None:
        host._led_mode_baseline = None
        with contextlib.suppress(ValueError):
            fw2.update_led_effects_config({"mode": prev_base})


def sync_profile_behavioral_overrides(host: Any, profile: Any) -> None:
    """Apply or restore baseline reactive triggers, detents, and LED mode for a profile."""
    _sync_reactive_override(host, profile)
    _sync_detents_override(host, profile)
    _sync_led_mode_override(host, profile)


def resolve_effective_profile_id(host: Any) -> str:
    """Return active non-yielded game's profile_id (with default fallback) or default profile."""
    pol = getattr(host, "_policy", None)
    default_id = str(getattr(host, "_default_profile_id", "default"))
    if pol is not None and not getattr(pol, "yield_active", False):
        active_game = getattr(pol, "active_game", None)
        if active_game is not None and getattr(active_game, "profile_id", None):
            cand = str(active_game.profile_id)
            profiles = getattr(host, "_profiles", None)
            if profiles is not None:
                try:
                    profiles.get(cand)
                    return cand
                except (KeyError, ValueError):
                    return default_id
            return cand
    return default_id


def sync_effective_profile_overrides(host: Any) -> None:
    """Synchronize DSP and behavioral overrides to the currently effective active profile."""
    profiles = getattr(host, "_profiles", None)
    if profiles is None:
        return
    target_id = resolve_effective_profile_id(host)
    try:
        prof = profiles.get(target_id)
    except (KeyError, ValueError):
        default_id = str(getattr(host, "_default_profile_id", "default"))
        try:
            prof = profiles.get(default_id)
        except (KeyError, ValueError):
            prof = profiles.get("default")
    sync_fn = getattr(host, "_sync_profile_haptics_dsp", None)
    if callable(sync_fn):
        sync_fn(prof)


def _is_transient_manual_slot(arbiter: Any, now: float | None) -> bool:
    """Inspect MANUAL_LAB slot directly so higher-priority MOD_UDP cannot mask transient state."""
    ts = time.monotonic() if now is None else now
    lock = getattr(arbiter, "_lock", None)
    slots = getattr(arbiter, "_slots", None)
    if lock is None or not isinstance(slots, Mapping):
        cur = arbiter.resolve(now=now)
        return bool(
            cur.active_source == "MANUAL_LAB"
            and cur.label.startswith(_TRANSIENT_MANUAL_PREFIXES)
        )
    with lock:
        slot = slots.get("MANUAL_LAB")
        if slot is None:
            return False
        if slot.expires_at is not None and ts >= slot.expires_at:
            return False
        return bool(slot.label.startswith(_TRANSIENT_MANUAL_PREFIXES))


def write_manual_layer(
    host: Any, cmd: OutputCommand, *, label: str | None, ttl_seconds: float | None = None,
    explicit_led_brightness: bool | None = None, now: float | None = None,
) -> None:
    """Write MANUAL_LAB superseding active replay and replacing transient bench/replay slots."""
    with host._manual_lock:
        host._replay_gen += 1
        if _is_transient_manual_slot(host._arbiter, now):
            host._arbiter.set_layer(
                "MANUAL_LAB", cmd, label=(label or "manual_lab"), ttl_seconds=ttl_seconds,
                explicit_led_brightness=explicit_led_brightness, now=now,
            )
        else:
            host._arbiter.update_layer(
                "MANUAL_LAB", cmd, label=label, ttl_seconds=ttl_seconds,
                explicit_led_brightness=explicit_led_brightness, now=now,
            )


def clear_manual_layer(host: Any) -> None:
    """Clear MANUAL_LAB and supersede any in-flight replay session."""
    with host._manual_lock:
        host._replay_gen += 1
        host._arbiter.clear_layer("MANUAL_LAB")


def apply_actuator_bench_layer(host: Any, step: ActuatorBenchStep) -> bytes:
    """Apply or clear a bounded 3s Health Bench MANUAL_LAB test command."""
    cmd = build_actuator_bench_command(step)
    with host._manual_lock:
        host._replay_gen += 1
        if step == "off":
            host._arbiter.clear_layer("MANUAL_LAB")
        else:
            host._arbiter.set_layer(
                "MANUAL_LAB", cmd, label=f"health_bench:{step}", ttl_seconds=3.0
            )
    return bytes(host.flush_output(note=f"health_bench:{step}"))


async def replay_engine_recording(host: Any, *, speed: float = 1.0) -> int:
    """Replay last recording while preventing superseded replay frames from overwriting manual."""
    with host._manual_lock:
        host._replay_gen += 1
        rgen = host._replay_gen

    def _set_replay_layer(cmd: OutputCommand, lbl: str) -> None:
        with host._manual_lock:
            if host._replay_gen == rgen:
                host._arbiter.set_layer("MANUAL_LAB", cmd, label=lbl)

    played: int = await host._replayer.replay(
        host._recorder.last_recording, speed=speed, is_yielding=host._policy.is_yielding,
        set_manual_layer=_set_replay_layer,
        clear_manual_if_label=lambda lbl: host._arbiter.clear_layer_if_label("MANUAL_LAB", lbl),
        are_motors_active=host._are_motors_active,
        flush_async=lambda lbl: host.flush_output_async(note=lbl, record=False),
        flush_async_safe=lambda lbl: host._flush_output_async_safe(note=lbl, record=False),
        flush_sync_safe=lambda lbl: host._flush_output_safe(note=lbl, record=False),
    )
    return played


def apply_engine_connection_policy(
    host: Any, *, force_override_native: bool | None = None,
    simulated_connection_mode: ConnectionMode | None = None,
    direct_hid_yield_games: Sequence[str] | None = None,
    force_profile_games: Sequence[str] | None = None,
    sticky_on_alt_tab: bool | None = None, focus_debounce_s: float | None = None,
    clean_now: float | None = None,
) -> dict[str, Any]:
    """Update engine connection policy, resync overrides, flush or wiretap, return snapshot."""
    if host._policy.apply_connection_policy(
        host._transport, force_override_native=force_override_native,
        simulated_connection_mode=simulated_connection_mode,
        direct_hid_yield_games=direct_hid_yield_games, force_profile_games=force_profile_games,
        sticky_on_alt_tab=sticky_on_alt_tab, focus_debounce_s=focus_debounce_s, now=clean_now,
    ):
        host._notify_live_haptics_transport()
    with host._policy.lock:
        sync_effective_profile_overrides(host)
    if host._policy.yield_active:
        host._record_yield_wiretap(now=clean_now)
    else:
        host._flush_output_safe(now=clean_now, note="connection_policy")
    arb: dict[str, Any] = host.get_snapshot(now=clean_now)["arbitration"]
    return arb


def apply_engine_policy_toggle(
    host: Any, *, force_profile: bool, game_id: str, enabled: bool
) -> dict[str, Any]:
    """Toggle direct_hid_yield or force_profile for a game ID and resync overrides/output."""
    if force_profile:
        host._policy.apply_toggle_force_profile_game(game_id, enabled, transport=host._transport)
        note = "toggle_force_profile"
    else:
        host._policy.apply_toggle_direct_hid_yield_game(game_id, enabled, transport=host._transport)
        note = "toggle_direct_hid_yield"
    with host._policy.lock:
        sync_effective_profile_overrides(host)
    if host._policy.yield_active:
        host._record_yield_wiretap()
    else:
        host._flush_output_safe(note=note)
    snap: dict[str, Any] = host.get_snapshot()
    return snap


def _fatal_rank(exc: BaseException) -> int:
    if isinstance(exc, SystemExit):
        return 3
    if isinstance(exc, KeyboardInterrupt):
        return 2
    return 1


def _pick_higher_fatal(first: BaseException, second: BaseException) -> BaseException:
    return second if _fatal_rank(second) > _fatal_rank(first) else first


async def _run_teardown_from(steps: Sequence[Callable[[], Any]], idx: int) -> None:
    if idx >= len(steps):
        return
    try:
        if inspect.isawaitable(res := steps[idx]()):
            await res
    except Exception as exc:
        logger.debug("Teardown step suppressed %s", type(exc).__name__)
    except asyncio.CancelledError as first_cancel:
        try:
            await _run_teardown_from(steps, idx + 1)
        except BaseException as later:
            raise _pick_higher_fatal(first_cancel, later) from None
        raise
    except BaseException as first_fatal:
        try:
            await _run_teardown_from(steps, idx + 1)
        except BaseException as later:
            raise _pick_higher_fatal(first_fatal, later) from None
        raise
    await _run_teardown_from(steps, idx + 1)


async def run_teardown_steps_ordered(
    steps: Sequence[Callable[[], Any]], *, on_cancelled_fallback: Callable[[], None] | None = None
) -> None:
    """Run all teardown steps preserving SystemExit > KeyboardInterrupt > CancelledError."""
    try:
        await _run_teardown_from(steps, 0)
    except BaseException:
        if on_cancelled_fallback is not None:
            try:
                on_cancelled_fallback()
            except Exception as exc:
                logger.debug("Teardown fallback suppressed %s", type(exc).__name__)
        raise


def validate_loop_interval_s(interval_s: object) -> float:
    """Validate engine poll loop interval as finite non-bool float in (0, 60]."""
    if isinstance(interval_s, bool) or not isinstance(interval_s, (int, float)):
        raise ValueError(f"interval_s must be numeric, got {type(interval_s).__name__}")
    try:
        val = float(interval_s)
    except OverflowError as exc:
        raise ValueError("interval_s exceeds float range") from exc
    if not math.isfinite(val) or val <= 0.0 or val > 60.0:
        raise ValueError(f"interval_s must be finite in (0, 60], got {interval_s!r}")
    return val


def disarm_and_close_host_transport(host: Any, close_quietly_fn: Callable[[Any], None]) -> None:
    """Emit best-effort 0x05 + (0,0) disarm before closing an owned connected transport."""
    with host._flush_lock:
        tx, host._was_connected = host._transport, False
        if tx is not None and tx.is_connected and not host._policy.yield_active:
            disarm_cmd = OutputCommand(
                left_trigger=_OFF_TRIGGER, right_trigger=_OFF_TRIGGER,
                motor_left=0, motor_right=0,
                enable_rumble=bool(getattr(host, "_motors_active", False)),
                preserve_audio_haptics=True,
            )
            with contextlib.suppress(OSError, RuntimeError):
                tx.send_output(disarm_cmd)
                if hasattr(host, "_motors_active"):
                    host._motors_active = False
                host._last_sent_command = disarm_cmd
        close_quietly_fn(tx)


def handle_physical_disconnect_locked(
    host: Any, tx: Any, connected: bool
) -> tuple[Any, bool, bool]:
    """Atomically verify & reset stale state on physical disconnect under _flush_lock."""
    with host._flush_lock:
        if host._transport is tx and host._was_connected and not connected:
            host._was_connected = False
            host._last_sent_command = None
            host._latest_input = InputState()
            if hasattr(host, "_motors_active"):
                host._motors_active = False
            if hasattr(host, "_bt_seen_enhanced_rx"):
                host._bt_seen_enhanced_rx = False
            if hasattr(host, "_bt_wake_followup_at"):
                host._bt_wake_followup_at = None
            with contextlib.suppress(AttributeError):
                host._last_headphones_connected = None
            return tx, False, True
        cur_tx = host._transport
        return cur_tx, bool(cur_tx.is_connected), False


def _is_bt_compat_0x01_fallback(host: Any, inp: InputState) -> bool:
    return (
        bool(getattr(host, "_bt_seen_enhanced_rx", False))
        and inp.battery_status == "unknown"
        and inp.battery_percent == 0
        and inp.sensor_timestamp == 0
    )


def _perform_bt_wake_recovery(
    host: Any, tx: Any, now_rx: float, *,
    schedule_followup: bool, allow_cooldown_bypass: bool = True,
) -> bool:
    if (
        isinstance(tx, _MockTx) or not tx.is_connected
        or host._policy.yield_active or getattr(host, "_suspended", False)
    ):
        return False
    last_f05 = getattr(host, "_bt_last_feature05_recovery_ts", None)
    in_cooldown = last_f05 is not None and (now_rx - last_f05) < 2.0
    if in_cooldown and not allow_cooldown_bypass:
        return False
    if not in_cooldown:
        host._bt_last_feature05_recovery_ts = now_rx
        if callable(get_feat := getattr(tx, "_get_feature_report_overlapped", None)):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                get_feat(0x05, 41)
    with host._flush_lock:
        if (
            host._transport is tx and tx.is_connected
            and not host._policy.yield_active and not getattr(host, "_suspended", False)
        ):
            with contextlib.suppress(OSError, RuntimeError):
                tx.send_output(OutputCommand(lightbar_fade_out=True))
            host._last_sent_command = None
            if schedule_followup:
                fu_s = float(getattr(host, "_wake_resync_followup_s", 4.0))
                host._bt_wake_followup_at = now_rx + fu_s
            return True
    return False


def evaluate_physical_wake_recovery(
    host: Any, tx: Any, inp: InputState, now_rx: float, prev_rx: float | None, *, fw2_flush: bool
) -> str | None:
    """Detect USB/BT wake silence or BT compat-0x01 fallback and run LIGHT_OUT/0x05 recovery."""
    is_bt = (
        not isinstance(tx, _MockTx)
        and host._policy.effective_connection_mode(tx) == "bluetooth"
    )
    can_tx = not host._policy.yield_active and not getattr(host, "_suspended", False)
    compat_fb = is_bt and can_tx and _is_bt_compat_0x01_fallback(host, inp)
    if is_bt and not compat_fb and (
        inp.battery_status != "unknown" or inp.sensor_timestamp != 0 or inp.battery_percent > 0
    ):
        host._bt_seen_enhanced_rx = True
    wake = prev_rx is not None and (now_rx - prev_rx) >= host._wake_resync_silence_s and can_tx
    if wake or compat_fb:
        if is_bt:
            return (
                "wake_resync"
                if _perform_bt_wake_recovery(
                    host, tx, now_rx, schedule_followup=True, allow_cooldown_bypass=wake
                )
                else None
            )
        with host._flush_lock:
            if host._transport is tx:
                host._last_sent_command = None
                return "wake_resync"
        return None
    if fw2_flush and can_tx and host._transport is tx:
        return "fw2_overlay"
    return None


def maybe_run_bt_wake_followup(host: Any, now: float | None) -> bool:
    """Fire the single bounded ~4s post-wake Bluetooth LIGHT_OUT + profile resync once."""
    with host._flush_lock:
        fu_at = getattr(host, "_bt_wake_followup_at", None)
        if fu_at is None:
            return False
        if host._policy.yield_active or getattr(host, "_suspended", False):
            host._bt_wake_followup_at = None
            return False
        if (time.monotonic() if now is None else now) < fu_at:
            return False
        host._bt_wake_followup_at = None
        tx = host._transport
        if (
            isinstance(tx, _MockTx) or not tx.is_connected
            or host._policy.effective_connection_mode(tx) != "bluetooth"
        ):
            return False
        with contextlib.suppress(OSError, RuntimeError):
            tx.send_output(OutputCommand(lightbar_fade_out=True))
        host._last_sent_command = None
        return True


def update_led_effects_preserving_baseline(host: Any, patch: Mapping[str, Any]) -> dict[str, Any]:
    """Update LED effects and clear _led_mode_baseline only on valid mode changes."""
    res = host._fw2.update_led_effects_config(patch)
    if isinstance(patch, Mapping) and "mode" in patch:
        host._led_mode_baseline = None
    out: dict[str, Any] = host._finish_fw2_mutation(res, "fw2_led")
    return out


def hydrate_engine_persisted_state(host: Any, ps_mod: Any) -> None:
    """Hydrate Pro settings (flush=False) BEFORE Easy Mode prefs to avoid clobbering or early TX."""
    try:
        pro_doc = ps_mod.resolve_engine_settings_store(host).load()
    except (OSError, ValueError, RuntimeError):
        pro_doc = {}
    if pro_doc:
        ps_mod.apply_pro_settings_live(host, pro_doc, flush=False)
    else:
        host._restore_default_profile_haptics_dsp()
    from dualsense_bridge.core._runtime._easy_prefs import hydrate_engine_prefs
    hydrate_engine_prefs(host, flush=False, skip_pro_sections=frozenset(pro_doc))


def poll_easy_pending_no_flush(host: Any, *, now: float | None = None) -> bool:
    """Poll EasyPresetController pending trigger release without flushing or blocking."""
    easy_ctrl = getattr(host, "_easy_ctrl", None)
    if easy_ctrl is not None and callable(
        poll_rel := getattr(easy_ctrl, "poll_pending_release", None)
    ):
        try:
            return bool(poll_rel(now=now, flush=False, nonblocking_op=True))
        except TypeError:
            try:
                return bool(poll_rel(now=now, flush=False))
            except TypeError:
                return bool(poll_rel(now=now))
    return False


def _prepare_engine_flush_locked(
    host: Any, clean_now: float | None
) -> tuple[Any, Any, OutputCommand, OutputCommand] | None:
    if host._flush_blocked(clean_now):
        return None
    tx = host._transport
    resolved = host._arbiter.resolve(now=clean_now)
    host._audio.a2t_hold.sync_gate(
        resolved.active_layers, l2=host._latest_input.l2, r2=host._latest_input.r2,
        yield_active=host._policy.yield_active)
    eff_cmd = host._apply_output_overlays(
        resolved.command, active_source=resolved.active_source)
    wire_cmd = (
        replace(eff_cmd, enable_rumble=True)
        if host._needs_stop_rumble_locked(eff_cmd) else eff_cmd
    )
    return tx, resolved, eff_cmd, wire_cmd


def _commit_engine_flush_locked(
    host: Any, tx: Any, resolved: Any, eff_cmd: OutputCommand, wire_cmd: OutputCommand,
    raw: bytes, *, note: str, record: bool, clean_now: float | None,
) -> None:
    if host._transport is not tx:
        return
    unlatched = host._fw2.on_output_flushed(wire_cmd)
    host._last_raw_tx, host._tx_count = raw, host._tx_count + 1
    host._last_sent_command = (
        replace(eff_cmd, motor_power_reduction=resolved.command.motor_power_reduction)
        if unlatched else eff_cmd
    )
    host._motors_active = wire_cmd.motor_left > 0 or wire_cmd.motor_right > 0
    host._record_fw3_flush_wiretap(resolved, wire_cmd, raw, note=note, now=clean_now)
    if record and host._recorder.is_recording:
        host._recorder.capture(wire_cmd, note=note or resolved.active_source, now=clean_now)


def flush_engine_output(
    host: Any, *, clean_now: float | None, note: str, record: bool
) -> bytes:
    """Resolve arbitration layers, send wire report under _wire_io_lock (off _flush_lock)."""
    if host._flush_blocked(clean_now):
        return b""
    poll_easy_pending_no_flush(host, now=clean_now)
    with host._wire_io_lock:
        with host._flush_lock:
            prep = _prepare_engine_flush_locked(host, clean_now)
        if prep is None:
            return b""
        tx, resolved, eff_cmd, wire_cmd = prep
        raw: bytes = tx.send_output(wire_cmd)
        with host._flush_lock:
            _commit_engine_flush_locked(
                host, tx, resolved, eff_cmd, wire_cmd, raw,
                note=note, record=record, clean_now=clean_now)
        return raw


def panic_reset_engine(host: Any, *, flush: bool = True) -> dict[str, Any]:
    """Atomically disarm MOD_UDP/TELEMETRY/A2T, Easy pending swaps, triggers & live haptics."""
    easy_cleared = False
    if (ec := getattr(host, "_easy_ctrl", None)) is not None and callable(
        cancel := getattr(ec, "cancel_pending_disarm", None)
    ):
        easy_cleared = bool(cancel())
    host._audio.cancel_active_burst()
    live_st = host.stop_live_haptics()
    off_trigger = TriggerEffect(mode="off")
    disarm_cmd = OutputCommand(
        left_trigger=off_trigger, right_trigger=off_trigger,
        motor_left=0, motor_right=0, enable_rumble=False, preserve_audio_haptics=True,
    )
    with host._policy.lock, host._manual_lock:
        host._replay_gen += 1
        host._arbiter.clear_layer("MOD_UDP")
        host._arbiter.clear_layer("TELEMETRY")
        host._arbiter.clear_layer("AUDIO_TRIGGER")
        host._audio._audio_trigger.clear_active()
        host._audio.a2t_hold.clear()
        host._reactive_triggers.reset()
        host._fw3.reset_trigger_detents()
        host._arbiter.set_layer("MANUAL_LAB", disarm_cmd, label="panic_reset")
    raw = host._flush_output_safe(note="panic_reset") if flush else b""
    return {
        "disarmed": True,
        "cleared_layers": ["MOD_UDP", "TELEMETRY", "AUDIO_TRIGGER"],
        "easy_pending_cleared": easy_cleared,
        "live_haptics_running": bool(live_st.running),
        "wire_hex": raw.hex(),
        "yield_active": bool(host._policy.yield_active),
    }


__all__ = [
    "HapticsDspOverrideModel",
    "ReactiveTriggersOverrideModel",
    "TriggerDetentsOverrideModel",
    "apply_actuator_bench_layer",
    "apply_engine_connection_policy",
    "apply_engine_policy_toggle",
    "clear_manual_layer",
    "disarm_and_close_host_transport",
    "evaluate_physical_wake_recovery",
    "flush_engine_output",
    "handle_physical_disconnect_locked",
    "hydrate_engine_persisted_state",
    "maybe_run_bt_wake_followup",
    "panic_reset_engine",
    "poll_easy_pending_no_flush",
    "replay_engine_recording",
    "resolve_effective_profile_id",
    "run_teardown_steps_ordered",
    "sync_effective_profile_overrides",
    "sync_profile_behavioral_overrides",
    "update_led_effects_preserving_baseline",
    "validate_loop_interval_s",
    "validate_opt_led_mode",
    "write_manual_layer",
]
