"""Safe release-gated ADS L2->R2 reactive trigger rules engine (Layer 3 runtime).

HARDWARE SAFETY INVARIANT:
- Strictly release-gated: arms/disarms R2 ONLY while `r2 < r2_release_gate` (default < 16).
  Zero mid-pull opcode swaps -> prevents DualSense adaptive trigger gear-tooth fatigue.
- L2 hysteresis (`ads_l2_release_threshold < ads_l2_threshold`) prevents chatter.
- Rate-limited (`min_bt_interval_s >= 0.10`, default `0.12s` <= 8.3 Hz) for BT stability.
- Respects `yield_active` and validates every emitted effect through Trigger Opcode Firewall.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, Literal, Protocol

from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
)

DisarmedR2Mode = Literal["off", "inherit"]


def _req_bool(name: str, val: object) -> bool:
    if type(val) is not bool:
        raise ValueError(f"{name} must be a bool, got {type(val).__name__}")
    return val


def _req_int(name: str, val: object, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not lo <= val <= hi:
        raise ValueError(f"{name} must be an int in [{lo}, {hi}], got {val!r}")
    return val


def _req_interval(val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"min_bt_interval_s must be numeric, got {type(val).__name__}")
    try:
        num = float(val)
    except OverflowError as exc:
        raise ValueError("min_bt_interval_s numeric value exceeds float range") from exc
    if not math.isfinite(num) or not 0.10 <= num <= 2.0:
        raise ValueError(f"min_bt_interval_s must be in [0.10, 2.0], got {val!r}")
    return num


def _req_now(now: float | None) -> float:
    if now is None:
        return time.monotonic()
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be a finite numeric timestamp, got {type(now).__name__}")
    try:
        ts = float(now)
    except OverflowError as exc:
        raise ValueError("now numeric value exceeds float range") from exc
    if not math.isfinite(ts):
        raise ValueError(f"now must be finite, got {now!r}")
    return ts


def _official_preset_names() -> tuple[str, ...]:
    names: list[str] = []
    for name, effect in sorted(TRIGGER_PRESETS.items()):
        try:
            effect.encode(allow_unofficial=False)
        except UnsafeTriggerOpcodeError:
            continue
        names.append(name)
    return tuple(names)


_OFFICIAL_PRESET_NAMES: tuple[str, ...] = _official_preset_names()


def _req_preset(val: object) -> str:
    if not isinstance(val, str) or val.strip() not in TRIGGER_PRESETS:
        valid = ", ".join(_OFFICIAL_PRESET_NAMES)
        raise UnsafeTriggerOpcodeError(f"Unknown or unsafe armed_r2_preset {val!r}; valid: {valid}")
    key = val.strip()
    TRIGGER_PRESETS[key].encode(allow_unofficial=False)
    return key


def _req_disarmed_mode(val: object) -> DisarmedR2Mode:
    if val == "off":
        return "off"
    if val == "inherit":
        return "inherit"
    raise ValueError(f"disarmed_r2_mode must be 'off' or 'inherit', got {val!r}")


@dataclass(frozen=True, slots=True)
class ReactiveTriggerConfig:
    """Immutable configuration for release-gated ADS L2->R2 trigger coupling."""

    enabled: bool = False
    ads_l2_threshold: int = 96
    ads_l2_release_threshold: int = 64
    r2_release_gate: int = 16
    armed_r2_preset: str = "heavy_rifle"
    disarmed_r2_mode: DisarmedR2Mode = "off"
    min_bt_interval_s: float = 0.12

    def __post_init__(self) -> None:
        _req_bool("enabled", self.enabled)
        hi = _req_int("ads_l2_threshold", self.ads_l2_threshold, 20, 250)
        lo = _req_int("ads_l2_release_threshold", self.ads_l2_release_threshold, 0, 249)
        if lo >= hi:
            raise ValueError(
                f"ads_l2_release_threshold ({lo}) must be < ads_l2_threshold ({hi})"
            )
        _req_int("r2_release_gate", self.r2_release_gate, 1, 64)
        object.__setattr__(self, "armed_r2_preset", _req_preset(self.armed_r2_preset))
        _req_disarmed_mode(self.disarmed_r2_mode)
        _req_interval(self.min_bt_interval_s)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "ads_l2_threshold": self.ads_l2_threshold,
            "ads_l2_release_threshold": self.ads_l2_release_threshold,
            "r2_release_gate": self.r2_release_gate,
            "armed_r2_preset": self.armed_r2_preset,
            "disarmed_r2_mode": self.disarmed_r2_mode,
            "min_bt_interval_s": self.min_bt_interval_s,
        }


@dataclass(frozen=True, slots=True)
class ReactiveTriggerStep:
    """Result of evaluating one input sample in ReactiveTriggerEngine."""

    changed: bool = False
    armed: bool = False
    deferred_mid_pull: bool = False
    rate_limited: bool = False
    right_effect: TriggerEffect | None = None


class ReactiveTriggerEngine:
    """Thread-safe release-gated ADS L2->R2 state machine with BT rate limiting."""

    def __init__(self, config: ReactiveTriggerConfig | None = None) -> None:
        self._lock = threading.Lock()
        self._config: ReactiveTriggerConfig = config or ReactiveTriggerConfig()
        self._desired_armed: bool = False
        self._applied_armed: bool = False
        self._active_overlay: TriggerEffect | None = None
        self._pending_config_sync: bool = False
        self._last_r2: int = 0
        self._last_emit_ts: float | None = None
        self._transitions_applied: int = 0
        self._deferred_mid_pull_count: int = 0
        self._rate_limited_count: int = 0

    @property
    def config(self) -> ReactiveTriggerConfig:
        with self._lock:
            return self._config

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._config.enabled

    def reset(self) -> bool:
        """Reset reactive state cleanly; returns True if an active overlay was cleared."""
        with self._lock:
            had_overlay = self._active_overlay is not None
            self._desired_armed = False
            self._applied_armed = False
            self._active_overlay = None
            self._pending_config_sync = False
            self._last_r2 = 0
            return had_overlay

    def _effect_for_state_locked(self, armed: bool) -> TriggerEffect | None:
        if armed:
            eff = TRIGGER_PRESETS[self._config.armed_r2_preset]
            eff.encode(allow_unofficial=False)
            return eff
        if self._config.disarmed_r2_mode == "off":
            off_eff = TriggerEffect(mode="off")
            off_eff.encode(allow_unofficial=False)
            return off_eff
        return None

    def update_config(
        self, patch: Mapping[str, Any], *, current_r2: int | None = None
    ) -> tuple[dict[str, Any], bool]:
        """Validate partial config patch and return (status_dict, needs_flush)."""
        fields = (
            "enabled", "ads_l2_threshold", "ads_l2_release_threshold", "r2_release_gate",
            "armed_r2_preset", "disarmed_r2_mode", "min_bt_interval_s",
        )
        unknown = set(patch) - set(fields)
        if unknown:
            raise ValueError(f"Unknown ReactiveTriggerConfig fields: {sorted(unknown)}")
        with self._lock:
            cur = self._config
            merged = {k: (patch[k] if k in patch else getattr(cur, k)) for k in fields}
            nxt = ReactiveTriggerConfig(**merged)
            self._config = nxt
            prev_overlay = self._active_overlay
            r2_now = self._last_r2 if current_r2 is None else current_r2
            target = None if not nxt.enabled else self._effect_for_state_locked(self._applied_armed)
            if r2_now >= nxt.r2_release_gate and target != prev_overlay:
                self._pending_config_sync = True
                self._deferred_mid_pull_count += 1
                changed = False
            else:
                self._pending_config_sync = False
                if not nxt.enabled:
                    self._desired_armed = False
                    self._applied_armed = False
                    self._active_overlay = None
                else:
                    self._active_overlay = target
                changed = self._active_overlay != prev_overlay
        return self.get_status(), changed

    def _is_rate_limited_locked(self, ts: float) -> bool:
        if self._last_emit_ts is None:
            return False
        dt = ts - self._last_emit_ts
        if dt < 0.0:
            self._last_emit_ts = None
            return False
        if dt < self._config.min_bt_interval_s:
            self._rate_limited_count += 1
            return True
        return False

    def _sync_disabled_locked(self, r2: int, ts: float) -> ReactiveTriggerStep:
        if not self._pending_config_sync:
            return ReactiveTriggerStep(False, False, False, False, None)
        if r2 >= self._config.r2_release_gate:
            self._deferred_mid_pull_count += 1
            return ReactiveTriggerStep(
                False, self._applied_armed, True, False, self._active_overlay
            )
        had = self._active_overlay is not None
        if had and self._is_rate_limited_locked(ts):
            self._pending_config_sync = True
            return ReactiveTriggerStep(
                False, self._applied_armed, False, True, self._active_overlay
            )
        self._desired_armed = self._applied_armed = False
        self._active_overlay = None
        self._pending_config_sync = False
        if had:
            self._last_emit_ts = ts
        return ReactiveTriggerStep(had, False, False, False, None)

    def _sync_steady_overlay_locked(self, r2: int, ts: float) -> ReactiveTriggerStep:
        want = self._effect_for_state_locked(self._applied_armed)
        if want == self._active_overlay:
            self._pending_config_sync = False
            return ReactiveTriggerStep(
                False, self._applied_armed, False, False, self._active_overlay
            )
        if r2 >= self._config.r2_release_gate:
            self._deferred_mid_pull_count += 1
            return ReactiveTriggerStep(
                False, self._applied_armed, True, False, self._active_overlay
            )
        if self._is_rate_limited_locked(ts):
            self._pending_config_sync = True
            return ReactiveTriggerStep(
                False, self._applied_armed, False, True, self._active_overlay
            )
        self._active_overlay = want
        self._pending_config_sync = False
        self._last_emit_ts = ts
        return ReactiveTriggerStep(True, self._applied_armed, False, False, self._active_overlay)

    def evaluate(
        self,
        inp: InputState,
        *,
        yield_active: bool = False,
        now: float | None = None,
    ) -> ReactiveTriggerStep:
        """Evaluate L2/R2 analog positions with strict R2 release gate and hysteresis."""
        ts = _req_now(now)
        with self._lock:
            self._last_r2 = inp.r2
            if not self._config.enabled:
                return self._sync_disabled_locked(inp.r2, ts)
            if yield_active:
                had = self._active_overlay is not None
                self._desired_armed = self._applied_armed = False
                self._active_overlay = None
                self._pending_config_sync = False
                return ReactiveTriggerStep(had, False, False, False, None)
            cfg = self._config
            if not self._desired_armed and inp.l2 >= cfg.ads_l2_threshold:
                self._desired_armed = True
            elif self._desired_armed and inp.l2 <= cfg.ads_l2_release_threshold:
                self._desired_armed = False
            if self._desired_armed == self._applied_armed:
                return self._sync_steady_overlay_locked(inp.r2, ts)
            if inp.r2 >= cfg.r2_release_gate:
                self._deferred_mid_pull_count += 1
                return ReactiveTriggerStep(
                    False, self._applied_armed, True, False, self._active_overlay
                )
            if self._is_rate_limited_locked(ts):
                return ReactiveTriggerStep(
                    False, self._applied_armed, False, True, self._active_overlay
                )
            next_effect = self._effect_for_state_locked(self._desired_armed)
            self._applied_armed = self._desired_armed
            self._last_emit_ts = ts
            self._transitions_applied += 1
            self._pending_config_sync = False
            self._active_overlay = next_effect
            return ReactiveTriggerStep(
                True, self._applied_armed, False, False, self._active_overlay
            )

    def apply_overlay(self, cmd: OutputCommand) -> OutputCommand:
        """Apply current release-gated R2 trigger effect onto resolved OutputCommand."""
        with self._lock:
            if (not self._config.enabled and not self._pending_config_sync) or (
                self._active_overlay is None
            ):
                return cmd
            eff = self._active_overlay
        if not cmd.allow_unofficial_triggers:
            try:
                eff.encode(allow_unofficial=False)
            except UnsafeTriggerOpcodeError:
                return cmd
        return replace(cmd, right_trigger=eff)

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._config.enabled,
                "rule": "ads_weapon_couple",
                "armed": self._applied_armed,
                "desired_armed": self._desired_armed,
                "pending_release_gate": (
                    self._desired_armed != self._applied_armed or self._pending_config_sync
                ),
                "transitions_applied": self._transitions_applied,
                "deferred_mid_pull_count": self._deferred_mid_pull_count,
                "rate_limited_count": self._rate_limited_count,
                "config": self._config.to_dict(),
            }


_REACTIVE_ELIGIBLE_SOURCES: frozenset[str] = frozenset({"GAME_PROFILE", "DEFAULT"})


class _ReactiveHost(Protocol):
    _policy: Any
    _audio: Any
    _arbiter: Any
    _fw2: Any
    _fw3: Any
    _reactive_triggers: ReactiveTriggerEngine
    _latest_input: InputState
    def _primary_path(self) -> str: ...
    def _flush_output_safe(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes: ...


class _TriggerRulesEngineMixin:
    """Thin engine mixin exposing FEAT-04 release-gated ADS L2->R2 reactive triggers."""

    def _on_enter_yield(self: _ReactiveHost) -> None:
        self._audio.on_enter_yield(self._arbiter)
        self._fw2.on_enter_yield()
        self._fw3.on_enter_yield(primary_device_path=self._primary_path())
        self._reactive_triggers.reset()

    def _apply_output_overlays(
        self: _ReactiveHost, cmd: OutputCommand, *, active_source: str = "DEFAULT"
    ) -> OutputCommand:
        allow_rt = not self._policy.yield_active and active_source in _REACTIVE_ELIGIBLE_SOURCES
        layered = self._reactive_triggers.apply_overlay(cmd) if allow_rt else cmd
        out: OutputCommand = self._fw2.apply_output_overlays(layered)
        return out

    def get_reactive_triggers_status(self: _ReactiveHost) -> dict[str, Any]:
        return self._reactive_triggers.get_status()

    def update_reactive_triggers_config(
        self: _ReactiveHost, patch: Mapping[str, Any]
    ) -> dict[str, Any]:
        cur_r2 = getattr(getattr(self, "_latest_input", None), "r2", 0)
        status, needs_flush = self._reactive_triggers.update_config(patch, current_r2=cur_r2)
        if hasattr(self, "_reactive_baseline"):
            self._reactive_baseline = None
        if needs_flush and not self._policy.yield_active:
            self._flush_output_safe(note="reactive_triggers")
        return status


class LowBatteryHeartbeatPulse:
    """Gentle one-shot double tactile heartbeat pulse on 10%/5% battery crossings (0% audio CPU)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._start_ts: float | None = None
        self._active_tier: int | None = None
        self._pulse_active: bool = False
        self._pulses_triggered: int = 0
        self._last_tier: int | None = None

    def reset(self) -> bool:
        with self._lock:
            was = self._pulse_active
            self._start_ts = self._active_tier = None
            self._pulse_active = False
            return was

    def tick(
        self,
        triggered_tier: int | None,
        *,
        now: float | None = None,
        yield_active: bool = False,
        enabled: bool = True,
    ) -> bool:
        ts = _req_now(now)
        with self._lock:
            prev = self._pulse_active
            if yield_active or not enabled:
                self._start_ts = self._active_tier = None
                self._pulse_active = False
                return prev
            if triggered_tier in (5, 10):
                self._start_ts, self._active_tier = ts, triggered_tier
                self._last_tier = triggered_tier
                self._pulses_triggered += 1
            if self._start_ts is None:
                self._pulse_active = False
                return prev
            dt = ts - self._start_ts
            if dt < 0.0 or dt >= 0.36:
                self._start_ts = self._active_tier = None
                self._pulse_active = False
            else:
                self._pulse_active = (dt < 0.12) or (0.24 <= dt < 0.36)
            return self._pulse_active != prev

    def apply_overlay(self, cmd: OutputCommand) -> OutputCommand:
        with self._lock:
            if not self._pulse_active or self._active_tier is None:
                return cmd
            ml, mr = (96, 128) if self._active_tier == 5 else (64, 96)
        if cmd.motor_left > 0 or cmd.motor_right > 0:
            return cmd
        return replace(
            cmd, motor_left=ml, motor_right=mr, enable_rumble=True, preserve_audio_haptics=True
        )

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active": self._pulse_active,
                "active_tier": self._active_tier,
                "last_tier": self._last_tier,
                "pulses_triggered": self._pulses_triggered,
            }


def _validate_level_opt(level: float | None, *, require: bool = False) -> float | None:
    if level is None:
        if require:
            raise ValueError("level is required for set_volume")
        return None
    if isinstance(level, bool) or not isinstance(level, (int, float)):
        raise ValueError(f"level must be numeric, got {type(level).__name__}")
    try:
        val = float(level)
    except OverflowError as exc:
        raise ValueError(f"level numeric value exceeds float range: {level!r}") from exc
    if not math.isfinite(val) or not 0.0 <= val <= 1.0:
        raise ValueError(f"level must be finite in [0.0, 1.0], got {level!r}")
    return val


__all__ = [
    "DisarmedR2Mode",
    "LowBatteryHeartbeatPulse",
    "ReactiveTriggerConfig",
    "ReactiveTriggerEngine",
    "ReactiveTriggerStep",
    "_TriggerRulesEngineMixin",
    "_validate_level_opt",
]
