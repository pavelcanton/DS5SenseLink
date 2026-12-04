"""Per-profile DSP & behavioral override schemas and baseline sync helpers (Layer 3)."""

from __future__ import annotations

import contextlib
import math
from dataclasses import replace
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dualsense_bridge.audio.haptics import HapticsConfig, HapticsMode
from dualsense_bridge.core._runtime._trigger_rules import (
    DisarmedR2Mode,
    ReactiveTriggerConfig,
)
from dualsense_bridge.core.led_effects import (
    VALID_DYNAMIC_LIGHTBAR_MODES,
    DynamicLightbarMode,
)
from dualsense_bridge.core.trigger_detents import (
    TriggerDetentConfig,
    _validate_detent_positions,
)
from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS, UnsafeTriggerOpcodeError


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
    if override is not None:
        base = getattr(host, "_reactive_baseline", None)
        if base is None:
            base = rt_eng.config
            host._reactive_baseline = base
        with contextlib.suppress(ValueError, UnsafeTriggerOpcodeError):
            rt_eng.update_config(override.apply_to(base).to_dict(), current_r2=cur_r2)
    else:
        base = getattr(host, "_reactive_baseline", None)
        if base is not None:
            host._reactive_baseline = None
            with contextlib.suppress(ValueError, UnsafeTriggerOpcodeError):
                rt_eng.update_config(base.to_dict(), current_r2=cur_r2)


def _sync_detents_override(host: Any, profile: Any) -> None:
    override = getattr(profile, "trigger_detents", None)
    fw3 = getattr(host, "_fw3", None)
    if fw3 is None or not hasattr(fw3, "_detents"):
        return
    if override is not None:
        base = getattr(host, "_detents_baseline", None)
        if base is None:
            base = fw3._detents.config
            host._detents_baseline = base
        with contextlib.suppress(ValueError):
            fw3.update_trigger_detents_config(override.apply_to(base).to_dict())
    else:
        base = getattr(host, "_detents_baseline", None)
        if base is not None:
            host._detents_baseline = None
            with contextlib.suppress(ValueError):
                fw3.update_trigger_detents_config(base.to_dict())


def _sync_led_mode_override(host: Any, profile: Any) -> None:
    override = getattr(profile, "led_mode", None)
    fw2 = getattr(host, "_fw2", None)
    if fw2 is None or not hasattr(fw2, "_led_effects"):
        return
    if override is not None:
        base = getattr(host, "_led_mode_baseline", None)
        if base is None:
            base = fw2._led_effects.config.mode
            host._led_mode_baseline = base
        with contextlib.suppress(ValueError):
            fw2.update_led_effects_config({"mode": override})
    else:
        base = getattr(host, "_led_mode_baseline", None)
        if base is not None:
            host._led_mode_baseline = None
            with contextlib.suppress(ValueError):
                fw2.update_led_effects_config({"mode": base})


def sync_profile_behavioral_overrides(host: Any, profile: Any) -> None:
    """Apply or restore baseline reactive triggers, detents, and LED mode for a profile."""
    _sync_reactive_override(host, profile)
    _sync_detents_override(host, profile)
    _sync_led_mode_override(host, profile)


__all__ = [
    "HapticsDspOverrideModel",
    "ReactiveTriggersOverrideModel",
    "TriggerDetentsOverrideModel",
    "sync_profile_behavioral_overrides",
    "validate_opt_led_mode",
]
