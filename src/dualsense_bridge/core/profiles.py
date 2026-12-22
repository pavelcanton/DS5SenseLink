"""Profile schemas, built-in presets, safe JSON storage, and priority arbitration (Layer 3)."""

from __future__ import annotations

import logging
import math
import os
import pathlib
import re
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime import _profile_overrides as _po
from dualsense_bridge.core._runtime._backup_journal import recover_pending_backup_journal
from dualsense_bridge.core.led_effects import DynamicLightbarMode
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    TriggerModeName,
    UnsafeTriggerOpcodeError,
)

HapticsDspOverrideModel = _po.HapticsDspOverrideModel
ReactiveTriggersOverrideModel = _po.ReactiveTriggersOverrideModel
TriggerDetentsOverrideModel = _po.TriggerDetentsOverrideModel
validate_opt_led_mode = _po.validate_opt_led_mode
_guard_atomic_write_text = _fg.atomic_write_text
atomic_write_bytes, encode_bounded_json = _fg.atomic_write_bytes, _fg.encode_bounded_json
is_windows_reserved_name, loads_strict_json = _fg.is_windows_reserved_name, _fg.loads_strict_json
lock_for_path, merge_preserved_extra = _fg.lock_for_path, _fg.merge_preserved_extra
quarantine_corrupt_file = _fg.quarantine_corrupt_file
read_bounded_regular_bytes = _fg.read_bounded_regular_bytes
read_bounded_regular_text = _fg.read_bounded_regular_text
refuse_symlink_or_reparse = _fg.refuse_symlink_or_reparse
sanitize_json_extra_utf8 = _fg.sanitize_json_extra_utf8
split_known_and_extra_fields = _fg.split_known_and_extra_fields
strip_extended_path_prefix = _fg.strip_extended_path_prefix
sweep_orphan_tmp_files, unlink_with_retry = _fg.sweep_orphan_tmp_files, _fg.unlink_with_retry

PrioritySource = Literal[
    "MOD_UDP", "MANUAL_LAB", "TELEMETRY", "AUDIO_TRIGGER", "GAME_PROFILE", "DEFAULT"
]
ProfileOrigin = Literal["builtin", "builtin_override", "custom"]
_PRIORITY_ORDER: tuple[PrioritySource, ...] = (
    "MOD_UDP", "MANUAL_LAB", "TELEMETRY", "AUDIO_TRIGGER", "GAME_PROFILE", "DEFAULT"
)
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
MAX_PROFILE_JSON_BYTES: int = 64 * 1024

logger = logging.getLogger(__name__)


_EXTRA_DISALLOWED_PROFILE_CPS: frozenset[int] = frozenset({0x061C, 0x200B, 0x200E, 0x200F, 0xFEFF})


def _is_disallowed_profile_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF
        or 0x2028 <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp in _EXTRA_DISALLOWED_PROFILE_CPS
    )
def _require_non_bool_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    return value
def _validate_arbiter_source(source: object) -> PrioritySource:
    if isinstance(source, str) and source in _PRIORITY_ORDER:
        for item in _PRIORITY_ORDER:
            if item == source:
                return item
    raise ValueError(f"Invalid priority source: {source!r}")
def _validate_arbiter_now(now: object) -> float:
    if now is None:
        return time.monotonic()
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        val = float(now)
    except OverflowError as exc:
        raise ValueError("now exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"now must be finite, got {now!r}")
    return val
def _validate_arbiter_ttl(ttl_seconds: object) -> float | None:
    if ttl_seconds is None:
        return None
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise ValueError(f"ttl_seconds must be numeric or None, got {type(ttl_seconds).__name__}")
    try:
        val = float(ttl_seconds)
    except OverflowError as exc:
        raise ValueError("ttl_seconds exceeds float range") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"ttl_seconds must be finite and >= 0, got {ttl_seconds!r}")
    return val
_MAX_ARBITER_LABEL_LEN = 128
def _validate_arbiter_label_req(label: object) -> str:
    if not isinstance(label, str):
        raise ValueError(f"label must be a string, got {type(label).__name__}")
    if len(label) > _MAX_ARBITER_LABEL_LEN:
        raise ValueError(f"label exceeds maximum length of {_MAX_ARBITER_LABEL_LEN}")
    if any(_is_disallowed_profile_char(ch) for ch in label):
        raise ValueError("label must not contain control, BiDi, or surrogate characters")
    return label
def _validate_arbiter_label_opt(label: object) -> str | None:
    return None if label is None else _validate_arbiter_label_req(label)
def sanitize_profile_id(profile_id: str) -> str:
    """Validate a profile identifier to prevent path traversal or Windows device-name collisions."""
    if not isinstance(profile_id, str):
        raise ValueError(f"Invalid profile_id type: {type(profile_id).__name__}")
    if any(_is_disallowed_profile_char(ch) for ch in profile_id):
        raise ValueError("Invalid profile_id: control or surrogate characters are disallowed.")
    cleaned = profile_id.strip()
    if not _SAFE_ID_RE.match(cleaned) or is_windows_reserved_name(cleaned):
        raise ValueError(
            "Invalid profile_id: must match ^[a-zA-Z0-9_-]{1,48}$ and not be a reserved OS name."
        )
    return cleaned


class TriggerConfigModel(BaseModel):
    """Validated serializable trigger effect schema."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mode: TriggerModeName = "off"
    position: int = Field(default=0, ge=0, le=9)
    end_position: int = Field(default=6, ge=0, le=9)
    strength: int = Field(default=0, ge=0, le=8)
    snap_force: int = Field(default=4, ge=0, le=8)
    frequency: int = Field(default=20, ge=0, le=255)
    first_foot: int = Field(default=2, ge=0, le=7)
    second_foot: int = Field(default=5, ge=0, le=7)
    amplitude_a: int = Field(default=4, ge=0, le=7)
    amplitude_b: int = Field(default=7, ge=0, le=7)
    period: int = Field(default=4, ge=0, le=255)
    zones: tuple[int, ...] | None = None

    @field_validator(
        "position", "end_position", "strength", "snap_force", "frequency",
        "first_foot", "second_foot", "amplitude_a", "amplitude_b", "period",
        mode="before",
    )
    @classmethod
    def _validate_strict_int(cls, value: object) -> int:
        return _require_non_bool_int("Trigger parameter", value)

    @field_validator("zones", mode="before")
    @classmethod
    def _validate_zones(cls, value: object) -> tuple[int, ...] | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or len(value) != 10:
            raise ValueError("zones must contain exactly 10 integers in [0, 8]")
        cleaned: list[int] = []
        for z in value:
            if isinstance(z, bool) or not isinstance(z, int) or not 0 <= z <= 8:
                raise ValueError("zones must contain exactly 10 integers in [0, 8]")
            cleaned.append(z)
        return tuple(cleaned)

    def to_effect(self) -> TriggerEffect:
        """Convert to immutable domain TriggerEffect (enforcing mode bounds & firewall)."""
        effect = TriggerEffect(
            mode=self.mode, position=self.position, end_position=self.end_position,
            strength=self.strength, snap_force=self.snap_force, frequency=self.frequency,
            first_foot=self.first_foot, second_foot=self.second_foot,
            amplitude_a=self.amplitude_a, amplitude_b=self.amplitude_b, period=self.period,
            zones=tuple(self.zones) if self.zones is not None else None,
        )
        effect.encode()
        return effect

    @classmethod
    def from_effect(cls, effect: TriggerEffect) -> TriggerConfigModel:
        return cls(
            mode=effect.mode, position=effect.position, end_position=effect.end_position,
            strength=effect.strength, snap_force=effect.snap_force, frequency=effect.frequency,
            first_foot=effect.first_foot, second_foot=effect.second_foot,
            amplitude_a=effect.amplitude_a, amplitude_b=effect.amplitude_b, period=effect.period,
            zones=tuple(effect.zones) if effect.zones is not None else None,
        )


class ProfileConfigModel(BaseModel):
    """Immutable controller profile configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=240)
    left_trigger: TriggerConfigModel = Field(default_factory=TriggerConfigModel)
    right_trigger: TriggerConfigModel = Field(default_factory=TriggerConfigModel)
    lightbar_rgb: tuple[int, int, int] = (0, 112, 243)
    player_leds: int = Field(default=0x04, ge=0, le=0x1F)
    mute_led: int = Field(default=0, ge=0, le=2)
    preserve_audio_haptics: bool = True
    speaker_volume: int | None = Field(default=None, ge=0, le=255)
    headphone_volume: int | None = Field(default=None, ge=0, le=127)
    mic_volume: int | None = Field(default=None, ge=0, le=64)
    audio_control: int | None = Field(default=None, ge=0, le=255)
    audio_control2: int | None = Field(default=None, ge=0, le=255)
    led_brightness: int | None = Field(default=None, ge=0, le=2)
    motor_power_reduction: int | None = Field(default=None, ge=0, le=255)
    haptics_dsp: HapticsDspOverrideModel | None = None
    reactive_triggers: ReactiveTriggersOverrideModel | None = None
    trigger_detents: TriggerDetentsOverrideModel | None = None
    led_mode: DynamicLightbarMode | None = None

    @field_validator("led_mode", mode="before")
    @classmethod
    def _validate_led_mode(cls, value: object) -> DynamicLightbarMode | None:
        return validate_opt_led_mode(value)
    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return sanitize_profile_id(value)
    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not value.strip() or any(_is_disallowed_profile_char(ch) for ch in value):
            raise ValueError("name must be non-empty without control or surrogate characters")
        return value
    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        if any(_is_disallowed_profile_char(ch) for ch in value):
            raise ValueError("description must not contain control or surrogate characters")
        return value
    @field_validator("lightbar_rgb", mode="before")
    @classmethod
    def _validate_rgb(cls, value: object) -> tuple[int, int, int]:
        if not isinstance(value, (list, tuple)) or len(value) != 3:
            raise ValueError("lightbar_rgb must be a 3-element tuple/list of ints in [0, 255]")
        c0 = _require_non_bool_int("lightbar_rgb[0]", value[0])
        c1 = _require_non_bool_int("lightbar_rgb[1]", value[1])
        c2 = _require_non_bool_int("lightbar_rgb[2]", value[2])
        if any(not 0 <= c <= 255 for c in (c0, c1, c2)):
            raise ValueError("RGB channels must be in [0, 255]")
        return (c0, c1, c2)
    @field_validator("player_leds", "mute_led", mode="before")
    @classmethod
    def _validate_required_int(cls, value: object) -> int:
        return _require_non_bool_int("LED control field", value)
    @field_validator("preserve_audio_haptics", mode="before")
    @classmethod
    def _validate_strict_bool(cls, value: object) -> bool:
        if type(value) is not bool:
            raise ValueError(f"preserve_audio_haptics must be a bool, got {type(value).__name__}")
        return value
    @field_validator(
        "speaker_volume", "headphone_volume", "mic_volume", "audio_control",
        "audio_control2", "led_brightness", "motor_power_reduction", mode="before",
    )
    @classmethod
    def _validate_optional_hw_int(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"Hardware control field must be an int or None, got {type(value).__name__}"
            )
        return value

    def to_output_command(self) -> OutputCommand:
        return OutputCommand(
            left_trigger=self.left_trigger.to_effect(),
            right_trigger=self.right_trigger.to_effect(),
            lightbar_rgb=self.lightbar_rgb, player_leds=self.player_leds,
            led_brightness=(
                LedBrightness(self.led_brightness) if self.led_brightness is not None
                else LedBrightness.HIGH
            ),
            mute_led=MuteLedMode(self.mute_led), speaker_volume=self.speaker_volume,
            headphone_volume=self.headphone_volume, mic_volume=self.mic_volume,
            audio_control=self.audio_control, audio_control2=self.audio_control2,
            motor_power_reduction=self.motor_power_reduction,
            preserve_audio_haptics=self.preserve_audio_haptics,
        )


BUILTIN_PROFILES: Mapping[str, ProfileConfigModel] = MappingProxyType(
    {
        "default": ProfileConfigModel(
            id="default", name="Default Balanced",
            description="Neutral triggers, PS Blue lightbar, audio-haptics preserved.",
            lightbar_rgb=(0, 112, 243), player_leds=0x04,
        ),
        "fps_shooter": ProfileConfigModel(
            id="fps_shooter", name="FPS Tactical Rifle",
            description="Crisp ADS resistance on L2 + sharp weapon snap on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=4),
            right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=5, strength=7),
            lightbar_rgb=(230, 57, 70), player_leds=0x0A,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=180.0, haptics_gain=1.35, haptics_mode="transient_center_duck",
                center_duck_strength=0.65, transient_boost=1.4,
            ),
        ),
        "racing_sim": ProfileConfigModel(
            id="racing_sim", name="Racing Brake & ABS",
            description="Progressive 10-zone brake pedal on L2 + 28 Hz ABS vibration on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8)),
            right_trigger=TriggerConfigModel(
                mode="vibration", position=4, strength=6, frequency=28
            ),
            lightbar_rgb=(16, 185, 129), player_leds=0x15,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=120.0, haptics_gain=1.45, haptics_mode="standard",
                center_duck_strength=0.0, transient_boost=0.4,
            ),
        ),
        "bow_adventure": ProfileConfigModel(
            id="bow_adventure", name="Bow & Adventure",
            description="Smooth focus pull on L2 + bow draw & snap release on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=3, strength=3),
            right_trigger=TriggerConfigModel(
                mode="bow", position=1, end_position=7, strength=6, snap_force=7
            ),
            lightbar_rgb=(245, 158, 11), player_leds=0x04,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=165.0, haptics_gain=1.20, haptics_mode="transient_center_duck",
                center_duck_strength=0.45, transient_boost=1.1,
            ),
        ),
        "cyberpunk_2077": ProfileConfigModel(
            id="cyberpunk_2077", name="Cyberpunk 2077 (Auto-Profile)",
            description="Heavy cyber-optic ADS on L2 + rapid SMG machine recoil on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
            right_trigger=TriggerConfigModel(
                mode="machine", position=2, end_position=8,
                amplitude_a=3, amplitude_b=7, frequency=30, period=3,
            ),
            lightbar_rgb=(6, 182, 212), player_leds=0x11,
        ),
        "spiderman_pc": ProfileConfigModel(
            id="spiderman_pc", name="Marvel's Spider-Man (Auto-Profile)",
            description="Elastic web-swing resistance on R2 + soft zip on L2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=3, strength=4),
            right_trigger=TriggerConfigModel(
                mode="bow", position=2, end_position=8, strength=5, snap_force=6
            ),
            lightbar_rgb=(220, 38, 38), player_leds=0x0E,
        ),
        "tlou_stealth": ProfileConfigModel(
            id="tlou_stealth", name="The Last of Us / Stealth Action",
            description="Steady aim resistance on L2 + crisp bow/revolver on R2 (BT fallback).",
            left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=4),
            right_trigger=TriggerConfigModel(
                mode="bow", position=2, end_position=7, strength=6, snap_force=7),
            lightbar_rgb=(132, 204, 22), player_leds=0x04,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=155.0, haptics_gain=1.25, haptics_mode="transient_center_duck",
                center_duck_strength=0.75, transient_boost=1.3)),
        "rdr2_western": ProfileConfigModel(
            id="rdr2_western", name="RDR2 Western Revolver & Bow",
            description="Heavy Dead-Eye aim pull on L2 + single-action revolver break on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=1, strength=5),
            right_trigger=TriggerConfigModel(mode="weapon", position=3, end_position=6, strength=8),
            lightbar_rgb=(185, 28, 28), player_leds=0x11,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=165.0, haptics_gain=1.30, haptics_mode="transient_center_duck",
                center_duck_strength=0.65, transient_boost=1.35)),
        "gta_action": ProfileConfigModel(
            id="gta_action", name="GTA V / GTA VI Action & Driving",
            description=(
                "Progressive brake/ADS on L2 + responsive weapon/throttle resistance on R2."),
            left_trigger=TriggerConfigModel(mode="feedback", zones=(0, 1, 2, 3, 4, 4, 5, 6, 6, 7)),
            right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=6, strength=6),
            lightbar_rgb=(249, 115, 22), player_leds=0x0A),
        "survival_horror": ProfileConfigModel(
            id="survival_horror", name="Survival Horror (SH2 / Alan Wake 2 / Dead Space)",
            description="Tense heavy aim on L2 + deliberate firearm snap on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=6),
            right_trigger=TriggerConfigModel(mode="weapon", position=3, end_position=6, strength=7),
            lightbar_rgb=(147, 51, 234), player_leds=0x04,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=140.0, haptics_gain=1.30, haptics_mode="transient_center_duck",
                center_duck_strength=0.70, transient_boost=1.2)),
        "action_rpg": ProfileConfigModel(
            id="action_rpg", name="Action RPG (GoW / Witcher / FFXVI / Expedition 33)",
            description="Tactile guard/parry resistance on L2 + weighty strike feedback on R2.",
            left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
            right_trigger=TriggerConfigModel(mode="feedback", position=3, strength=6),
            lightbar_rgb=(59, 130, 246), player_leds=0x0E,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=160.0, haptics_gain=1.35, haptics_mode="transient_center_duck",
                center_duck_strength=0.55, transient_boost=1.25)),
        "melee_souls": ProfileConfigModel(
            id="melee_souls", name="Souls & Heavy Melee (Elden Ring / Wukong)",
            description="Crisp parry wall on L2 + charged heavy attack resistance on R2.",
            left_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=4, strength=6),
            right_trigger=TriggerConfigModel(
                mode="feedback", zones=(0, 0, 2, 3, 4, 5, 6, 7, 8, 8)),
            lightbar_rgb=(234, 179, 8), player_leds=0x15,
            haptics_dsp=HapticsDspOverrideModel(
                crossover_hz=150.0, haptics_gain=1.50, haptics_mode="transient_center_duck",
                center_duck_strength=0.50, transient_boost=1.5)),
    }
)


@dataclass(frozen=True, slots=True)
class ArbitrationSlot:
    """Single source layer holding a candidate OutputCommand and optional expiry."""
    source: PrioritySource
    label: str
    command: OutputCommand
    expires_at: float | None = None
    explicit_led_brightness: bool | None = None
@dataclass(frozen=True, slots=True)
class ResolvedArbitration:
    """Winning output command selected by priority arbitration."""
    active_source: PrioritySource
    label: str
    command: OutputCommand
    active_layers: tuple[PrioritySource, ...]


def _merge_led_and_audio_fields(
    base: OutputCommand, override: OutputCommand, *, explicit_led_brightness: bool | None = None
) -> dict[str, Any]:
    b, o = base, override
    leds_set = o.player_leds is not None
    use_bright = (
        explicit_led_brightness if explicit_led_brightness is not None
        else (leds_set or o.explicit_led_brightness or o.led_brightness != LedBrightness.HIGH)
    )
    eff_explicit = (
        (o.explicit_led_brightness or bool(explicit_led_brightness))
        if use_bright else b.explicit_led_brightness
    )
    return {
        "lightbar_rgb": o.lightbar_rgb if o.lightbar_rgb is not None else b.lightbar_rgb,
        "lightbar_fade_out": o.lightbar_fade_out or b.lightbar_fade_out,
        "player_leds": o.player_leds if leds_set else b.player_leds,
        "player_leds_instant": (
            o.player_leds_instant if (leds_set or not o.player_leds_instant)
            else b.player_leds_instant),
        "led_brightness": o.led_brightness if use_bright else b.led_brightness,
        "explicit_led_brightness": eff_explicit,
        "mute_led": o.mute_led if o.mute_led is not None else b.mute_led,
        "mute_control": o.mute_control if o.mute_control is not None else b.mute_control,
        "speaker_volume": o.speaker_volume if o.speaker_volume is not None else b.speaker_volume,
        "headphone_volume": (
            o.headphone_volume if o.headphone_volume is not None else b.headphone_volume),
        "mic_volume": o.mic_volume if o.mic_volume is not None else b.mic_volume,
        "audio_control": o.audio_control if o.audio_control is not None else b.audio_control,
        "audio_control2": o.audio_control2 if o.audio_control2 is not None else b.audio_control2,
        "motor_power_reduction": (
            o.motor_power_reduction if o.motor_power_reduction is not None
            else b.motor_power_reduction),
        "haptic_lpf": o.haptic_lpf if o.haptic_lpf is not None else b.haptic_lpf,
    }
def _trigger_requires_unofficial(trigger: TriggerEffect | None) -> bool:
    if trigger is None:
        return False
    try:
        trigger.encode(allow_unofficial=False)
    except UnsafeTriggerOpcodeError:
        return True
    return False
def _resolve_merged_allow_unofficial(
    base: OutputCommand, override: OutputCommand,
    eff_left: TriggerEffect | None, eff_right: TriggerEffect | None,
) -> bool:
    left_allow = (override.allow_unofficial_triggers if override.left_trigger is not None
                  else base.allow_unofficial_triggers)
    right_allow = (override.allow_unofficial_triggers if override.right_trigger is not None
                   else base.allow_unofficial_triggers)
    left_req = _trigger_requires_unofficial(eff_left)
    right_req = _trigger_requires_unofficial(eff_right)
    if (not left_allow and left_req) or (not right_allow and right_req):
        return False
    return (
        (base.allow_unofficial_triggers and override.allow_unofficial_triggers)
        or (left_allow and left_req) or (right_allow and right_req)
    )
def merge_output_commands(
    base: OutputCommand, override: OutputCommand, *, explicit_led_brightness: bool | None = None,
) -> OutputCommand:
    """Overlay non-None fields of override onto base while preserving rumble/haptics safety."""
    rumble_set = override.enable_rumble or override.motor_left > 0 or override.motor_right > 0
    extras = _merge_led_and_audio_fields(
        base, override, explicit_led_brightness=explicit_led_brightness)
    eff_left = override.left_trigger if override.left_trigger is not None else base.left_trigger
    eff_right = override.right_trigger if override.right_trigger is not None else base.right_trigger
    eff_allow = _resolve_merged_allow_unofficial(base, override, eff_left, eff_right)
    return replace(
        base, left_trigger=eff_left, right_trigger=eff_right,
        motor_left=override.motor_left if rumble_set else base.motor_left,
        motor_right=override.motor_right if rumble_set else base.motor_right,
        enable_rumble=override.enable_rumble or base.enable_rumble,
        preserve_audio_haptics=(
            override.preserve_audio_haptics if override.preserve_audio_haptics is not None
            else base.preserve_audio_haptics),
        allow_unofficial_triggers=eff_allow, **extras)
def _enforce_official_audio_triggers(command: OutputCommand) -> None:
    if command.left_trigger is not None:
        command.left_trigger.encode(allow_unofficial=False)
    if command.right_trigger is not None:
        command.right_trigger.encode(allow_unofficial=False)
def _compute_effective_led_explicit(
    existing: ArbitrationSlot | None, patch: OutputCommand, explicit_led_brightness: bool | None,
) -> bool | None:
    if explicit_led_brightness is True:
        return True
    if explicit_led_brightness is False:
        return existing is not None and (
            existing.explicit_led_brightness is True or existing.command.explicit_led_brightness
            or existing.command.led_brightness != LedBrightness.HIGH)
    if existing is None:
        return True if patch.explicit_led_brightness else None
    patch_sets_led = (
        patch.player_leds is not None or patch.explicit_led_brightness
        or patch.led_brightness != LedBrightness.HIGH)
    return True if patch_sets_led else existing.explicit_led_brightness


class CommandArbiter:
    """Thread-safe deterministic priority arbiter:
    MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT.
    """

    def __init__(self, default_profile: ProfileConfigModel | None = None) -> None:
        self._lock = threading.RLock()
        base_profile = default_profile or BUILTIN_PROFILES["default"]
        self._slots: dict[PrioritySource, ArbitrationSlot] = {
            "DEFAULT": ArbitrationSlot(
                source="DEFAULT",
                label=base_profile.id,
                command=base_profile.to_output_command(),
            )
        }
        self._restore_slots: dict[PrioritySource, ArbitrationSlot] = {}

    def _compute_expires(
        self, source: PrioritySource, ts: float, ttl: float | None
    ) -> float | None:
        if source == "DEFAULT" or ttl is None or ttl == 0.0:
            return None
        expires = ts + ttl
        if not math.isfinite(expires) or expires <= ts:
            raise ValueError("Layer expiry timestamp overflowed or lost float precision")
        return expires
    @staticmethod
    def _validate_command_and_explicit(
        command: object, explicit_led_brightness: object
    ) -> tuple[OutputCommand, bool | None]:
        if not isinstance(command, OutputCommand):
            raise TypeError(f"Expected OutputCommand, got {type(command).__name__}")
        if explicit_led_brightness is not None and type(explicit_led_brightness) is not bool:
            raise ValueError(
                f"explicit_led_brightness must be bool or None, got "
                f"{type(explicit_led_brightness).__name__}")
        if command.left_trigger is not None:
            command.left_trigger.encode(allow_unofficial=command.allow_unofficial_triggers)
        if command.right_trigger is not None:
            command.right_trigger.encode(allow_unofficial=command.allow_unofficial_triggers)
        return command, explicit_led_brightness
    def set_layer(
        self, source: PrioritySource, command: OutputCommand, *, label: str = "",
        ttl_seconds: float | None = None, explicit_led_brightness: bool | None = None,
        now: float | None = None, restore_previous: bool = False,
    ) -> None:
        """Set or replace a priority layer (with optional TTL expiry and auto-restore)."""
        valid_src = _validate_arbiter_source(source)
        valid_label = _validate_arbiter_label_req(label)
        valid_cmd, valid_explicit = self._validate_command_and_explicit(
            command, explicit_led_brightness)
        ts, clean_ttl = _validate_arbiter_now(now), _validate_arbiter_ttl(ttl_seconds)
        if valid_src == "AUDIO_TRIGGER":
            _enforce_official_audio_triggers(valid_cmd)
        expires = self._compute_expires(valid_src, ts, clean_ttl)
        with self._lock:
            if restore_previous and valid_src != "DEFAULT" and expires is not None:
                saved = self._restore_slots.get(valid_src)
                if saved is not None and saved.expires_at is not None and ts >= saved.expires_at:
                    self._restore_slots.pop(valid_src, None)
                if valid_src not in self._restore_slots:
                    prev = self._active_slot_locked(valid_src, ts)
                    if prev is not None:
                        self._restore_slots[valid_src] = prev
            else:
                self._restore_slots.pop(valid_src, None)
            self._slots[valid_src] = ArbitrationSlot(
                source=valid_src, label=valid_label or valid_src.lower(), command=valid_cmd,
                expires_at=expires, explicit_led_brightness=valid_explicit)
    def update_layer(
        self, source: PrioritySource, patch: OutputCommand, *, label: str | None = None,
        ttl_seconds: float | None = None, explicit_led_brightness: bool | None = None,
        now: float | None = None,
    ) -> None:
        """Merge partial updates into an existing layer (creating it if absent)."""
        valid_src = _validate_arbiter_source(source)
        valid_label = _validate_arbiter_label_opt(label)
        valid_patch, valid_explicit = self._validate_command_and_explicit(
            patch, explicit_led_brightness)
        ts, clean_ttl = _validate_arbiter_now(now), _validate_arbiter_ttl(ttl_seconds)
        with self._lock:
            existing = self._active_slot_locked(valid_src, ts)
            merged = (
                merge_output_commands(
                    existing.command, valid_patch, explicit_led_brightness=valid_explicit)
                if existing else valid_patch)
            if existing is not None:
                self._validate_command_and_explicit(merged, None)
            if valid_src == "AUDIO_TRIGGER":
                _enforce_official_audio_triggers(merged)
            effective_label = valid_label or (existing.label if existing else valid_src.lower())
            effective_explicit = _compute_effective_led_explicit(
                existing, valid_patch, valid_explicit)
            expires = (
                (existing.expires_at if (existing and valid_src != "DEFAULT") else None)
                if clean_ttl is None else self._compute_expires(valid_src, ts, clean_ttl))
            self._restore_slots.pop(valid_src, None)
            self._slots[valid_src] = ArbitrationSlot(
                source=valid_src, label=effective_label, command=merged,
                expires_at=expires, explicit_led_brightness=effective_explicit)

    def select_default_profile(
        self, command: OutputCommand, *, label: str, now: float | None = None
    ) -> None:
        """Atomically update DEFAULT profile and clear MANUAL_LAB under a single lock."""
        valid_label = _validate_arbiter_label_req(label)
        valid_cmd, _ = self._validate_command_and_explicit(command, None)
        _validate_arbiter_now(now)
        with self._lock:
            self._slots["DEFAULT"] = ArbitrationSlot(
                source="DEFAULT", label=valid_label or "default", command=valid_cmd,
                expires_at=None, explicit_led_brightness=None,
            )
            self._slots.pop("MANUAL_LAB", None)
            self._restore_slots.pop("MANUAL_LAB", None)

    def clear_layer(self, source: PrioritySource) -> None:
        """Remove an override layer (DEFAULT cannot be deleted)."""
        valid_src = _validate_arbiter_source(source)
        if valid_src != "DEFAULT":
            with self._lock:
                self._slots.pop(valid_src, None)
                self._restore_slots.pop(valid_src, None)

    def clear_layer_if_label(self, source: PrioritySource, expected_label: str) -> bool:
        """Atomically clear a non-DEFAULT layer only if its current label matches expected_label."""
        valid_src = _validate_arbiter_source(source)
        valid_label = _validate_arbiter_label_req(expected_label)
        if valid_src == "DEFAULT":
            return False
        with self._lock:
            slot = self._slots.get(valid_src)
            if slot is not None and slot.label == valid_label:
                self._slots.pop(valid_src, None)
                self._restore_slots.pop(valid_src, None)
                return True
            return False

    def _active_slot_locked(self, source: PrioritySource, now: float) -> ArbitrationSlot | None:
        slot = self._slots.get(source)
        if slot is None:
            return None
        if slot.expires_at is not None and now >= slot.expires_at:
            self._slots.pop(source, None)
            prev = self._restore_slots.pop(source, None)
            if prev is not None and (prev.expires_at is None or now < prev.expires_at):
                self._slots[source] = prev
                return prev
            return None
        return slot

    def resolve(self, now: float | None = None) -> ResolvedArbitration:
        """Resolve effective OutputCommand by compositing active layers in priority order."""
        ts = _validate_arbiter_now(now)
        with self._lock:
            active: list[ArbitrationSlot] = []
            for src in reversed(_PRIORITY_ORDER):
                slot = self._active_slot_locked(src, ts)
                if slot is not None:
                    active.append(slot)

        merged = active[0].command
        if active[0].explicit_led_brightness and not merged.explicit_led_brightness:
            merged = replace(merged, explicit_led_brightness=True)
        for slot in active[1:]:
            merged = merge_output_commands(
                merged, slot.command, explicit_led_brightness=slot.explicit_led_brightness
            )
        top = active[-1]
        return ResolvedArbitration(
            active_source=top.source, label=top.label, command=merged,
            active_layers=tuple(slot.source for slot in reversed(active)),
        )
def _atomic_write_text(dest: pathlib.Path, content: str) -> None:
    """Atomically write UTF-8 text via sibling temp file, fsync, and os.replace."""
    _guard_atomic_write_text(dest, content, replace_fn=os.replace)
def _split_disk_profile(raw: Any) -> tuple[Any, dict[str, Any]]:
    if not isinstance(raw, dict):
        return raw, {}
    nested = {
        "left_trigger": TriggerConfigModel.model_fields,
        "right_trigger": TriggerConfigModel.model_fields,
        "haptics_dsp": HapticsDspOverrideModel.model_fields,
        "reactive_triggers": ReactiveTriggersOverrideModel.model_fields,
        "trigger_detents": TriggerDetentsOverrideModel.model_fields,
    }
    return split_known_and_extra_fields(raw, ProfileConfigModel.model_fields, nested=nested)
def _serialize_bounded_profile(payload: Mapping[str, Any]) -> str:
    """Validate depth <= 16, reject NaN/Inf/surrogates, and enforce <= MAX_PROFILE_JSON_BYTES."""
    return encode_bounded_json(
        dict(payload), max_bytes=MAX_PROFILE_JSON_BYTES, max_depth=16, label="Profile JSON"
    )
def _norm_dir_key(path: pathlib.Path) -> str:
    return os.path.normcase(strip_extended_path_prefix(os.path.normpath(str(path))))
def _validate_profile_raw_bytes(
    expected_id: str, raw: bytes
) -> tuple[ProfileConfigModel, dict[str, Any]]:
    if not isinstance(raw, bytes) or len(raw) > MAX_PROFILE_JSON_BYTES:
        raise ValueError(f"Profile payload exceeds {MAX_PROFILE_JSON_BYTES}-byte safety cap")
    text = raw.decode("utf-8-sig")
    known, extra = _split_disk_profile(loads_strict_json(text, max_depth=16))
    profile = ProfileConfigModel.model_validate(known)
    if profile.id != expected_id:
        raise ValueError(f"Profile id {profile.id!r} != expected {expected_id!r}")
    profile.to_output_command()
    return profile, sanitize_json_extra_utf8(extra)
def _is_valid_profile_raw_bytes(expected_id: str, raw: bytes) -> bool:
    try:
        _validate_profile_raw_bytes(sanitize_profile_id(expected_id), raw)
        return True
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        return False


class ProfileStore:
    """Safe JSON profile repository grounded in a dedicated directory."""
    def __init__(self, directory: pathlib.Path) -> None:
        refuse_symlink_or_reparse(directory, label="profile directory")
        self._dir = pathlib.Path(strip_extended_path_prefix(str(directory.resolve())))
        if self._dir.exists() and not self._dir.is_dir():
            raise ValueError(f"Profile directory path is not a directory: {self._dir.name!r}")
        self._lock = lock_for_path(self._dir)
        self._profiles: dict[str, ProfileConfigModel] = dict(BUILTIN_PROFILES)
        self._disk_ids, self._corrupt_stems = set[str](), set[str]()
        self._disk_extras: dict[str, dict[str, Any]] = {}
        self._deferred_paths: dict[str, pathlib.Path] = {}
        recover_pending_backup_journal(
            self._dir.parent, profile_validator=_is_valid_profile_raw_bytes
        )
        with self._lock:
            sweep_orphan_tmp_files(self._dir)
            self._load_disk_profiles()
    def _load_one_disk_profile_locked(self, path: pathlib.Path) -> None:
        folded_stem = path.stem.casefold()
        try:
            raw_text = read_bounded_regular_text(path, max_bytes=MAX_PROFILE_JSON_BYTES)
            known, extra = _split_disk_profile(loads_strict_json(raw_text, max_depth=16))
            profile = ProfileConfigModel.model_validate(known)
            if profile.id != path.stem:
                raise ValueError(f"Profile id {profile.id!r} != stem {path.stem!r}")
            folded = profile.id.casefold()
            if any(k != profile.id and k.casefold() == folded for k in self._profiles):
                raise ValueError(f"Case-colliding disk profile id: {profile.id!r}")
            profile.to_output_command()
            self._profiles[profile.id] = profile
            self._disk_ids.add(profile.id)
            self._deferred_paths.pop(folded_stem, None)
            self._corrupt_stems.discard(folded_stem)
            clean_extra = sanitize_json_extra_utf8(extra)
            if clean_extra:
                self._disk_extras[profile.id] = clean_extra
        except FileNotFoundError:
            self._deferred_paths.pop(folded_stem, None)
        except OSError as exc:
            self._deferred_paths[folded_stem] = path
            logger.warning(
                "Temporarily unreadable disk profile %s: %s", path.name, type(exc).__name__
            )
        except (ValueError, TypeError, RecursionError) as exc:
            self._deferred_paths.pop(folded_stem, None)
            self._corrupt_stems.add(folded_stem)
            logger.warning("Skipping invalid disk profile %s: %s", path.name, type(exc).__name__)
    def _retry_deferred_locked(self) -> None:
        if not self._deferred_paths:
            return
        for path in list(self._deferred_paths.values()):
            self._load_one_disk_profile_locked(path)
    def _load_disk_profiles(self) -> None:
        refuse_symlink_or_reparse(self._dir, label="profile directory")
        if not self._dir.exists():
            return
        for path in sorted(self._dir.glob("*.json")):
            self._load_one_disk_profile_locked(path)
    def _safe_profile_path_locked(self, safe_id: str) -> pathlib.Path:
        refuse_symlink_or_reparse(self._dir, label="profile directory")
        candidate = self._dir / f"{safe_id}.json"
        if _norm_dir_key(candidate.parent) != _norm_dir_key(self._dir) or (
            candidate.name != f"{safe_id}.json"
        ):
            raise ValueError("Path traversal detected for profile path")
        refuse_symlink_or_reparse(candidate, label="profile file")
        resolved = pathlib.Path(strip_extended_path_prefix(str(candidate.resolve())))
        if _norm_dir_key(resolved.parent) != _norm_dir_key(self._dir):
            raise ValueError("Path traversal detected for profile path")
        return resolved
    def _quarantine_if_corrupt_locked(
        self, target: pathlib.Path, folded: str, *, expected_name: str | None = None
    ) -> None:
        if not target.exists():
            self._corrupt_stems.discard(folded)
            return
        try:
            raw_text = read_bounded_regular_text(target, max_bytes=MAX_PROFILE_JSON_BYTES)
            known, _extra = _split_disk_profile(loads_strict_json(raw_text, max_depth=16))
            prof = ProfileConfigModel.model_validate(known)
            if prof.id != target.stem:
                raise ValueError("stem mismatch")
            prof.to_output_command()
            is_corrupt = False
        except FileNotFoundError:
            self._corrupt_stems.discard(folded)
            return
        except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
            is_corrupt = True
        if not is_corrupt:
            if expected_name is not None and target.name != expected_name:
                if folded in BUILTIN_PROFILES:
                    is_corrupt = True
                else:
                    self._corrupt_stems.discard(folded)
                    raise ValueError(
                        f"Case-colliding profile already exists on disk: {target.stem!r}"
                    )
            else:
                self._corrupt_stems.discard(folded)
                return
        backed = quarantine_corrupt_file(target, max_bytes=MAX_PROFILE_JSON_BYTES * 2)
        if backed is None and target.exists():
            raise OSError(f"Unable to quarantine corrupt profile before overwrite: {target.name}")
        self._corrupt_stems.discard(folded)
    def list_profiles(self) -> list[ProfileConfigModel]:
        with self._lock:
            self._retry_deferred_locked()
            return list(self._profiles.values())
    def get(self, profile_id: str) -> ProfileConfigModel:
        safe_id = sanitize_profile_id(profile_id)
        with self._lock:
            self._retry_deferred_locked()
            if safe_id not in self._profiles:
                raise KeyError(f"Profile not found: {safe_id}")
            return self._profiles[safe_id]
    def profile_origin(self, profile_id: str) -> ProfileOrigin:
        safe_id = sanitize_profile_id(profile_id)
        with self._lock:
            self._retry_deferred_locked()
            if safe_id not in self._profiles:
                raise KeyError(f"Profile not found: {safe_id}")
            if safe_id not in BUILTIN_PROFILES:
                return "custom"
            return "builtin_override" if safe_id in self._disk_ids else "builtin"
    def snapshot_raw_files(self) -> dict[str, bytes]:
        """Capture exact raw UTF-8 JSON bytes for every persisted disk profile."""
        with self._lock:
            self._retry_deferred_locked()
            refuse_symlink_or_reparse(self._dir, label="profile directory")
            out: dict[str, bytes] = {}
            for pid in sorted(self._disk_ids):
                target = self._safe_profile_path_locked(pid)
                try:
                    out[pid] = read_bounded_regular_bytes(target, max_bytes=MAX_PROFILE_JSON_BYTES)
                except FileNotFoundError:
                    continue
            return out
    def restore_raw_file(self, profile_id: str, raw: bytes) -> ProfileConfigModel:
        """Strictly validate and restore a profile's exact raw bytes and _disk_extras."""
        safe_id = sanitize_profile_id(profile_id)
        profile, clean_extra = _validate_profile_raw_bytes(safe_id, raw)
        with self._lock:
            folded = safe_id.casefold()
            if any(k != safe_id and k.casefold() == folded for k in self._profiles):
                raise ValueError(f"Case-colliding profile id: {safe_id!r}")
            refuse_symlink_or_reparse(self._dir, label="profile directory")
            self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            resolved = self._safe_profile_path_locked(safe_id)
            exact_target = self._dir / f"{safe_id}.json"
            if resolved.exists() and resolved.name != exact_target.name:
                unlink_with_retry(resolved, missing_ok=True)
            atomic_write_bytes(exact_target, raw)
            self._profiles[safe_id] = profile
            self._disk_ids.add(safe_id)
            self._deferred_paths.pop(folded, None)
            self._corrupt_stems.discard(folded)
            if clean_extra:
                self._disk_extras[safe_id] = clean_extra
            else:
                self._disk_extras.pop(safe_id, None)
            return profile
    def _save_locked(self, safe_id: str, profile: ProfileConfigModel) -> ProfileConfigModel:
        folded = safe_id.casefold()
        if any(k != safe_id and k.casefold() == folded for k in self._profiles):
            raise ValueError(f"Case-colliding profile id: {safe_id!r}")
        payload = merge_preserved_extra(
            profile.model_dump(mode="json"), self._disk_extras.get(safe_id))
        serialized = _serialize_bounded_profile(payload)
        refuse_symlink_or_reparse(self._dir, label="profile directory")
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        resolved = self._safe_profile_path_locked(safe_id)
        exact_target = self._dir / f"{safe_id}.json"
        if resolved.exists():
            self._quarantine_if_corrupt_locked(resolved, folded, expected_name=exact_target.name)
        if resolved.exists() and resolved.name != exact_target.name:
            unlink_with_retry(resolved, missing_ok=True)
        _atomic_write_text(exact_target, serialized)
        self._profiles[safe_id] = profile
        self._disk_ids.add(safe_id)
        return profile
    def save(self, profile: ProfileConfigModel) -> ProfileConfigModel:
        safe_id = sanitize_profile_id(profile.id)
        profile.to_output_command()
        with self._lock:
            return self._save_locked(safe_id, profile)
    def delete_custom(self, profile_id: str) -> bool:
        safe_id = sanitize_profile_id(profile_id)
        with self._lock:
            if safe_id not in self._profiles:
                raise KeyError(f"Profile not found: {safe_id}")
            if safe_id in BUILTIN_PROFILES:
                raise PermissionError(f"Built-in profile cannot be deleted: {safe_id}")
            target = self._safe_profile_path_locked(safe_id)
            if target.exists() and target.name == f"{safe_id}.json":
                unlink_with_retry(target, missing_ok=True)
            self._profiles.pop(safe_id, None)
            self._disk_ids.discard(safe_id)
            self._disk_extras.pop(safe_id, None)
            return True
    def reset_builtin(self, profile_id: str) -> ProfileConfigModel:
        safe_id = sanitize_profile_id(profile_id)
        if safe_id not in BUILTIN_PROFILES:
            raise KeyError(f"Built-in profile not found: {safe_id}")
        with self._lock:
            if self._dir.exists():
                target = self._safe_profile_path_locked(safe_id)
                if target.exists():
                    self._quarantine_if_corrupt_locked(
                        target, safe_id.casefold(), expected_name=f"{safe_id}.json"
                    )
                    if target.exists():
                        unlink_with_retry(target, missing_ok=True)
            builtin = BUILTIN_PROFILES[safe_id]
            self._profiles[safe_id] = builtin
            self._disk_ids.discard(safe_id)
            self._disk_extras.pop(safe_id, None)
            return builtin
    def clone(self, source_id: str, new_id: str, *, name: str | None = None) -> ProfileConfigModel:
        src_id, dst_id = sanitize_profile_id(source_id), sanitize_profile_id(new_id)
        if name is not None:
            if not isinstance(name, str):
                raise ValueError(f"name must be a string, got {type(name).__name__}")
            if any(_is_disallowed_profile_char(ch) for ch in name):
                raise ValueError("name must not contain control, BiDi, or surrogate characters")
            cleaned_explicit = name.strip()
            if not cleaned_explicit:
                raise ValueError("name must not be empty or whitespace-only")
            if len(cleaned_explicit) > 80:
                raise ValueError("name exceeds maximum length of 80 characters")
        else:
            cleaned_explicit = None
        with self._lock:
            if src_id not in self._profiles:
                raise KeyError(f"Source profile not found: {src_id}")
            folded = dst_id.casefold()
            if dst_id in self._profiles or any(k.casefold() == folded for k in self._profiles):
                raise FileExistsError(f"Profile already exists: {dst_id}")
            src = self._profiles[src_id]
            final_name = (
                cleaned_explicit
                if cleaned_explicit is not None
                else f"{src.name[:73].rstrip()} (Copy)"[:80]
            )
            cloned = ProfileConfigModel.model_validate(
                src.model_dump(mode="python") | {"id": dst_id, "name": final_name}
            )
            cloned.to_output_command()
            return self._save_locked(dst_id, cloned)
