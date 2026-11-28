"""Profile schemas, built-in presets, safe JSON storage, and priority arbitration (Layer 3)."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import pathlib
import re
import threading
import time
import uuid
from dataclasses import dataclass, replace
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, TriggerModeName

PrioritySource = Literal[
    "MOD_UDP",
    "MANUAL_LAB",
    "TELEMETRY",
    "AUDIO_TRIGGER",
    "GAME_PROFILE",
    "DEFAULT",
]
_PRIORITY_ORDER: tuple[PrioritySource, ...] = (
    "MOD_UDP",
    "MANUAL_LAB",
    "TELEMETRY",
    "AUDIO_TRIGGER",
    "GAME_PROFILE",
    "DEFAULT",
)
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
_WIN_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
)

logger = logging.getLogger(__name__)


def sanitize_profile_id(profile_id: str) -> str:
    """Validate a profile identifier to prevent path traversal or Windows device-name collisions."""
    cleaned = profile_id.strip()
    if not _SAFE_ID_RE.match(cleaned) or cleaned.upper() in _WIN_RESERVED_NAMES:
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
    zones: list[int] | None = None

    @field_validator("zones")
    @classmethod
    def _validate_zones(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return None
        if len(value) != 10 or any(not 0 <= z <= 8 for z in value):
            raise ValueError("zones must contain exactly 10 integers in [0, 8]")
        return value

    def to_effect(self) -> TriggerEffect:
        """Convert to immutable domain TriggerEffect (enforcing mode bounds & firewall)."""
        effect = TriggerEffect(
            mode=self.mode,
            position=self.position,
            end_position=self.end_position,
            strength=self.strength,
            snap_force=self.snap_force,
            frequency=self.frequency,
            first_foot=self.first_foot,
            second_foot=self.second_foot,
            amplitude_a=self.amplitude_a,
            amplitude_b=self.amplitude_b,
            period=self.period,
            zones=tuple(self.zones) if self.zones is not None else None,
        )
        # Validate encoding eagerly against opcode firewall
        effect.encode()
        return effect

    @classmethod
    def from_effect(cls, effect: TriggerEffect) -> TriggerConfigModel:
        return cls(
            mode=effect.mode,
            position=effect.position,
            end_position=effect.end_position,
            strength=effect.strength,
            snap_force=effect.snap_force,
            frequency=effect.frequency,
            first_foot=effect.first_foot,
            second_foot=effect.second_foot,
            amplitude_a=effect.amplitude_a,
            amplitude_b=effect.amplitude_b,
            period=effect.period,
            zones=list(effect.zones) if effect.zones is not None else None,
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

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return sanitize_profile_id(value)

    @field_validator("lightbar_rgb")
    @classmethod
    def _validate_rgb(cls, value: tuple[int, int, int]) -> tuple[int, int, int]:
        if any(not 0 <= c <= 255 for c in value):
            raise ValueError("RGB channels must be in [0, 255]")
        return value

    @field_validator(
        "speaker_volume",
        "headphone_volume",
        "mic_volume",
        "audio_control",
        "audio_control2",
        "led_brightness",
        "motor_power_reduction",
        mode="before",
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
            lightbar_rgb=self.lightbar_rgb,
            player_leds=self.player_leds,
            led_brightness=(
                LedBrightness(self.led_brightness)
                if self.led_brightness is not None
                else LedBrightness.HIGH
            ),
            mute_led=MuteLedMode(self.mute_led),
            speaker_volume=self.speaker_volume,
            headphone_volume=self.headphone_volume,
            mic_volume=self.mic_volume,
            audio_control=self.audio_control,
            audio_control2=self.audio_control2,
            motor_power_reduction=self.motor_power_reduction,
            preserve_audio_haptics=self.preserve_audio_haptics,
        )


BUILTIN_PROFILES: dict[str, ProfileConfigModel] = {
    "default": ProfileConfigModel(
        id="default",
        name="Default Balanced",
        description="Neutral triggers, PS Blue lightbar, audio-haptics preserved.",
        lightbar_rgb=(0, 112, 243),
        player_leds=0x04,
    ),
    "fps_shooter": ProfileConfigModel(
        id="fps_shooter",
        name="FPS Tactical Rifle",
        description="Crisp ADS resistance on L2 + sharp weapon snap on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=4),
        right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=5, strength=7),
        lightbar_rgb=(230, 57, 70),
        player_leds=0x0A,
    ),
    "racing_sim": ProfileConfigModel(
        id="racing_sim",
        name="Racing Brake & ABS",
        description="Progressive 10-zone brake pedal on L2 + 28 Hz ABS vibration on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", zones=[0, 1, 2, 3, 4, 5, 6, 7, 8, 8]),
        right_trigger=TriggerConfigModel(mode="vibration", position=4, strength=6, frequency=28),
        lightbar_rgb=(16, 185, 129),
        player_leds=0x15,
    ),
    "bow_adventure": ProfileConfigModel(
        id="bow_adventure",
        name="Bow & Adventure",
        description="Smooth focus pull on L2 + bow draw & snap release on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=3, strength=3),
        right_trigger=TriggerConfigModel(
            mode="bow", position=1, end_position=7, strength=6, snap_force=7
        ),
        lightbar_rgb=(245, 158, 11),
        player_leds=0x04,
    ),
    "cyberpunk_2077": ProfileConfigModel(
        id="cyberpunk_2077",
        name="Cyberpunk 2077 (Auto-Profile)",
        description="Heavy cyber-optic ADS on L2 + rapid SMG machine recoil on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
        right_trigger=TriggerConfigModel(
            mode="machine",
            position=2,
            end_position=8,
            amplitude_a=3,
            amplitude_b=7,
            frequency=30,
            period=3,
        ),
        lightbar_rgb=(6, 182, 212),
        player_leds=0x11,
    ),
    "spiderman_pc": ProfileConfigModel(
        id="spiderman_pc",
        name="Marvel's Spider-Man (Auto-Profile)",
        description="Elastic web-swing resistance on R2 + soft zip on L2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=3, strength=4),
        right_trigger=TriggerConfigModel(
            mode="bow", position=2, end_position=8, strength=5, snap_force=6
        ),
        lightbar_rgb=(220, 38, 38),
        player_leds=0x0E,
    ),
    "tlou_stealth": ProfileConfigModel(
        id="tlou_stealth",
        name="The Last of Us / Stealth Action",
        description="Steady aim resistance on L2 + crisp bow/revolver break on R2 (BT fallback).",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=4),
        right_trigger=TriggerConfigModel(
            mode="bow", position=2, end_position=7, strength=6, snap_force=7
        ),
        lightbar_rgb=(132, 204, 22),
        player_leds=0x04,
    ),
    "rdr2_western": ProfileConfigModel(
        id="rdr2_western",
        name="RDR2 Western Revolver & Bow",
        description="Heavy Dead-Eye aim pull on L2 + single-action revolver break on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=1, strength=5),
        right_trigger=TriggerConfigModel(mode="weapon", position=3, end_position=6, strength=8),
        lightbar_rgb=(185, 28, 28),
        player_leds=0x11,
    ),
    "gta_action": ProfileConfigModel(
        id="gta_action",
        name="GTA V / GTA VI Action & Driving",
        description="Progressive brake/ADS on L2 + responsive weapon/throttle resistance on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", zones=[0, 1, 2, 3, 4, 4, 5, 6, 6, 7]),
        right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=6, strength=6),
        lightbar_rgb=(249, 115, 22),
        player_leds=0x0A,
    ),
    "survival_horror": ProfileConfigModel(
        id="survival_horror",
        name="Survival Horror (SH2 / Alan Wake 2 / Dead Space)",
        description="Tense heavy aim on L2 + deliberate firearm snap on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=6),
        right_trigger=TriggerConfigModel(mode="weapon", position=3, end_position=6, strength=7),
        lightbar_rgb=(147, 51, 234),
        player_leds=0x04,
    ),
    "action_rpg": ProfileConfigModel(
        id="action_rpg",
        name="Action RPG (GoW / Witcher / FFXVI / Expedition 33)",
        description="Tactile guard/parry resistance on L2 + weighty strike feedback on R2.",
        left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=5),
        right_trigger=TriggerConfigModel(mode="feedback", position=3, strength=6),
        lightbar_rgb=(59, 130, 246),
        player_leds=0x0E,
    ),
    "melee_souls": ProfileConfigModel(
        id="melee_souls",
        name="Souls & Heavy Melee (Elden Ring / Wukong)",
        description="Crisp parry wall on L2 + charged heavy attack resistance on R2.",
        left_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=4, strength=6),
        right_trigger=TriggerConfigModel(mode="feedback", zones=[0, 0, 2, 3, 4, 5, 6, 7, 8, 8]),
        lightbar_rgb=(234, 179, 8),
        player_leds=0x15,
    ),
}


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
    base: OutputCommand,
    override: OutputCommand,
    *,
    explicit_led_brightness: bool | None = None,
) -> dict[str, object]:
    leds_set = override.player_leds is not None
    if explicit_led_brightness is not None:
        use_override_brightness = explicit_led_brightness
    else:
        use_override_brightness = leds_set or override.led_brightness != LedBrightness.HIGH
    return {
        "lightbar_rgb": (
            override.lightbar_rgb if override.lightbar_rgb is not None else base.lightbar_rgb
        ),
        "lightbar_fade_out": override.lightbar_fade_out or base.lightbar_fade_out,
        "player_leds": override.player_leds if leds_set else base.player_leds,
        "player_leds_instant": (
            override.player_leds_instant
            if (leds_set or not override.player_leds_instant)
            else base.player_leds_instant
        ),
        "led_brightness": (
            override.led_brightness if use_override_brightness else base.led_brightness
        ),
        "mute_led": override.mute_led if override.mute_led is not None else base.mute_led,
        "speaker_volume": (
            override.speaker_volume if override.speaker_volume is not None else base.speaker_volume
        ),
        "headphone_volume": (
            override.headphone_volume
            if override.headphone_volume is not None
            else base.headphone_volume
        ),
        "mic_volume": override.mic_volume if override.mic_volume is not None else base.mic_volume,
        "audio_control": (
            override.audio_control if override.audio_control is not None else base.audio_control
        ),
        "audio_control2": (
            override.audio_control2 if override.audio_control2 is not None else base.audio_control2
        ),
        "motor_power_reduction": (
            override.motor_power_reduction
            if override.motor_power_reduction is not None
            else base.motor_power_reduction
        ),
    }


def merge_output_commands(
    base: OutputCommand,
    override: OutputCommand,
    *,
    explicit_led_brightness: bool | None = None,
) -> OutputCommand:
    """Overlay non-None fields of override onto base while preserving rumble/haptics safety."""
    rumble_set = override.enable_rumble or override.motor_left > 0 or override.motor_right > 0
    extras = _merge_led_and_audio_fields(
        base, override, explicit_led_brightness=explicit_led_brightness
    )
    return replace(
        base,
        left_trigger=(
            override.left_trigger if override.left_trigger is not None else base.left_trigger
        ),
        right_trigger=(
            override.right_trigger if override.right_trigger is not None else base.right_trigger
        ),
        motor_left=override.motor_left if rumble_set else base.motor_left,
        motor_right=override.motor_right if rumble_set else base.motor_right,
        enable_rumble=override.enable_rumble or base.enable_rumble,
        preserve_audio_haptics=(
            override.preserve_audio_haptics
            if override.preserve_audio_haptics is not None
            else base.preserve_audio_haptics
        ),
        allow_unofficial_triggers=(
            base.allow_unofficial_triggers and override.allow_unofficial_triggers
        ),
        **extras,  # type: ignore[arg-type]
    )


def _enforce_official_audio_triggers(command: OutputCommand) -> None:
    if command.left_trigger is not None:
        command.left_trigger.encode(allow_unofficial=False)
    if command.right_trigger is not None:
        command.right_trigger.encode(allow_unofficial=False)


class CommandArbiter:
    """Deterministic priority arbiter:
    MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT.
    """

    def __init__(self, default_profile: ProfileConfigModel | None = None) -> None:
        base_profile = default_profile or BUILTIN_PROFILES["default"]
        self._slots: dict[PrioritySource, ArbitrationSlot] = {
            "DEFAULT": ArbitrationSlot(
                source="DEFAULT",
                label=base_profile.id,
                command=base_profile.to_output_command(),
            )
        }

    def set_layer(
        self,
        source: PrioritySource,
        command: OutputCommand,
        *,
        label: str = "",
        ttl_seconds: float | None = None,
        explicit_led_brightness: bool | None = None,
        now: float | None = None,
    ) -> None:
        """Set or replace a priority layer (with optional TTL expiry)."""
        if source == "AUDIO_TRIGGER":
            _enforce_official_audio_triggers(command)
        ts = time.monotonic() if now is None else now
        expires = (
            (ts + ttl_seconds)
            if source != "DEFAULT" and ttl_seconds is not None and ttl_seconds > 0
            else None
        )
        self._slots[source] = ArbitrationSlot(
            source=source,
            label=label or source.lower(),
            command=command,
            expires_at=expires,
            explicit_led_brightness=explicit_led_brightness,
        )

    def update_layer(
        self,
        source: PrioritySource,
        patch: OutputCommand,
        *,
        label: str | None = None,
        ttl_seconds: float | None = None,
        explicit_led_brightness: bool | None = None,
        now: float | None = None,
    ) -> None:
        """Merge partial updates into an existing layer (creating it if absent)."""
        ts = time.monotonic() if now is None else now
        existing = self._active_slot(source, ts)
        merged = (
            merge_output_commands(
                existing.command, patch, explicit_led_brightness=explicit_led_brightness
            )
            if existing
            else patch
        )
        effective_label = label or (existing.label if existing else source.lower())
        if explicit_led_brightness is not None:
            effective_explicit: bool | None = explicit_led_brightness
        elif existing is not None:
            patch_sets_led = (
                patch.player_leds is not None or patch.led_brightness != LedBrightness.HIGH
            )
            effective_explicit = True if patch_sets_led else existing.explicit_led_brightness
        else:
            effective_explicit = None
        self.set_layer(
            source,
            merged,
            label=effective_label,
            ttl_seconds=ttl_seconds,
            explicit_led_brightness=effective_explicit,
            now=ts,
        )

    def clear_layer(self, source: PrioritySource) -> None:
        """Remove an override layer (DEFAULT cannot be deleted)."""
        if source != "DEFAULT":
            self._slots.pop(source, None)

    def _active_slot(self, source: PrioritySource, now: float) -> ArbitrationSlot | None:
        slot = self._slots.get(source)
        if slot is None:
            return None
        if slot.expires_at is not None and now >= slot.expires_at:
            self._slots.pop(source, None)
            return None
        return slot

    def resolve(self, now: float | None = None) -> ResolvedArbitration:
        """Resolve effective OutputCommand by compositing active layers in priority order."""
        ts = time.monotonic() if now is None else now
        active: list[ArbitrationSlot] = []
        for src in reversed(_PRIORITY_ORDER):
            slot = self._active_slot(src, ts)
            if slot is not None:
                active.append(slot)

        merged = active[0].command
        for slot in active[1:]:
            prev_allow = merged.allow_unofficial_triggers
            merged = merge_output_commands(
                merged,
                slot.command,
                explicit_led_brightness=slot.explicit_led_brightness,
            )
            if (
                slot.source == "AUDIO_TRIGGER"
                and prev_allow
                and not merged.allow_unofficial_triggers
            ):
                merged = replace(merged, allow_unofficial_triggers=True)
        top = active[-1]
        return ResolvedArbitration(
            active_source=top.source,
            label=top.label,
            command=merged,
            active_layers=tuple(slot.source for slot in reversed(active)),
        )


def _atomic_write_text(dest: pathlib.Path, content: str) -> None:
    """Atomically write UTF-8 text via a unique sibling temp file and os.replace."""
    tmp = dest.with_name(f".{dest.stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, dest)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


class ProfileStore:
    """Safe JSON profile repository grounded in a dedicated directory."""

    def __init__(self, directory: pathlib.Path) -> None:
        self._dir = directory.resolve()
        self._lock = threading.Lock()
        self._profiles: dict[str, ProfileConfigModel] = dict(BUILTIN_PROFILES)
        self._load_disk_profiles()

    def _load_disk_profiles(self) -> None:
        if not self._dir.exists():
            return
        for path in sorted(self._dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                profile = ProfileConfigModel.model_validate(raw)
                # Eagerly verify triggers pass firewall
                profile.to_output_command()
                self._profiles[profile.id] = profile
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                logger.warning("Skipping invalid disk profile %s: %s", path.name, exc)
                continue

    def list_profiles(self) -> list[ProfileConfigModel]:
        with self._lock:
            return list(self._profiles.values())

    def get(self, profile_id: str) -> ProfileConfigModel:
        safe_id = sanitize_profile_id(profile_id)
        with self._lock:
            if safe_id not in self._profiles:
                raise KeyError(f"Profile not found: {safe_id}")
            return self._profiles[safe_id]

    def save(self, profile: ProfileConfigModel) -> ProfileConfigModel:
        safe_id = sanitize_profile_id(profile.id)
        profile.to_output_command()  # Enforce trigger safety firewall before persistence
        with self._lock:
            self._dir.mkdir(parents=True, exist_ok=True)
            target = (self._dir / f"{safe_id}.json").resolve()
            if target.parent != self._dir:
                raise ValueError("Path traversal detected while saving profile")
            _atomic_write_text(target, profile.model_dump_json(indent=2))
            self._profiles[safe_id] = profile
            return profile
