"""Web REST routes for Feature Wave 1: DSB1 Recipes, Channel Tests, A2T & OBS Overlay (Layer 4)."""

from __future__ import annotations

import asyncio
import math
import pathlib
from collections.abc import Callable
from typing import Any

from aiohttp import web
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from dualsense_bridge.audio.channel_test import ChannelTestTarget
from dualsense_bridge.core.audio_trigger import AudioTriggerStyle, AudioTriggerTarget
from dualsense_bridge.core.profiles import (
    ProfileConfigModel,
    TriggerConfigModel,
    sanitize_profile_id,
)
from dualsense_bridge.core.recipes import (
    DecodedRecipe,
    RecipeValidationError,
    decode_recipe,
    encode_profile_recipe,
    encode_triggers_recipe,
)
from dualsense_bridge.paths import static_dir
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.web.http_utils import (
    error_json,
    error_response_for,
    parse_json_object,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY


def _is_disallowed_text_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp < 0x20
        or cp == 0x7F
        or 0x80 <= cp <= 0x9F
        or 0xD800 <= cp <= 0xDFFF
        or 0x2028 <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
    )


def _validate_safe_optional_text(
    value: Any, *, field_name: str, require_non_blank: bool
) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    if any(_is_disallowed_text_char(ch) for ch in value):
        raise ValueError(
            f"{field_name} contains disallowed control, bidi, separator, or surrogate characters"
        )
    if require_non_blank and not value.strip():
        raise ValueError(f"{field_name} must not be blank")
    return value


def _strict_int(value: Any, *, field_name: str = "value") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {type(value).__name__}")
    return value


def _strict_optional_int(value: Any, *, field_name: str = "value") -> int | None:
    if value is None:
        return None
    return _strict_int(value, field_name=field_name)


def _strict_float(value: Any, *, field_name: str = "value") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be numeric, got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite")
    return num


def _strict_optional_float(value: Any, *, field_name: str = "value") -> float | None:
    if value is None:
        return None
    return _strict_float(value, field_name=field_name)


def _strict_bool(value: Any, *, field_name: str = "value") -> bool:
    if type(value) is not bool:
        raise ValueError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def _strict_optional_bool(value: Any, *, field_name: str = "value") -> bool | None:
    if value is None:
        return None
    return _strict_bool(value, field_name=field_name)


def _strict_optional_str(value: Any, *, field_name: str = "value") -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    return value


def _validate_zones_strict(zones: Any) -> None:
    if zones is None:
        return
    if not isinstance(zones, list) or len(zones) != 10:
        raise ValueError("trigger.zones must be a list of 10 integers")
    for idx, item in enumerate(zones):
        _strict_int(item, field_name=f"trigger.zones[{idx}]")


def _validate_trigger_dict_strict(value: Any) -> Any:
    if value is None or isinstance(value, TriggerConfigModel):
        return value
    if not isinstance(value, dict):
        raise ValueError(f"trigger must be a JSON object, got {type(value).__name__}")
    for key, item in value.items():
        if key == "mode":
            if type(item) is not str:
                raise ValueError(f"trigger.mode must be a string, got {type(item).__name__}")
        elif key == "zones":
            _validate_zones_strict(item)
        else:
            _strict_int(item, field_name=f"trigger.{key}")
    return value


def _validate_rgb_strict(value: Any) -> tuple[int, int, int] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise ValueError("lightbar_rgb must be a 3-element list/tuple of ints in 0..255")
    channels = tuple(_strict_int(c, field_name=f"lightbar_rgb[{i}]") for i, c in enumerate(value))
    if any(not 0 <= c <= 255 for c in channels):
        raise ValueError("lightbar_rgb channels must be in 0..255")
    return (channels[0], channels[1], channels[2])


def _validate_extras_strict(value: Any) -> dict[str, int] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("extras must be a JSON object mapping mixer keys to integers")
    cleaned: dict[str, int] = {}
    for key, item in value.items():
        if type(key) is not str:
            raise ValueError("extras keys must be strings")
        cleaned[key] = _strict_int(item, field_name=f"extras.{key}")
    return cleaned


class ExportRecipeRequest(BaseModel):
    """Strict request schema for exporting a saved profile or inline triggers as DSB1:."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_id: str | None = None
    left_trigger: TriggerConfigModel | None = None
    right_trigger: TriggerConfigModel | None = None
    name: str | None = None
    description: str | None = None
    lightbar_rgb: tuple[int, int, int] | None = None
    player_leds: int | None = Field(default=None, ge=0, le=31)
    mute_led: int | None = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: bool | None = None
    extras: dict[str, int] | None = None

    @field_validator("profile_id", "name", "description", mode="before")
    @classmethod
    def _val_opt_str(cls, value: Any) -> str | None:
        return _strict_optional_str(value, field_name="string field")

    @field_validator("left_trigger", "right_trigger", mode="before")
    @classmethod
    def _val_triggers(cls, value: Any) -> Any:
        return _validate_trigger_dict_strict(value)

    @field_validator("lightbar_rgb", mode="before")
    @classmethod
    def _val_rgb(cls, value: Any) -> tuple[int, int, int] | None:
        return _validate_rgb_strict(value)

    @field_validator("player_leds", "mute_led", mode="before")
    @classmethod
    def _val_opt_int(cls, value: Any) -> int | None:
        return _strict_optional_int(value, field_name="integer field")

    @field_validator("preserve_audio_haptics", mode="before")
    @classmethod
    def _val_opt_bool(cls, value: Any) -> bool | None:
        return _strict_optional_bool(value, field_name="preserve_audio_haptics")

    @field_validator("extras", mode="before")
    @classmethod
    def _val_extras(cls, value: Any) -> dict[str, int] | None:
        return _validate_extras_strict(value)

    @model_validator(mode="after")
    def _val_mode_exclusivity(self) -> ExportRecipeRequest:
        inline_present = any(
            item is not None
            for item in (
                self.left_trigger,
                self.right_trigger,
                self.name,
                self.description,
                self.lightbar_rgb,
                self.player_leds,
                self.mute_led,
                self.preserve_audio_haptics,
                self.extras,
            )
        )
        if self.profile_id is not None and inline_present:
            raise ValueError("Provide either profile_id or inline trigger fields, not both")
        if self.profile_id is None and (self.left_trigger is None or self.right_trigger is None):
            raise ValueError("Provide either profile_id or both left_trigger and right_trigger")
        return self


class ImportRecipeRequest(BaseModel):
    """Strict request schema for decoding, optionally saving, and optionally applying DSB1:."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str = Field(min_length=1, max_length=4096)
    save_as_profile_id: str | None = Field(default=None, min_length=1, max_length=48)
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=240)
    apply_now: bool = False

    @field_validator("code", mode="before")
    @classmethod
    def _val_code(cls, value: Any) -> str:
        if type(value) is not str:
            raise ValueError(f"code must be a string, got {type(value).__name__}")
        return value

    @field_validator("save_as_profile_id", mode="before")
    @classmethod
    def _val_save_id(cls, value: Any) -> str | None:
        return _strict_optional_str(value, field_name="save_as_profile_id")

    @field_validator("name", mode="before")
    @classmethod
    def _val_name(cls, value: Any) -> str | None:
        return _validate_safe_optional_text(value, field_name="name", require_non_blank=True)

    @field_validator("description", mode="before")
    @classmethod
    def _val_description(cls, value: Any) -> str | None:
        return _validate_safe_optional_text(
            value, field_name="description", require_non_blank=False
        )

    @field_validator("apply_now", mode="before")
    @classmethod
    def _val_apply_now(cls, value: Any) -> bool:
        return _strict_bool(value, field_name="apply_now")


class ChannelTestRequest(BaseModel):
    """Strict request schema for isolated VCM / USB speaker channel test bursts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: ChannelTestTarget
    duration_ms: int = Field(default=350, ge=50, le=2000)
    gain: float = Field(default=0.6, ge=0.05, le=1.0)
    frequency_hz: float | None = Field(default=None, ge=20.0, le=4000.0)

    @field_validator("duration_ms", mode="before")
    @classmethod
    def _val_dur(cls, value: Any) -> int:
        return _strict_int(value, field_name="duration_ms")

    @field_validator("gain", mode="before")
    @classmethod
    def _val_gain(cls, value: Any) -> float:
        return _strict_float(value, field_name="gain")

    @field_validator("frequency_hz", mode="before")
    @classmethod
    def _val_freq(cls, value: Any) -> float | None:
        return _strict_optional_float(value, field_name="frequency_hz")


class AudioTriggerPatchRequest(BaseModel):
    """Strict partial-patch request schema for opt-in Audio-to-Trigger recoil config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool | None = None
    target: AudioTriggerTarget | None = None
    effect_style: AudioTriggerStyle | None = None
    threshold: float | None = Field(default=None, ge=0.05, le=0.95)
    transient_delta: float | None = Field(default=None, ge=0.0, le=0.8)
    strength: int | None = Field(default=None, ge=1, le=8)
    cooldown_ms: int | None = Field(default=None, ge=50, le=2000)
    pulse_ms: int | None = Field(default=None, ge=60, le=1000)
    bt_max_hz: float | None = Field(default=None, ge=1.0, le=10.0)

    @model_validator(mode="before")
    @classmethod
    def _reject_explicit_nulls(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object")
        for key, item in data.items():
            if item is None:
                raise ValueError(f"{key} must not be null")
        return data

    @field_validator("enabled", mode="before")
    @classmethod
    def _val_enabled(cls, value: Any) -> bool | None:
        return _strict_optional_bool(value, field_name="enabled")

    @field_validator("threshold", "transient_delta", "bt_max_hz", mode="before")
    @classmethod
    def _val_floats(cls, value: Any) -> float | None:
        return _strict_optional_float(value, field_name="float field")

    @field_validator("strength", "cooldown_ms", "pulse_ms", mode="before")
    @classmethod
    def _val_ints(cls, value: Any) -> int | None:
        return _strict_optional_int(value, field_name="integer field")


class AudioTriggerTestRequest(BaseModel):
    """Strict request schema for synthetic Audio-to-Trigger evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rms: float = Field(default=0.55, ge=0.0, le=1.0)
    peak: float = Field(default=0.85, ge=0.0, le=1.0)

    @field_validator("rms", "peak", mode="before")
    @classmethod
    def _val_levels(cls, value: Any) -> float:
        return _strict_float(value, field_name="audio level")


def _find_profile_by_id(
    profiles: list[ProfileConfigModel], profile_id: str
) -> ProfileConfigModel | None:
    for profile in profiles:
        if profile.id == profile_id:
            return profile
    return None


def _encode_inline_request(req: ExportRecipeRequest) -> str:
    kwargs: dict[str, Any] = {}
    if req.name is not None:
        kwargs["name"] = req.name
    if req.description is not None:
        kwargs["description"] = req.description
    if req.lightbar_rgb is not None:
        kwargs["lightbar_rgb"] = req.lightbar_rgb
    if req.player_leds is not None:
        kwargs["player_leds"] = req.player_leds
    if req.mute_led is not None:
        kwargs["mute_led"] = req.mute_led
    if req.preserve_audio_haptics is not None:
        kwargs["preserve_audio_haptics"] = req.preserve_audio_haptics
    if req.extras is not None:
        kwargs["extras"] = req.extras
    return encode_triggers_recipe(
        req.left_trigger,  # type: ignore[arg-type]
        req.right_trigger,  # type: ignore[arg-type]
        **kwargs,
    )


def _decoded_recipe_to_output(decoded: DecodedRecipe) -> tuple[OutputCommand, bool]:
    extras = decoded.extras
    has_led_brightness = "led_brightness" in extras
    led_brightness = (
        LedBrightness(extras["led_brightness"]) if has_led_brightness else LedBrightness.HIGH
    )
    cmd = OutputCommand(
        left_trigger=decoded.left_trigger.to_effect(),
        right_trigger=decoded.right_trigger.to_effect(),
        lightbar_rgb=decoded.lightbar_rgb,
        player_leds=decoded.player_leds,
        led_brightness=led_brightness,
        mute_led=MuteLedMode(decoded.mute_led),
        preserve_audio_haptics=decoded.preserve_audio_haptics,
        speaker_volume=extras.get("speaker_volume"),
        headphone_volume=extras.get("headphone_volume"),
        mic_volume=extras.get("mic_volume"),
        audio_control=extras.get("audio_control"),
        audio_control2=extras.get("audio_control2"),
        motor_power_reduction=extras.get("motor_power_reduction"),
    )
    return cmd, has_led_brightness


async def _handle_recipe_export(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ExportRecipeRequest.model_validate(await parse_json_object(request))
        if req.profile_id is not None:
            safe_id = sanitize_profile_id(req.profile_id)
            profile = _find_profile_by_id(engine.list_profiles(), safe_id)
            if profile is None:
                return error_json(f"Profile not found: {safe_id}", status=404)
            code = encode_profile_recipe(profile)
        else:
            code = _encode_inline_request(req)
    except (ValidationError, RecipeValidationError, UnsafeTriggerOpcodeError, ValueError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": {"code": code, "length": len(code)}})


async def _handle_recipe_import(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ImportRecipeRequest.model_validate(await parse_json_object(request))
        decoded = decode_recipe(req.code)
        cmd, explicit_led = _decoded_recipe_to_output(decoded)
        profile: ProfileConfigModel | None = (
            decoded.to_profile(req.save_as_profile_id, name=req.name, description=req.description)
            if req.save_as_profile_id is not None
            else None
        )
    except (ValidationError, RecipeValidationError, UnsafeTriggerOpcodeError, ValueError) as exc:
        return error_response_for(exc, status=400)

    try:
        if req.apply_now:
            label_name = (req.name or decoded.name)[:32]
            await asyncio.to_thread(
                engine.apply_manual_command,
                cmd,
                label=f"recipe:{label_name}",
                explicit_led_brightness=explicit_led,
            )
        saved_profile: dict[str, Any] | None = None
        if profile is not None:
            saved = await asyncio.to_thread(engine.save_custom_profile, profile)
            saved_profile = saved.model_dump()
    except OSError as exc:
        return error_response_for(exc, status=503)

    return web.json_response(
        {
            "ok": True,
            "data": {
                "recipe": decoded.to_dict(),
                "saved_profile": saved_profile,
                "applied": req.apply_now,
            },
        }
    )


async def _handle_channel_test(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ChannelTestRequest.model_validate(await parse_json_object(request))
        raw_result = await asyncio.to_thread(
            engine.run_channel_test,
            req.target,
            duration_ms=req.duration_ms,
            gain=req.gain,
            frequency_hz=req.frequency_hz,
        )
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except OSError as exc:
        return error_response_for(exc, status=503)
    result = dict(raw_result)
    raw_reason = result.get("reason")
    if isinstance(raw_reason, str) and raw_reason:
        result["reason"] = sanitize_error_message(ValueError(raw_reason))
    return web.json_response({"ok": True, "data": result})


async def _handle_audio_trigger_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return web.json_response({"ok": True, "data": engine.get_audio_trigger_status()})


async def _handle_audio_trigger_update(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = AudioTriggerPatchRequest.model_validate(await parse_json_object(request))
        patch = req.model_dump(exclude_none=True)
        status = await asyncio.to_thread(engine.update_audio_trigger_config, patch)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": status})


async def _handle_audio_trigger_test(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = AudioTriggerTestRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(engine.evaluate_audio_trigger_sample, req.rms, req.peak)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": status})


def register_feature_routes(
    app: web.Application,
    *,
    static_dir_fn: Callable[[], pathlib.Path] = static_dir,
) -> None:
    """Attach Feature Wave 1 REST routes (DSB1 recipes, channel tests, A2T) and /overlay HUD."""

    async def _handle_overlay(_request: web.Request) -> web.StreamResponse:
        return web.FileResponse(static_dir_fn() / "overlay.html")

    app.router.add_get("/overlay", _handle_overlay)
    app.router.add_post("/api/profiles/export-recipe", _handle_recipe_export)
    app.router.add_post("/api/profiles/import-recipe", _handle_recipe_import)
    app.router.add_post("/api/audio/channel-test", _handle_channel_test)
    app.router.add_get("/api/audio-trigger", _handle_audio_trigger_get)
    app.router.add_post("/api/audio-trigger", _handle_audio_trigger_update)
    app.router.add_post("/api/audio-trigger/test", _handle_audio_trigger_test)
