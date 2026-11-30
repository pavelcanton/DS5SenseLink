"""Web REST routes for Feature Wave 1: DSB1 Recipes, Channel Tests, A2T & OBS Overlay (Layer 4)."""

from __future__ import annotations

import asyncio
import pathlib
from collections.abc import Callable
from typing import Annotated, Any

from aiohttp import web
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from dualsense_bridge.audio.channel_test import ChannelTestTarget
from dualsense_bridge.core.audio_trigger import AudioTriggerStyle, AudioTriggerTarget
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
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
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictOptBool,
    StrictOptFloat,
    StrictOptInt,
    StrictRgb,
    StrictStr,
    error_json,
    error_response_for,
    parse_json_object,
    reject_null_fields,
    safe_static_file_response,
    sanitize_error_message,
    strict_optional_str,
    strict_str,
    validate_extras_strict,
    validate_safe_optional_text,
    validate_trigger_dict_strict,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY


class ExportRecipeRequest(BaseModel):
    """Strict request schema for exporting a saved profile or inline triggers as DSB1:."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_id: str | None = Field(default=None, min_length=1, max_length=48)
    left_trigger: Annotated[
        TriggerConfigModel | None, BeforeValidator(validate_trigger_dict_strict)
    ] = None
    right_trigger: Annotated[
        TriggerConfigModel | None, BeforeValidator(validate_trigger_dict_strict)
    ] = None
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=240)
    lightbar_rgb: StrictRgb = None
    player_leds: StrictOptInt = Field(default=None, ge=0, le=31)
    mute_led: StrictOptInt = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: StrictOptBool = None
    extras: Annotated[dict[str, int] | None, BeforeValidator(validate_extras_strict)] = None

    @field_validator("profile_id", mode="before")
    @classmethod
    def _val_profile_id(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="profile_id", require_non_blank=True, max_len=48
        )

    @field_validator("name", mode="before")
    @classmethod
    def _val_name(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="name", require_non_blank=True, max_len=80
        )

    @field_validator("description", mode="before")
    @classmethod
    def _val_description(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="description", require_non_blank=False, max_len=240
        )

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

    code: StrictStr = Field(min_length=1, max_length=4096)
    save_as_profile_id: str | None = Field(default=None, min_length=1, max_length=48)
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=240)
    apply_now: StrictBool = False

    @field_validator("save_as_profile_id", mode="before")
    @classmethod
    def _val_save_id(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="save_as_profile_id", require_non_blank=True, max_len=48
        )

    @field_validator("name", mode="before")
    @classmethod
    def _val_name(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="name", require_non_blank=True, max_len=80
        )

    @field_validator("description", mode="before")
    @classmethod
    def _val_description(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="description", require_non_blank=False, max_len=240
        )


class ChannelTestRequest(BaseModel):
    """Strict request schema for isolated VCM / USB speaker channel test bursts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: Annotated[ChannelTestTarget, BeforeValidator(strict_str)]
    duration_ms: StrictInt = Field(default=350, ge=50, le=2000)
    gain: StrictFloat = Field(default=0.6, ge=0.05, le=1.0)
    frequency_hz: StrictOptFloat = Field(default=None, ge=20.0, le=4000.0)


class AudioTriggerPatchRequest(BaseModel):
    """Strict partial-patch request schema for opt-in Audio-to-Trigger recoil config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    target: Annotated[AudioTriggerTarget | None, BeforeValidator(strict_optional_str)] = None
    effect_style: Annotated[AudioTriggerStyle | None, BeforeValidator(strict_optional_str)] = None
    threshold: StrictOptFloat = Field(default=None, ge=0.05, le=0.95)
    transient_delta: StrictOptFloat = Field(default=None, ge=0.0, le=0.8)
    strength: StrictOptInt = Field(default=None, ge=1, le=8)
    cooldown_ms: StrictOptInt = Field(default=None, ge=50, le=2000)
    pulse_ms: StrictOptInt = Field(default=None, ge=60, le=1000)
    bt_max_hz: StrictOptFloat = Field(default=None, ge=1.0, le=10.0)

    @model_validator(mode="before")
    @classmethod
    def _reject_explicit_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class AudioTriggerTestRequest(BaseModel):
    """Strict request schema for synthetic Audio-to-Trigger evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rms: StrictFloat = Field(default=0.55, ge=0.0, le=1.0)
    peak: StrictFloat = Field(default=0.85, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _val_rms_le_peak(self) -> AudioTriggerTestRequest:
        if self.rms > self.peak:
            raise ValueError("rms must be <= peak")
        return self


def _find_profile_by_id(
    profiles: list[ProfileConfigModel], profile_id: str
) -> ProfileConfigModel | None:
    for profile in profiles:
        if profile.id == profile_id:
            return profile
    return None


def _encode_inline_request(req: ExportRecipeRequest) -> str:
    if req.left_trigger is None or req.right_trigger is None:
        raise ValueError("Provide either profile_id or both left_trigger and right_trigger")
    kwargs: dict[str, Any] = {}
    for key in (
        "name",
        "description",
        "lightbar_rgb",
        "player_leds",
        "mute_led",
        "preserve_audio_haptics",
        "extras",
    ):
        val = getattr(req, key)
        if val is not None:
            kwargs[key] = val
    return encode_triggers_recipe(req.left_trigger, req.right_trigger, **kwargs)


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
            profiles = await asyncio.to_thread(engine.list_profiles)
            profile = _find_profile_by_id(profiles, safe_id)
            if profile is None:
                return error_json(f"Profile not found: {safe_id}", status=404)
            code = encode_profile_recipe(profile)
        else:
            code = _encode_inline_request(req)
    except (ValidationError, RecipeValidationError, UnsafeTriggerOpcodeError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": {"code": code, "length": len(code)}})


async def _apply_and_save_recipe(
    engine: DualSenseWorkbenchEngine,
    req: ImportRecipeRequest,
    decoded: DecodedRecipe,
    cmd: OutputCommand,
    explicit_led: bool,
    profile: ProfileConfigModel | None,
) -> dict[str, Any] | None:
    saved_dump: dict[str, Any] | None = None
    if profile is not None:
        saved = await asyncio.to_thread(engine.save_custom_profile, profile)
        saved_dump = saved.model_dump()
    if req.apply_now:
        label_name = (req.name or decoded.name)[:32]
        await asyncio.to_thread(
            engine.apply_manual_command,
            cmd,
            label=f"recipe:{label_name}",
            explicit_led_brightness=explicit_led,
        )
    return saved_dump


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
        saved_profile = await _apply_and_save_recipe(
            engine, req, decoded, cmd, explicit_led, profile
        )
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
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
    except (OSError, RuntimeError) as exc:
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
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": status})


async def _handle_audio_trigger_test(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = AudioTriggerTestRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(engine.evaluate_audio_trigger_sample, req.rms, req.peak)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": status})


def register_feature_routes(
    app: web.Application,
    *,
    static_dir_fn: Callable[[], pathlib.Path] = static_dir,
) -> None:
    """Attach Feature Wave 1 REST routes (DSB1 recipes, channel tests, A2T) and /overlay HUD."""

    async def _handle_overlay(_request: web.Request) -> web.StreamResponse:
        return await asyncio.to_thread(safe_static_file_response, static_dir_fn(), "overlay.html")

    app.router.add_get("/overlay", _handle_overlay)
    app.router.add_post("/api/profiles/export-recipe", _handle_recipe_export)
    app.router.add_post("/api/profiles/import-recipe", _handle_recipe_import)
    app.router.add_post("/api/audio/channel-test", _handle_channel_test)
    app.router.add_get("/api/audio-trigger", _handle_audio_trigger_get)
    app.router.add_post("/api/audio-trigger", _handle_audio_trigger_update)
    app.router.add_post("/api/audio-trigger/test", _handle_audio_trigger_test)
