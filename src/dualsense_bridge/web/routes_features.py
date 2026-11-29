"""Web REST routes for Feature Wave 1: DSB1 Recipes, Channel Tests, A2T & OBS Overlay (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import time
from collections.abc import Callable
from typing import Any

from aiohttp import web
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from dualsense_bridge.audio.channel_test import ChannelTestTarget
from dualsense_bridge.core.audio_trigger import AudioTriggerStyle, AudioTriggerTarget
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import (
    ArbitrationSlot,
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
    safe_static_file_response,
    sanitize_error_message,
    strict_bool,
    strict_float,
    strict_int,
    strict_optional_bool,
    strict_optional_float,
    strict_optional_int,
    strict_optional_str,
    strict_str,
    validate_extras_strict,
    validate_rgb_strict,
    validate_safe_optional_text,
    validate_trigger_dict_strict,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY


class ExportRecipeRequest(BaseModel):
    """Strict request schema for exporting a saved profile or inline triggers as DSB1:."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_id: str | None = None
    left_trigger: TriggerConfigModel | None = None
    right_trigger: TriggerConfigModel | None = None
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=240)
    lightbar_rgb: tuple[int, int, int] | None = None
    player_leds: int | None = Field(default=None, ge=0, le=31)
    mute_led: int | None = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: bool | None = None
    extras: dict[str, int] | None = None

    @field_validator("profile_id", mode="before")
    @classmethod
    def _val_profile_id(cls, value: Any) -> str | None:
        return validate_safe_optional_text(value, field_name="profile_id", require_non_blank=False)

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

    @field_validator("left_trigger", "right_trigger", mode="before")
    @classmethod
    def _val_triggers(cls, value: Any) -> Any:
        return validate_trigger_dict_strict(value)

    @field_validator("lightbar_rgb", mode="before")
    @classmethod
    def _val_rgb(cls, value: Any) -> tuple[int, int, int] | None:
        return validate_rgb_strict(value)

    @field_validator("player_leds", "mute_led", mode="before")
    @classmethod
    def _val_opt_int(cls, value: Any) -> int | None:
        return strict_optional_int(value, field_name="integer field")

    @field_validator("preserve_audio_haptics", mode="before")
    @classmethod
    def _val_opt_bool(cls, value: Any) -> bool | None:
        return strict_optional_bool(value, field_name="preserve_audio_haptics")

    @field_validator("extras", mode="before")
    @classmethod
    def _val_extras(cls, value: Any) -> dict[str, int] | None:
        return validate_extras_strict(value)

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
        return strict_str(value, field_name="code")

    @field_validator("save_as_profile_id", mode="before")
    @classmethod
    def _val_save_id(cls, value: Any) -> str | None:
        return strict_optional_str(value, field_name="save_as_profile_id")

    @field_validator("name", mode="before")
    @classmethod
    def _val_name(cls, value: Any) -> str | None:
        return validate_safe_optional_text(value, field_name="name", require_non_blank=True)

    @field_validator("description", mode="before")
    @classmethod
    def _val_description(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="description", require_non_blank=False
        )

    @field_validator("apply_now", mode="before")
    @classmethod
    def _val_apply_now(cls, value: Any) -> bool:
        return strict_bool(value, field_name="apply_now")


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
        return strict_int(value, field_name="duration_ms")

    @field_validator("gain", mode="before")
    @classmethod
    def _val_gain(cls, value: Any) -> float:
        return strict_float(value, field_name="gain")

    @field_validator("frequency_hz", mode="before")
    @classmethod
    def _val_freq(cls, value: Any) -> float | None:
        return strict_optional_float(value, field_name="frequency_hz")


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
        return strict_optional_bool(value, field_name="enabled")

    @field_validator("threshold", "transient_delta", "bt_max_hz", mode="before")
    @classmethod
    def _val_floats(cls, value: Any) -> float | None:
        return strict_optional_float(value, field_name="float field")

    @field_validator("strength", "cooldown_ms", "pulse_ms", mode="before")
    @classmethod
    def _val_ints(cls, value: Any) -> int | None:
        return strict_optional_int(value, field_name="integer field")


class AudioTriggerTestRequest(BaseModel):
    """Strict request schema for synthetic Audio-to-Trigger evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rms: float = Field(default=0.55, ge=0.0, le=1.0)
    peak: float = Field(default=0.85, ge=0.0, le=1.0)

    @field_validator("rms", "peak", mode="before")
    @classmethod
    def _val_levels(cls, value: Any) -> float:
        return strict_float(value, field_name="audio level")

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


def _capture_manual_layer(engine: DualSenseWorkbenchEngine) -> tuple[bool, ArbitrationSlot | None]:
    snap = engine.get_snapshot()
    active_layers = snap.get("arbitration", {}).get("active_layers", ())
    had_manual = "MANUAL_LAB" in active_layers
    arbiter = getattr(engine, "_arbiter", None)
    slots = getattr(arbiter, "_slots", None)
    if not isinstance(slots, dict):
        return had_manual, None
    lock = getattr(arbiter, "_lock", None)
    with lock if lock is not None else contextlib.nullcontext():
        prev_slot = slots.get("MANUAL_LAB")
    return had_manual, prev_slot if isinstance(prev_slot, ArbitrationSlot) else None


def _rollback_manual_layer(
    engine: DualSenseWorkbenchEngine,
    had_manual: bool,
    prev_slot: ArbitrationSlot | None,
) -> None:
    with contextlib.suppress(OSError, RuntimeError, ValueError):
        if not had_manual:
            engine.clear_manual_override()
            return
        arbiter = getattr(engine, "_arbiter", None)
        if prev_slot is None or arbiter is None:
            engine.clear_manual_override()
            return
        ttl_seconds: float | None = None
        if prev_slot.expires_at is not None:
            rem = prev_slot.expires_at - time.monotonic()
            if rem <= 0.0:
                engine.clear_manual_override()
                return
            ttl_seconds = rem
        arbiter.set_layer(
            "MANUAL_LAB",
            prev_slot.command,
            label=prev_slot.label,
            ttl_seconds=ttl_seconds,
            explicit_led_brightness=prev_slot.explicit_led_brightness,
        )
        engine.flush_output(note="recipe_rollback")


async def _run_shielded_rollback(
    engine: DualSenseWorkbenchEngine,
    had_manual: bool,
    prev_slot: ArbitrationSlot | None,
) -> None:
    task = asyncio.create_task(
        asyncio.to_thread(_rollback_manual_layer, engine, had_manual, prev_slot)
    )
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            continue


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
    had_manual, prev_slot = (
        await asyncio.to_thread(_capture_manual_layer, engine)
        if (req.apply_now and profile is not None)
        else (False, None)
    )
    applied = False
    try:
        if req.apply_now:
            label_name = (req.name or decoded.name)[:32]
            await asyncio.to_thread(
                engine.apply_manual_command,
                cmd,
                label=f"recipe:{label_name}",
                explicit_led_brightness=explicit_led,
            )
            applied = True
        if profile is None:
            return None
        saved = await asyncio.to_thread(engine.save_custom_profile, profile)
        return saved.model_dump()
    except BaseException:
        if applied:
            await _run_shielded_rollback(engine, had_manual, prev_slot)
        raise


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
        return safe_static_file_response(static_dir_fn(), "overlay.html")

    app.router.add_get("/overlay", _handle_overlay)
    app.router.add_post("/api/profiles/export-recipe", _handle_recipe_export)
    app.router.add_post("/api/profiles/import-recipe", _handle_recipe_import)
    app.router.add_post("/api/audio/channel-test", _handle_channel_test)
    app.router.add_get("/api/audio-trigger", _handle_audio_trigger_get)
    app.router.add_post("/api/audio-trigger", _handle_audio_trigger_update)
    app.router.add_post("/api/audio-trigger/test", _handle_audio_trigger_test)
