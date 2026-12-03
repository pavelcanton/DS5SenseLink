"""Web REST routes for Feature Wave 1: DSB1 Recipes, Channel Tests, A2T & OBS Overlay (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import zipfile
import zlib
from collections.abc import Callable
from typing import Annotated, Any

import aiohttp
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

import dualsense_bridge.web.routes_mods as _rm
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
from dualsense_bridge.mods.catalog import ModCatalogEntry, sanitize_mod_id
from dualsense_bridge.mods.installer import _extract_leaf_label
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
    compat_ok_json,
    error_json,
    error_response_for,
    parse_json_object,
    reject_null_fields,
    safe_static_file_response,
    sanitize_error_message,
    strict_optional_str,
    strict_str,
    validate_catalog_id,
    validate_extras_strict,
    validate_safe_optional_text,
    validate_safe_text,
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
    release_safe_gate: StrictOptBool = None
    require_ads_l2: StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _reject_explicit_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class AudioTriggerTestRequest(BaseModel):
    """Strict request schema for synthetic Audio-to-Trigger evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rms: StrictFloat = Field(default=0.55, ge=0.0, le=1.0)
    peak: StrictFloat = Field(default=0.85, ge=0.0, le=1.0)
    l2: StrictOptInt = Field(default=None, ge=0, le=255)
    r2: StrictOptInt = Field(default=None, ge=0, le=255)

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
        if req.l2 is None and req.r2 is None:
            status = await asyncio.to_thread(
                engine.evaluate_audio_trigger_sample, req.rms, req.peak
            )
        else:
            status = await asyncio.to_thread(
                engine.evaluate_audio_trigger_sample, req.rms, req.peak, l2=req.l2, r2=req.r2
            )
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": status})


class ModInstallRequest(BaseModel):
    """Strict request for POST /api/mods/install and /api/mods/install-bundle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mod_id: str = Field(min_length=1, max_length=64)
    game_id: str | None = Field(default=None, min_length=1, max_length=64)
    target_dir: str | None = Field(default=None, min_length=1, max_length=512)
    include_dependencies: StrictBool = False

    @field_validator("mod_id", mode="before")
    @classmethod
    def _val_mod_id(cls, value: Any) -> str:
        return validate_safe_text(
            value, field_name="mod_id", min_len=1, max_len=64, require_non_blank=True
        )

    @field_validator("game_id", mode="before")
    @classmethod
    def _val_game_id(cls, value: Any) -> str | None:
        return None if value is None else validate_catalog_id(value, field_name="game_id")

    @field_validator("target_dir", mode="before")
    @classmethod
    def _val_target_dir(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="target_dir", require_non_blank=True, max_len=512
        )

    @model_validator(mode="after")
    def _require_target_or_game(self) -> ModInstallRequest:
        if self.game_id is None and self.target_dir is None:
            raise ValueError("Provide either game_id or target_dir")
        return self


class ModPreviewRequest(BaseModel):
    """Strict request for POST /api/mods/preview (Zero-PII relative overlap dry-run)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mod_id: str = Field(min_length=1, max_length=64)
    game_id: str | None = Field(default=None, min_length=1, max_length=64)
    target_dir: str | None = Field(default=None, min_length=1, max_length=512)

    @field_validator("mod_id", mode="before")
    @classmethod
    def _val_mod_id(cls, value: Any) -> str:
        return validate_safe_text(
            value, field_name="mod_id", min_len=1, max_len=64, require_non_blank=True
        )

    @field_validator("game_id", mode="before")
    @classmethod
    def _val_game_id(cls, value: Any) -> str | None:
        return None if value is None else validate_catalog_id(value, field_name="game_id")

    @field_validator("target_dir", mode="before")
    @classmethod
    def _val_target_dir(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="target_dir", require_non_blank=True, max_len=512
        )

    @model_validator(mode="after")
    def _require_target_or_game(self) -> ModPreviewRequest:
        if self.game_id is None and self.target_dir is None:
            raise ValueError("Provide either game_id or target_dir")
        return self


class ModRollbackGameRequest(BaseModel):
    """Strict request for POST /api/mods/rollback-game (Prepare for Online)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    game_id: Annotated[str, BeforeValidator(lambda v: validate_catalog_id(v, field_name="game_id"))]


async def _prepare_bundle_entries(
    app: web.Application, mod_id: str
) -> list[ModCatalogEntry]:
    inst, cat = app[_rm.APP_MOD_INSTALLER_KEY], app.get(_rm.APP_MOD_CATALOG_KEY)
    dl = app.get(_rm.APP_MOD_DOWNLOADER_KEY)
    if cat is None:
        raise ValueError("Mod catalog unavailable for dependency planning")
    plan = await asyncio.to_thread(inst.build_install_plan, mod_id, cat)
    staged_rows = await asyncio.to_thread(dl.list_staged) if dl is not None else []
    staged_ids = {str(r.get("mod_id", "")) for r in staged_rows}
    todo: list[ModCatalogEntry] = []
    for step in plan["ordered_steps"]:
        if step.get("already_installed"):
            continue
        ent = _rm._validate_catalog_zip_entry(cat, str(step["mod_id"]))
        if ent is None:
            continue
        if ent.id not in staged_ids:
            if dl is None or ent.tier != "github_release":
                raise ValueError(f"Mod {ent.id} must be staged via .zip before installing")
            await dl.download_mod(ent.id)
        todo.append(ent)
    return todo


async def _install_bundle_steps(
    app: web.Application, mod_id: str, target_path: pathlib.Path, *, game_id: str
) -> tuple[list[dict[str, Any]], bool]:
    inst = app[_rm.APP_MOD_INSTALLER_KEY]
    todo = await _prepare_bundle_entries(app, mod_id)
    installed_recs: list[Any] = []
    try:
        for ent in todo:
            rec = await asyncio.to_thread(
                inst.install_staged_zip, ent.id, target_path,
                game_id=game_id, expected_zip_sha256=ent.pinned_sha256,
            )
            installed_recs.append(rec)
    except BaseException:
        for rec in reversed(installed_recs):
            with contextlib.suppress(OSError, ValueError):
                await asyncio.to_thread(inst.uninstall_mod, rec.mod_id)
        raise
    yield_on = await asyncio.to_thread(_rm.enable_yield_for_installed_mods, app, todo, game_id)
    return [_rm._public_installed_record(r.to_dict()) for r in installed_recs], yield_on


async def _exec_mods_install(request: web.Request, *, force_bundle: bool = False) -> web.Response:
    inst, cat = request.app[_rm.APP_MOD_INSTALLER_KEY], request.app.get(_rm.APP_MOD_CATALOG_KEY)
    try:
        req = ModInstallRequest.model_validate(await parse_json_object(request))
        entry = _rm._validate_catalog_zip_entry(cat, req.mod_id)
        tpath = await asyncio.to_thread(
            _rm.resolve_mod_target_dir, request.app, game_id=req.game_id, target_dir=req.target_dir
        )
        gid = req.game_id or (entry.games[0] if entry is not None and len(entry.games) == 1 else "")
        if (force_bundle or req.include_dependencies) and entry is not None:
            steps, y_on = await _install_bundle_steps(request.app, entry.id, tpath, game_id=gid)
            primary = next(
                (s for s in steps if s.get("mod_id") == entry.id),
                steps[-1] if steps else {
                    "mod_id": entry.id, "game_id": gid,
                    "target_label": _extract_leaf_label(str(tpath)), "version": entry.version,
                    "file_count": 0,
                },
            )
            data = {**primary, "installed_steps": steps, "direct_hid_yield_enabled": y_on}
            return web.json_response({"ok": True, "data": data})
        sha = entry.pinned_sha256 if entry is not None else None
        rec = await asyncio.to_thread(
            inst.install_staged_zip, req.mod_id, tpath, game_id=gid, expected_zip_sha256=sha
        )
        y_on = await asyncio.to_thread(
            _rm.enable_yield_for_installed_mods, request.app, [entry], gid
        )
    except (FileNotFoundError, KeyError) as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (zlib.error, NotImplementedError):
        return error_json("Invalid or corrupted ZIP archive", status=400)
    except (ValidationError, ValueError, zipfile.BadZipFile) as exc:
        return error_response_for(exc, status=400)
    except aiohttp.ClientError as exc:
        return error_response_for(exc, status=502)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    pub = _rm._public_installed_record(rec.to_dict())
    return web.json_response({"ok": True, "data": {**pub, "direct_hid_yield_enabled": y_on}})


async def _handle_mods_install(request: web.Request) -> web.Response:
    return await _exec_mods_install(request, force_bundle=False)


async def _handle_mods_install_bundle(request: web.Request) -> web.Response:
    return await _exec_mods_install(request, force_bundle=True)


async def _handle_mods_plan(request: web.Request) -> web.Response:
    inst, cat = request.app[_rm.APP_MOD_INSTALLER_KEY], request.app[_rm.APP_MOD_CATALOG_KEY]
    if set(request.query.keys()) - {"mod_id"}:
        return error_json("Unexpected query parameter", status=400)
    mids = request.query.getall("mod_id", [])
    if len(mids) != 1:
        return error_json("Provide a single mod_id query parameter", status=400)
    try:
        mod_id = sanitize_mod_id(mids[0])
        plan = await asyncio.to_thread(inst.build_install_plan, mod_id, cat)
    except KeyError as exc:
        return error_response_for(exc, status=404, error_code="MOD_NOT_FOUND")
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": plan})


async def _handle_mods_preview(request: web.Request) -> web.Response:
    inst = request.app[_rm.APP_MOD_INSTALLER_KEY]
    try:
        req = ModPreviewRequest.model_validate(await parse_json_object(request))
        tpath = await asyncio.to_thread(
            _rm.resolve_mod_target_dir, request.app, game_id=req.game_id, target_dir=req.target_dir
        )
        preview = await asyncio.to_thread(inst.preview_install_overlap, req.mod_id, tpath)
    except (FileNotFoundError, KeyError) as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (zlib.error, NotImplementedError):
        return error_json("Invalid or corrupted ZIP archive", status=400)
    except (ValidationError, ValueError, zipfile.BadZipFile) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    out = {**preview, "target_label": _extract_leaf_label(str(tpath))}
    return web.json_response({"ok": True, "data": out})


def _rollback_game_and_clear_yield(app: web.Application, game_id: str) -> dict[str, Any]:
    inst, cat = app[_rm.APP_MOD_INSTALLER_KEY], app.get(_rm.APP_MOD_CATALOG_KEY)
    engine = app.get(APP_ENGINE_KEY)
    res = inst.rollback_game_mods(game_id)
    yield_cleared = False
    if engine is not None:
        arb = engine.get_snapshot().get("arbitration", {})
        cur_y = set(arb.get("direct_hid_yield_games", ())) if isinstance(arb, dict) else set()
        remaining = _rm._collect_installed_yield_games(inst, cat)
        if game_id in cur_y and game_id not in remaining:
            snap = engine.toggle_direct_hid_yield_game(game_id, False)
            _rm.persist_direct_hid_yield_games(engine, snap)
            yield_cleared = True
    return {**res, "yield_cleared": yield_cleared}


async def _handle_mods_rollback_game(request: web.Request) -> web.Response:
    try:
        req = ModRollbackGameRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(_rollback_game_and_clear_yield, request.app, req.game_id)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**res)


def register_feature_routes(
    app: web.Application,
    *,
    static_dir_fn: Callable[[], pathlib.Path] = static_dir,
) -> None:
    """Attach Feature Wave 1 routes, /overlay HUD & Mod Hub install/plan/preview/rollback."""

    async def _handle_overlay(_request: web.Request) -> web.StreamResponse:
        return await asyncio.to_thread(safe_static_file_response, static_dir_fn(), "overlay.html")

    app.router.add_get("/overlay", _handle_overlay)
    app.router.add_post("/api/profiles/export-recipe", _handle_recipe_export)
    app.router.add_post("/api/profiles/import-recipe", _handle_recipe_import)
    app.router.add_post("/api/audio/channel-test", _handle_channel_test)
    app.router.add_get("/api/audio-trigger", _handle_audio_trigger_get)
    app.router.add_post("/api/audio-trigger", _handle_audio_trigger_update)
    app.router.add_post("/api/audio-trigger/test", _handle_audio_trigger_test)
    app.router.add_post("/api/mods/install", _handle_mods_install)
    app.router.add_post("/api/mods/install-bundle", _handle_mods_install_bundle)
    app.router.add_get("/api/mods/plan", _handle_mods_plan)
    app.router.add_post("/api/mods/preview", _handle_mods_preview)
    app.router.add_post("/api/mods/rollback-game", _handle_mods_rollback_game)
