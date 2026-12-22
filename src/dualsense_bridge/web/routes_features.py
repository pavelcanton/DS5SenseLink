"""Web REST routes for Feature Wave 1: DSB1 Recipes, Channel Tests, A2T & OBS Overlay (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import math
import pathlib
import sys
import zipfile
import zlib
from collections.abc import Callable, Mapping, Sequence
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

import dualsense_bridge.core.profiles as _prof
import dualsense_bridge.core.recipes as _rec
import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_mods as _rm
import dualsense_bridge.web.routes_ops as _ro
from dualsense_bridge import __version__
from dualsense_bridge.audio.channel_test import ChannelTestTarget
from dualsense_bridge.core.audio_trigger import AudioTriggerStyle, AudioTriggerTarget
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import ProfileConfigModel, TriggerConfigModel
from dualsense_bridge.core.recipes import DecodedRecipe, RecipeValidationError
from dualsense_bridge.doctor.actions import DoctorActionId, execute_doctor_action
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.doctor.report_export import build_doctor_export_bundle
from dualsense_bridge.mods.catalog import sanitize_mod_id
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import _extract_leaf_label, validate_safe_game_dir
from dualsense_bridge.paths import static_dir
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY

sanitize_profile_id = _prof.sanitize_profile_id
decode_recipe, encode_profile_recipe, encode_triggers_recipe = (
    _rec.decode_recipe, _rec.encode_profile_recipe, _rec.encode_triggers_recipe,
)
compat_ok_json, error_json, error_response_for = (
    _hu.compat_ok_json, _hu.error_json, _hu.error_response_for,
)
parse_json_object, reject_null_fields = _hu.parse_json_object, _hu.reject_null_fields
safe_static_file_response, sanitize_error_message = (
    _hu.safe_static_file_response, _hu.sanitize_error_message,
)
strict_json_response, strict_optional_str, strict_str = (
    _hu.strict_json_response, _hu.strict_optional_str, _hu.strict_str,
)
validate_catalog_id, validate_extras_strict = _hu.validate_catalog_id, _hu.validate_extras_strict
validate_safe_optional_text, validate_safe_text, validate_trigger_dict_strict = (
    _hu.validate_safe_optional_text, _hu.validate_safe_text, _hu.validate_trigger_dict_strict,
)
clear_yield_games_atomic, register_ops_routes, toggle_and_persist_yield_game = (
    _ro.clear_yield_games_atomic, _ro.register_ops_routes, _ro.toggle_and_persist_yield_game,
)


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
    lightbar_rgb: _hu.StrictRgb = None
    player_leds: _hu.StrictOptInt = Field(default=None, ge=0, le=31)
    mute_led: _hu.StrictOptInt = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: _hu.StrictOptBool = None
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

    code: _hu.StrictStr = Field(min_length=1, max_length=4096)
    save_as_profile_id: str | None = Field(default=None, min_length=1, max_length=48)
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=240)
    apply_now: _hu.StrictBool = False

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
    duration_ms: _hu.StrictInt = Field(default=350, ge=50, le=2000)
    gain: _hu.StrictFloat = Field(default=0.6, ge=0.05, le=1.0)
    frequency_hz: _hu.StrictOptFloat = Field(default=None, ge=20.0, le=4000.0)


class AudioTriggerPatchRequest(BaseModel):
    """Strict partial-patch request schema for opt-in Audio-to-Trigger recoil config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: _hu.StrictOptBool = None
    target: Annotated[AudioTriggerTarget | None, BeforeValidator(strict_optional_str)] = None
    effect_style: Annotated[AudioTriggerStyle | None, BeforeValidator(strict_optional_str)] = None
    threshold: _hu.StrictOptFloat = Field(default=None, ge=0.05, le=0.95)
    transient_delta: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=0.8)
    strength: _hu.StrictOptInt = Field(default=None, ge=1, le=8)
    cooldown_ms: _hu.StrictOptInt = Field(default=None, ge=50, le=2000)
    pulse_ms: _hu.StrictOptInt = Field(default=None, ge=60, le=1000)
    bt_max_hz: _hu.StrictOptFloat = Field(default=None, ge=1.0, le=10.0)
    release_safe_gate: _hu.StrictOptBool = None
    require_ads_l2: _hu.StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _reject_explicit_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class AudioTriggerTestRequest(BaseModel):
    """Strict request schema for synthetic Audio-to-Trigger evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rms: _hu.StrictFloat = Field(default=0.55, ge=0.0, le=1.0)
    peak: _hu.StrictFloat = Field(default=0.85, ge=0.0, le=1.0)
    l2: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    r2: _hu.StrictOptInt = Field(default=None, ge=0, le=255)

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
    keys = ("name", "description", "lightbar_rgb", "player_leds", "mute_led",
            "preserve_audio_haptics", "extras")
    kwargs = {k: v for k in keys if (v := getattr(req, k)) is not None}
    return encode_triggers_recipe(req.left_trigger, req.right_trigger, **kwargs)
def _decoded_recipe_to_output(decoded: DecodedRecipe) -> tuple[OutputCommand, bool]:
    extras = decoded.extras
    has_led_brightness = "led_brightness" in extras
    led_br = LedBrightness(extras["led_brightness"]) if has_led_brightness else LedBrightness.HIGH
    cmd = OutputCommand(
        left_trigger=decoded.left_trigger.to_effect(),
        right_trigger=decoded.right_trigger.to_effect(),
        lightbar_rgb=decoded.lightbar_rgb, player_leds=decoded.player_leds,
        led_brightness=led_br, mute_led=MuteLedMode(decoded.mute_led),
        preserve_audio_haptics=decoded.preserve_audio_haptics,
        speaker_volume=extras.get("speaker_volume"),
        headphone_volume=extras.get("headphone_volume"), mic_volume=extras.get("mic_volume"),
        audio_control=extras.get("audio_control"), audio_control2=extras.get("audio_control2"),
        motor_power_reduction=extras.get("motor_power_reduction"))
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
    return strict_json_response({"ok": True, "data": {"code": code, "length": len(code)}})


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
        if any(
            getattr(decoded, field, None) is not None
            for field in ("haptics_dsp", "reactive_triggers", "trigger_detents", "led_mode")
        ):
            await asyncio.to_thread(engine.apply_recipe_overrides, profile or decoded)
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
    return strict_json_response(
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
    return strict_json_response({"ok": True, "data": result})


async def _handle_audio_trigger_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        data = await asyncio.to_thread(engine.get_audio_trigger_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})


def _apply_audio_trigger_config_sync(engine: Any, patch: dict[str, Any]) -> dict[str, Any]:
    with _ro.get_policy_lock(engine):
        raw_prior = engine.get_audio_trigger_status().get("config", {})
        prior_cfg = dict(raw_prior) if isinstance(raw_prior, Mapping) else {}
        disk_snap = _ro.snapshot_dual_stores(engine)
        status: dict[str, Any] = engine.update_audio_trigger_config(patch)
        try:
            if isinstance(cfg := status.get("config"), dict) and callable(
                persist := getattr(engine, "persist_pro_feature_config", None)
            ):
                persist("audio_trigger", cfg)
        except BaseException:
            if prior_cfg:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.update_audio_trigger_config(prior_cfg)
            _ro.restore_dual_stores(disk_snap)
            raise
        return status


async def _handle_audio_trigger_update(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = AudioTriggerPatchRequest.model_validate(await parse_json_object(request))
        patch = req.model_dump(exclude_none=True)
        status = await asyncio.to_thread(_apply_audio_trigger_config_sync, engine, patch)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status})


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
    return strict_json_response({"ok": True, "data": status})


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


class DoctorActionRequest(BaseModel):
    """Strict allowlisted request for guided System Doctor repair actions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: Annotated[DoctorActionId, BeforeValidator(strict_str)]
    steam_app_id: _hu.StrictOptInt = Field(default=None, ge=1, le=999_999_999)

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @model_validator(mode="after")
    def _check_steam_app_id(self) -> DoctorActionRequest:
        if self.action == "open_steam_game_properties" and self.steam_app_id is None:
            raise ValueError("steam_app_id is required for open_steam_game_properties")
        if self.action != "open_steam_game_properties" and self.steam_app_id is not None:
            raise ValueError("steam_app_id is only allowed for open_steam_game_properties")
        return self


class GameYieldRequest(BaseModel):
    """Strict request for POST /api/easy/games/{game_id}/yield."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: _hu.StrictBool


def _host_os_build() -> int:
    getver = getattr(sys, "getwindowsversion", None)
    if sys.platform == "win32" and callable(getver):
        return int(getver().build)
    return 0


def _running_dsx_port(app: web.Application) -> int | None:
    from dualsense_bridge.web.routes_live import APP_DSX_KEY

    dsx = app.get(APP_DSX_KEY)
    return dsx.bound_port if isinstance(dsx, DsxUdpServer) and dsx.is_running else None


def _parse_doctor_export_format(request: web.Request) -> str:
    if set(request.query.keys()) - {"format"}:
        raise ValueError("Unexpected query parameter for /api/doctor/export")
    vals = request.query.getall("format", [])
    if len(vals) > 1:
        raise ValueError("Duplicate query parameter: format")
    fmt = vals[0].strip().lower() if vals else "json"
    if fmt not in ("json", "markdown"):
        raise ValueError("format must be 'json' or 'markdown'")
    return fmt


def _build_doctor_export_sync(
    engine: Any, own_port: int | None, *, catalog_games: Sequence[Any] | None = None
) -> dict[str, object]:
    snap = engine.get_snapshot()
    arb = snap.get("arbitration", {}) if isinstance(snap, dict) else {}
    inp = snap.get("input", {}) if isinstance(snap, dict) else {}
    standby = bool(snap.get("is_mock", False)) and snap.get("explicit_mock") is False
    conn_mode = (
        "none" if standby
        else (arb.get("connection_mode", "unknown") if isinstance(arb, dict) else "")
    )
    device_meta: dict[str, object] = {
        "connected": False if standby else bool(snap.get("connected", False)),
        "is_mock": bool(snap.get("is_mock", False)),
        "connection_mode": conn_mode,
        "battery_percent": (
            None if standby else (inp.get("battery_percent") if isinstance(inp, dict) else None)
        ),
        "board_revision": snap.get("board_revision"),
        "ds5_dongle": snap.get("ds5_dongle"),
    }
    dongle_tel = getattr(engine, "dongle_telemetry", None)
    hid_blk = (
        bool(engine.is_hid_open_blocked())
        if callable(getattr(engine, "is_hid_open_blocked", None))
        else False
    )
    report = run_diagnostics(
        own_dsx_port=own_port, catalog_games=catalog_games, dongle_telemetry=dongle_tel,
        hid_open_blocked=hid_blk,
    )
    bundle = build_doctor_export_bundle(
        report, app_version=__version__, os_build=_host_os_build(), device_meta=device_meta
    )
    bundle["app_version"] = __version__
    return bundle


async def _handle_doctor_export(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    mgr = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        export_fmt = _parse_doctor_export_format(request)
    except ValueError as exc:
        return error_response_for(exc, status=400)
    try:
        games = mgr.games if mgr is not None else None
        bundle = await asyncio.to_thread(
            _build_doctor_export_sync,
            engine,
            _running_dsx_port(request.app),
            catalog_games=games,
        )
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    if export_fmt == "markdown":
        return compat_ok_json(
            format="markdown", markdown=bundle["markdown"],
            generated_at=bundle["generated_at"], app_version=bundle["app_version"])
    return compat_ok_json(format=export_fmt, **bundle)


async def _handle_doctor_action(request: web.Request) -> web.Response:
    mgr = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        req = DoctorActionRequest.model_validate(await parse_json_object(request))
        catalog_games = mgr.games if mgr is not None else ()
        res = await asyncio.to_thread(
            execute_doctor_action,
            req.action,
            steam_app_id=req.steam_app_id,
            catalog_games=catalog_games,
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    if req.action == "open_steam_game_properties" and not bool(res.get("ok")):
        return error_json(
            str(res.get("message_ru") or "Steam App ID not found in catalog"),
            status=400,
            error_code="UNKNOWN_STEAM_APP_ID",
        )
    return compat_ok_json(
        action=str(res.get("action", req.action)),
        changed=bool(res.get("changed", False)),
        message_ru=str(res.get("message_ru", "")),
        succeeded=bool(res.get("ok", True)),
    )


async def _handle_easy_game_yield(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        gid = validate_catalog_id(request.match_info.get("game_id", ""), field_name="game_id")
        req = GameYieldRequest.model_validate(await parse_json_object(request))
        snap = await asyncio.to_thread(toggle_and_persist_yield_game, engine, gid, req.enabled)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    arb = snap.get("arbitration", {}) if isinstance(snap, dict) else {}
    y_games = list(arb.get("direct_hid_yield_games", ())) if isinstance(arb, dict) else []
    return compat_ok_json(game_id=gid, enabled=req.enabled, direct_hid_yield_games=y_games)


async def _handle_mods_install_bundle(request: web.Request) -> web.Response:
    return await _rm.exec_mods_install(request, force_bundle=True)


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
    return strict_json_response({"ok": True, "data": plan})


async def _handle_mods_preview(request: web.Request) -> web.Response:
    inst = request.app[_rm.APP_MOD_INSTALLER_KEY]
    try:
        req = ModPreviewRequest.model_validate(await parse_json_object(request))
        tpath = await asyncio.to_thread(
            _rm.resolve_mod_target_dir, request.app, game_id=req.game_id, target_dir=req.target_dir
        )
        resolved = await asyncio.to_thread(
            validate_safe_game_dir,
            tpath,
            extra_blocked_roots=(inst.staging_root, inst.backup_root),
        )
        preview = await asyncio.to_thread(inst.preview_install_overlap, req.mod_id, resolved)
    except (FileNotFoundError, KeyError) as exc:
        return error_json(sanitize_error_message(exc), status=404)
    except (zlib.error, NotImplementedError):
        return error_json("Invalid or corrupted ZIP archive", status=400)
    except (ValidationError, ValueError, zipfile.BadZipFile) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    out = {**preview, "target_label": _extract_leaf_label(str(resolved))}
    return strict_json_response({"ok": True, "data": out})


def _safe_install_ts(raw_ts: object) -> float:
    if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
        return 0.0
    try:
        val = float(raw_ts)
    except OverflowError:
        return 0.0
    return val if math.isfinite(val) else 0.0
def _rollback_empty_game_id_catalog_mods(
    inst: Any, cat: Any, game_id: str, already_handled: set[str]
) -> tuple[list[str], list[dict[str, str]], int, set[str]]:
    if cat is None:
        return [], [], 0, set()
    try:
        installed = inst.list_installed()
    except (OSError, ValueError, RuntimeError):
        return [], [], 0, set()
    gid_fold, targets = game_id.strip().casefold(), list[tuple[int, float, str, Any]]()
    for mf in installed:
        mf_mid, mf_gid = mf.get("mod_id"), str(mf.get("game_id") or "").strip()
        if not isinstance(mf_mid, str) or mf_gid or mf_mid.casefold() in already_handled:
            continue
        entry = _rm._lookup_catalog_entry(cat, mf_mid)
        if entry is None or gid_fold not in {g.strip().casefold() for g in entry.games}:
            continue
        raw_seq = mf.get("install_seq", 0)
        seq = raw_seq if (isinstance(raw_seq, int) and not isinstance(raw_seq, bool)) else 0
        targets.append((seq, _safe_install_ts(mf.get("installed_at", 0.0)), mf_mid, entry))
    targets.sort(key=lambda item: (-item[0], -item[1], item[2]))
    rolled, failed, restored, extra_yield = [], [], 0, set[str]()
    for _seq, _ts, mid, entry in targets:
        try:
            u_res = inst.uninstall_mod(mid)
            rolled.append(mid)
            raw_r = u_res.get("restored_files", 0)
            if isinstance(raw_r, int) and not isinstance(raw_r, bool):
                restored += raw_r
            if entry.bridge_mode == "direct_hid_yield":
                extra_yield.update(entry.games)
        except (OSError, ValueError) as exc:
            failed.append({"mod_id": mid, "error": sanitize_error_message(exc)})
    return rolled, failed, restored, extra_yield
def _clear_rolled_back_yield_games(
    engine: Any, inst: Any, cat: Any, target_games: set[str]
) -> bool:
    try:
        remaining = {
            g.strip().casefold() for g in _rm._collect_installed_yield_games(inst, cat) if g.strip()
        }
    except (OSError, ValueError, RuntimeError):
        return False
    target_fold = {g.strip().casefold() for g in target_games if g.strip()}
    arb = engine.get_snapshot().get("arbitration", {})
    raw_y = arb.get("direct_hid_yield_games", ()) if isinstance(arb, Mapping) else ()
    to_clear = sorted(
        g for g in raw_y
        if isinstance(g, str) and (kf := g.strip().casefold())
        and kf in target_fold and kf not in remaining
    )
    return clear_yield_games_atomic(engine, to_clear)
def _rollback_game_and_clear_yield(app: web.Application, game_id: str) -> dict[str, Any]:
    inst, cat = app[_rm.APP_MOD_INSTALLER_KEY], app.get(_rm.APP_MOD_CATALOG_KEY)
    engine, res = app.get(APP_ENGINE_KEY), dict(inst.rollback_game_mods(game_id))
    rb_list = list(res.get("rolled_back", ())) if isinstance(res.get("rolled_back"), list) else []
    fail_list = list(res.get("failed", ())) if isinstance(res.get("failed"), list) else []
    handled = {str(m).casefold() for m in rb_list} | {
        str(f.get("mod_id", "")).casefold() for f in fail_list if isinstance(f, Mapping)
    }
    ex_rb, ex_fail, ex_rest, ex_yield = _rollback_empty_game_id_catalog_mods(
        inst, cat, game_id, handled)
    if ex_rb or ex_fail:
        res["rolled_back"], res["failed"] = [*rb_list, *ex_rb], [*fail_list, *ex_fail]
        cur_rest = res.get("restored_files", 0)
        base_r = cur_rest if isinstance(cur_rest, int) and not isinstance(cur_rest, bool) else 0
        res["restored_files"] = base_r + ex_rest
    y_clr = (
        _clear_rolled_back_yield_games(engine, inst, cat, {game_id} | ex_yield)
        if engine is not None else False
    )
    return {**res, "yield_cleared": y_clr}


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
    app.router.add_post("/api/mods/install-bundle", _handle_mods_install_bundle)
    app.router.add_get("/api/mods/plan", _handle_mods_plan)
    app.router.add_post("/api/mods/preview", _handle_mods_preview)
    app.router.add_post("/api/mods/rollback-game", _handle_mods_rollback_game)
    app.router.add_get("/api/doctor/export", _handle_doctor_export)
    app.router.add_post("/api/doctor/action", _handle_doctor_action)
    app.router.add_post("/api/easy/games/{game_id}/yield", _handle_easy_game_yield)
    register_ops_routes(app)
