"""Web REST routes for Feature Wave 3: Process Loopback, Trigger Detents, Wiretap & Multi-Pad."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

from dualsense_bridge.audio.process_loopback import (
    ProcessLoopbackModeName,
    ProcessLoopbackUnsupportedError,
)
from dualsense_bridge.core._runtime._trigger_rules import DisarmedR2Mode
from dualsense_bridge.core.wiretap import VALID_WIRETAP_CHANNELS, WiretapChannel
from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS, UnsafeTriggerOpcodeError
from dualsense_bridge.web.http_utils import (
    StrictBool,
    StrictInt,
    StrictOptBool,
    StrictOptFloat,
    StrictOptInt,
    compat_ok_json,
    error_response_for,
    parse_json_object,
    reject_null_fields,
    require_empty_json_object,
    strict_int,
    strict_optional_float,
    strict_optional_str,
    validate_safe_text,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY

_WIRETAP_QUERY_KEYS: frozenset[str] = frozenset({"channel", "since_seq", "limit"})
_DETENT_MIN_POS, _DETENT_MAX_POS, _DETENT_MIN_SPACING, _DETENT_MAX_COUNT = 16, 245, 12, 8
_strict_opt_float = strict_optional_float
_reject_null_patch_fields = reject_null_fields


def _validate_detent_positions_opt(value: Any) -> list[int] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not 1 <= len(value) <= _DETENT_MAX_COUNT:
        raise ValueError(f"detent_positions must be a list of 1..{_DETENT_MAX_COUNT} integers")
    validated: list[int] = []
    for idx, item in enumerate(value):
        pos = strict_int(item, field_name=f"detent_positions[{idx}]")
        if not _DETENT_MIN_POS <= pos <= _DETENT_MAX_POS:
            raise ValueError(
                f"detent_positions[{idx}] must be in [{_DETENT_MIN_POS}, {_DETENT_MAX_POS}]"
            )
        if validated and pos - validated[-1] < _DETENT_MIN_SPACING:
            raise ValueError(f"detent_positions must ascend with spacing >= {_DETENT_MIN_SPACING}")
        validated.append(pos)
    return validated


def _validate_profile_id(value: Any) -> str:
    return validate_safe_text(
        value, field_name="profile_id", min_len=1, max_len=48, require_non_blank=True
    )


def _parse_wiretap_channel(raw: str) -> WiretapChannel:
    for ch in VALID_WIRETAP_CHANNELS:
        if raw == ch:
            return ch
    raise ValueError(f"channel must be one of {', '.join(VALID_WIRETAP_CHANNELS)}")


def _parse_strict_nonneg_int(name: str, raw: str, *, lo: int = 0, hi: int | None = None) -> int:
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"{name} must be a non-negative base-10 integer")
    val = int(raw)
    if val < lo or (hi is not None and val > hi):
        bound = f"[{lo}, {hi}]" if hi is not None else f">= {lo}"
        raise ValueError(f"{name} must be in {bound}")
    return val


def _parse_wiretap_query(request: web.Request) -> tuple[WiretapChannel | None, int, int]:
    seen: dict[str, str] = {}
    for key, val in request.query.items():
        if key not in _WIRETAP_QUERY_KEYS:
            raise ValueError(f"Unknown query parameter: {key}")
        if key in seen:
            raise ValueError(f"Duplicate query parameter: {key}")
        seen[key] = val
    channel = _parse_wiretap_channel(seen["channel"]) if "channel" in seen else None
    since_seq = (
        _parse_strict_nonneg_int("since_seq", seen["since_seq"]) if "since_seq" in seen else 0
    )
    limit = (
        _parse_strict_nonneg_int("limit", seen["limit"], lo=1, hi=200) if "limit" in seen else 100
    )
    return channel, since_seq, limit


class ProcessLoopbackRequest(BaseModel):
    """Strict request for configuring Win11 per-process WASAPI loopback."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_pid: StrictOptInt = Field(default=None, ge=1, le=0xFFFFFFFF)
    include_tree: StrictOptBool = None
    mode: Annotated[
        ProcessLoopbackModeName | None, BeforeValidator(strict_optional_str)
    ] = None
    auto_follow: StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _no_null_flags(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for key in ("include_tree", "mode", "auto_follow"):
                if key in data and data[key] is None:
                    raise ValueError(f"{key} must not be null")
        return data

    @model_validator(mode="after")
    def _check_mode_consistency(self) -> ProcessLoopbackRequest:
        if self.mode is not None and self.include_tree is not None:
            want_tree = self.mode == "include_tree"
            if self.include_tree != want_tree:
                raise ValueError("Conflicting mode and include_tree values")
        return self

    @property
    def effective_include_tree(self) -> bool:
        if self.mode is not None:
            return self.mode == "include_tree"
        return True if self.include_tree is None else self.include_tree


class TriggerDetentsConfigPatchRequest(BaseModel):
    """Strict partial-patch request for Trigger-Synchronized VCM Micro-Detents config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    detent_positions: Annotated[
        list[int] | None, BeforeValidator(_validate_detent_positions_opt)
    ] = None
    hysteresis: StrictOptInt = Field(default=None, ge=2, le=32)
    strength: StrictOptFloat = Field(default=None, ge=0.05, le=1.0)
    pulse_ms: StrictOptFloat = Field(default=None, ge=4.0, le=30.0)
    pulse_hz: StrictOptFloat = Field(default=None, ge=60.0, le=320.0)
    fire_on_release: StrictOptBool = None
    cooldown_ms: StrictOptFloat = Field(default=None, ge=10.0, le=250.0)

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class WiretapConfigRequest(BaseModel):
    """Strict request for enabling or disabling the read-only bridge wiretap."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictBool


class ActiveSlotRequest(BaseModel):
    """Strict request for selecting the active controller slot (0..3)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    slot_id: StrictInt = Field(ge=0, le=3)


class SlotProfileRequest(BaseModel):
    """Strict request for assigning a profile to controller slot 0..3."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    slot_id: StrictInt = Field(ge=0, le=3)
    profile_id: Annotated[str, BeforeValidator(_validate_profile_id)] = Field(
        min_length=1, max_length=48
    )


def _validate_reactive_preset_opt(value: Any) -> str | None:
    cleaned = strict_optional_str(value)
    if cleaned is None:
        return None
    key = cleaned.strip()
    if key not in TRIGGER_PRESETS:
        raise UnsafeTriggerOpcodeError(f"Unknown or unsafe armed_r2_preset: {cleaned!r}")
    TRIGGER_PRESETS[key].encode(allow_unofficial=False)
    return key


class ReactiveTriggersPatchRequest(BaseModel):
    """Strict partial-patch request for release-gated ADS L2->R2 reactive trigger rules."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    ads_l2_threshold: StrictOptInt = Field(default=None, ge=20, le=250)
    ads_l2_release_threshold: StrictOptInt = Field(default=None, ge=0, le=249)
    r2_release_gate: StrictOptInt = Field(default=None, ge=1, le=64)
    armed_r2_preset: Annotated[str | None, BeforeValidator(_validate_reactive_preset_opt)] = None
    disarmed_r2_mode: Annotated[
        DisarmedR2Mode | None, BeforeValidator(strict_optional_str)
    ] = None
    min_bt_interval_s: StrictOptFloat = Field(default=None, ge=0.10, le=2.0)

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


def _with_loopback_mode(status: dict[str, Any]) -> dict[str, Any]:
    out = dict(status)
    out.setdefault("mode", "include_tree" if out.get("include_tree", True) else "exclude_tree")
    return out


async def _handle_audio_processes(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        processes = await asyncio.to_thread(engine.list_audio_processes)
        raw_st = await asyncio.to_thread(engine.get_process_loopback_status)
        status = _with_loopback_mode(raw_st)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(process_loopback=status, processes=processes)


async def _handle_process_loopback(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ProcessLoopbackRequest.model_validate(await parse_json_object(request))
        inc_tree = req.effective_include_tree
        if req.auto_follow is None:
            status = await asyncio.to_thread(
                engine.configure_process_loopback, req.target_pid, include_tree=inc_tree
            )
        else:
            status = await asyncio.to_thread(
                engine.configure_process_loopback,
                req.target_pid,
                include_tree=inc_tree,
                auto_follow=req.auto_follow,
            )
            af_cfg = await asyncio.to_thread(engine._fw3.get_auto_follow_config)
            await asyncio.to_thread(engine.persist_pro_feature_config, "auto_follow", af_cfg)
    except (
        ProcessLoopbackUnsupportedError, ValidationError, ValueError, UnicodeDecodeError
    ) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(process_loopback=_with_loopback_mode(status))


async def _handle_trigger_detents_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        td = await asyncio.to_thread(engine.get_trigger_detents_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(trigger_detents=td)


async def _handle_trigger_detents_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = TriggerDetentsConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.update_trigger_detents_config, req.model_dump(exclude_none=True)
        )
        if isinstance(cfg := status.get("config"), dict):
            await asyncio.to_thread(engine.persist_pro_feature_config, "trigger_detents", cfg)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(trigger_detents=status)


async def _handle_wiretap_events(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        channel, since_seq, limit = _parse_wiretap_query(request)
    except ValueError as exc:
        return error_response_for(exc, status=400)
    try:
        events = await asyncio.to_thread(
            engine.get_wiretap_events, channel=channel, since_seq=since_seq, limit=limit
        )
        status = await asyncio.to_thread(engine.get_wiretap_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(wiretap=status, events=events)


async def _handle_wiretap_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = WiretapConfigRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(engine.set_wiretap_enabled, req.enabled)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(wiretap=status)


async def _handle_wiretap_clear(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        status = await asyncio.to_thread(engine.clear_wiretap)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(wiretap=status)


async def _handle_controllers_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        status = await asyncio.to_thread(engine.get_multi_pad_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(multi_pad=status)


async def _handle_controllers_scan(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        status = await asyncio.to_thread(engine.scan_controllers)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(multi_pad=status)


async def _handle_controllers_active_slot(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ActiveSlotRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(engine.set_active_controller_slot, req.slot_id)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(multi_pad=status)


async def _handle_controllers_slot_profile(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = SlotProfileRequest.model_validate(await parse_json_object(request))
        status, slot = await asyncio.to_thread(
            engine.select_controller_slot_profile, req.slot_id, req.profile_id
        )
        if req.slot_id == 0:
            await asyncio.to_thread(engine.persist_default_profile, req.profile_id)
    except KeyError as exc:
        return error_response_for(exc, status=404)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(multi_pad=status, slot=slot)


async def _handle_reactive_triggers_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        rt = await asyncio.to_thread(engine.get_reactive_triggers_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(reactive_triggers=rt)


async def _handle_reactive_triggers_post(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ReactiveTriggersPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.update_reactive_triggers_config, req.model_dump(exclude_none=True)
        )
        if isinstance(cfg := status.get("config"), dict):
            await asyncio.to_thread(engine.persist_pro_feature_config, "reactive_triggers", cfg)
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(reactive_triggers=status)


def register_fw3_routes(app: web.Application) -> None:
    """Attach Feature Wave 3 + reactive trigger REST routes onto the local aiohttp application."""
    app.router.add_get("/api/audio/processes", _handle_audio_processes)
    app.router.add_post("/api/audio/process-loopback", _handle_process_loopback)
    app.router.add_get("/api/trigger-detents", _handle_trigger_detents_get)
    app.router.add_post("/api/trigger-detents/config", _handle_trigger_detents_config)
    app.router.add_get("/api/wiretap/events", _handle_wiretap_events)
    app.router.add_post("/api/wiretap/config", _handle_wiretap_config)
    app.router.add_post("/api/wiretap/clear", _handle_wiretap_clear)
    app.router.add_get("/api/controllers", _handle_controllers_get)
    app.router.add_post("/api/controllers/scan", _handle_controllers_scan)
    app.router.add_post("/api/controllers/active-slot", _handle_controllers_active_slot)
    app.router.add_post("/api/controllers/slot-profile", _handle_controllers_slot_profile)
    app.router.add_get("/api/triggers/reactive", _handle_reactive_triggers_get)
    app.router.add_post("/api/triggers/reactive", _handle_reactive_triggers_post)


__all__ = ["register_fw3_routes"]
