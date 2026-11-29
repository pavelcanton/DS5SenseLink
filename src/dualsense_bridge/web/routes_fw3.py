"""Web REST routes for Feature Wave 3: Process Loopback, Trigger Detents, Wiretap & Multi-Pad."""

from __future__ import annotations

import asyncio
import math
from typing import Annotated, Any

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

from dualsense_bridge.audio.process_loopback import ProcessLoopbackUnsupportedError
from dualsense_bridge.core.wiretap import VALID_WIRETAP_CHANNELS, WiretapChannel
from dualsense_bridge.web.http_utils import (
    StrictBool,
    StrictInt,
    StrictOptBool,
    StrictOptInt,
    error_response_for,
    parse_json_object,
    require_empty_json_object,
    strict_int,
    validate_safe_text,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY

_WIRETAP_QUERY_KEYS: frozenset[str] = frozenset({"channel", "since_seq", "limit"})
_DETENT_MIN_POS, _DETENT_MAX_POS, _DETENT_MIN_SPACING, _DETENT_MAX_COUNT = 16, 245, 12, 8


def _ok_fw3(**fields: Any) -> web.Response:
    """Return FW3 JSON envelope supporting both top-level keys and window.DSB.apiJson (data)."""
    return web.json_response({"ok": True, **fields, "data": dict(fields)})


def _strict_opt_float(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"float field must be numeric, got {type(value).__name__}")
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError("numeric value exceeds float range") from exc
    if not math.isfinite(num):
        raise ValueError("float field must be finite")
    return num


def _reject_null_patch_fields(data: Any) -> Any:
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    for key, item in data.items():
        if item is None:
            raise ValueError(f"{key} must not be null")
    return data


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


Fw3OptFloat = Annotated[float | None, BeforeValidator(_strict_opt_float)]


class ProcessLoopbackRequest(BaseModel):
    """Strict request for configuring Win11 per-process WASAPI loopback."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_pid: StrictOptInt = Field(default=None, ge=1, le=0xFFFFFFFF)
    include_tree: StrictBool = True


class TriggerDetentsConfigPatchRequest(BaseModel):
    """Strict partial-patch request for Trigger-Synchronized VCM Micro-Detents config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    detent_positions: Annotated[
        list[int] | None, BeforeValidator(_validate_detent_positions_opt)
    ] = None
    hysteresis: StrictOptInt = Field(default=None, ge=2, le=32)
    strength: Fw3OptFloat = Field(default=None, ge=0.05, le=1.0)
    pulse_ms: Fw3OptFloat = Field(default=None, ge=4.0, le=30.0)
    pulse_hz: Fw3OptFloat = Field(default=None, ge=60.0, le=320.0)
    fire_on_release: StrictOptBool = None
    cooldown_ms: Fw3OptFloat = Field(default=None, ge=10.0, le=250.0)

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return _reject_null_patch_fields(data)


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


async def _handle_audio_processes(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        processes = await asyncio.to_thread(engine.list_audio_processes)
        status = engine.get_process_loopback_status()
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(process_loopback=status, processes=processes)


async def _handle_process_loopback(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ProcessLoopbackRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.configure_process_loopback, req.target_pid, include_tree=req.include_tree
        )
    except (
        ProcessLoopbackUnsupportedError, ValidationError, ValueError, UnicodeDecodeError
    ) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(process_loopback=status)


async def _handle_trigger_detents_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return _ok_fw3(trigger_detents=engine.get_trigger_detents_status())


async def _handle_trigger_detents_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = TriggerDetentsConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.update_trigger_detents_config, req.model_dump(exclude_none=True)
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(trigger_detents=status)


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
        status = engine.get_wiretap_status()
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(wiretap=status, events=events)


async def _handle_wiretap_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = WiretapConfigRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(engine.set_wiretap_enabled, req.enabled)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(wiretap=status)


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
    return _ok_fw3(wiretap=status)


async def _handle_controllers_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return _ok_fw3(multi_pad=engine.get_multi_pad_status())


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
    return _ok_fw3(multi_pad=status)


async def _handle_controllers_active_slot(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ActiveSlotRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(engine.set_active_controller_slot, req.slot_id)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(multi_pad=status)


async def _handle_controllers_slot_profile(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = SlotProfileRequest.model_validate(await parse_json_object(request))
        status, slot = await asyncio.to_thread(
            engine.select_controller_slot_profile, req.slot_id, req.profile_id
        )
    except KeyError as exc:
        return error_response_for(exc, status=404)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return _ok_fw3(multi_pad=status, slot=slot)


def register_fw3_routes(app: web.Application) -> None:
    """Attach all 11 Feature Wave 3 REST routes onto the local aiohttp application."""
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


__all__ = ["register_fw3_routes"]
