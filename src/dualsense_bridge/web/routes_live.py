"""Web REST routes for Live Audio-to-Haptics, Racing Telemetry & Connection Policy (Layer 4)."""

from __future__ import annotations

import asyncio
from typing import Any

from aiohttp import web
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from dualsense_bridge.audio.live_stream import LiveSinkMode
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.telemetry.models import TelemetrySource
from dualsense_bridge.transport.base import ConnectionMode
from dualsense_bridge.web.http_utils import (
    error_json,
    parse_json_object,
    require_json_content_type,
    sanitize_error_message,
)

APP_ENGINE_KEY: web.AppKey[DualSenseWorkbenchEngine] = web.AppKey(
    "engine", DualSenseWorkbenchEngine
)


class LiveHapticsStartRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    sink_mode: LiveSinkMode = "auto"


class TelemetrySimulateRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: TelemetrySource = "forza"
    is_race_on: bool = True
    speed_kmh: float = Field(default=185.0, ge=0.0, le=500.0)
    rpm: float = Field(default=6800.0, ge=0.0, le=20000.0)
    max_rpm: float = Field(default=8000.0, ge=1000.0, le=20000.0)
    gear: int = Field(default=4, ge=-1, le=10)
    throttle: float = Field(default=0.75, ge=0.0, le=1.0)
    brake: float = Field(default=0.65, ge=0.0, le=1.0)
    abs_active: bool = False
    tc_active: bool = False
    handbrake: bool = False
    wheel_slip_front: float = Field(default=0.25, ge=0.0, le=2.0)
    wheel_slip_rear: float = Field(default=0.30, ge=0.0, le=2.0)
    kerb_vibration: float = Field(default=0.0, ge=0.0, le=1.0)


class ConnectionPolicyRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    force_override_native: bool | None = None
    auto_profile_enabled: bool | None = None
    simulated_connection_mode: ConnectionMode | None = None
    direct_hid_yield_games: list[str] | None = Field(default=None, max_length=64)
    toggle_direct_hid_game: str | None = Field(default=None, max_length=64)
    toggle_direct_hid_enabled: bool | None = None


def _apply_connection_policy(
    engine: DualSenseWorkbenchEngine, req: ConnectionPolicyRequest
) -> dict[str, Any]:
    if req.auto_profile_enabled is not None:
        engine.set_auto_profile_enabled(req.auto_profile_enabled)
    arb = engine.set_connection_policy(
        force_override_native=req.force_override_native,
        simulated_connection_mode=req.simulated_connection_mode,
        direct_hid_yield_games=req.direct_hid_yield_games,
    )
    if req.toggle_direct_hid_game is not None and req.toggle_direct_hid_enabled is not None:
        toggled = engine.toggle_direct_hid_yield_game(
            req.toggle_direct_hid_game, req.toggle_direct_hid_enabled
        )
        arb = (
            toggled["arbitration"]
            if isinstance(toggled.get("arbitration"), dict)
            else toggled
        )
    return arb


async def _handle_live_start(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = LiveHapticsStartRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        status = await asyncio.to_thread(engine.start_live_haptics, sink_mode=req.sink_mode)
    except (ValidationError, ValueError, OSError, RuntimeError) as exc:
        http_status = 503 if isinstance(exc, OSError) else 400
        return error_json(sanitize_error_message(exc), status=http_status)
    return web.json_response({"ok": True, "data": status.to_dict()})


async def _handle_live_stop(request: web.Request) -> web.Response:
    require_json_content_type(request)
    engine = request.app[APP_ENGINE_KEY]
    status = await asyncio.to_thread(engine.stop_live_haptics)
    return web.json_response({"ok": True, "data": status.to_dict()})


async def _handle_live_status(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return web.json_response({"ok": True, "data": engine.get_live_haptics_status().to_dict()})


async def _handle_telemetry_start(request: web.Request) -> web.Response:
    require_json_content_type(request)
    engine = request.app[APP_ENGINE_KEY]
    return web.json_response({"ok": True, "data": await engine.start_telemetry()})


async def _handle_telemetry_stop(request: web.Request) -> web.Response:
    require_json_content_type(request)
    engine = request.app[APP_ENGINE_KEY]
    return web.json_response({"ok": True, "data": await engine.stop_telemetry()})


async def _handle_telemetry_status(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return web.json_response({"ok": True, "data": engine.get_telemetry_status()})


async def _handle_telemetry_simulate(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = TelemetrySimulateRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        data = await asyncio.to_thread(engine.simulate_telemetry, **req.model_dump())
    except (ValidationError, ValueError, OSError) as exc:
        http_status = 503 if isinstance(exc, OSError) else 400
        return error_json(sanitize_error_message(exc), status=http_status)
    return web.json_response({"ok": True, "data": data})


async def _handle_connection_policy(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ConnectionPolicyRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        arb = await asyncio.to_thread(_apply_connection_policy, engine, req)
    except (ValidationError, ValueError, OSError) as exc:
        http_status = 503 if isinstance(exc, OSError) else 400
        return error_json(sanitize_error_message(exc), status=http_status)
    return web.json_response({"ok": True, "data": arb})


def register_live_routes(app: web.Application) -> None:
    """Attach Live Audio-to-Haptics, Racing Telemetry, and Connection Policy routes."""
    app.router.add_post("/api/audio/live/start", _handle_live_start)
    app.router.add_post("/api/audio/live/stop", _handle_live_stop)
    app.router.add_get("/api/audio/live/status", _handle_live_status)
    app.router.add_post("/api/telemetry/start", _handle_telemetry_start)
    app.router.add_post("/api/telemetry/stop", _handle_telemetry_stop)
    app.router.add_get("/api/telemetry/status", _handle_telemetry_status)
    app.router.add_post("/api/telemetry/simulate", _handle_telemetry_simulate)
    app.router.add_post("/api/connection/policy", _handle_connection_policy)
