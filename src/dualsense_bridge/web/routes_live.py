"""Web REST routes for Live Audio-to-Haptics, Racing Telemetry & Connection Policy (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import math
from typing import Annotated, Any, Literal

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

from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsMode
from dualsense_bridge.audio.live_stream import LiveSinkMode
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.telemetry.models import TelemetrySource
from dualsense_bridge.transport.base import ConnectionMode
from dualsense_bridge.web.http_utils import (
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictOptBool,
    StrictOptFloat,
    error_response_for,
    parse_json_object,
    reject_null_fields,
    require_empty_json_object,
    strict_json_response,
    strict_optional_str,
    strict_str,
    validate_catalog_id,
    validate_str_list,
)

APP_ENGINE_KEY: web.AppKey[DualSenseWorkbenchEngine] = web.AppKey(
    "engine", DualSenseWorkbenchEngine
)
APP_DSX_KEY: web.AppKey[DsxUdpServer] = web.AppKey("dsx", DsxUdpServer)
APP_UNKNOWN_TRACKER_KEY: web.AppKey[Any] = web.AppKey("easy_unknown_tracker", object)


class LiveHapticsStartRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sink_mode: Annotated[LiveSinkMode, BeforeValidator(strict_str)] = "auto"


class TelemetrySimulateRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Annotated[TelemetrySource, BeforeValidator(strict_str)] = "forza"
    is_race_on: StrictBool = True
    speed_kmh: StrictFloat = Field(default=185.0, ge=0.0, le=500.0)
    rpm: StrictFloat = Field(default=6800.0, ge=0.0, le=20000.0)
    max_rpm: StrictFloat = Field(default=8000.0, ge=1000.0, le=20000.0)
    gear: StrictInt = Field(default=4, ge=-1, le=10)
    throttle: StrictFloat = Field(default=0.75, ge=0.0, le=1.0)
    brake: StrictFloat = Field(default=0.65, ge=0.0, le=1.0)
    abs_active: StrictBool = False
    tc_active: StrictBool = False
    handbrake: StrictBool = False
    wheel_slip_front: StrictFloat = Field(default=0.25, ge=0.0, le=2.0)
    wheel_slip_rear: StrictFloat = Field(default=0.30, ge=0.0, le=2.0)
    kerb_vibration: StrictFloat = Field(default=0.0, ge=0.0, le=1.0)


class ConnectionPolicyRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    force_override_native: StrictOptBool = None
    auto_profile_enabled: StrictOptBool = None
    simulated_connection_mode: Annotated[
        ConnectionMode | None, BeforeValidator(strict_optional_str)
    ] = None
    direct_hid_yield_games: list[str] | None = Field(default=None, max_length=64)
    toggle_direct_hid_game: str | None = Field(default=None, min_length=1, max_length=64)
    toggle_direct_hid_enabled: StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _reject_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @field_validator("toggle_direct_hid_game", mode="before")
    @classmethod
    def _val_toggle_game(cls, value: Any) -> str | None:
        if value is None:
            return None
        return validate_catalog_id(value, field_name="toggle_direct_hid_game")

    @field_validator("direct_hid_yield_games", mode="before")
    @classmethod
    def _val_yield_games(cls, value: Any) -> list[str] | None:
        if value is None:
            return None
        items = validate_str_list(
            value,
            field_name="direct_hid_yield_games",
            min_items=0,
            max_items=64,
            max_item_len=64,
        )
        return [validate_catalog_id(item, field_name="direct_hid_yield_games") for item in items]

    @model_validator(mode="after")
    def _val_toggle_pair(self) -> ConnectionPolicyRequest:
        if (self.toggle_direct_hid_game is None) != (self.toggle_direct_hid_enabled is None):
            raise ValueError(
                "toggle_direct_hid_game and toggle_direct_hid_enabled must be provided together"
            )
        return self


def _persist_yield_games(engine: DualSenseWorkbenchEngine, arb: dict[str, Any]) -> None:
    games = arb.get("direct_hid_yield_games", ())
    if not isinstance(games, (list, tuple, set, frozenset)):
        return
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        chains = engine.get_auto_chains()
        if hasattr(chains, "persist_direct_hid_yield_games"):
            chains.persist_direct_hid_yield_games(games)
            return
        engine.get_easy_prefs_store().save_direct_hid_yield_games(games)


def _snapshot_policy_prior(
    engine: DualSenseWorkbenchEngine, req: ConnectionPolicyRequest
) -> tuple[bool | None, ConnectionMode | None, list[str] | None]:
    prior_arb = engine.get_snapshot().get("arbitration", {})
    p_force = (
        prior_arb.get("force_override_native") if req.force_override_native is not None else None
    )
    p_mode: ConnectionMode | None = (
        prior_arb.get("connection_mode") if req.simulated_connection_mode is not None else None
    )
    p_games: list[str] | None = (
        list(prior_arb.get("direct_hid_yield_games", ()))
        if req.direct_hid_yield_games is not None
        else None
    )
    return p_force, p_mode, p_games


def _apply_connection_policy(
    engine: DualSenseWorkbenchEngine, req: ConnectionPolicyRequest
) -> dict[str, Any]:
    prior_force, prior_mode, prior_games = _snapshot_policy_prior(engine, req)
    arb = engine.set_connection_policy(
        force_override_native=req.force_override_native,
        simulated_connection_mode=req.simulated_connection_mode,
        direct_hid_yield_games=req.direct_hid_yield_games,
    )
    if req.toggle_direct_hid_game is not None and req.toggle_direct_hid_enabled is not None:
        try:
            toggled = engine.toggle_direct_hid_yield_game(
                req.toggle_direct_hid_game, req.toggle_direct_hid_enabled
            )
        except ValueError:
            if prior_force is not None or prior_mode is not None or prior_games is not None:
                with contextlib.suppress(OSError, RuntimeError, ValueError):
                    engine.set_connection_policy(
                        force_override_native=prior_force,
                        simulated_connection_mode=prior_mode,
                        direct_hid_yield_games=prior_games,
                    )
            raise
        arb = toggled["arbitration"] if isinstance(toggled.get("arbitration"), dict) else toggled
    if req.auto_profile_enabled is not None:
        engine.set_auto_profile_enabled(req.auto_profile_enabled)
        arb = engine.get_snapshot()["arbitration"]
    if req.direct_hid_yield_games is not None or req.toggle_direct_hid_game is not None:
        _persist_yield_games(engine, arb)
    return arb


async def _handle_live_start(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = LiveHapticsStartRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        if req.sink_mode == "usb_4ch" and engine.is_mock:
            raise ValueError("usb_4ch live haptics sink is unavailable in mock mode")
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            await asyncio.to_thread(engine.get_auto_chains)
        status = await asyncio.to_thread(engine.start_live_haptics, sink_mode=req.sink_mode)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status.to_dict()})


async def _handle_live_stop(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            engine.get_auto_chains()
        status = await asyncio.to_thread(engine.stop_live_haptics)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": status.to_dict()})


async def _handle_live_status(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return strict_json_response({"ok": True, "data": engine.get_live_haptics_status().to_dict()})


async def _handle_telemetry_start(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        data = await engine.start_telemetry()
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})


async def _handle_telemetry_stop(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        data = await engine.stop_telemetry()
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})


async def _handle_telemetry_status(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return strict_json_response({"ok": True, "data": engine.get_telemetry_status()})


async def _handle_telemetry_simulate(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = TelemetrySimulateRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        data = await asyncio.to_thread(engine.simulate_telemetry, **req.model_dump())
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})


async def _handle_connection_policy(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ConnectionPolicyRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        arb = await asyncio.to_thread(_apply_connection_policy, engine, req)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": arb})


_HAPTICS_T2_KEYS: tuple[str, ...] = ("haptics_mode", "center_duck_strength", "transient_boost")


class HapticsRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    crossover_hz: StrictFloat = Field(default=160.0, ge=40.0, le=500.0)
    haptics_gain: StrictFloat = Field(default=1.25, ge=0.0, le=4.0)
    rumble_vcm_gain: StrictFloat = Field(default=0.85, ge=0.0, le=2.0)
    audio_to_haptics_enabled: StrictBool = True
    rumble_to_vcm_enabled: StrictBool = True
    haptics_mode: Annotated[HapticsMode | None, BeforeValidator(strict_optional_str)] = None
    center_duck_strength: StrictOptFloat = Field(default=None, ge=0.0, le=1.0)
    transient_boost: StrictOptFloat = Field(default=None, ge=0.0, le=2.0)
    run_test_burst: StrictBool = False
    test_rumble_left: StrictInt = Field(default=180, ge=0, le=255)
    test_rumble_right: StrictInt = Field(default=90, ge=0, le=255)

    @model_validator(mode="before")
    @classmethod
    def _reject_null_t2_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            for key in _HAPTICS_T2_KEYS:
                if key in data and data[key] is None:
                    raise ValueError(f"{key} must not be null")
        return data


class MicDspRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictBool = True
    hpf_cutoff_hz: StrictFloat = Field(default=100.0, ge=20.0, le=400.0)
    open_threshold_db: StrictFloat = Field(default=-38.0, ge=-70.0, le=-5.0)
    close_threshold_db: StrictFloat = Field(default=-44.0, ge=-80.0, le=-5.0)
    closed_floor_db: StrictFloat = Field(default=-30.0, ge=-60.0, le=0.0)
    boost_db: StrictFloat = Field(default=12.0, ge=0.0, le=24.0)
    run_test_signal: StrictBool = False
    signal_mode: Annotated[
        Literal["speech_plus_rumble", "quiet_noise"], BeforeValidator(strict_str)
    ] = "speech_plus_rumble"

    @model_validator(mode="after")
    def _val_hysteresis(self) -> MicDspRequest:
        if self.close_threshold_db > self.open_threshold_db:
            raise ValueError("close_threshold_db must be <= open_threshold_db")
        return self


async def _handle_haptics(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = HapticsRequest.model_validate(await parse_json_object(request))
        updated_h = await asyncio.to_thread(
            engine.configure_haptics,
            crossover_hz=req.crossover_hz,
            haptics_gain=req.haptics_gain,
            rumble_vcm_gain=req.rumble_vcm_gain,
            audio_to_haptics_enabled=req.audio_to_haptics_enabled,
            rumble_to_vcm_enabled=req.rumble_to_vcm_enabled,
            haptics_mode=req.haptics_mode,
            center_duck_strength=req.center_duck_strength,
            transient_boost=req.transient_boost,
        )
        await asyncio.to_thread(
            engine.persist_pro_feature_config, "haptics", dataclasses.asdict(updated_h)
        )
        result: dict[str, Any] = {"updated": True}
        if req.run_test_burst:
            frames = [
                (
                    0.6 * math.sin(2.0 * math.pi * 75.0 * i / 48_000.0),
                    0.5 * math.sin(2.0 * math.pi * 110.0 * i / 48_000.0),
                )
                for i in range(512)
            ]
            result["burst"] = await asyncio.to_thread(
                engine.run_haptics_pipeline,
                frames,
                rumble_left=req.test_rumble_left,
                rumble_right=req.test_rumble_right,
            )
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": result})


async def _handle_mic_dsp(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = MicDspRequest.model_validate(await parse_json_object(request))
        cfg = MicDspConfig(
            enabled=req.enabled,
            hpf_cutoff_hz=req.hpf_cutoff_hz,
            open_threshold_db=req.open_threshold_db,
            close_threshold_db=req.close_threshold_db,
            closed_floor_db=req.closed_floor_db,
            boost_db=req.boost_db,
        )
        updated_m = await asyncio.to_thread(engine.update_mic_dsp_config, cfg)
        await asyncio.to_thread(
            engine.persist_pro_feature_config, "mic_dsp", dataclasses.asdict(updated_m)
        )
        result: dict[str, Any] = {"updated": True}
        if req.run_test_signal:
            if req.signal_mode == "speech_plus_rumble":
                samples = [
                    0.18 * math.sin(2.0 * math.pi * 45.0 * i / 48_000.0)
                    + (0.12 * math.sin(2.0 * math.pi * 440.0 * i / 48_000.0) if i >= 480 else 0.0)
                    for i in range(2880)
                ]
            else:
                samples = [
                    0.002 * math.sin(2.0 * math.pi * 50.0 * i / 48_000.0) for i in range(2880)
                ]
            result["test"] = await asyncio.to_thread(engine.run_mic_dsp_test, samples)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": result})


def register_live_routes(app: web.Application) -> None:
    """Attach Audio DSP, Live Audio-to-Haptics, Racing Telemetry & Connection Policy routes."""
    app.router.add_post("/api/audio/haptics", _handle_haptics)
    app.router.add_post("/api/audio/mic-dsp", _handle_mic_dsp)
    app.router.add_post("/api/audio/live/start", _handle_live_start)
    app.router.add_post("/api/audio/live/stop", _handle_live_stop)
    app.router.add_get("/api/audio/live/status", _handle_live_status)
    app.router.add_post("/api/telemetry/start", _handle_telemetry_start)
    app.router.add_post("/api/telemetry/stop", _handle_telemetry_stop)
    app.router.add_get("/api/telemetry/status", _handle_telemetry_status)
    app.router.add_post("/api/telemetry/simulate", _handle_telemetry_simulate)
    app.router.add_post("/api/connection/policy", _handle_connection_policy)
