"""Web REST routes for Live Audio-to-Haptics, Racing Telemetry & Connection Policy (Layer 4)."""

from __future__ import annotations

import asyncio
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
from dualsense_bridge.telemetry.models import TelemetrySource
from dualsense_bridge.transport.base import ConnectionMode
from dualsense_bridge.web.http_utils import (
    StrictBool,
    StrictInt,
    error_response_for,
    parse_json_object,
    require_empty_json_object,
    strict_bool,
    strict_int,
    strict_optional_bool,
    strict_optional_str,
    strict_str,
    validate_safe_optional_text,
    validate_safe_text,
)

APP_ENGINE_KEY: web.AppKey[DualSenseWorkbenchEngine] = web.AppKey(
    "engine", DualSenseWorkbenchEngine
)


def _strict_finite_float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"numeric field must be numeric, got {type(value).__name__}")
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError("numeric value exceeds float range") from exc
    if not math.isfinite(num):
        raise ValueError("numeric field must be finite")
    return num


def _strict_opt_finite_float(value: Any) -> float | None:
    return None if value is None else _strict_finite_float(value)


_FiniteFloat = Annotated[float, BeforeValidator(_strict_finite_float)]
_OptFiniteFloat = Annotated[float | None, BeforeValidator(_strict_opt_finite_float)]


class LiveHapticsStartRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sink_mode: LiveSinkMode = "auto"

    @field_validator("sink_mode", mode="before")
    @classmethod
    def _val_sink_mode(cls, value: Any) -> str:
        return strict_str(value, field_name="sink_mode")


class TelemetrySimulateRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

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

    @field_validator("source", mode="before")
    @classmethod
    def _val_source(cls, value: Any) -> str:
        return strict_str(value, field_name="source")

    @field_validator("is_race_on", "abs_active", "tc_active", "handbrake", mode="before")
    @classmethod
    def _val_bools(cls, value: Any) -> bool:
        return strict_bool(value, field_name="boolean field")

    @field_validator("gear", mode="before")
    @classmethod
    def _val_gear(cls, value: Any) -> int:
        return strict_int(value, field_name="gear")

    @field_validator(
        "speed_kmh",
        "rpm",
        "max_rpm",
        "throttle",
        "brake",
        "wheel_slip_front",
        "wheel_slip_rear",
        "kerb_vibration",
        mode="before",
    )
    @classmethod
    def _val_floats(cls, value: Any) -> float:
        return _strict_finite_float(value)


class ConnectionPolicyRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    force_override_native: bool | None = None
    auto_profile_enabled: bool | None = None
    simulated_connection_mode: ConnectionMode | None = None
    direct_hid_yield_games: list[str] | None = Field(default=None, max_length=64)
    toggle_direct_hid_game: str | None = Field(default=None, min_length=1, max_length=64)
    toggle_direct_hid_enabled: bool | None = None

    @field_validator(
        "force_override_native",
        "auto_profile_enabled",
        "toggle_direct_hid_enabled",
        mode="before",
    )
    @classmethod
    def _val_opt_bools(cls, value: Any) -> bool | None:
        return strict_optional_bool(value, field_name="boolean field")

    @field_validator("simulated_connection_mode", mode="before")
    @classmethod
    def _val_sim_mode(cls, value: Any) -> str | None:
        return strict_optional_str(value, field_name="simulated_connection_mode")

    @field_validator("toggle_direct_hid_game", mode="before")
    @classmethod
    def _val_toggle_game(cls, value: Any) -> str | None:
        return validate_safe_optional_text(
            value, field_name="toggle_direct_hid_game", require_non_blank=True, max_len=64
        )

    @field_validator("direct_hid_yield_games", mode="before")
    @classmethod
    def _val_yield_games(cls, value: Any) -> list[str] | None:
        if value is None:
            return None
        if not isinstance(value, list) or len(value) > 64:
            raise ValueError("direct_hid_yield_games must be a list of at most 64 game IDs")
        return [
            validate_safe_text(
                item,
                field_name=f"direct_hid_yield_games[{idx}]",
                min_len=1,
                max_len=64,
                require_non_blank=True,
            )
            for idx, item in enumerate(value)
        ]

    @model_validator(mode="after")
    def _val_toggle_pair(self) -> ConnectionPolicyRequest:
        if (self.toggle_direct_hid_game is None) != (self.toggle_direct_hid_enabled is None):
            raise ValueError(
                "toggle_direct_hid_game and toggle_direct_hid_enabled must be provided together"
            )
        return self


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
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": status.to_dict()})


async def _handle_live_stop(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        status = await asyncio.to_thread(engine.stop_live_haptics)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": status.to_dict()})


async def _handle_live_status(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return web.json_response({"ok": True, "data": engine.get_live_haptics_status().to_dict()})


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
    return web.json_response({"ok": True, "data": data})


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
    return web.json_response({"ok": True, "data": data})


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
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": data})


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
    return web.json_response({"ok": True, "data": arb})


_HAPTICS_T2_KEYS: tuple[str, ...] = ("haptics_mode", "center_duck_strength", "transient_boost")


class HapticsRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    crossover_hz: _FiniteFloat = Field(default=160.0, ge=40.0, le=500.0)
    haptics_gain: _FiniteFloat = Field(default=1.25, ge=0.0, le=4.0)
    rumble_vcm_gain: _FiniteFloat = Field(default=0.85, ge=0.0, le=2.0)
    audio_to_haptics_enabled: StrictBool = True
    rumble_to_vcm_enabled: StrictBool = True
    haptics_mode: Annotated[HapticsMode | None, BeforeValidator(strict_optional_str)] = None
    center_duck_strength: _OptFiniteFloat = Field(default=None, ge=0.0, le=1.0)
    transient_boost: _OptFiniteFloat = Field(default=None, ge=0.0, le=2.0)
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
    hpf_cutoff_hz: _FiniteFloat = Field(default=100.0, ge=20.0, le=400.0)
    open_threshold_db: _FiniteFloat = Field(default=-38.0, ge=-70.0, le=-5.0)
    close_threshold_db: _FiniteFloat = Field(default=-44.0, ge=-80.0, le=-5.0)
    closed_floor_db: _FiniteFloat = Field(default=-30.0, ge=-60.0, le=0.0)
    boost_db: _FiniteFloat = Field(default=12.0, ge=0.0, le=24.0)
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
        engine.configure_haptics(
            crossover_hz=req.crossover_hz,
            haptics_gain=req.haptics_gain,
            rumble_vcm_gain=req.rumble_vcm_gain,
            audio_to_haptics_enabled=req.audio_to_haptics_enabled,
            rumble_to_vcm_enabled=req.rumble_to_vcm_enabled,
            haptics_mode=req.haptics_mode,
            center_duck_strength=req.center_duck_strength,
            transient_boost=req.transient_boost,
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
    return web.json_response({"ok": True, "data": result})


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
        engine.update_mic_dsp_config(cfg)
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
    return web.json_response({"ok": True, "data": result})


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
