"""Web REST routes for Live Audio-to-Haptics, Racing Telemetry & Connection Policy (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import math
from collections.abc import Mapping
from typing import Annotated, Any, Literal

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsMode
from dualsense_bridge.audio.live_stream import LiveSinkMode
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.telemetry.models import TelemetrySource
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
)

APP_ENGINE_KEY: web.AppKey[DualSenseWorkbenchEngine] = web.AppKey(
    "engine", DualSenseWorkbenchEngine
)
APP_DSX_KEY: web.AppKey[DsxUdpServer] = web.AppKey("dsx", DsxUdpServer)
APP_UNKNOWN_TRACKER_KEY: web.AppKey[Any] = web.AppKey("easy_unknown_tracker", object)
APP_MIC_DSP_LOCK_KEY: web.AppKey[asyncio.Lock] = web.AppKey("mic_dsp_lock", asyncio.Lock)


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


class HapticsRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    crossover_hz: StrictOptFloat = Field(default=None, ge=40.0, le=500.0)
    haptics_gain: StrictOptFloat = Field(default=None, ge=0.0, le=4.0)
    rumble_vcm_gain: StrictOptFloat = Field(default=None, ge=0.0, le=2.0)
    audio_to_haptics_enabled: StrictOptBool = None
    rumble_to_vcm_enabled: StrictOptBool = None
    haptics_mode: Annotated[HapticsMode | None, BeforeValidator(strict_optional_str)] = None
    center_duck_strength: StrictOptFloat = Field(default=None, ge=0.0, le=1.0)
    transient_boost: StrictOptFloat = Field(default=None, ge=0.0, le=2.0)
    run_test_burst: StrictBool = False
    test_rumble_left: StrictInt = Field(default=180, ge=0, le=255)
    test_rumble_right: StrictInt = Field(default=90, ge=0, le=255)

    @model_validator(mode="before")
    @classmethod
    def _reject_null_t2_fields(cls, data: Any) -> Any:
        return reject_null_fields(data)


class MicDspRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    hpf_cutoff_hz: StrictOptFloat = Field(default=None, ge=20.0, le=400.0)
    open_threshold_db: StrictOptFloat = Field(default=None, ge=-70.0, le=-5.0)
    close_threshold_db: StrictOptFloat = Field(default=None, ge=-80.0, le=-5.0)
    closed_floor_db: StrictOptFloat = Field(default=None, ge=-60.0, le=0.0)
    boost_db: StrictOptFloat = Field(default=None, ge=0.0, le=24.0)
    run_test_signal: StrictBool = False
    signal_mode: Annotated[
        Literal["speech_plus_rumble", "quiet_noise"], BeforeValidator(strict_str)
    ] = "speech_plus_rumble"

    @model_validator(mode="before")
    @classmethod
    def _reject_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @model_validator(mode="after")
    def _val_hysteresis(self) -> MicDspRequest:
        if (
            self.open_threshold_db is not None
            and self.close_threshold_db is not None
            and self.close_threshold_db > self.open_threshold_db
        ):
            raise ValueError("close_threshold_db must be <= open_threshold_db")
        return self


def _build_merged_mic_dsp_cfg(
    engine: DualSenseWorkbenchEngine, req: MicDspRequest
) -> MicDspConfig:
    merged = dataclasses.asdict(MicDspConfig())
    audio_blk = engine.get_snapshot().get("audio")
    cur_cfg = audio_blk.get("mic_dsp_config") if isinstance(audio_blk, Mapping) else None
    if isinstance(cur_cfg, Mapping):
        for key in merged:
            if key in cur_cfg and cur_cfg[key] is not None:
                merged[key] = cur_cfg[key]
    for key in (
        "enabled", "hpf_cutoff_hz", "open_threshold_db",
        "close_threshold_db", "closed_floor_db", "boost_db",
    ):
        val = getattr(req, key)
        if val is not None:
            merged[key] = val
    if float(merged["close_threshold_db"]) > float(merged["open_threshold_db"]):
        raise ValueError("close_threshold_db must be <= open_threshold_db")
    return MicDspConfig(**merged)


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
    mic_lock = request.app.get(APP_MIC_DSP_LOCK_KEY)
    try:
        req = MicDspRequest.model_validate(await parse_json_object(request))
        async with mic_lock if mic_lock is not None else contextlib.nullcontext():
            cfg = await asyncio.to_thread(_build_merged_mic_dsp_cfg, engine, req)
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
    app[APP_MIC_DSP_LOCK_KEY] = asyncio.Lock()
    app.router.add_post("/api/audio/haptics", _handle_haptics)
    app.router.add_post("/api/audio/mic-dsp", _handle_mic_dsp)
    app.router.add_post("/api/audio/live/start", _handle_live_start)
    app.router.add_post("/api/audio/live/stop", _handle_live_stop)
    app.router.add_get("/api/audio/live/status", _handle_live_status)
    app.router.add_post("/api/telemetry/start", _handle_telemetry_start)
    app.router.add_post("/api/telemetry/stop", _handle_telemetry_stop)
    app.router.add_get("/api/telemetry/status", _handle_telemetry_status)
    app.router.add_post("/api/telemetry/simulate", _handle_telemetry_simulate)
