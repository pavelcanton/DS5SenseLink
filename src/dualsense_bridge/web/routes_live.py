"""Web REST routes for Live Audio-to-Haptics, Racing Telemetry & Connection Policy (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import math
import threading
import weakref
from collections.abc import Mapping
from typing import Annotated, Any, Literal

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

import dualsense_bridge.web.http_utils as _hu
from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsConfig, HapticsMode
from dualsense_bridge.audio.live_stream import LiveSinkMode
from dualsense_bridge.core._runtime._pro_settings import (
    resolve_engine_settings_store,
    restore_engine_baselines,
    snapshot_engine_baselines,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry.models import TelemetrySource

compat_ok_json, error_response_for = _hu.compat_ok_json, _hu.error_response_for
parse_json_object, reject_null_fields = _hu.parse_json_object, _hu.reject_null_fields
require_empty_json_object, strict_json_response = (
    _hu.require_empty_json_object, _hu.strict_json_response,
)
strict_optional_str, strict_str = _hu.strict_optional_str, _hu.strict_str

APP_ENGINE_KEY: web.AppKey[DualSenseWorkbenchEngine] = web.AppKey(
    "engine", DualSenseWorkbenchEngine)
APP_DSX_KEY: web.AppKey[DsxUdpServer] = web.AppKey("dsx", DsxUdpServer)
APP_UNKNOWN_TRACKER_KEY: web.AppKey[Any] = web.AppKey("easy_unknown_tracker", object)
APP_MIC_DSP_LOCK_KEY: web.AppKey[asyncio.Lock] = web.AppKey("mic_dsp_lock", asyncio.Lock)
_POLICY_LOCKS_GUARD = threading.Lock()
_POLICY_LOCKS: weakref.WeakKeyDictionary[Any, threading.RLock] = weakref.WeakKeyDictionary()
_FALLBACK_POLICY_LOCK = threading.RLock()
DualStoreSnapshot = tuple[
    Any, tuple[bytes | None, bytes | None] | None, Any, tuple[bytes | None] | None
]
def get_policy_lock(engine: Any) -> threading.RLock:
    """Return a reentrant per-engine serialization lock without private engine attributes."""
    with _POLICY_LOCKS_GUARD:
        try:
            lock = _POLICY_LOCKS.get(engine)
            if lock is None:
                lock = _POLICY_LOCKS[engine] = threading.RLock()
            return lock
        except TypeError:
            return _FALLBACK_POLICY_LOCK
def snapshot_dual_stores(engine: Any) -> DualStoreSnapshot:
    """Snapshot raw bytes of settings.json & easy_prefs.json (None sentinel if unreadable)."""
    pro_store, pro_snap = None, None
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        cand = resolve_engine_settings_store(engine)
        if hasattr(cand, "snapshot_raw_files"):
            pro_snap, pro_store = cand.snapshot_raw_files(), cand
    easy_store, easy_snap = None, None
    if callable(get_ep := getattr(engine, "get_easy_prefs_store", None)):
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            cand_ep = get_ep()
            if hasattr(cand_ep, "snapshot_raw_bytes"):
                easy_snap, easy_store = (cand_ep.snapshot_raw_bytes(),), cand_ep
    return pro_store, pro_snap, easy_store, easy_snap
def restore_dual_stores(snap: DualStoreSnapshot) -> None:
    """Best-effort atomic restoration of captured settings.json & easy_prefs.json raw bytes."""
    pro_store, pro_snap, easy_store, easy_snap = snap
    if pro_store is not None and pro_snap is not None:
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            pro_store.restore_raw_files(pro_snap[0], pro_snap[1])
    if easy_store is not None and easy_snap is not None:
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            easy_store.restore_raw_bytes(easy_snap[0])


class LiveHapticsStartRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    sink_mode: Annotated[LiveSinkMode, BeforeValidator(strict_str)] = "auto"


class TelemetrySimulateRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Annotated[TelemetrySource, BeforeValidator(strict_str)] = "forza"
    is_race_on: _hu.StrictBool = True
    speed_kmh: _hu.StrictFloat = Field(default=185.0, ge=0.0, le=500.0)
    rpm: _hu.StrictFloat = Field(default=6800.0, ge=0.0, le=20000.0)
    max_rpm: _hu.StrictFloat = Field(default=8000.0, ge=1000.0, le=20000.0)
    gear: _hu.StrictInt = Field(default=4, ge=-1, le=10)
    throttle: _hu.StrictFloat = Field(default=0.75, ge=0.0, le=1.0)
    brake: _hu.StrictFloat = Field(default=0.65, ge=0.0, le=1.0)
    abs_active: _hu.StrictBool = False
    tc_active: _hu.StrictBool = False
    handbrake: _hu.StrictBool = False
    wheel_slip_front: _hu.StrictFloat = Field(default=0.25, ge=0.0, le=2.0)
    wheel_slip_rear: _hu.StrictFloat = Field(default=0.30, ge=0.0, le=2.0)
    kerb_vibration: _hu.StrictFloat = Field(default=0.0, ge=0.0, le=1.0)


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
            await asyncio.to_thread(engine.get_auto_chains)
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

    crossover_hz: _hu.StrictOptFloat = Field(default=None, ge=40.0, le=500.0)
    haptics_gain: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=4.0)
    rumble_vcm_gain: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=2.0)
    audio_to_haptics_enabled: _hu.StrictOptBool = None
    rumble_to_vcm_enabled: _hu.StrictOptBool = None
    haptics_mode: Annotated[HapticsMode | None, BeforeValidator(strict_optional_str)] = None
    center_duck_strength: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=1.0)
    transient_boost: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=2.0)
    run_test_burst: _hu.StrictBool = False
    test_rumble_left: _hu.StrictInt = Field(default=180, ge=0, le=255)
    test_rumble_right: _hu.StrictInt = Field(default=90, ge=0, le=255)

    @model_validator(mode="before")
    @classmethod
    def _reject_null_t2_fields(cls, data: Any) -> Any:
        return reject_null_fields(data)


class MicDspRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: _hu.StrictOptBool = None
    hpf_cutoff_hz: _hu.StrictOptFloat = Field(default=None, ge=20.0, le=400.0)
    open_threshold_db: _hu.StrictOptFloat = Field(default=None, ge=-70.0, le=-5.0)
    close_threshold_db: _hu.StrictOptFloat = Field(default=None, ge=-80.0, le=-5.0)
    closed_floor_db: _hu.StrictOptFloat = Field(default=None, ge=-60.0, le=0.0)
    boost_db: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=24.0)
    run_test_signal: _hu.StrictBool = False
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


def _snap_audio_dc(engine: Any, attr: str, snap_key: str, dc_cls: type[Any]) -> Any:
    audio = getattr(engine, "_audio", None)
    if isinstance(cfg := (getattr(audio, attr, None) if audio is not None else None), dc_cls):
        return cfg
    snap = get_snap() if callable(get_snap := getattr(engine, "get_snapshot", None)) else {}
    ablk = snap.get("audio") if isinstance(snap, Mapping) else None
    raw = ablk.get(snap_key) if isinstance(ablk, Mapping) else None
    if not isinstance(raw, Mapping):
        return None
    merged = {k: (raw[k] if k in raw and raw[k] is not None else v)
              for k, v in dataclasses.asdict(dc_cls()).items()}
    with contextlib.suppress(TypeError, ValueError):
        return dc_cls(**merged)
    return None
def _restore_haptics_config(
    engine: Any, prior_cfg: HapticsConfig | None, prior_baselines: Mapping[str, Any]
) -> None:
    if prior_cfg is not None:
        if callable(upd := getattr(engine, "update_haptics_config", None)):
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                upd(prior_cfg)
        elif callable(cfg_fn := getattr(engine, "configure_haptics", None)):
            kw = {k: v for k, v in dataclasses.asdict(prior_cfg).items()
                  if k not in ("sample_rate", "speaker_passthrough_gain")}
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                cfg_fn(**kw)
    restore_engine_baselines(engine, prior_baselines)
def _apply_haptics_config_sync(engine: Any, req: HapticsRequest) -> None:
    with get_policy_lock(engine):
        prior_cfg = _snap_audio_dc(engine, "haptics_config", "haptics_config", HapticsConfig)
        prior_base = snapshot_engine_baselines(engine)
        disk_snap = snapshot_dual_stores(engine)
        updated_h = engine.configure_haptics(
            crossover_hz=req.crossover_hz, haptics_gain=req.haptics_gain,
            rumble_vcm_gain=req.rumble_vcm_gain, haptics_mode=req.haptics_mode,
            audio_to_haptics_enabled=req.audio_to_haptics_enabled,
            rumble_to_vcm_enabled=req.rumble_to_vcm_enabled,
            center_duck_strength=req.center_duck_strength, transient_boost=req.transient_boost)
        try:
            engine.persist_pro_feature_config("haptics", dataclasses.asdict(updated_h))
        except BaseException:
            _restore_haptics_config(engine, prior_cfg, prior_base)
            restore_dual_stores(disk_snap)
            raise
def _apply_mic_dsp_config_sync(engine: Any, req: MicDspRequest) -> None:
    with get_policy_lock(engine):
        prior_cfg = _snap_audio_dc(engine, "mic_dsp_config", "mic_dsp_config", MicDspConfig)
        cfg, disk_snap = _build_merged_mic_dsp_cfg(engine, req), snapshot_dual_stores(engine)
        updated_m = engine.update_mic_dsp_config(cfg)
        try:
            engine.persist_pro_feature_config("mic_dsp", dataclasses.asdict(updated_m))
        except BaseException:
            if prior_cfg is not None:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.update_mic_dsp_config(prior_cfg)
            restore_dual_stores(disk_snap)
            raise
def _cancel_easy_pending_rearms(engine: Any) -> None:
    if (easy_ctrl := getattr(engine, "_easy_ctrl", None)) is None:
        return
    if callable(cancel := getattr(easy_ctrl, "cancel_pending_rearms", None)):
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            cancel()
        return
    lock = getattr(easy_ctrl, "_lock", None)
    with lock if lock is not None else contextlib.nullcontext():
        for attr in ("_pending_l2", "_pending_r2", "_pending_auto_adapt",
                     "_playground_active", "_playground_expires_at", "_rumble_expires_at"):
            if hasattr(easy_ctrl, attr):
                setattr(easy_ctrl, attr, None)
def _fallback_panic_reset_sync(engine: Any) -> dict[str, Any]:
    _cancel_easy_pending_rearms(engine)
    for fn_name in ("reset_mod_override", "clear_manual_override", "stop_live_haptics"):
        if callable(fn := getattr(engine, fn_name, None)):
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                fn()
    off = TriggerEffect(mode="off")
    disarm = OutputCommand(left_trigger=off, right_trigger=off, motor_left=0, motor_right=0,
                           enable_rumble=True, preserve_audio_haptics=True)
    wire = b""
    if callable(apply_man := getattr(engine, "apply_manual_command", None)):
        raw = apply_man(disarm, label="panic_reset")
        wire = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    elif callable(apply_trig := getattr(engine, "apply_trigger", None)):
        apply_trig("left", off)
        raw = apply_trig("right", off)
        wire = bytes(raw) if isinstance(raw, (bytes, bytearray)) else b""
    return {"disarmed": True, "wire_hex": wire.hex()}
async def _handle_panic_reset(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        if callable(async_pr := getattr(engine, "async_panic_reset", None)):
            raw = await async_pr()
        elif callable(sync_pr := getattr(engine, "panic_reset", None)):
            raw = await asyncio.to_thread(sync_pr)
        else:
            raw = await asyncio.to_thread(_fallback_panic_reset_sync, engine)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    payload = dict(raw) if isinstance(raw, Mapping) else {"disarmed": True}
    payload.setdefault("disarmed", True)
    return compat_ok_json(**payload)
async def _handle_haptics(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = HapticsRequest.model_validate(await parse_json_object(request))
        def configure_haptics() -> None:
            _apply_haptics_config_sync(engine, req)
        await asyncio.to_thread(configure_haptics)
        result: dict[str, Any] = {"updated": True}
        if req.run_test_burst:
            frames = [(0.6 * math.sin(2.0 * math.pi * 75.0 * i / 48_000.0),
                       0.5 * math.sin(2.0 * math.pi * 110.0 * i / 48_000.0)) for i in range(512)]
            result["burst"] = await asyncio.to_thread(
                engine.run_haptics_pipeline, frames,
                rumble_left=req.test_rumble_left, rumble_right=req.test_rumble_right)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": result})
async def _handle_mic_dsp(request: web.Request) -> web.Response:
    engine, mic_lock = request.app[APP_ENGINE_KEY], request.app.get(APP_MIC_DSP_LOCK_KEY)
    try:
        req = MicDspRequest.model_validate(await parse_json_object(request))
        def update_mic_dsp_config() -> None:
            _apply_mic_dsp_config_sync(engine, req)
        async with mic_lock if mic_lock is not None else contextlib.nullcontext():
            await asyncio.to_thread(update_mic_dsp_config)
        result: dict[str, Any] = {"updated": True}
        if req.run_test_signal:
            if req.signal_mode == "speech_plus_rumble":
                samples = [0.18 * math.sin(2.0 * math.pi * 45.0 * i / 48_000.0)
                           + (0.12 * math.sin(2.0 * math.pi * 440.0 * i / 48_000.0)
                              if i >= 480 else 0.0) for i in range(2880)]
            else:
                samples = [0.002 * math.sin(2.0 * math.pi * 50.0 * i / 48_000.0)
                           for i in range(2880)]
            result["test"] = await asyncio.to_thread(engine.run_mic_dsp_test, samples)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": result})


def register_live_routes(app: web.Application) -> None:
    """Attach Audio DSP, Live Audio-to-Haptics, Racing Telemetry & Panic Reset routes."""
    app[APP_MIC_DSP_LOCK_KEY] = asyncio.Lock()
    app.router.add_post("/api/panic-reset", _handle_panic_reset)
    app.router.add_post("/api/audio/haptics", _handle_haptics)
    app.router.add_post("/api/audio/mic-dsp", _handle_mic_dsp)
    app.router.add_post("/api/audio/live/start", _handle_live_start)
    app.router.add_post("/api/audio/live/stop", _handle_live_stop)
    app.router.add_get("/api/audio/live/status", _handle_live_status)
    app.router.add_post("/api/telemetry/start", _handle_telemetry_start)
    app.router.add_post("/api/telemetry/stop", _handle_telemetry_stop)
    app.router.add_get("/api/telemetry/status", _handle_telemetry_status)
    app.router.add_post("/api/telemetry/simulate", _handle_telemetry_simulate)
