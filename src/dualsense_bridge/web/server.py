"""Local-only aiohttp REST + WebSocket server for DualSense Workbench (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import math
import pathlib
import re
import secrets
from typing import Any, Literal
from urllib.parse import urlparse

from aiohttp import WSCloseCode, WSMsgType, web
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GAME_CATALOG
from dualsense_bridge.core.profiles import ProfileConfigModel, TriggerConfigModel
from dualsense_bridge.core.recorder import TriggerRecording
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.paths import is_frozen, static_dir
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS, UnsafeTriggerOpcodeError
from dualsense_bridge.web.http_utils import (
    APP_CSRF_TOKEN_KEY,
    CSRF_TOKEN_HEADER,
    LOOPBACK_HOSTS,
    UnsupportedMediaTypeError,
    error_json,
    error_response_for,
    parse_json_object,
    read_json_text,
    require_json_content_type,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_catalog import (
    APP_CATALOG_MANAGER_KEY,
    register_catalog_routes,
)
from dualsense_bridge.web.routes_features import register_feature_routes
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY, register_live_routes
from dualsense_bridge.web.routes_mods import register_mod_routes

STATIC_DIR = static_dir()
MAX_WS_CLIENTS = 32
_LOCAL_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?\Z", re.ASCII)
_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "form-action 'self'"
)


def _serialize_telemetry_frame(snap: dict[str, Any], dsx: DsxUdpServer | None) -> str:
    """Serialize one telemetry broadcast frame once for fan-out across all WS clients."""
    frame_data = dict(snap)
    frame_data["dsx_udp"] = dsx.get_stats() if dsx is not None else {"running": False}
    return json.dumps({"type": "telemetry", "data": frame_data}, separators=(",", ":"))


class _WsBroadcaster:
    """Single-serialization fan-out broadcaster sharing one engine subscription across clients."""

    def __init__(self, engine: DualSenseWorkbenchEngine, dsx: DsxUdpServer | None) -> None:
        self._engine = engine
        self._dsx = dsx
        self._ready_clients: set[web.WebSocketResponse] = set()
        self._queue: asyncio.Queue[dict[str, Any]] | None = None
        self._task: asyncio.Task[None] | None = None

    def register(self, ws: web.WebSocketResponse) -> None:
        self._ready_clients.add(ws)
        if self._queue is None:
            self._queue = self._engine.subscribe()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._fanout_loop())

    def unregister(self, ws: web.WebSocketResponse) -> None:
        self._ready_clients.discard(ws)
        if not self._ready_clients:
            self._stop_background()

    def _stop_background(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
        self._task = None
        if self._queue is not None:
            self._engine.unsubscribe(self._queue)
            self._queue = None

    async def stop(self) -> None:
        task = self._task
        self._ready_clients.clear()
        self._stop_background()
        if task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def _send_one(self, ws: web.WebSocketResponse, payload: str) -> None:
        try:
            await ws.send_str(payload)
        except (ConnectionResetError, RuntimeError, OSError):
            self._ready_clients.discard(ws)

    async def _fanout_loop(self) -> None:
        queue = self._queue
        if queue is None:
            return
        while self._ready_clients and self._queue is queue:
            snap = await queue.get()
            targets = [ws for ws in list(self._ready_clients) if not ws.closed and ws.prepared]
            if not targets:
                continue
            payload = _serialize_telemetry_frame(snap, self._dsx)
            await asyncio.gather(*(self._send_one(ws, payload) for ws in targets))


APP_DSX_KEY: web.AppKey[DsxUdpServer | None] = web.AppKey("dsx", DsxUdpServer | None)  # type: ignore[arg-type]
APP_WS_CLIENTS_KEY: web.AppKey[set[web.WebSocketResponse]] = web.AppKey("ws_clients", set)
APP_WS_BROADCASTER_KEY: web.AppKey[_WsBroadcaster] = web.AppKey("ws_broadcaster", _WsBroadcaster)


class TriggerApplyRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    side: Literal["left", "right"]
    trigger: TriggerConfigModel


class ManualOutputRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    clear_override: bool = False
    lightbar_rgb: tuple[int, int, int] | None = None
    motor_left: int | None = Field(default=None, ge=0, le=255)
    motor_right: int | None = Field(default=None, ge=0, le=255)
    player_leds: int | None = Field(default=None, ge=0, le=31)
    mute_led: int | None = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: bool | None = None
    speaker_volume: int | None = Field(default=None, ge=0, le=255)
    headphone_volume: int | None = Field(default=None, ge=0, le=127)
    mic_volume: int | None = Field(default=None, ge=0, le=64)
    audio_control: int | None = Field(default=None, ge=0, le=255)
    audio_control2: int | None = Field(default=None, ge=0, le=255)
    led_brightness: int | None = Field(default=None, ge=0, le=2)
    motor_power_reduction: int | None = Field(default=None, ge=0, le=255)

    @field_validator(
        "speaker_volume", "headphone_volume", "mic_volume", "audio_control",
        "audio_control2", "led_brightness", "motor_power_reduction", mode="before",
    )
    @classmethod
    def _validate_hw_int(cls, value: object) -> object:
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValueError(f"Hardware field must be int or None, got {type(value).__name__}")
        return value

    @field_validator("lightbar_rgb")
    @classmethod
    def _validate_lightbar_rgb(
        cls, value: tuple[int, int, int] | None
    ) -> tuple[int, int, int] | None:
        if value is not None and any(not 0 <= channel <= 255 for channel in value):
            raise ValueError("lightbar_rgb channels must be integers in 0..255")
        return value


class ProfileSelectRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    profile_id: str = Field(min_length=1, max_length=48)


class HapticsRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    crossover_hz: float = Field(default=160.0, ge=40.0, le=500.0)
    haptics_gain: float = Field(default=1.25, ge=0.0, le=4.0)
    rumble_vcm_gain: float = Field(default=0.85, ge=0.0, le=2.0)
    audio_to_haptics_enabled: bool = True
    rumble_to_vcm_enabled: bool = True
    run_test_burst: bool = False
    test_rumble_left: int = Field(default=180, ge=0, le=255)
    test_rumble_right: int = Field(default=90, ge=0, le=255)


class MicDspRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    enabled: bool = True
    hpf_cutoff_hz: float = Field(default=100.0, ge=20.0, le=400.0)
    open_threshold_db: float = Field(default=-38.0, ge=-70.0, le=-5.0)
    close_threshold_db: float = Field(default=-44.0, ge=-80.0, le=-5.0)
    closed_floor_db: float = Field(default=-30.0, ge=-60.0, le=0.0)
    boost_db: float = Field(default=12.0, ge=0.0, le=24.0)
    run_test_signal: bool = False
    signal_mode: Literal["speech_plus_rumble", "quiet_noise"] = "speech_plus_rumble"


class MockInputRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    lx: int | None = Field(default=None, ge=0, le=255)
    ly: int | None = Field(default=None, ge=0, le=255)
    rx: int | None = Field(default=None, ge=0, le=255)
    ry: int | None = Field(default=None, ge=0, le=255)
    l2: int | None = Field(default=None, ge=0, le=255)
    r2: int | None = Field(default=None, ge=0, le=255)
    buttons_0: int | None = Field(default=None, ge=0, le=255)
    buttons_1: int | None = Field(default=None, ge=0, le=255)
    dpad: int | None = Field(default=None, ge=0, le=8)
    battery_percent: int | None = Field(default=None, ge=0, le=100)


class RecordingStartRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str = Field(default="trigger_session", min_length=1, max_length=64)


class RecordingReplayRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    speed: float = Field(default=1.0, ge=0.1, le=10.0)


def _is_local_host(host_header: str | None) -> bool:
    if not host_header or any(ch in host_header for ch in "\r\n\t "):
        return False
    match = _LOCAL_HOST_RE.match(host_header.lower())
    if match is None:
        return False
    port_str = match.group(1)
    if port_str is not None:
        port = int(port_str)
        if port < 1 or port > 65535:
            return False
    return True


def _expected_server_port(request: web.Request) -> int | None:
    if request.transport is not None:
        sockname: Any = request.transport.get_extra_info("sockname")
        if isinstance(sockname, tuple) and len(sockname) >= 2 and isinstance(sockname[1], int):
            return sockname[1]
    return request.url.port


def _is_local_origin(origin: str | None, request: web.Request) -> bool:
    if origin is None:
        return True
    if (
        not origin
        or any(ch.isspace() or ord(ch) < 32 for ch in origin)
        or any(ch in origin for ch in "?#;")
    ):
        return False
    try:
        parsed = urlparse(origin)
        origin_port = parsed.port
    except ValueError:
        return False
    if (
        parsed.scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.hostname not in LOOPBACK_HOSTS
        or not _is_local_host(parsed.netloc)
        or parsed.path
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        return False
    effective_port = (
        origin_port if origin_port is not None else (443 if parsed.scheme == "https" else 80)
    )
    server_port = _expected_server_port(request)
    if server_port is not None and effective_port != server_port:
        return False
    host_port = request.url.port
    return not (host_port is not None and effective_port != host_port)


def _apply_security_headers(response: web.StreamResponse) -> None:
    if not response.prepared:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = _CSP_POLICY


def _check_request_security(request: web.Request) -> web.Response | None:
    if not _is_local_host(request.headers.get("Host")):
        return error_json("Forbidden Host header", status=403)
    if "\x00" in request.path or "\x00" in request.raw_path or "%00" in request.raw_path:
        return error_json("Invalid request path", status=400)
    is_state_changing = request.method not in ("GET", "HEAD", "OPTIONS")
    if is_state_changing or request.path == "/ws":
        if not _is_local_origin(request.headers.get("Origin"), request):
            return error_json("Forbidden cross-origin request", status=403)
        sec_site = request.headers.get("Sec-Fetch-Site")
        if sec_site is not None and sec_site.lower() not in ("same-origin", "none"):
            return error_json("Forbidden cross-site request", status=403)
    if is_state_changing:
        provided = request.headers.get(CSRF_TOKEN_HEADER)
        expected = request.app[APP_CSRF_TOKEN_KEY]
        if not provided or not secrets.compare_digest(provided, expected):
            return error_json("Invalid or missing CSRF token", status=403)
    return None


@web.middleware
async def _security_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    denied = _check_request_security(request)
    if denied is not None:
        _apply_security_headers(denied)
        return denied
    try:
        response: web.StreamResponse = await handler(request)
    except UnsupportedMediaTypeError as exc:
        response = error_json(str(exc), status=415)
    except web.HTTPException as exc:
        _apply_security_headers(exc)
        raise
    _apply_security_headers(response)
    return response


def _active_static_dir() -> pathlib.Path:
    return static_dir() if is_frozen() else STATIC_DIR


async def _handle_index(_request: web.Request) -> web.StreamResponse:
    return web.FileResponse(_active_static_dir() / "index.html")


async def _handle_favicon(_request: web.Request) -> web.StreamResponse:
    return web.FileResponse(_active_static_dir() / "favicon.svg")


async def _handle_state(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    dsx = request.app[APP_DSX_KEY]
    snap = engine.get_snapshot()
    snap["dsx_udp"] = dsx.get_stats() if dsx is not None else {"running": False}
    snap["csrf_token"] = request.app[APP_CSRF_TOKEN_KEY]
    return web.json_response({"ok": True, "data": snap}, headers={"Cache-Control": "no-store"})


async def _handle_doctor(request: web.Request) -> web.Response:
    dsx = request.app[APP_DSX_KEY]
    own_port = dsx.bound_port if (dsx is not None and dsx.is_running) else None
    report = await asyncio.to_thread(run_diagnostics, own_dsx_port=own_port)
    return web.json_response({"ok": True, "data": report.to_dict()})


async def _handle_profiles(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    profiles = [p.model_dump() for p in engine.list_profiles()]
    presets = {
        key: TriggerConfigModel.from_effect(eff).model_dump()
        for key, eff in TRIGGER_PRESETS.items()
    }
    games = (
        manager.list_games_dicts()
        if manager is not None
        else [g.to_dict() for g in GAME_CATALOG]
    )
    data: dict[str, Any] = {"profiles": profiles, "trigger_presets": presets, "games": games}
    if manager is not None:
        data["catalog_status"] = manager.get_status()
    return web.json_response({"ok": True, "data": data})


async def _handle_profile_select(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ProfileSelectRequest.model_validate(await parse_json_object(request))
        profile = await asyncio.to_thread(engine.select_profile, req.profile_id)
    except (ValidationError, ValueError, KeyError, OSError) as exc:
        status = 404 if isinstance(exc, KeyError) else 503 if isinstance(exc, OSError) else 400
        return error_response_for(exc, status=status)
    return web.json_response({"ok": True, "data": profile.model_dump()})


async def _handle_profile_save(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        profile = ProfileConfigModel.model_validate(await parse_json_object(request))
        saved = await asyncio.to_thread(engine.save_custom_profile, profile)
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError, OSError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": saved.model_dump()})


async def _handle_trigger_apply(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = TriggerApplyRequest.model_validate(await parse_json_object(request))
        effect = req.trigger.to_effect()
        wire = await asyncio.to_thread(engine.apply_trigger, req.side, effect, source="MANUAL_LAB")
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError, OSError) as exc:
        status = 503 if isinstance(exc, OSError) else 400
        return error_response_for(exc, status=status)
    return web.json_response(
        {"ok": True, "data": {"wire_hex": wire.hex(), "curve": effect.sample_force_curve()}}
    )


async def _handle_output_apply(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ManualOutputRequest.model_validate(await parse_json_object(request))
        if req.clear_override:
            wire = await asyncio.to_thread(engine.clear_manual_override)
            return web.json_response({"ok": True, "data": {"wire_hex": wire.hex()}})
        rumble_enabled = req.motor_left is not None or req.motor_right is not None
        cmd = OutputCommand(
            lightbar_rgb=req.lightbar_rgb, motor_left=req.motor_left or 0,
            motor_right=req.motor_right or 0, enable_rumble=rumble_enabled,
            preserve_audio_haptics=req.preserve_audio_haptics, player_leds=req.player_leds,
            led_brightness=(
                LedBrightness(req.led_brightness)
                if req.led_brightness is not None
                else LedBrightness.HIGH
            ),
            mute_led=MuteLedMode(req.mute_led) if req.mute_led is not None else None,
            speaker_volume=req.speaker_volume, headphone_volume=req.headphone_volume,
            mic_volume=req.mic_volume, audio_control=req.audio_control,
            audio_control2=req.audio_control2, motor_power_reduction=req.motor_power_reduction,
        )
        explicit_led: bool | None = (
            True
            if req.led_brightness is not None
            else (False if req.player_leds is not None else None)
        )
        wire = await asyncio.to_thread(
            engine.apply_manual_command,
            cmd,
            explicit_led_brightness=explicit_led,
        )
        if rumble_enabled:
            await asyncio.to_thread(
                engine.run_haptics_pipeline,
                [],
                rumble_left=cmd.motor_left,
                rumble_right=cmd.motor_right,
            )
    except (ValidationError, ValueError, OSError) as exc:
        status = 503 if isinstance(exc, OSError) else 400
        return error_response_for(exc, status=status)
    return web.json_response({"ok": True, "data": {"wire_hex": wire.hex()}})


async def _handle_haptics(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = HapticsRequest.model_validate(await parse_json_object(request))
        cfg = HapticsConfig(
            crossover_hz=req.crossover_hz,
            haptics_gain=req.haptics_gain,
            rumble_vcm_gain=req.rumble_vcm_gain,
            audio_to_haptics_enabled=req.audio_to_haptics_enabled,
            rumble_to_vcm_enabled=req.rumble_to_vcm_enabled,
        )
        engine.update_haptics_config(cfg)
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
    return web.json_response({"ok": True, "data": result})


async def _handle_recorder_start(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = RecordingStartRequest.model_validate(await parse_json_object(request))
        data = engine.start_recording(req.name)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": data})


async def _handle_recorder_stop(request: web.Request) -> web.Response:
    require_json_content_type(request)
    engine = request.app[APP_ENGINE_KEY]
    rec = engine.stop_recording()
    return web.json_response({"ok": True, "data": rec.model_dump()})


async def _handle_recorder_replay(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = RecordingReplayRequest.model_validate(await parse_json_object(request))
        played = await engine.replay_recording(speed=req.speed)
    except (ValidationError, ValueError, OSError) as exc:
        status = 503 if isinstance(exc, OSError) else 400
        return error_response_for(exc, status=status)
    return web.json_response({"ok": True, "data": {"frames_played": played}})


async def _handle_recorder_export(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    rec = engine.get_last_recording()
    if rec is None:
        return error_json("No recording available to export", status=404)
    return web.json_response({"ok": True, "data": rec.model_dump()})


async def _handle_recorder_import(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        raw_text = await read_json_text(request)
        rec = TriggerRecording.from_json(raw_text)
        loaded = engine.load_recording(rec)
    except (
        ValidationError,
        UnsafeTriggerOpcodeError,
        ValueError,
        UnicodeDecodeError,
        RecursionError,
    ) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": loaded.model_dump()})


async def _handle_dsx_test(request: web.Request) -> web.Response:
    dsx = request.app[APP_DSX_KEY]
    if dsx is None:
        return error_json("DSX UDP server is disabled", status=400)
    try:
        payload_dict = await parse_json_object(request)
        raw = json.dumps(payload_dict).encode("utf-8")
        reply = await asyncio.to_thread(dsx.handle_datagram, raw, ("127.0.0.1", 0))
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except OSError as exc:
        return error_json(sanitize_error_message(exc), status=503)
    return web.json_response(
        {
            "ok": True,
            "data": {
                "stats": dsx.get_stats(),
                "reply": json.loads(reply.decode("utf-8")) if reply else None,
            },
        }
    )


async def _handle_mock_input(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    if not engine.is_mock:
        return error_json("Mock input controls are only active in --mock mode", status=400)
    try:
        req = MockInputRequest.model_validate(await parse_json_object(request))
        engine.set_mock_input(**req.model_dump(exclude_none=True))
    except (ValidationError, ValueError, RuntimeError) as exc:
        return error_response_for(exc, status=400)
    return web.json_response({"ok": True, "data": engine.get_snapshot()["input"]})


async def _handle_ws(request: web.Request) -> web.StreamResponse:
    ws_clients = request.app[APP_WS_CLIENTS_KEY]
    if len(ws_clients) >= MAX_WS_CLIENTS:
        return error_json("Too many concurrent WebSocket clients", status=503)
    ws = web.WebSocketResponse(heartbeat=20.0)
    ws_clients.add(ws)
    engine = request.app[APP_ENGINE_KEY]
    dsx = request.app[APP_DSX_KEY]
    broadcaster = request.app[APP_WS_BROADCASTER_KEY]
    try:
        await ws.prepare(request)
        await ws.send_str(_serialize_telemetry_frame(engine.get_snapshot(), dsx))
        broadcaster.register(ws)
        async for msg in ws:
            if msg.type == WSMsgType.TEXT and msg.data == "ping":
                await ws.send_str("pong")
            elif msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                break
    finally:
        broadcaster.unregister(ws)
        ws_clients.discard(ws)
    return ws


async def _close_one_ws(ws: web.WebSocketResponse) -> None:
    if ws.closed or not ws.prepared:
        return
    with contextlib.suppress(ConnectionResetError, RuntimeError, OSError, TimeoutError):
        await asyncio.wait_for(
            ws.close(code=WSCloseCode.GOING_AWAY, message=b"Server shutdown"),
            timeout=2.0,
        )


async def _close_active_websockets(app: web.Application) -> None:
    await app[APP_WS_BROADCASTER_KEY].stop()
    ws_clients = app[APP_WS_CLIENTS_KEY]
    clients = list(ws_clients)
    if clients:
        await asyncio.gather(*(_close_one_ws(ws) for ws in clients), return_exceptions=True)


def _wire_catalog_services(
    app: web.Application,
    engine: DualSenseWorkbenchEngine,
    *,
    mod_catalog: ModCatalog | None,
    mod_downloader: ModDownloader | None,
    mod_installer: ModInstaller | None,
    catalog_manager: CatalogManager | None,
) -> None:
    cat = mod_catalog or ModCatalog()
    mgr = catalog_manager or CatalogManager()
    mgr.attach_listeners(
        on_games_changed=engine.reload_game_catalog,
        on_mods_changed=cat.update_entries,
    )
    if catalog_manager is not None or mod_catalog is None:
        engine.reload_game_catalog(mgr.games)
        cat.update_entries(mgr.mods)
    register_catalog_routes(app, mgr)
    register_mod_routes(app, catalog=cat, downloader=mod_downloader, installer=mod_installer)


def create_web_app(
    engine: DualSenseWorkbenchEngine,
    dsx_server: DsxUdpServer | None = None,
    *,
    mod_catalog: ModCatalog | None = None,
    mod_downloader: ModDownloader | None = None,
    mod_installer: ModInstaller | None = None,
    catalog_manager: CatalogManager | None = None,
) -> web.Application:
    """Construct the configured local-only aiohttp Web Application."""
    app = web.Application(middlewares=[_security_middleware])
    app[APP_ENGINE_KEY] = engine
    app[APP_DSX_KEY] = dsx_server
    app[APP_CSRF_TOKEN_KEY] = secrets.token_urlsafe(32)
    app[APP_WS_CLIENTS_KEY] = set()
    app[APP_WS_BROADCASTER_KEY] = _WsBroadcaster(engine, dsx_server)
    app.on_shutdown.append(_close_active_websockets)
    app.router.add_get("/", _handle_index)
    app.router.add_get("/favicon.ico", _handle_favicon)
    app.router.add_static("/static", _active_static_dir(), show_index=False)
    app.router.add_get("/ws", _handle_ws)
    app.router.add_get("/api/state", _handle_state)
    app.router.add_get("/api/doctor", _handle_doctor)
    app.router.add_get("/api/profiles", _handle_profiles)
    app.router.add_post("/api/profiles/select", _handle_profile_select)
    app.router.add_post("/api/profiles/save", _handle_profile_save)
    app.router.add_post("/api/triggers", _handle_trigger_apply)
    app.router.add_post("/api/output", _handle_output_apply)
    app.router.add_post("/api/audio/haptics", _handle_haptics)
    app.router.add_post("/api/audio/mic-dsp", _handle_mic_dsp)
    app.router.add_post("/api/recorder/start", _handle_recorder_start)
    app.router.add_post("/api/recorder/stop", _handle_recorder_stop)
    app.router.add_post("/api/recorder/replay", _handle_recorder_replay)
    app.router.add_get("/api/recorder/export", _handle_recorder_export)
    app.router.add_post("/api/recorder/import", _handle_recorder_import)
    app.router.add_post("/api/dsx/test", _handle_dsx_test)
    app.router.add_post("/api/mock/input", _handle_mock_input)
    register_live_routes(app)
    register_feature_routes(app, static_dir_fn=_active_static_dir)
    _wire_catalog_services(
        app, engine, mod_catalog=mod_catalog, mod_downloader=mod_downloader,
        mod_installer=mod_installer, catalog_manager=catalog_manager,
    )
    return app
