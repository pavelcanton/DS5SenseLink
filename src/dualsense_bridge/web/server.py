"""Local-only aiohttp REST + WebSocket server for DualSense Workbench (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import pathlib
import secrets
import time
from typing import Annotated, Any, Literal

from aiohttp import WSCloseCode, WSMsgType, web
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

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
    StrictBool,
    StrictFloat,
    StrictOptBool,
    StrictOptInt,
    StrictRgb,
    StrictTrigger,
    _security_middleware,
    error_json,
    error_response_for,
    parse_json_object,
    require_empty_json_object,
    safe_static_file_response,
    sanitize_error_message,
    strict_str,
    validate_profile_dict_strict,
    validate_recording_dict_strict,
    validate_safe_text,
)
from dualsense_bridge.web.http_utils import (
    _expected_server_port as _expected_server_port,
)
from dualsense_bridge.web.http_utils import (
    _is_local_host as _is_local_host,
)
from dualsense_bridge.web.http_utils import (
    _is_local_origin as _is_local_origin,
)
from dualsense_bridge.web.routes_catalog import (
    APP_CATALOG_MANAGER_KEY,
    register_catalog_routes,
)
from dualsense_bridge.web.routes_features import register_feature_routes
from dualsense_bridge.web.routes_fw2 import register_fw2_routes
from dualsense_bridge.web.routes_fw3 import register_fw3_routes
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY, register_live_routes
from dualsense_bridge.web.routes_mods import register_mod_routes

_LOGGER = logging.getLogger(__name__)

STATIC_DIR = static_dir()
MAX_WS_CLIENTS = 32
_WS_SEND_TIMEOUT_S = 1.0
_WS_CLOSE_TIMEOUT_S = 2.0
_WS_MAX_MSG_BYTES = 4096
_WS_PING_MIN_INTERVAL_S = 0.1
_MAX_DSX_UDP_BYTES = 65_535


def _serialize_telemetry_frame(snap: dict[str, Any], dsx: DsxUdpServer | None) -> str:
    """Serialize one telemetry broadcast frame once for fan-out across all WS clients."""
    data = dict(snap)
    data["dsx_udp"] = dsx.get_stats() if dsx is not None else {"running": False}
    return json.dumps({"type": "telemetry", "data": data}, separators=(",", ":"), allow_nan=False)


async def _close_ws(
    ws: web.WebSocketResponse, *, code: WSCloseCode = WSCloseCode.GOING_AWAY,
    message: bytes = b"Server shutdown", close_timeout: float = _WS_CLOSE_TIMEOUT_S,
    transport: asyncio.BaseTransport | None = None,
) -> None:
    if ws.closed or not ws.prepared:
        return
    tx = transport or getattr(getattr(ws, "_req", None), "transport", None)
    with contextlib.suppress(Exception):
        await asyncio.wait_for(ws.close(code=code, message=message), timeout=close_timeout)
    if not ws.closed and tx is not None:
        with contextlib.suppress(Exception):
            if isinstance(tx, asyncio.WriteTransport):
                tx.abort()
            tx.close()


class _WsBroadcaster:
    """Single-serialization fan-out broadcaster sharing one engine subscription across clients."""

    def __init__(self, engine: DualSenseWorkbenchEngine, dsx: DsxUdpServer | None) -> None:
        self._engine = engine
        self._dsx = dsx
        self._ready_clients: set[web.WebSocketResponse] = set()
        self._transports: dict[web.WebSocketResponse, asyncio.BaseTransport] = {}
        self._queue: asyncio.Queue[dict[str, Any]] | None = None
        self._task: asyncio.Task[None] | None = None
        self._closing: bool = False
        self._bg_tasks: set[asyncio.Task[None]] = set()

    @property
    def is_closing(self) -> bool:
        return self._closing

    def _track_bg_task(self, task: asyncio.Task[None]) -> None:
        self._bg_tasks.add(task)
        task.add_done_callback(self._on_bg_task_done)

    def _on_bg_task_done(self, task: asyncio.Task[None]) -> None:
        self._bg_tasks.discard(task)
        if not task.cancelled():
            with contextlib.suppress(BaseException):
                _ = task.exception()

    def register(
        self, ws: web.WebSocketResponse, transport: asyncio.BaseTransport | None = None
    ) -> bool:
        if self._closing:
            return False
        self._ready_clients.add(ws)
        if transport is not None:
            self._transports[ws] = transport
        if self._queue is None:
            self._queue = self._engine.subscribe()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._fanout_loop())
        return True

    def unregister(self, ws: web.WebSocketResponse) -> None:
        self._ready_clients.discard(ws)
        self._transports.pop(ws, None)
        if not self._ready_clients:
            self._stop_background()

    def _stop_background(self) -> None:
        task = self._task
        self._task = None
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()
            self._track_bg_task(task)
        if self._queue is not None:
            self._engine.unsubscribe(self._queue)
            self._queue = None

    async def stop(self) -> None:
        self._closing = True
        task = self._task
        self._ready_clients.clear()
        self._transports.clear()
        self._stop_background()
        pending = list(self._bg_tasks)
        if task is not None and task not in pending:
            pending.append(task)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._bg_tasks.clear()
        self._queue = None

    async def _send_one(self, ws: web.WebSocketResponse, payload: str) -> None:
        try:
            await asyncio.wait_for(ws.send_str(payload), timeout=_WS_SEND_TIMEOUT_S)
        except TimeoutError:
            self._ready_clients.discard(ws)
            tx = self._transports.pop(ws, None)
            coro = _close_ws(
                ws, code=WSCloseCode.POLICY_VIOLATION, message=b"Slow consumer",
                close_timeout=_WS_SEND_TIMEOUT_S, transport=tx,
            )
            self._track_bg_task(asyncio.create_task(coro))
        except Exception:
            self._ready_clients.discard(ws)
            self._transports.pop(ws, None)

    async def _broadcast_snapshot(self, snap: dict[str, Any]) -> None:
        targets = [ws for ws in list(self._ready_clients) if not ws.closed and ws.prepared]
        if not targets:
            return
        try:
            payload = _serialize_telemetry_frame(snap, self._dsx)
        except Exception as exc:
            _LOGGER.warning("Skipping telemetry WS frame: %s", sanitize_error_message(exc))
            return
        await asyncio.gather(*(self._send_one(ws, payload) for ws in targets))

    async def _fanout_loop(self) -> None:
        queue = self._queue
        if queue is None:
            return
        try:
            while not self._closing and self._ready_clients and self._queue is queue:
                snap = await queue.get()
                await self._broadcast_snapshot(snap)
        finally:
            is_self = self._task is asyncio.current_task()
            if (is_self or not self._ready_clients or self._closing) and self._queue is queue:
                self._stop_background()


APP_DSX_KEY: web.AppKey[DsxUdpServer] = web.AppKey("dsx", DsxUdpServer)
APP_WS_CLIENTS_KEY: web.AppKey[set[web.WebSocketResponse]] = web.AppKey("ws_clients", set)
APP_WS_BROADCASTER_KEY: web.AppKey[_WsBroadcaster] = web.AppKey("ws_broadcaster", _WsBroadcaster)


class TriggerApplyRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    side: Annotated[Literal["left", "right"], BeforeValidator(strict_str)]
    trigger: StrictTrigger


class ManualOutputRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    clear_override: StrictBool = False
    lightbar_rgb: StrictRgb = None
    motor_left: StrictOptInt = Field(default=None, ge=0, le=255)
    motor_right: StrictOptInt = Field(default=None, ge=0, le=255)
    player_leds: StrictOptInt = Field(default=None, ge=0, le=31)
    mute_led: StrictOptInt = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: StrictOptBool = None
    speaker_volume: StrictOptInt = Field(default=None, ge=0, le=255)
    headphone_volume: StrictOptInt = Field(default=None, ge=0, le=127)
    mic_volume: StrictOptInt = Field(default=None, ge=0, le=64)
    audio_control: StrictOptInt = Field(default=None, ge=0, le=255)
    audio_control2: StrictOptInt = Field(default=None, ge=0, le=255)
    led_brightness: StrictOptInt = Field(default=None, ge=0, le=2)
    motor_power_reduction: StrictOptInt = Field(default=None, ge=0, le=255)

    @model_validator(mode="after")
    def _val_clear_exclusive(self) -> ManualOutputRequest:
        if self.clear_override and any(
            getattr(self, name) is not None
            for name in self.__class__.model_fields
            if name != "clear_override"
        ):
            raise ValueError("clear_override cannot be combined with other output fields")
        return self


class ProfileSelectRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_id: str = Field(min_length=1, max_length=48)

    @field_validator("profile_id", mode="before")
    @classmethod
    def _val_profile_id(cls, value: Any) -> str:
        return validate_safe_text(
            value, field_name="profile_id", min_len=1, max_len=48, require_non_blank=True
        )


class MockInputRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    lx: StrictOptInt = Field(default=None, ge=0, le=255)
    ly: StrictOptInt = Field(default=None, ge=0, le=255)
    rx: StrictOptInt = Field(default=None, ge=0, le=255)
    ry: StrictOptInt = Field(default=None, ge=0, le=255)
    l2: StrictOptInt = Field(default=None, ge=0, le=255)
    r2: StrictOptInt = Field(default=None, ge=0, le=255)
    buttons_0: StrictOptInt = Field(default=None, ge=0, le=255)
    buttons_1: StrictOptInt = Field(default=None, ge=0, le=255)
    dpad: StrictOptInt = Field(default=None, ge=0, le=8)
    battery_percent: StrictOptInt = Field(default=None, ge=0, le=100)


class RecordingStartRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(default="trigger_session", min_length=1, max_length=64)

    @field_validator("name", mode="before")
    @classmethod
    def _val_name(cls, value: Any) -> str:
        return validate_safe_text(
            value, field_name="name", min_len=1, max_len=64, require_non_blank=True
        )


class RecordingReplayRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    speed: StrictFloat = Field(default=1.0, ge=0.1, le=10.0)


def _active_static_dir() -> pathlib.Path:
    return static_dir() if is_frozen() else STATIC_DIR


async def _handle_index(_request: web.Request) -> web.StreamResponse:
    return safe_static_file_response(_active_static_dir(), "index.html")


async def _handle_favicon(_request: web.Request) -> web.StreamResponse:
    return safe_static_file_response(_active_static_dir(), "favicon.svg")


async def _handle_static(request: web.Request) -> web.StreamResponse:
    return safe_static_file_response(_active_static_dir(), request.match_info["filename"])


async def _handle_state(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    dsx = request.app.get(APP_DSX_KEY)
    snap = await asyncio.to_thread(engine.get_snapshot)
    snap["dsx_udp"] = dsx.get_stats() if dsx is not None else {"running": False}
    snap["csrf_token"] = request.app[APP_CSRF_TOKEN_KEY]
    return web.json_response({"ok": True, "data": snap}, headers={"Cache-Control": "no-store"})


async def _handle_doctor(request: web.Request) -> web.Response:
    dsx = request.app.get(APP_DSX_KEY)
    own_port = dsx.bound_port if (dsx is not None and dsx.is_running) else None
    try:
        report = await asyncio.to_thread(run_diagnostics, own_dsx_port=own_port)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": report.to_dict()})


def _build_profiles_payload(
    engine: DualSenseWorkbenchEngine, manager: CatalogManager | None
) -> dict[str, Any]:
    profiles = [p.model_dump() for p in engine.list_profiles()]
    presets = {
        k: TriggerConfigModel.from_effect(e).model_dump() for k, e in TRIGGER_PRESETS.items()
    }
    games = (
        manager.list_games_dicts() if manager is not None else [g.to_dict() for g in GAME_CATALOG]
    )
    data: dict[str, Any] = {"profiles": profiles, "trigger_presets": presets, "games": games}
    if manager is not None:
        data["catalog_status"] = manager.get_status()
    return data


async def _handle_profiles(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    manager = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        data = await asyncio.to_thread(_build_profiles_payload, engine, manager)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": data})


async def _handle_profile_select(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ProfileSelectRequest.model_validate(await parse_json_object(request))
        profile = await asyncio.to_thread(engine.select_profile, req.profile_id)
    except KeyError as exc:
        return error_response_for(exc, status=404)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": profile.model_dump()})


async def _handle_profile_save(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        body = validate_profile_dict_strict(await parse_json_object(request))
        profile = ProfileConfigModel.model_validate(body)
        saved = await asyncio.to_thread(engine.save_custom_profile, profile)
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": saved.model_dump()})


async def _handle_trigger_apply(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = TriggerApplyRequest.model_validate(await parse_json_object(request))
        effect = req.trigger.to_effect()
        wire = await asyncio.to_thread(engine.apply_trigger, req.side, effect, source="MANUAL_LAB")
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response(
        {"ok": True, "data": {"wire_hex": wire.hex(), "curve": effect.sample_force_curve()}}
    )


def _build_manual_output(req: ManualOutputRequest) -> tuple[OutputCommand, bool, bool | None]:
    rumble_enabled = req.motor_left is not None or req.motor_right is not None
    led_br = (
        LedBrightness(req.led_brightness) if req.led_brightness is not None else LedBrightness.HIGH
    )
    cmd = OutputCommand(
        lightbar_rgb=req.lightbar_rgb, motor_left=req.motor_left or 0,
        motor_right=req.motor_right or 0, enable_rumble=rumble_enabled,
        preserve_audio_haptics=req.preserve_audio_haptics, player_leds=req.player_leds,
        led_brightness=led_br,
        mute_led=MuteLedMode(req.mute_led) if req.mute_led is not None else None,
        speaker_volume=req.speaker_volume, headphone_volume=req.headphone_volume,
        mic_volume=req.mic_volume, audio_control=req.audio_control,
        audio_control2=req.audio_control2, motor_power_reduction=req.motor_power_reduction,
    )
    explicit_led: bool | None = (
        True if req.led_brightness is not None else (False if req.player_leds is not None else None)
    )
    return cmd, rumble_enabled, explicit_led


async def _handle_output_apply(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ManualOutputRequest.model_validate(await parse_json_object(request))
        if req.clear_override:
            wire = await asyncio.to_thread(engine.clear_manual_override)
            return web.json_response({"ok": True, "data": {"wire_hex": wire.hex()}})
        cmd, rumble_enabled, explicit_led = _build_manual_output(req)
        wire = await asyncio.to_thread(
            engine.apply_manual_command, cmd, explicit_led_brightness=explicit_led
        )
        if rumble_enabled:
            await asyncio.to_thread(
                engine.run_haptics_pipeline, [],
                rumble_left=cmd.motor_left, rumble_right=cmd.motor_right,
            )
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": {"wire_hex": wire.hex()}})


async def _handle_recorder_start(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = RecordingStartRequest.model_validate(await parse_json_object(request))
        data = await asyncio.to_thread(engine.start_recording, req.name)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": data})


async def _handle_recorder_stop(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        rec = await asyncio.to_thread(engine.stop_recording)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": rec.model_dump()})


async def _handle_recorder_replay(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = RecordingReplayRequest.model_validate(await parse_json_object(request))
        played = await engine.replay_recording(speed=req.speed)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": {"frames_played": played}})


async def _handle_recorder_export(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    rec = engine.get_last_recording()
    if rec is None:
        return error_json("No recording available to export", status=404)
    return web.json_response({"ok": True, "data": rec.model_dump()})


def _validate_and_load_recording(
    engine: DualSenseWorkbenchEngine, body: dict[str, Any]
) -> TriggerRecording:
    rec = TriggerRecording.model_validate(body)
    for frame in rec.frames:
        frame.to_output_command()
    return engine.load_recording(rec)


async def _handle_recorder_import(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        body = validate_recording_dict_strict(await parse_json_object(request))
        loaded = await asyncio.to_thread(_validate_and_load_recording, engine, body)
    except (
        ValidationError, UnsafeTriggerOpcodeError, ValueError, UnicodeDecodeError, RecursionError
    ) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return web.json_response({"ok": True, "data": loaded.model_dump()})


async def _handle_dsx_test(request: web.Request) -> web.Response:
    dsx = request.app.get(APP_DSX_KEY)
    if dsx is None:
        return error_json("DSX UDP server is disabled", status=400)
    try:
        payload_dict = await parse_json_object(request)
        raw = json.dumps(payload_dict, allow_nan=False).encode("utf-8")
        if len(raw) > _MAX_DSX_UDP_BYTES:
            raise ValueError("DSX payload exceeds 65535-byte UDP datagram limit")
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        return error_response_for(exc, status=400)
    try:
        reply = await asyncio.to_thread(dsx.handle_datagram, raw, ("127.0.0.1", 0))
        stats = dsx.get_stats()
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    try:
        decoded_reply = json.loads(reply.decode("utf-8")) if reply else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return error_json("Malformed DSX UDP response", status=503)
    return web.json_response({"ok": True, "data": {"stats": stats, "reply": decoded_reply}})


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


async def _send_ws_text(ws: web.WebSocketResponse, payload: str) -> bool:
    try:
        await asyncio.wait_for(ws.send_str(payload), timeout=_WS_SEND_TIMEOUT_S)
    except (TimeoutError, ConnectionResetError, RuntimeError, OSError):
        return False
    return True


async def _ws_session_body(
    ws: web.WebSocketResponse, engine: DualSenseWorkbenchEngine, dsx: DsxUdpServer | None,
    broadcaster: _WsBroadcaster, transport: asyncio.BaseTransport | None = None,
) -> None:
    snap = await asyncio.to_thread(engine.get_snapshot)
    if not await _send_ws_text(ws, _serialize_telemetry_frame(snap, dsx)):
        return
    if not broadcaster.register(ws, transport=transport):
        await _close_ws(ws, transport=transport)
        return
    last_pong_ts = -_WS_PING_MIN_INTERVAL_S
    async for msg in ws:
        if msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
            break
        if msg.type != WSMsgType.TEXT or msg.data != "ping":
            continue
        now = time.monotonic()
        if now - last_pong_ts < _WS_PING_MIN_INTERVAL_S:
            continue
        last_pong_ts = now
        if not await _send_ws_text(ws, "pong"):
            break


async def _run_ws_session(
    ws: web.WebSocketResponse, engine: DualSenseWorkbenchEngine, dsx: DsxUdpServer | None,
    broadcaster: _WsBroadcaster, transport: asyncio.BaseTransport | None = None,
) -> None:
    try:
        await _ws_session_body(ws, engine, dsx, broadcaster, transport=transport)
    except Exception as exc:
        _LOGGER.warning("WebSocket session fault: %s", sanitize_error_message(exc))
        await _close_ws(
            ws, code=WSCloseCode.INTERNAL_ERROR, message=b"Internal error",
            close_timeout=_WS_SEND_TIMEOUT_S, transport=transport,
        )


async def _handle_ws(request: web.Request) -> web.StreamResponse:
    ws_clients = request.app[APP_WS_CLIENTS_KEY]
    broadcaster = request.app[APP_WS_BROADCASTER_KEY]
    if broadcaster.is_closing:
        return error_json("Server is shutting down", status=503)
    if len(ws_clients) >= MAX_WS_CLIENTS:
        return error_json("Too many concurrent WebSocket clients", status=503)
    ws = web.WebSocketResponse(heartbeat=20.0, max_msg_size=_WS_MAX_MSG_BYTES, compress=False)
    ws_clients.add(ws)
    try:
        await ws.prepare(request)
        if broadcaster.is_closing:
            await _close_ws(ws, transport=request.transport)
            return ws
        await _run_ws_session(
            ws, request.app[APP_ENGINE_KEY], request.app.get(APP_DSX_KEY),
            broadcaster, transport=request.transport,
        )
    finally:
        broadcaster.unregister(ws)
        ws_clients.discard(ws)
    return ws


async def _close_active_websockets(app: web.Application) -> None:
    await app[APP_WS_BROADCASTER_KEY].stop()
    ws_clients = app[APP_WS_CLIENTS_KEY]
    clients = list(ws_clients)
    if clients:
        await asyncio.gather(*(_close_ws(ws) for ws in clients), return_exceptions=True)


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
    sync_mods = catalog_manager is not None or mod_catalog is None
    mgr.attach_listeners(
        on_games_changed=engine.reload_game_catalog,
        on_mods_changed=cat.update_entries if sync_mods else None,
    )
    if sync_mods:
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
    if dsx_server is not None:
        app[APP_DSX_KEY] = dsx_server
        set_wt = getattr(dsx_server, "set_wiretap_callback", None)
        if callable(set_wt):
            set_wt(engine.record_dsx_wiretap_packet, is_enabled=engine.is_wiretap_enabled)
    app[APP_CSRF_TOKEN_KEY] = secrets.token_urlsafe(32)
    app[APP_WS_CLIENTS_KEY] = set()
    app[APP_WS_BROADCASTER_KEY] = _WsBroadcaster(engine, dsx_server)
    app.on_shutdown.append(_close_active_websockets)
    app.router.add_get("/", _handle_index)
    app.router.add_get("/favicon.ico", _handle_favicon)
    app.router.add_get("/static/{filename:.+}", _handle_static)
    app.router.add_get("/ws", _handle_ws)
    app.router.add_get("/api/state", _handle_state)
    app.router.add_get("/api/doctor", _handle_doctor)
    app.router.add_get("/api/profiles", _handle_profiles)
    app.router.add_post("/api/profiles/select", _handle_profile_select)
    app.router.add_post("/api/profiles/save", _handle_profile_save)
    app.router.add_post("/api/triggers", _handle_trigger_apply)
    app.router.add_post("/api/output", _handle_output_apply)
    app.router.add_post("/api/recorder/start", _handle_recorder_start)
    app.router.add_post("/api/recorder/stop", _handle_recorder_stop)
    app.router.add_post("/api/recorder/replay", _handle_recorder_replay)
    app.router.add_get("/api/recorder/export", _handle_recorder_export)
    app.router.add_post("/api/recorder/import", _handle_recorder_import)
    app.router.add_post("/api/dsx/test", _handle_dsx_test)
    app.router.add_post("/api/mock/input", _handle_mock_input)
    register_live_routes(app)
    register_feature_routes(app, static_dir_fn=_active_static_dir)
    register_fw2_routes(app)
    register_fw3_routes(app)
    _wire_catalog_services(
        app, engine, mod_catalog=mod_catalog, mod_downloader=mod_downloader,
        mod_installer=mod_installer, catalog_manager=catalog_manager,
    )
    return app
