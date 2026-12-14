"""Local-only aiohttp REST + WebSocket server for DualSense Workbench (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import functools
import json
import logging
import pathlib
import secrets
import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal

from aiohttp import WSCloseCode, WSMsgType, web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_catalog as routes_catalog
import dualsense_bridge.web.routes_easy as routes_easy
import dualsense_bridge.web.routes_features as routes_features
import dualsense_bridge.web.routes_fw2 as routes_fw2
import dualsense_bridge.web.routes_fw3 as routes_fw3
import dualsense_bridge.web.routes_live as routes_live
import dualsense_bridge.web.routes_mods as routes_mods
from dualsense_bridge.core import catalog_sync, game_detector, profiles, recorder
from dualsense_bridge.core import engine as _eng
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.mods import catalog, downloader, dsx_udp, installer
from dualsense_bridge.paths import is_frozen, static_dir
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS, UnsafeTriggerOpcodeError

_LOGGER = logging.getLogger(__name__)
STATIC_DIR = static_dir()
MAX_WS_CLIENTS = 32
_WS_SEND_TIMEOUT_S = 1.0
_WS_CLOSE_TIMEOUT_S, _WS_MAX_MSG_BYTES = 2.0, 4096
_WS_PING_MIN_INTERVAL_S, _MAX_DSX_UDP_BYTES = 0.1, 65_535
_STRICT_CFG = ConfigDict(frozen=True, extra="forbid")

_RECORDING_ALLOWED_KEYS: frozenset[str] = frozenset({"name", "frames"})
_RECORDING_FRAME_KEYS: frozenset[str] = frozenset({
    "offset_ms", "left_trigger", "right_trigger", "motor_left", "motor_right",
    "lightbar_rgb", "note",
})
_API_400_ERRORS = (
    ValidationError, UnsafeTriggerOpcodeError, ValueError, UnicodeDecodeError, RecursionError,
)
validate_profile_dict_strict = routes_catalog.validate_profile_dict_strict


def _safe_nonblank(field_name: str, max_len: int) -> Callable[[Any], str]:
    return functools.partial(
        _hu.validate_safe_text,
        field_name=field_name, min_len=1, max_len=max_len, require_non_blank=True,
    )


def _val_non_null_triggers(data: dict[str, Any], prefix: str = "") -> None:
    for key in ("left_trigger", "right_trigger"):
        if key in data:
            if data[key] is None:
                raise ValueError(f"{prefix}{key} must not be null")
            _hu.validate_trigger_dict_strict(data[key])


def _validate_recording_frame_dict(frame: Any, idx: int) -> None:
    if not isinstance(frame, dict):
        raise ValueError(f"frames[{idx}] must be a JSON object")
    _hu.reject_unknown_keys(frame, _RECORDING_FRAME_KEYS, f"frames[{idx}]")
    _hu.strict_int(frame.get("offset_ms"), field_name=f"frames[{idx}].offset_ms")
    _hu.check_present_ints(frame, ("motor_left", "motor_right"), optional=False)
    _val_non_null_triggers(frame, prefix=f"frames[{idx}].")
    if "lightbar_rgb" in frame:
        _hu.validate_rgb_strict(frame["lightbar_rgb"])
    if "note" in frame:
        _hu.validate_safe_text(frame["note"], field_name=f"frames[{idx}].note", max_len=240)


def validate_recording_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/recorder/import payloads before TriggerRecording."""
    _hu.reject_unknown_keys(data, _RECORDING_ALLOWED_KEYS, "recording")
    _safe_nonblank("name", 64)(data.get("name"))
    if "frames" in data:
        frames = data["frames"]
        if not isinstance(frames, list) or len(frames) > 5000:
            raise ValueError("frames must be a list of at most 5000 recording frames")
        for idx, frame in enumerate(frames):
            _validate_recording_frame_dict(frame, idx)
    return data


def _dsx_stats_for(
    eng: _eng.DualSenseWorkbenchEngine | None, dsx: dsx_udp.DsxUdpServer | None
) -> dict[str, Any]:
    if dsx is not None:
        return dsx.get_stats()
    ttl = eng.get_dsx_ttl_seconds() if (
        eng is not None and hasattr(eng, "get_dsx_ttl_seconds")) else 5.0
    return {"running": False, "ttl_seconds": ttl, "sticky_ttl": ttl == 0.0}
def _serialize_telemetry_frame(
    snap: dict[str, Any], dsx: dsx_udp.DsxUdpServer | None,
    eng: _eng.DualSenseWorkbenchEngine | None = None,
) -> str:
    data = dict(snap)
    data["dsx_udp"] = _dsx_stats_for(eng, dsx)
    return json.dumps({"type": "telemetry", "data": data}, separators=(",", ":"), allow_nan=False)
async def _close_ws(
    ws: web.WebSocketResponse, *, code: WSCloseCode = WSCloseCode.GOING_AWAY,
    message: bytes = b"Server shutdown", close_timeout: float = _WS_CLOSE_TIMEOUT_S,
    transport: asyncio.BaseTransport | None = None,
) -> None:
    if ws.closed or not ws.prepared:
        return
    with contextlib.suppress(Exception):
        await asyncio.wait_for(ws.close(code=code, message=message), timeout=close_timeout)
    if not ws.closed and transport is not None:
        with contextlib.suppress(Exception):
            if isinstance(transport, asyncio.WriteTransport):
                transport.abort()
            transport.close()
@dataclasses.dataclass(slots=True)
class _WsClientSlot:
    """Per-client 1-slot coalescing writer state for non-blocking WS fan-out."""
    ws: web.WebSocketResponse
    transport: asyncio.BaseTransport | None
    latest: str | None = None
    pending_pong: bool = False
    wake: asyncio.Event = dataclasses.field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
def _next_slot_payload(slot: _WsClientSlot) -> str | None:
    if slot.pending_pong:
        slot.pending_pong = False
        return "pong"
    payload, slot.latest = slot.latest, None
    return payload
class _WsBroadcaster:
    """Single-serialization non-blocking fan-out broadcaster sharing one engine subscription."""
    def __init__(
        self, engine: _eng.DualSenseWorkbenchEngine, dsx: dsx_udp.DsxUdpServer | None
    ) -> None:
        self._engine, self._dsx = engine, dsx
        self._slots: dict[web.WebSocketResponse, _WsClientSlot] = {}
        self._queue: asyncio.Queue[dict[str, Any]] | None = None
        self._task: asyncio.Task[None] | None = None
        self._closing: bool = False
        self._bg_tasks: set[asyncio.Task[None]] = set()
    @property
    def is_closing(self) -> bool:
        return self._closing
    @property
    def _ready_clients(self) -> set[web.WebSocketResponse]:
        return set(self._slots)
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
        if ws not in self._slots:
            slot = _WsClientSlot(ws, transport)
            slot.task = asyncio.create_task(self._client_writer(slot))
            self._track_bg_task(slot.task)
            self._slots[ws] = slot
        if self._queue is None:
            self._queue = self._engine.subscribe()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._fanout_loop())
            self._track_bg_task(self._task)
        return True
    def _drop_slot(self, ws: web.WebSocketResponse, *, cancel_writer: bool) -> None:
        slot = self._slots.pop(ws, None)
        t = slot.task if slot is not None else None
        if cancel_writer and t is not None and not t.done() and t is not asyncio.current_task():
            t.cancel()
        if not self._slots:
            self._stop_background()
    def unregister(self, ws: web.WebSocketResponse) -> None:
        self._drop_slot(ws, cancel_writer=True)
    def _stop_background(self) -> None:
        task, self._task = self._task, None
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()
        if self._queue is not None:
            self._engine.unsubscribe(self._queue)
            self._queue = None
    async def stop(self) -> None:
        self._closing = True
        slots = list(self._slots.values())
        self._slots.clear()
        for slot in slots:
            if slot.task is not None and not slot.task.done():
                slot.task.cancel()
        self._stop_background()
        while self._bg_tasks:
            pending = list(self._bg_tasks)
            self._bg_tasks.clear()
            await asyncio.gather(*pending, return_exceptions=True)
        self._queue = None
    def _evict_slot(self, slot: _WsClientSlot, code: WSCloseCode, message: bytes) -> None:
        self._drop_slot(slot.ws, cancel_writer=False)
        if self._closing:
            return
        coro = _close_ws(
            slot.ws, code=code, message=message,
            close_timeout=_WS_SEND_TIMEOUT_S, transport=slot.transport)
        self._track_bg_task(asyncio.create_task(coro))
    def enqueue_pong(self, ws: web.WebSocketResponse) -> bool:
        if self._closing or ws.closed or not ws.prepared or (slot := self._slots.get(ws)) is None:
            return False
        slot.pending_pong = True
        slot.wake.set()
        return True
    async def _send_slot_payload(self, slot: _WsClientSlot, payload: str) -> bool:
        try:
            await asyncio.wait_for(slot.ws.send_str(payload), timeout=_WS_SEND_TIMEOUT_S)
            return True
        except TimeoutError:
            self._evict_slot(slot, WSCloseCode.POLICY_VIOLATION, b"Slow consumer")
            return False
        except Exception:
            self._evict_slot(slot, WSCloseCode.GOING_AWAY, b"Send failed")
            return False
    async def _client_writer(self, slot: _WsClientSlot) -> None:
        ws = slot.ws
        while not self._closing and self._slots.get(ws) is slot:
            if not slot.pending_pong and slot.latest is None:
                await slot.wake.wait()
                slot.wake.clear()
            payload = _next_slot_payload(slot)
            if payload is None or ws.closed or not ws.prepared:
                continue
            if not await self._send_slot_payload(slot, payload):
                return
    def _broadcast_snapshot(self, snap: dict[str, Any]) -> None:
        targets = [s for s in self._slots.values() if not s.ws.closed and s.ws.prepared]
        if not targets:
            return
        try:
            payload = _serialize_telemetry_frame(snap, self._dsx, self._engine)
        except Exception as exc:
            _LOGGER.warning("Skipping telemetry WS frame: %s", _hu.sanitize_error_message(exc))
            return
        for slot in targets:
            slot.latest = payload
            slot.wake.set()
    async def _fanout_loop(self) -> None:
        queue = self._queue
        if queue is None:
            return
        try:
            while not self._closing and self._slots and self._queue is queue:
                self._broadcast_snapshot(await queue.get())
        finally:
            is_self = self._task is asyncio.current_task()
            if (is_self or not self._slots or self._closing) and self._queue is queue:
                self._stop_background()


@dataclasses.dataclass(frozen=True, slots=True)
class _ShutdownHook:
    callback: Callable[[], Any]


APP_DSX_KEY = routes_live.APP_DSX_KEY
APP_WS_CLIENTS_KEY: web.AppKey[set[web.WebSocketResponse]] = web.AppKey("ws_clients", set)
APP_WS_TRANSPORTS_KEY: web.AppKey[dict[web.WebSocketResponse, asyncio.BaseTransport]] = web.AppKey(
    "ws_transports", dict
)
APP_WS_BROADCASTER_KEY: web.AppKey[_WsBroadcaster] = web.AppKey("ws_broadcaster", _WsBroadcaster)
APP_SHUTDOWN_CALLBACK_KEY: web.AppKey[_ShutdownHook] = web.AppKey(
    "shutdown_callback", _ShutdownHook
)


class TriggerApplyRequest(BaseModel):
    model_config = _STRICT_CFG
    side: Annotated[Literal["left", "right"], BeforeValidator(_hu.strict_str)]
    trigger: _hu.StrictTrigger


class ManualOutputRequest(BaseModel):
    model_config = _STRICT_CFG
    clear_override: _hu.StrictBool = False
    lightbar_rgb: _hu.StrictRgb = None
    motor_left: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    motor_right: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    player_leds: _hu.StrictOptInt = Field(default=None, ge=0, le=31)
    mute_led: _hu.StrictOptInt = Field(default=None, ge=0, le=2)
    preserve_audio_haptics: _hu.StrictOptBool = None
    speaker_volume: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    headphone_volume: _hu.StrictOptInt = Field(default=None, ge=0, le=127)
    mic_volume: _hu.StrictOptInt = Field(default=None, ge=0, le=64)
    audio_control: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    audio_control2: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    led_brightness: _hu.StrictOptInt = Field(default=None, ge=0, le=2)
    motor_power_reduction: _hu.StrictOptInt = Field(default=None, ge=0, le=255)

    @model_validator(mode="after")
    def _val_clear_exclusive(self) -> ManualOutputRequest:
        others = (n for n in self.__class__.model_fields if n != "clear_override")
        if self.clear_override and any(getattr(self, n) is not None for n in others):
            raise ValueError("clear_override cannot be combined with other output fields")
        return self


class ProfileSelectRequest(BaseModel):
    model_config = _STRICT_CFG
    profile_id: Annotated[str, BeforeValidator(_safe_nonblank("profile_id", 48))]


class MockInputRequest(BaseModel):
    model_config = _STRICT_CFG
    lx: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    ly: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    rx: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    ry: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    l2: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    r2: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    buttons_0: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    buttons_1: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    dpad: _hu.StrictOptInt = Field(default=None, ge=0, le=8)
    battery_percent: _hu.StrictOptInt = Field(default=None, ge=0, le=100)


class RecordingStartRequest(BaseModel):
    model_config = _STRICT_CFG
    name: Annotated[str, BeforeValidator(_safe_nonblank("name", 64))] = "trigger_session"


class RecordingReplayRequest(BaseModel):
    model_config = _STRICT_CFG
    speed: _hu.StrictFloat = Field(default=1.0, ge=0.1, le=10.0)


_RouteHandler = Callable[[web.Request], Awaitable[web.StreamResponse]]


def _eng_of(request: web.Request) -> _eng.DualSenseWorkbenchEngine:
    return request.app[routes_live.APP_ENGINE_KEY]


def _api_route(fn: Callable[[web.Request], Awaitable[Any]]) -> _RouteHandler:
    async def _wrapped(request: web.Request) -> web.StreamResponse:
        try:
            res = await fn(request)
        except _API_400_ERRORS as exc:
            return _hu.error_response_for(exc, status=400)
        except (OSError, RuntimeError) as exc:
            return _hu.error_response_for(exc, status=503)
        if isinstance(res, web.StreamResponse):
            return res
        return _hu.strict_json_response({"ok": True, "data": res})

    return _wrapped


def _active_static_dir() -> pathlib.Path:
    return static_dir() if is_frozen() else STATIC_DIR


def _static_handler(filename: str | None = None) -> _RouteHandler:
    async def _serve(request: web.Request) -> web.StreamResponse:
        name = filename if filename is not None else request.match_info["filename"]
        return await asyncio.to_thread(_hu.safe_static_file_response, _active_static_dir(), name)

    return _serve


async def _handle_state(request: web.Request) -> web.Response:
    eng, dsx = _eng_of(request), request.app.get(APP_DSX_KEY)
    try:
        snap = await asyncio.to_thread(eng.get_snapshot)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    snap["dsx_udp"] = _dsx_stats_for(eng, dsx)
    snap["csrf_token"] = request.app[_hu.APP_CSRF_TOKEN_KEY]
    return _hu.strict_json_response(
        {"ok": True, "data": snap}, headers={"Cache-Control": "no-store"})
@_api_route
async def _handle_shutdown(request: web.Request) -> Any:
    await _hu.require_empty_json_object(request)
    hook = request.app.get(APP_SHUTDOWN_CALLBACK_KEY)
    if hook is None:
        return _hu.error_json("Graceful shutdown is not enabled", status=503)
    asyncio.get_running_loop().call_soon(hook.callback)
    return {"shutting_down": True}
@_api_route
async def _handle_doctor(request: web.Request) -> dict[str, Any]:
    eng, dsx = _eng_of(request), request.app.get(APP_DSX_KEY)
    mgr = request.app.get(routes_catalog.APP_CATALOG_MANAGER_KEY)
    own_port = dsx.bound_port if (dsx is not None and dsx.is_running) else None
    games = mgr.games if mgr is not None else game_detector.GAME_CATALOG
    hid_blk = bool(eng.is_hid_open_blocked()) if hasattr(eng, "is_hid_open_blocked") else False
    return (await asyncio.to_thread(
        run_diagnostics, own_dsx_port=own_port, catalog_games=games,
        dongle_telemetry=getattr(eng, "dongle_telemetry", None), hid_open_blocked=hid_blk,
    )).to_dict()


def _profile_origin_safe(eng: _eng.DualSenseWorkbenchEngine, profile_id: str) -> str:
    fn = getattr(eng, "profile_origin", None)
    return str(fn(profile_id)) if callable(fn) else "custom"


def _build_profiles_payload(
    eng: _eng.DualSenseWorkbenchEngine, mgr: catalog_sync.CatalogManager | None
) -> dict[str, Any]:
    tcm = profiles.TriggerConfigModel.from_effect
    profs = [
        {**p.model_dump(), "origin": _profile_origin_safe(eng, p.id)} for p in eng.list_profiles()
    ]
    presets = {k: tcm(e).model_dump() for k, e in TRIGGER_PRESETS.items()}
    raw_games = game_detector.GAME_CATALOG
    games = mgr.list_games_dicts() if mgr is not None else [g.to_dict() for g in raw_games]
    data: dict[str, Any] = {"profiles": profs, "trigger_presets": presets, "games": games}
    if mgr is not None:
        data["catalog_status"] = mgr.get_status()
    return data


@_api_route
async def _handle_profiles(request: web.Request) -> dict[str, Any]:
    mgr = request.app.get(routes_catalog.APP_CATALOG_MANAGER_KEY)
    return await asyncio.to_thread(_build_profiles_payload, _eng_of(request), mgr)


@_api_route
async def _handle_profile_select(request: web.Request) -> Any:
    eng = _eng_of(request)
    req = ProfileSelectRequest.model_validate(await _hu.parse_json_object(request))
    try:
        profile = await asyncio.to_thread(eng.select_profile, req.profile_id)
    except KeyError as exc:
        return _hu.error_response_for(exc, status=404)
    await asyncio.to_thread(eng.persist_default_profile, profile.id)
    return profile.model_dump()


@_api_route
async def _handle_profile_save(request: web.Request) -> dict[str, Any]:
    eng = _eng_of(request)
    body = validate_profile_dict_strict(await _hu.parse_json_object(request))
    prof = profiles.ProfileConfigModel.model_validate(body)
    saved = await asyncio.to_thread(eng.save_custom_profile, prof)
    return {**saved.model_dump(), "origin": _profile_origin_safe(eng, saved.id)}


@_api_route
async def _handle_trigger_apply(request: web.Request) -> dict[str, Any]:
    eng = _eng_of(request)
    req = TriggerApplyRequest.model_validate(await _hu.parse_json_object(request))
    eff = req.trigger.to_effect()
    wire = await asyncio.to_thread(eng.apply_trigger, req.side, eff, source="MANUAL_LAB")
    snap = await asyncio.to_thread(eng.get_snapshot)
    arb = snap.get("arbitration", {}) if isinstance(snap, dict) else {}
    if isinstance(arb, dict) and str(arb.get("label", "")).startswith("easy:"):
        await asyncio.to_thread(eng.apply_manual_command, OutputCommand(), label="manual_lab")
    return {"wire_hex": wire.hex(), "curve": eff.sample_force_curve()}


def _build_manual_output(req: ManualOutputRequest) -> tuple[OutputCommand, bool, bool | None]:
    rumble = req.motor_left is not None or req.motor_right is not None
    br = req.led_brightness
    led_br = LedBrightness(br) if br is not None else LedBrightness.HIGH
    cmd = OutputCommand(
        lightbar_rgb=req.lightbar_rgb, motor_left=req.motor_left or 0,
        motor_right=req.motor_right or 0, enable_rumble=rumble,
        preserve_audio_haptics=req.preserve_audio_haptics, player_leds=req.player_leds,
        led_brightness=led_br,
        mute_led=MuteLedMode(req.mute_led) if req.mute_led is not None else None,
        speaker_volume=req.speaker_volume, headphone_volume=req.headphone_volume,
        mic_volume=req.mic_volume, audio_control=req.audio_control,
        audio_control2=req.audio_control2, motor_power_reduction=req.motor_power_reduction,
    )
    explicit: bool | None = (
        True if br is not None else (False if req.player_leds is not None else None)
    )
    return cmd, rumble, explicit


@_api_route
async def _handle_output_apply(request: web.Request) -> dict[str, Any]:
    eng = _eng_of(request)
    req = ManualOutputRequest.model_validate(await _hu.parse_json_object(request))
    if req.clear_override:
        return {"wire_hex": (await asyncio.to_thread(eng.clear_manual_override)).hex()}
    cmd, rumble, explicit = _build_manual_output(req)
    wire = await asyncio.to_thread(eng.apply_manual_command, cmd, explicit_led_brightness=explicit)
    if rumble:
        await asyncio.to_thread(
            eng.run_haptics_pipeline, [], rumble_left=cmd.motor_left, rumble_right=cmd.motor_right
        )
    return {"wire_hex": wire.hex()}


@_api_route
async def _handle_recorder_start(request: web.Request) -> dict[str, Any]:
    req = RecordingStartRequest.model_validate(await _hu.parse_json_object(request))
    return await asyncio.to_thread(_eng_of(request).start_recording, req.name)
@_api_route
async def _handle_recorder_stop(request: web.Request) -> dict[str, Any]:
    await _hu.require_empty_json_object(request)
    return (await asyncio.to_thread(_eng_of(request).stop_recording)).model_dump()
@_api_route
async def _handle_recorder_replay(request: web.Request) -> dict[str, Any]:
    req = RecordingReplayRequest.model_validate(await _hu.parse_json_object(request))
    return {"frames_played": await _eng_of(request).replay_recording(speed=req.speed)}
@_api_route
async def _handle_recorder_export(request: web.Request) -> Any:
    rec = await asyncio.to_thread(_eng_of(request).get_last_recording)
    if rec is None:
        return _hu.error_json("No recording available to export", status=404)
    return rec.model_dump()
def _validate_and_load_recording(
    eng: _eng.DualSenseWorkbenchEngine, body: dict[str, Any]
) -> dict[str, Any]:
    rec = recorder.TriggerRecording.model_validate(body)
    for frame in rec.frames:
        frame.to_output_command()
    return eng.load_recording(rec).model_dump()
@_api_route
async def _handle_recorder_import(request: web.Request) -> dict[str, Any]:
    body = validate_recording_dict_strict(await _hu.parse_json_object(request))
    return await asyncio.to_thread(_validate_and_load_recording, _eng_of(request), body)
@_api_route
async def _handle_dsx_test(request: web.Request) -> Any:
    dsx = request.app.get(APP_DSX_KEY)
    if dsx is None:
        return _hu.error_json("DSX UDP server is disabled", status=400)
    raw = json.dumps(await _hu.parse_json_object(request), allow_nan=False).encode("utf-8")
    if len(raw) > _MAX_DSX_UDP_BYTES:
        raise ValueError("DSX payload exceeds 65535-byte UDP datagram limit")
    reply = await asyncio.to_thread(dsx.handle_datagram, raw, ("127.0.0.1", 0))
    stats = dsx.get_stats()
    try:
        decoded_reply = json.loads(reply.decode("utf-8")) if reply else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return _hu.error_json("Malformed DSX UDP response", status=503)
    return {"stats": stats, "reply": decoded_reply}
def _is_explicit_mock_active(eng: _eng.DualSenseWorkbenchEngine) -> bool:
    if not eng.is_mock:
        return False
    snap = eng.get_snapshot()
    return bool(snap.get("is_mock")) and bool(snap.get("explicit_mock"))
def _apply_mock_input_and_snapshot(eng: _eng.DualSenseWorkbenchEngine, upd: dict[str, Any]) -> Any:
    with _hu.MOCK_STATE_LOCK:
        if not _is_explicit_mock_active(eng):
            raise ValueError("Mock input controls are only active in --mock mode")
        eng.set_mock_input(**upd)
        return eng.get_snapshot()["input"]
@_api_route
async def _handle_mock_input(request: web.Request) -> Any:
    eng = _eng_of(request)
    if not await asyncio.to_thread(_is_explicit_mock_active, eng):
        return _hu.error_json("Mock input controls are only active in --mock mode", status=400)
    upd = MockInputRequest.model_validate(await _hu.parse_json_object(request)).model_dump(
        exclude_none=True)
    return await asyncio.to_thread(_apply_mock_input_and_snapshot, eng, upd)


async def _send_ws_text(ws: web.WebSocketResponse, payload: str) -> bool:
    try:
        await asyncio.wait_for(ws.send_str(payload), timeout=_WS_SEND_TIMEOUT_S)
    except (TimeoutError, ConnectionResetError, RuntimeError, OSError):
        return False
    return True
async def _ws_session_body(
    ws: web.WebSocketResponse, eng: _eng.DualSenseWorkbenchEngine, dsx: dsx_udp.DsxUdpServer | None,
    broadcaster: _WsBroadcaster, transport: asyncio.BaseTransport | None = None,
) -> None:
    snap = await asyncio.to_thread(eng.get_snapshot)
    try:
        initial_payload: str | None = _serialize_telemetry_frame(snap, dsx, eng)
    except Exception as exc:
        _LOGGER.warning("Skipping initial telemetry WS frame: %s", _hu.sanitize_error_message(exc))
        initial_payload = None
    if initial_payload is not None and not await _send_ws_text(ws, initial_payload):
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
        if not broadcaster.enqueue_pong(ws):
            break
async def _run_ws_session(
    ws: web.WebSocketResponse, eng: _eng.DualSenseWorkbenchEngine, dsx: dsx_udp.DsxUdpServer | None,
    broadcaster: _WsBroadcaster, transport: asyncio.BaseTransport | None = None,
) -> None:
    try:
        await _ws_session_body(ws, eng, dsx, broadcaster, transport=transport)
    except Exception as exc:
        _LOGGER.warning("WebSocket session fault: %s", _hu.sanitize_error_message(exc))
        await _close_ws(
            ws, code=WSCloseCode.INTERNAL_ERROR, message=b"Internal error",
            close_timeout=_WS_SEND_TIMEOUT_S, transport=transport)
async def _handle_ws(request: web.Request) -> web.StreamResponse:
    ws_clients, ws_transports = request.app[APP_WS_CLIENTS_KEY], request.app[APP_WS_TRANSPORTS_KEY]
    broadcaster = request.app[APP_WS_BROADCASTER_KEY]
    if broadcaster.is_closing:
        return _hu.error_json("Server is shutting down", status=503)
    if len(ws_clients) >= MAX_WS_CLIENTS:
        return _hu.error_json("Too many concurrent WebSocket clients", status=503)
    ws = web.WebSocketResponse(heartbeat=20.0, max_msg_size=_WS_MAX_MSG_BYTES, compress=False)
    ws_clients.add(ws)
    if request.transport is not None:
        ws_transports[ws] = request.transport
    try:
        await ws.prepare(request)
        if broadcaster.is_closing:
            await _close_ws(ws, transport=request.transport)
            return ws
        await _run_ws_session(
            ws, _eng_of(request), request.app.get(APP_DSX_KEY),
            broadcaster, transport=request.transport)
    finally:
        broadcaster.unregister(ws)
        ws_transports.pop(ws, None)
        ws_clients.discard(ws)
    return ws
async def _close_active_websockets(app: web.Application) -> None:
    await app[APP_WS_BROADCASTER_KEY].stop()
    ws_clients, ws_tx = app[APP_WS_CLIENTS_KEY], app[APP_WS_TRANSPORTS_KEY]
    clients = list(ws_clients)
    if clients:
        coros = (_close_ws(ws, transport=ws_tx.get(ws)) for ws in clients)
        await asyncio.gather(*coros, return_exceptions=True)
def _wire_catalog_services(
    app: web.Application, eng: _eng.DualSenseWorkbenchEngine, *,
    mod_catalog: catalog.ModCatalog | None, mod_downloader: downloader.ModDownloader | None,
    mod_installer: installer.ModInstaller | None,
    catalog_manager: catalog_sync.CatalogManager | None,
) -> None:
    cat, mgr = mod_catalog or catalog.ModCatalog(), catalog_manager or catalog_sync.CatalogManager()
    sync_mods = catalog_manager is not None or mod_catalog is None
    mgr.attach_listeners(
        on_games_changed=eng.reload_game_catalog,
        on_mods_changed=cat.update_entries if sync_mods else None)
    if sync_mods:
        eng.reload_game_catalog(mgr.games)
        cat.update_entries(mgr.mods)
    routes_catalog.register_catalog_routes(app, mgr)
    routes_mods.register_mod_routes(
        app, catalog=cat, downloader=mod_downloader, installer=mod_installer)
_GET_ROUTES: tuple[tuple[str, _RouteHandler], ...] = (
    ("/", _static_handler("index.html")), ("/favicon.ico", _static_handler("favicon.svg")),
    ("/static/{filename:.+}", _static_handler()), ("/ws", _handle_ws),
    ("/api/state", _handle_state), ("/api/doctor", _handle_doctor),
    ("/api/profiles", _handle_profiles), ("/api/recorder/export", _handle_recorder_export))
_POST_ROUTES: tuple[tuple[str, _RouteHandler], ...] = (
    ("/api/profiles/select", _handle_profile_select), ("/api/profiles/save", _handle_profile_save),
    ("/api/triggers", _handle_trigger_apply), ("/api/output", _handle_output_apply),
    ("/api/recorder/start", _handle_recorder_start), ("/api/recorder/stop", _handle_recorder_stop),
    ("/api/recorder/replay", _handle_recorder_replay),
    ("/api/recorder/import", _handle_recorder_import),
    ("/api/dsx/test", _handle_dsx_test), ("/api/mock/input", _handle_mock_input),
    ("/api/shutdown", _handle_shutdown))
def create_web_app(
    engine: _eng.DualSenseWorkbenchEngine, dsx_server: dsx_udp.DsxUdpServer | None = None, *,
    mod_catalog: catalog.ModCatalog | None = None,
    mod_downloader: downloader.ModDownloader | None = None,
    mod_installer: installer.ModInstaller | None = None,
    catalog_manager: catalog_sync.CatalogManager | None = None,
    on_shutdown_request: Callable[[], Any] | None = None,
) -> web.Application:
    """Construct the configured local-only aiohttp Web Application."""
    app = web.Application(middlewares=[_hu._security_middleware])
    app[routes_live.APP_ENGINE_KEY] = engine
    if on_shutdown_request is not None:
        app[APP_SHUTDOWN_CALLBACK_KEY] = _ShutdownHook(on_shutdown_request)
    if dsx_server is not None:
        app[APP_DSX_KEY] = dsx_server
        if callable(set_wt := getattr(dsx_server, "set_wiretap_callback", None)):
            set_wt(engine.record_dsx_wiretap_packet, is_enabled=engine.is_wiretap_enabled)
        engine.bind_dsx_server(dsx_server)
    app[_hu.APP_CSRF_TOKEN_KEY] = secrets.token_urlsafe(32)
    app[APP_WS_CLIENTS_KEY], app[APP_WS_TRANSPORTS_KEY] = set(), {}
    app[APP_WS_BROADCASTER_KEY] = _WsBroadcaster(engine, dsx_server)
    app.on_shutdown.append(_close_active_websockets)
    for path, fn in _GET_ROUTES:
        app.router.add_get(path, fn)
    for path, fn in _POST_ROUTES:
        app.router.add_post(path, fn)
    routes_live.register_live_routes(app)
    routes_features.register_feature_routes(app, static_dir_fn=_active_static_dir)
    routes_fw2.register_fw2_routes(app)
    routes_fw3.register_fw3_routes(app)
    _wire_catalog_services(
        app, engine, mod_catalog=mod_catalog, mod_downloader=mod_downloader,
        mod_installer=mod_installer, catalog_manager=catalog_manager)
    routes_easy.register_easy_routes(app)
    return app
