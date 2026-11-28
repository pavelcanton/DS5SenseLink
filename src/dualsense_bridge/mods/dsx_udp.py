"""DSX v2 + v3.1+ Legacy UDP mod bridge (default 127.0.0.1:6969, Types 0..11).

NOTE: Proprietary `\\\\.\\pipe\\DSX.Mod.v1` pins Steam DSX's Authenticode certificate thumbprint
(0691743431BBA4BA653CFC51DB5AD257134B7FE3). This module implements the open DSX Legacy UDP
protocol with strict Pydantic schema validation, size limits, and Trigger Opcode Firewall.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import ipaddress
import json
import logging
import math
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.downloader import scrub_windows_paths
from dualsense_bridge.protocol.constants import MuteLedMode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    TriggerSide,
    UnsafeTriggerOpcodeError,
    validate_trigger_opcode,
)

MAX_UDP_PACKET_BYTES: int = 65_535
DEFAULT_DSX_UDP_PORT: int = 6969
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LOGGER = logging.getLogger(__name__)


class DsxInstructionType(IntEnum):
    """Open Paliverse/DSX Legacy UDP Instruction types (v2 + v3.1+)."""

    INVALID = 0
    TRIGGER_UPDATE = 1
    RGB_UPDATE = 2
    PLAYER_LED = 3
    TRIGGER_THRESHOLD = 4
    MIC_LED = 5
    PLAYER_LED_NEW_REVISION = 6
    RESET_TO_USER_SETTINGS = 7
    RUMBLE_UPDATE = 8
    HAPTIC_FEEDBACK = 9
    AUDIO_PLAY_BASE64 = 10
    GET_CONTROLLER_STATUS = 11


class DsxTriggerMode(IntEnum):
    """Standard DSX TriggerMode enum indices."""

    NORMAL = 0
    GAMECUBE = 1
    VERY_SOFT = 2
    SOFT = 3
    HARD = 4
    VERY_HARD = 5
    HARDEST = 6
    RIGID = 7
    VIBRATE_TRIGGER = 8
    CHOPPY = 9
    MEDIUM = 10
    VIBRATE_TRIGGER_PULSE = 11
    CUSTOM_TRIGGER_VALUE = 12
    RESISTANCE = 13
    BOW = 14
    GALLOPING = 15
    SEMI_AUTOMATIC_GUN = 16
    AUTOMATIC_GUN = 17
    MACHINE = 18


_NEW_REV_PLAYER_LEDS: dict[int, int] = {
    0: 0x04,  # One (center)
    1: 0x0A,  # Two
    2: 0x15,  # Three
    3: 0x1B,  # Four
    4: 0x1F,  # Five (all)
    5: 0x00,  # Off
}

# DSX MicLED enum: 0=On, 1=Pulse, 2=Off -> hardware MuteLedMode: 0=Off, 1=On, 2=Pulse
_DSX_MIC_LED_MAP: dict[int, MuteLedMode] = {
    0: MuteLedMode.ON,
    1: MuteLedMode.PULSE,
    2: MuteLedMode.OFF,
}


class DsxInstructionModel(BaseModel):
    """Single validated DSX UDP instruction."""

    model_config = ConfigDict(frozen=True)

    type: int = Field(ge=0, le=11)
    parameters: list[Any] = Field(default_factory=list, max_length=32)


class DsxPacketModel(BaseModel):
    """Validated DSX UDP packet envelope."""

    model_config = ConfigDict(frozen=True)

    instructions: list[DsxInstructionModel] = Field(default_factory=list, max_length=64)


@dataclass(frozen=True, slots=True)
class DsxProcessResult:
    """Outcome of applying a single DSX UDP packet."""

    applied_count: int
    blocked_opcodes: int
    errors: tuple[str, ...]
    status_reply: dict[str, Any] | None = None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token}")


def _as_int(params: list[Any], idx: int, default: int = 0) -> int:
    if idx >= len(params):
        return default
    val = params[idx]
    if isinstance(val, float) and not math.isfinite(val):
        raise ValueError(f"Non-finite numeric parameter at index {idx}: {val!r}")
    return int(val)


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


_DSX_PRESET_TRIGGERS: dict[int, TriggerEffect] = {
    DsxTriggerMode.NORMAL: TriggerEffect(mode="off"),
    DsxTriggerMode.GAMECUBE: TriggerEffect(mode="weapon", position=4, end_position=6, strength=5),
    DsxTriggerMode.VERY_SOFT: TriggerEffect(mode="weapon", position=2, end_position=3, strength=1),
    DsxTriggerMode.SOFT: TriggerEffect(mode="weapon", position=2, end_position=4, strength=2),
    DsxTriggerMode.MEDIUM: TriggerEffect(mode="weapon", position=2, end_position=5, strength=4),
    DsxTriggerMode.HARD: TriggerEffect(mode="weapon", position=2, end_position=6, strength=6),
    DsxTriggerMode.VERY_HARD: TriggerEffect(mode="weapon", position=2, end_position=7, strength=7),
    DsxTriggerMode.HARDEST: TriggerEffect(mode="weapon", position=2, end_position=8, strength=8),
    DsxTriggerMode.RIGID: TriggerEffect(mode="feedback", position=0, strength=8),
    DsxTriggerMode.CHOPPY: TriggerEffect(mode="vibration", position=1, strength=5, frequency=12),
    DsxTriggerMode.VIBRATE_TRIGGER_PULSE: TriggerEffect(
        mode="vibration", position=2, strength=7, frequency=35
    ),
}


def _build_bow(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 1), 0, 7)
    e = _clamp(_as_int(extra, 1, s + 2), s + 1, 8)
    return TriggerEffect(
        mode="bow",
        position=s,
        end_position=e,
        strength=_clamp(_as_int(extra, 2, 5), 1, 8),
        snap_force=_clamp(_as_int(extra, 3, 6), 1, 8),
    )


def _build_galloping(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 1), 0, 8)
    e = _clamp(_as_int(extra, 1, s + 2), s + 1, 9)
    f1 = _clamp(_as_int(extra, 2, 2), 0, 6)
    return TriggerEffect(
        mode="galloping",
        position=s,
        end_position=e,
        first_foot=f1,
        second_foot=_clamp(_as_int(extra, 3, f1 + 1), f1 + 1, 7),
        frequency=_clamp(_as_int(extra, 4, 8), 1, 255),
    )


def _build_machine(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 1), 0, 8)
    return TriggerEffect(
        mode="machine",
        position=s,
        end_position=_clamp(_as_int(extra, 1, s + 2), s + 1, 9),
        amplitude_a=_clamp(_as_int(extra, 2, 3), 0, 7),
        amplitude_b=_clamp(_as_int(extra, 3, 7), 0, 7),
        frequency=_clamp(_as_int(extra, 4, 24), 1, 255),
        period=_clamp(_as_int(extra, 5, 3), 0, 255),
    )


def _build_weapon(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 2), 2, 7)
    return TriggerEffect(
        mode="weapon",
        position=s,
        end_position=_clamp(_as_int(extra, 1, s + 1), s + 1, 8),
        strength=_clamp(_as_int(extra, 2, 6), 1, 8),
    )


def _build_vibration(extra: list[Any]) -> TriggerEffect:
    return TriggerEffect(
        mode="vibration",
        position=_clamp(_as_int(extra, 0, 2), 0, 9),
        strength=_clamp(_as_int(extra, 1, 6), 1, 8),
        frequency=_clamp(_as_int(extra, 2, 25), 1, 255),
    )


def _translate_custom_trigger(extra: list[Any]) -> TriggerEffect:
    custom_opcode = _as_int(extra, 0, 0x05)
    validate_trigger_opcode(custom_opcode, allow_unofficial=True)
    args = extra[1:]
    if custom_opcode == 0x05:
        return TriggerEffect(mode="off")
    if custom_opcode == 0x21:
        return TriggerEffect(
            mode="feedback",
            position=_clamp(_as_int(args, 0, 1), 0, 9),
            strength=_clamp(_as_int(args, 1, 5), 1, 8),
        )
    if custom_opcode == 0x22:
        return _build_bow(args)
    if custom_opcode == 0x23:
        return _build_galloping(args)
    if custom_opcode == 0x25:
        return _build_weapon(args)
    if custom_opcode == 0x26:
        return _build_vibration(args)
    return _build_machine(args)


def translate_dsx_trigger(mode: int, extra: list[Any]) -> TriggerEffect:
    """Translate a DSX TriggerMode + parameters into a firewall-safe TriggerEffect."""
    if mode in _DSX_PRESET_TRIGGERS:
        return _DSX_PRESET_TRIGGERS[mode]
    if mode == DsxTriggerMode.CUSTOM_TRIGGER_VALUE:
        return _translate_custom_trigger(extra)
    if mode == DsxTriggerMode.RESISTANCE:
        return TriggerEffect(
            mode="feedback",
            position=_clamp(_as_int(extra, 0, 1), 0, 9),
            strength=_clamp(_as_int(extra, 1, 5), 0, 8),
        )
    if mode == DsxTriggerMode.BOW:
        return _build_bow(extra)
    if mode == DsxTriggerMode.GALLOPING:
        return _build_galloping(extra)
    if mode == DsxTriggerMode.SEMI_AUTOMATIC_GUN:
        return _build_weapon(extra)
    if mode in (DsxTriggerMode.AUTOMATIC_GUN, DsxTriggerMode.VIBRATE_TRIGGER):
        return _build_vibration(extra)
    if mode == DsxTriggerMode.MACHINE:
        return _build_machine(extra)
    raise ValueError(f"Unsupported DSX TriggerMode: {mode}")


def _normalize_dsx_json(raw: Any) -> dict[str, Any]:
    """Normalize DSX v2/v3 C# PascalCase keys (Instructions/Type/Parameters) to canonical snake."""
    if not isinstance(raw, dict):
        raise ValueError("DSX JSON root must be an object")
    raw_instrs = raw.get("instructions")
    if raw_instrs is None and "Instructions" in raw:
        raw_instrs = raw["Instructions"]
    if raw_instrs is None:
        return {"instructions": []}
    if not isinstance(raw_instrs, list):
        raise ValueError("DSX instructions must be a JSON array")
    normalized: list[dict[str, Any]] = []
    for item in raw_instrs:
        if not isinstance(item, dict):
            raise ValueError("Each DSX instruction must be a JSON object")
        itype = item.get("type") if "type" in item else item.get("Type")
        params = item.get("parameters") if "parameters" in item else item.get("Parameters", [])
        if params is None:
            params = []
        normalized.append({"type": itype, "parameters": params})
    return {"instructions": normalized}


def process_dsx_packet(
    raw_bytes: bytes,
    engine: DualSenseWorkbenchEngine,
    *,
    ttl_seconds: float = 5.0,
    on_base64_audio: Callable[[str], None] | None = None,
) -> DsxProcessResult:
    """Validate and dispatch a DSX Legacy UDP JSON packet into the workbench engine."""
    if len(raw_bytes) > MAX_UDP_PACKET_BYTES:
        return DsxProcessResult(0, 0, ("Packet exceeds 64 KiB safety cap",))
    try:
        raw_obj = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
        data = _normalize_dsx_json(raw_obj)
        packet = DsxPacketModel.model_validate(data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        err_msg = f"Invalid DSX JSON packet: {scrub_windows_paths(str(exc))}"
        return DsxProcessResult(0, 0, (err_msg,))

    applied = 0
    blocked = 0
    errors: list[str] = []
    status_reply: dict[str, Any] | None = None

    for instr in packet.instructions:
        try:
            reply = _dispatch_instruction(
                instr, engine, ttl_seconds=ttl_seconds, on_base64_audio=on_base64_audio
            )
            if instr.type != DsxInstructionType.INVALID:
                applied += 1
            if reply is not None:
                status_reply = reply
        except UnsafeTriggerOpcodeError as exc:
            blocked += 1
            errors.append(scrub_windows_paths(str(exc)))
        except (ValueError, TypeError) as exc:
            errors.append(f"Instruction type {instr.type} error: {scrub_windows_paths(str(exc))}")
        except OSError as exc:
            _LOGGER.warning(
                "HID I/O error handling DSX instruction type %s: %s", instr.type, exc
            )
            errors.append(
                f"Instruction type {instr.type} HID I/O error: {scrub_windows_paths(str(exc))}"
            )

    return DsxProcessResult(applied, blocked, tuple(errors), status_reply)


def _build_status_reply(engine: DualSenseWorkbenchEngine) -> dict[str, Any]:
    snap = engine.get_snapshot()
    connected = bool(snap["connected"])
    battery = int(snap["input"]["battery_percent"])
    dev = snap["device"]
    now_str = datetime.datetime.now(datetime.UTC).strftime("%Y/%m/%d %H:%M:%S")
    return {
        "Status": "Connected" if connected else "Disconnected",
        "TimeReceived": now_str,
        "isControllerConnected": connected,
        "BatteryLevel": battery,
        "IsMock": snap["is_mock"],
        "ActiveSource": snap["arbitration"]["active_source"],
        "Server": "dualsense-bridge-udp",
        "Devices": [
            {
                "Index": 0,
                "MacAddress": dev.get("mac_address") or dev.get("serial", ""),
                "DeviceType": "DUALSENSE_EDGE" if dev.get("pid") == 0x0DF2 else "DUALSENSE",
                "ConnectionType": str(dev.get("connection_mode", "mock")).upper(),
                "BatteryLevel": battery,
                "IsSupportAT": True,
                "IsSupportLightBar": True,
                "IsSupportPlayerLED": True,
                "IsSupportMicLED": True,
            }
        ]
        if connected
        else [],
    }


def _dsx_trigger_side(trig_id: int) -> TriggerSide:
    if trig_id == 1:
        return "left"
    if trig_id == 2:
        return "right"
    raise ValueError(f"Invalid DSX trigger id {trig_id}: expected 1 (Left) or 2 (Right)")


def _dispatch_led_and_trigger(
    itype: DsxInstructionType, p: list[Any], engine: DualSenseWorkbenchEngine, ttl: float
) -> None:
    if itype == DsxInstructionType.TRIGGER_UPDATE:
        side = _dsx_trigger_side(_as_int(p, 1, 2))
        effect = translate_dsx_trigger(_as_int(p, 2, 0), p[3:])
        engine.apply_trigger(side, effect, source="MOD_UDP", ttl_seconds=ttl)
        return
    if itype == DsxInstructionType.RGB_UPDATE:
        rgb = (
            _clamp(_as_int(p, 1, 0), 0, 255),
            _clamp(_as_int(p, 2, 0), 0, 255),
            _clamp(_as_int(p, 3, 0), 0, 255),
        )
        engine.apply_mod_command(OutputCommand(lightbar_rgb=rgb), ttl_seconds=ttl)
        return
    if itype == DsxInstructionType.PLAYER_LED:
        mask = sum((1 << bit) for bit in range(5) if _as_int(p, 1 + bit, 0))
        engine.apply_mod_command(OutputCommand(player_leds=mask), ttl_seconds=ttl)
        return
    if itype == DsxInstructionType.TRIGGER_THRESHOLD:
        side_t = _dsx_trigger_side(_as_int(p, 1, 2))
        pos = _clamp(round((_clamp(_as_int(p, 2, 128), 0, 255) / 255.0) * 9), 0, 9)
        engine.apply_trigger(
            side_t,
            TriggerEffect(mode="feedback", position=pos, strength=3),
            source="MOD_UDP",
            ttl_seconds=ttl,
        )
        return
    if itype == DsxInstructionType.MIC_LED:
        mode = _DSX_MIC_LED_MAP.get(_as_int(p, 1, 2), MuteLedMode.OFF)
        engine.apply_mod_command(OutputCommand(mute_led=mode), ttl_seconds=ttl)
        return
    mask = _NEW_REV_PLAYER_LEDS.get(_as_int(p, 1, 0), 0x04)
    engine.apply_mod_command(OutputCommand(player_leds=mask), ttl_seconds=ttl)


def _dispatch_rumble_or_haptics(
    itype: DsxInstructionType, p: list[Any], engine: DualSenseWorkbenchEngine, ttl_seconds: float
) -> None:
    if itype == DsxInstructionType.RUMBLE_UPDATE:
        left = _clamp(_as_int(p, 1, 0), 0, 255)
        right = _clamp(_as_int(p, 2, 0), 0, 255)
        engine.apply_mod_command(
            OutputCommand(
                motor_left=left,
                motor_right=right,
                enable_rumble=True,  # Always explicit so (0, 0) stops spinning motors!
                preserve_audio_haptics=True,
            ),
            ttl_seconds=ttl_seconds,
        )
        engine.run_haptics_pipeline([], rumble_left=left, rumble_right=right)
        return
    left = _clamp(_as_int(p, 1, 128), 0, 255)
    right = _clamp(_as_int(p, 2, 128), 0, 255)
    engine.run_haptics_pipeline([], rumble_left=left, rumble_right=right)


def _is_loopback_peer(host: str) -> bool:
    """Return True iff host is a valid loopback IP (127.0.0.0/8, ::1, or ::ffff:127.x)."""
    clean = host.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _validate_controller_index(params: list[Any], *, allow_missing: bool = False) -> None:
    if not params:
        if allow_missing:
            return
        raise ValueError("Missing DSX controllerIndex at Parameters[0]")
    ctrl = params[0]
    if isinstance(ctrl, bool) or not isinstance(ctrl, int) or ctrl != 0:
        raise ValueError(
            f"Unsupported DSX controllerIndex {ctrl!r}: only controller 0 is supported"
        )


def _dispatch_instruction(
    instr: DsxInstructionModel,
    engine: DualSenseWorkbenchEngine,
    *,
    ttl_seconds: float,
    on_base64_audio: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    itype = DsxInstructionType(instr.type)
    p = instr.parameters
    if itype == DsxInstructionType.INVALID:
        return None
    _validate_controller_index(
        p, allow_missing=(itype == DsxInstructionType.GET_CONTROLLER_STATUS)
    )
    if itype in (
        DsxInstructionType.TRIGGER_UPDATE,
        DsxInstructionType.RGB_UPDATE,
        DsxInstructionType.PLAYER_LED,
        DsxInstructionType.TRIGGER_THRESHOLD,
        DsxInstructionType.MIC_LED,
        DsxInstructionType.PLAYER_LED_NEW_REVISION,
    ):
        _dispatch_led_and_trigger(itype, p, engine, ttl_seconds)
        return None
    if itype == DsxInstructionType.RESET_TO_USER_SETTINGS:
        engine.reset_mod_override()
        return None
    if itype in (DsxInstructionType.RUMBLE_UPDATE, DsxInstructionType.HAPTIC_FEEDBACK):
        _dispatch_rumble_or_haptics(itype, p, engine, ttl_seconds)
        return None
    if itype == DsxInstructionType.AUDIO_PLAY_BASE64:
        if len(p) < 2 or not isinstance(p[1], str):
            raise ValueError("AUDIO_PLAY_BASE64 requires a base64 string at Parameters[1]")
        b64_payload = p[1]
        if on_base64_audio is not None:
            on_base64_audio(b64_payload)
        else:
            engine.process_base64_haptic_audio(b64_payload)
        return None
    return _build_status_reply(engine)


class _DsxDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: DsxUdpServer) -> None:
        self._server = server
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        reply = self._server.handle_datagram(data, addr)
        if reply is not None and self._transport is not None and _is_loopback_peer(addr[0]):
            try:
                self._transport.sendto(reply, addr)
            except OSError as exc:
                _LOGGER.warning("Failed sending DSX UDP status reply to %s: %s", addr, exc)


class DsxUdpServer:
    """Asyncio local UDP server for DSX v2 + v3.1+ mods (default 127.0.0.1:6969)."""

    def __init__(
        self,
        engine: DualSenseWorkbenchEngine,
        *,
        host: str = "127.0.0.1",
        port: int = DEFAULT_DSX_UDP_PORT,
        ttl_seconds: float = 5.0,
    ) -> None:
        if host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"DSX UDP server must bind to a loopback address ({sorted(_LOOPBACK_HOSTS)}), "
                f"got {host!r}"
            )
        self._engine = engine
        self._host = host
        self._port = port
        self._ttl_seconds = ttl_seconds
        self._transport: asyncio.DatagramTransport | None = None
        self._bound_port: int | None = None
        self._packets_received = 0
        self._packets_rejected = 0
        self._blocked_opcodes = 0
        self._last_packet_ts: float | None = None
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=25)
        self._pending_audio_b64: str | None = None
        self._audio_worker_task: asyncio.Task[None] | None = None

    @property
    def bound_port(self) -> int | None:
        return self._bound_port

    @property
    def is_running(self) -> bool:
        return self._transport is not None

    async def start(self) -> int:
        if self.is_running and self._bound_port is not None:
            return self._bound_port
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DsxDatagramProtocol(self),
            local_addr=(self._host, self._port),
        )
        self._transport = transport
        sockname = transport.get_extra_info("sockname")
        self._bound_port = int(sockname[1]) if sockname else self._port
        return self._bound_port

    async def stop(self) -> None:
        self._pending_audio_b64 = None
        if self._audio_worker_task is not None and not self._audio_worker_task.done():
            self._audio_worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._audio_worker_task
        self._audio_worker_task = None
        if self._transport is not None:
            self._transport.close()
            self._transport = None
            self._bound_port = None

    def _enqueue_base64_audio(self, payload: str) -> None:
        if not payload or not payload.strip():
            raise ValueError("Empty base64 audio payload")
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._engine.process_base64_haptic_audio(payload)
            return
        # Single-slot overwrite coalesces bursts and prevents thread-pool saturation
        self._pending_audio_b64 = payload
        if self._audio_worker_task is None or self._audio_worker_task.done():
            self._audio_worker_task = loop.create_task(self._drain_base64_audio_worker())

    async def _drain_base64_audio_worker(self) -> None:
        while self._pending_audio_b64 is not None:
            payload = self._pending_audio_b64
            self._pending_audio_b64 = None
            try:
                await asyncio.to_thread(self._engine.process_base64_haptic_audio, payload)
            except (ValueError, TypeError, OSError) as exc:
                self._packets_rejected += 1
                _LOGGER.debug(
                    "DSX async Type 10 audio processing failed: %s",
                    scrub_windows_paths(str(exc)),
                )

    def handle_datagram(self, data: bytes, addr: tuple[str, int]) -> bytes | None:
        self._packets_received += 1
        self._last_packet_ts = round(time.time(), 3)
        if not _is_loopback_peer(addr[0]):
            self._packets_rejected += 1
            err_msg = f"Rejected non-loopback DSX UDP peer: {addr[0]}"
            _LOGGER.warning("%s:%s", err_msg, addr[1])
            self._recent_events.appendleft(
                {
                    "ts": self._last_packet_ts,
                    "peer": f"{addr[0]}:{addr[1]}",
                    "bytes": len(data),
                    "applied": 0,
                    "blocked_opcodes": 0,
                    "errors": [err_msg],
                }
            )
            return None
        result = process_dsx_packet(
            data,
            self._engine,
            ttl_seconds=self._ttl_seconds,
            on_base64_audio=self._enqueue_base64_audio,
        )
        self._blocked_opcodes += result.blocked_opcodes
        if result.errors and result.applied_count == 0:
            self._packets_rejected += 1

        self._recent_events.appendleft(
            {
                "ts": self._last_packet_ts,
                "peer": f"{addr[0]}:{addr[1]}",
                "bytes": len(data),
                "applied": result.applied_count,
                "blocked_opcodes": result.blocked_opcodes,
                "errors": [scrub_windows_paths(err) for err in result.errors],
            }
        )
        if result.status_reply is not None:
            return json.dumps(result.status_reply).encode("utf-8")
        return None

    def get_stats(self) -> dict[str, Any]:
        return {
            "running": self.is_running,
            "host": self._host,
            "port": self._bound_port or self._port,
            "packets_received": self._packets_received,
            "packets_rejected": self._packets_rejected,
            "blocked_opcodes": self._blocked_opcodes,
            "last_packet_ts": self._last_packet_ts,
            "recent_events": list(self._recent_events),
        }
