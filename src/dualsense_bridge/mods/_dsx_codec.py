"""DSX Legacy UDP v2/v3 wire schema, trigger translation & packet dispatcher (Layer 3)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import datetime
import ipaddress
import json
import logging
import math
import re
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from dualsense_bridge.doctor._fs_primitives import scrub_windows_paths
from dualsense_bridge.mods._dsx_wav import (
    EXTENSIBLE_SUBFORMATS,
    WAV_FMT_EXTENSIBLE,
    WAV_FMT_IEEE_FLOAT,
    WAV_FMT_PCM,
    find_wav_chunks,
    prevalidate_wav_bytes,
    validate_wav_fmt_header,
)
from dualsense_bridge.mods._dsx_wav import (
    MAX_DSX_WAV_RESAMPLED_FRAMES as MAX_DSX_WAV_RESAMPLED_FRAMES,
)
from dualsense_bridge.protocol.constants import MuteLedMode, TriggerOpcode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    TriggerSide,
    UnsafeTriggerOpcodeError,
    validate_trigger_opcode,
)

if TYPE_CHECKING:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine

FORBIDDEN_DSX_UDP_PORT: int = 3240  # Reserved for RuDesktop / USB-IP — NEVER bind or reply!
MAX_UDP_PACKET_BYTES: int = 65_535
MAX_DSX_INSTRUCTIONS: int = 64
MAX_DSX_PARAMS: int = 32
MAX_DSX_PARAM_STR_LEN: int = 256
MAX_BASE64_AUDIO_CHARS: int = 65_536
MIN_TTL_SECONDS: float = 1e-3
MAX_TTL_SECONDS: float = 86_400.0
_WAV_FMT_PCM = WAV_FMT_PCM
_WAV_FMT_IEEE_FLOAT = WAV_FMT_IEEE_FLOAT
_WAV_FMT_EXTENSIBLE = WAV_FMT_EXTENSIBLE
_EXTENSIBLE_SUBFORMATS = EXTENSIBLE_SUBFORMATS
_find_wav_chunks = find_wav_chunks
_validate_wav_fmt_header = validate_wav_fmt_header
_prevalidate_wav_bytes = prevalidate_wav_bytes
_MAX_BURST_CAPACITY: int = 1_000_000
_MAX_RECENT_EVENT_ERRORS: int = 4
_MAX_RECENT_ERROR_CHARS: int = 200
_MAX_DSX_JSON_DEPTH: int = 16
_IPV6_ZONE_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,32}\Z")
_LOGGER = logging.getLogger(__name__)
_BASE64_COMPACT_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_B64_BAD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UdpAddr = tuple[str, int] | tuple[str, int, int, int]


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

_DSX_MIC_LED_MAP: dict[int, MuteLedMode] = {
    0: MuteLedMode.ON,
    1: MuteLedMode.PULSE,
    2: MuteLedMode.OFF,
}


class DsxInstructionModel(BaseModel):
    """Single validated DSX UDP instruction."""

    model_config = ConfigDict(frozen=True)

    type: int = Field(ge=0, le=11)
    parameters: list[Any] = Field(default_factory=list, max_length=MAX_DSX_PARAMS)

    @field_validator("type", mode="before")
    @classmethod
    def _validate_strict_int_type(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"DSX instruction type must be an integer, got {type(value).__name__}"
            )
        return value


class DsxPacketModel(BaseModel):
    """Validated DSX UDP packet envelope."""

    model_config = ConfigDict(frozen=True)

    instructions: list[DsxInstructionModel] = Field(
        default_factory=list, max_length=MAX_DSX_INSTRUCTIONS
    )


@dataclass(frozen=True, slots=True)
class DsxProcessResult:
    """Outcome of applying a single DSX UDP packet."""

    applied_count: int
    blocked_opcodes: int
    errors: tuple[str, ...]
    status_reply: dict[str, Any] | None = None
    instruction_count: int | None = None
    instruction_types: tuple[int, ...] = ()


def _validate_udp_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"DSX UDP port must be an int in [0, 65535], got {port!r}")
    if port == FORBIDDEN_DSX_UDP_PORT:
        raise ValueError(
            f"Port {FORBIDDEN_DSX_UDP_PORT} is reserved (RuDesktop/USB-IP) "
            "and forbidden for DSX UDP"
        )
    return port


def _is_safe_reply_port(port: object, bound_port: int | None) -> bool:
    """Return True iff port is a valid, non-forbidden, non-self UDP reply destination."""
    if isinstance(port, bool) or not isinstance(port, int):
        return False
    if port < 1 or port > 65535 or port == FORBIDDEN_DSX_UDP_PORT:
        return False
    return bound_port is None or port != bound_port


def _to_finite_positive_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be finite and > 0, got {value!r}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{label} must be finite and > 0, got {value!r}") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"{label} must be finite and > 0, got {value!r}")
    return val


def _validate_rate_limit(max_packets_per_sec: float, burst_capacity: int) -> tuple[float, int]:
    pps = _to_finite_positive_float(max_packets_per_sec, "max_packets_per_sec")
    if (
        isinstance(burst_capacity, bool)
        or not isinstance(burst_capacity, int)
        or burst_capacity < 1
        or burst_capacity > _MAX_BURST_CAPACITY
    ):
        raise ValueError(
            f"burst_capacity must be an int in [1, {_MAX_BURST_CAPACITY}], got {burst_capacity!r}"
        )
    return pps, burst_capacity


def _is_loopback_peer(host: str) -> bool:
    """Return True iff host is a valid loopback IP (127.0.0.0/8, ::1, or ::ffff:127.x)."""
    if not isinstance(host, str) or not host:
        return False
    clean = host
    if "%" in host:
        if ":" not in host:
            return False
        addr_part, _, zone = host.partition("%")
        if not _IPV6_ZONE_RE.match(zone):
            return False
        clean = addr_part
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _format_peer(addr: _UdpAddr) -> str:
    clean_host = scrub_windows_paths(str(addr[0]), max_len=128)
    port_part = scrub_windows_paths(str(addr[1]), max_len=16)
    return f"[{clean_host}]:{port_part}" if ":" in clean_host else f"{clean_host}:{port_part}"


def _format_recent_errors(errors: Sequence[str]) -> list[str]:
    trimmed = [
        scrub_windows_paths(err, max_len=_MAX_RECENT_ERROR_CHARS)
        for err in errors[:_MAX_RECENT_EVENT_ERRORS]
    ]
    extra = len(errors) - _MAX_RECENT_EVENT_ERRORS
    if extra > 0:
        trimmed.append(f"(+{extra} more)")
    return trimmed


def _transport_is_closing(transport: asyncio.DatagramTransport | None) -> bool:
    if transport is None:
        return True
    checker = getattr(transport, "is_closing", None)
    return bool(checker()) if callable(checker) else False


def _validate_ttl_seconds(ttl_seconds: float) -> float:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise ValueError(f"ttl_seconds must be a finite number, got {ttl_seconds!r}")
    try:
        val = float(ttl_seconds)
    except OverflowError as exc:
        raise ValueError(f"ttl_seconds numeric overflow: {ttl_seconds!r}") from exc
    if not math.isfinite(val) or val < 0.0 or val > MAX_TTL_SECONDS:
        raise ValueError(
            f"ttl_seconds must be 0 or in [{MIN_TTL_SECONDS}, {MAX_TTL_SECONDS}], "
            f"got {ttl_seconds!r}"
        )
    if 0.0 < val < MIN_TTL_SECONDS:
        raise ValueError(
            f"ttl_seconds positive value must be >= {MIN_TTL_SECONDS}s, got {ttl_seconds!r}"
        )
    return 0.0 if val == 0.0 else val


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float: {token}")
    return val


def _as_int(params: list[Any], idx: int, default: int = 0) -> int:
    if idx >= len(params):
        return default
    val = params[idx]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(
            f"Numeric parameter at index {idx} must be an integer, got {type(val).__name__}"
        )
    return val


def _as_bool_flag(params: list[Any], idx: int, default: bool = False) -> bool:
    if idx >= len(params):
        return default
    val = params[idx]
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    raise ValueError(
        f"LED flag parameter at index {idx} must be bool or int, got {type(val).__name__}"
    )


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


def _as_machine_period(params: list[Any], idx: int, default: int = 3) -> int:
    if idx >= len(params):
        return default
    val = params[idx]
    if isinstance(val, bool):
        raise ValueError(
            f"Machine period at index {idx} must be int or finite non-negative float, got bool"
        )
    if isinstance(val, int):
        return _clamp(val, 0, 255)
    if isinstance(val, float):
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(
                f"Machine period at index {idx} must be a finite non-negative float, got {val!r}"
            )
        return 255 if val >= 25.5 else _clamp(round(val * 10.0), 0, 255)
    raise ValueError(
        f"Machine period at index {idx} must be int or finite non-negative float, "
        f"got {type(val).__name__}"
    )


def _build_bow(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 1), 0, 7)
    e = _clamp(_as_int(extra, 1, s + 2), s + 1, 8)
    return TriggerEffect(
        mode="bow",
        position=s,
        end_position=e,
        strength=_clamp(_as_int(extra, 2, 5), 0, 8),
        snap_force=_clamp(_as_int(extra, 3, 6), 0, 8),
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
        frequency=_clamp(_as_int(extra, 4, 8), 0, 255),
    )


def _build_machine(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 1), 0, 8)
    return TriggerEffect(
        mode="machine",
        position=s,
        end_position=_clamp(_as_int(extra, 1, s + 2), s + 1, 9),
        amplitude_a=_clamp(_as_int(extra, 2, 3), 0, 7),
        amplitude_b=_clamp(_as_int(extra, 3, 7), 0, 7),
        frequency=_clamp(_as_int(extra, 4, 24), 0, 255),
        period=_as_machine_period(extra, 5, 3),
    )


def _build_weapon(extra: list[Any]) -> TriggerEffect:
    s = _clamp(_as_int(extra, 0, 2), 2, 7)
    return TriggerEffect(
        mode="weapon",
        position=s,
        end_position=_clamp(_as_int(extra, 1, s + 1), s + 1, 8),
        strength=_clamp(_as_int(extra, 2, 6), 0, 8),
    )


def _build_vibration(extra: list[Any]) -> TriggerEffect:
    return TriggerEffect(
        mode="vibration",
        position=_clamp(_as_int(extra, 0, 2), 0, 9),
        strength=_clamp(_as_int(extra, 1, 6), 0, 8),
        frequency=_clamp(_as_int(extra, 2, 25), 0, 255),
    )


def _translate_paliverse_custom_mode(custom_mode: int, args: list[Any]) -> TriggerEffect:
    """Map Paliverse CustomTriggerValueMode enum (0..16) to safe official 10-zone effects."""
    if custom_mode == 0:
        return TriggerEffect(mode="off")
    if 1 <= custom_mode <= 4:
        return TriggerEffect(
            mode="feedback",
            position=_clamp(_as_int(args, 0, 0), 0, 9),
            strength=_clamp(_as_int(args, 1, 6), 1, 8),
        )
    if 5 <= custom_mode <= 8:
        start = _clamp(_as_int(args, 0, 2), 2, 7)
        end = _clamp(_as_int(args, 1, start + 2), start + 1, 8)
        return TriggerEffect(
            mode="weapon",
            position=start,
            end_position=end,
            strength=_clamp(_as_int(args, 2, 6), 1, 8),
        )
    default_freq = 25 if custom_mode <= 12 else 35
    return TriggerEffect(
        mode="vibration",
        position=_clamp(_as_int(args, 0, 1), 0, 9),
        strength=_clamp(_as_int(args, 1, 6), 1, 8),
        frequency=_clamp(_as_int(args, 2, default_freq), 1, 255),
    )


def _translate_custom_trigger(extra: list[Any]) -> TriggerEffect:
    if not extra:
        return TriggerEffect(mode="off")
    custom_opcode: Any = extra[0]
    if isinstance(custom_opcode, bool) or not isinstance(custom_opcode, int):
        raise UnsafeTriggerOpcodeError(
            f"Custom trigger opcode must be an integer, got {type(custom_opcode).__name__}"
        )
    args = extra[1:]
    if 0 <= custom_opcode <= 16:
        return _translate_paliverse_custom_mode(custom_opcode, args)
    validate_trigger_opcode(custom_opcode, allow_unofficial=True)
    if custom_opcode == TriggerOpcode.FEEDBACK:
        return TriggerEffect(
            mode="feedback",
            position=_clamp(_as_int(args, 0, 1), 0, 9),
            strength=_clamp(_as_int(args, 1, 5), 0, 8),
        )
    if custom_opcode == TriggerOpcode.BOW:
        return _build_bow(args)
    if custom_opcode == TriggerOpcode.GALLOPING:
        return _build_galloping(args)
    if custom_opcode == TriggerOpcode.WEAPON:
        return _build_weapon(args)
    if custom_opcode == TriggerOpcode.VIBRATION:
        return _build_vibration(args)
    if custom_opcode == TriggerOpcode.MACHINE:
        return _build_machine(args)
    raise UnsafeTriggerOpcodeError(f"Unhandled custom trigger opcode 0x{custom_opcode:02X}")


def translate_dsx_trigger(mode: int, extra: list[Any]) -> TriggerEffect:
    """Translate a DSX TriggerMode + parameters into a firewall-safe TriggerEffect."""
    if isinstance(mode, bool) or not isinstance(mode, int):
        raise ValueError(f"Unsupported DSX TriggerMode: {mode!r}")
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
    if mode == DsxTriggerMode.VIBRATE_TRIGGER:
        if len(extra) == 1:
            return TriggerEffect(
                mode="vibration",
                position=0,
                strength=6,
                frequency=_clamp(_as_int(extra, 0, 25), 0, 255),
            )
        return _build_vibration(extra)
    if mode == DsxTriggerMode.AUTOMATIC_GUN:
        return _build_vibration(extra)
    if mode == DsxTriggerMode.MACHINE:
        return _build_machine(extra)
    raise ValueError(f"Unsupported DSX TriggerMode: {mode}")


def _check_string_safe(val: str, limit: int, label: str) -> None:
    if len(val) > limit:
        raise ValueError(f"DSX string parameter {label} exceeds {limit} character cap")
    if "\x00" in val or (not val.isascii() and _SURROGATE_RE.search(val)):
        raise ValueError("DSX string parameter contains NUL or UTF-16 surrogate codepoint")


def _validate_single_param(val: Any, limit: int, idx: int) -> None:
    if val is None or isinstance(val, (bool, int)):
        return
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError(f"DSX parameter at index {idx} must be a finite float")
        return
    if isinstance(val, str):
        _check_string_safe(val, limit, f"at index {idx}")
        return
    raise ValueError(
        f"DSX parameter at index {idx} must be a scalar value, got {type(val).__name__}"
    )


def _validate_param_strings(itype: Any, params: list[Any]) -> None:
    is_audio = not isinstance(itype, bool) and itype == DsxInstructionType.AUDIO_PLAY_BASE64
    for idx, val in enumerate(params):
        limit = MAX_BASE64_AUDIO_CHARS if (is_audio and idx == 1) else MAX_DSX_PARAM_STR_LEN
        _validate_single_param(val, limit, idx)


def _normalize_dsx_json(raw: Any) -> dict[str, Any]:
    """Normalize DSX v2/v3 C# PascalCase keys (Instructions/Type/Parameters) with upfront caps."""
    if not isinstance(raw, dict):
        raise ValueError("DSX JSON root must be an object")
    raw_instrs = raw.get("instructions")
    if raw_instrs is None and "Instructions" in raw:
        raw_instrs = raw["Instructions"]
    if raw_instrs is None:
        return {"instructions": []}
    if not isinstance(raw_instrs, list):
        raise ValueError("DSX instructions must be a JSON array")
    if len(raw_instrs) > MAX_DSX_INSTRUCTIONS:
        raise ValueError(
            f"DSX instructions array exceeds maximum of {MAX_DSX_INSTRUCTIONS} items"
        )
    normalized: list[dict[str, Any]] = []
    for item in raw_instrs:
        if not isinstance(item, dict):
            raise ValueError("Each DSX instruction must be a JSON object")
        itype = item.get("type") if "type" in item else item.get("Type")
        params = item.get("parameters") if "parameters" in item else item.get("Parameters", [])
        if params is None:
            params = []
        if not isinstance(params, list):
            raise ValueError("DSX instruction parameters must be a JSON array")
        if len(params) > MAX_DSX_PARAMS:
            raise ValueError(
                f"DSX instruction parameters exceed maximum of {MAX_DSX_PARAMS} items"
            )
        _validate_param_strings(itype, params)
        normalized.append({"type": itype, "parameters": params})
    return {"instructions": normalized}


def _validate_base64_audio_payload(payload: str) -> str:
    if not isinstance(payload, str):
        raise ValueError("AUDIO_PLAY_BASE64 requires a base64 string at Parameters[1]")
    if len(payload) > MAX_BASE64_AUDIO_CHARS:
        raise ValueError(f"Base64 audio payload exceeds {MAX_BASE64_AUDIO_CHARS} char cap")
    if not payload.isascii() or _B64_BAD_CTRL_RE.search(payload):
        raise ValueError("Base64 audio payload contains non-ASCII or control characters")
    compact = "".join(payload.split())
    if not compact:
        raise ValueError("Empty base64 audio payload")
    if len(compact) % 4 != 0 or not _BASE64_COMPACT_RE.match(compact):
        raise ValueError("Invalid base64 audio payload encoding")
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 audio payload encoding") from exc
    _prevalidate_wav_bytes(raw)
    return compact


def _build_status_reply(engine: DualSenseWorkbenchEngine) -> dict[str, Any]:
    raw_snap: object = engine.get_snapshot()
    snap = raw_snap if isinstance(raw_snap, dict) else {}
    connected = bool(snap.get("connected", False))
    inp = snap.get("input")
    raw_bat = inp.get("battery_percent", 0) if isinstance(inp, dict) else 0
    battery = raw_bat if (isinstance(raw_bat, int) and not isinstance(raw_bat, bool)) else 0
    dev = snap.get("device")
    dev_map = dev if isinstance(dev, dict) else {}
    arb = snap.get("arbitration")
    active_src = arb.get("active_source", "DEFAULT") if isinstance(arb, dict) else "DEFAULT"
    now_str = datetime.datetime.now(datetime.UTC).strftime("%Y/%m/%d %H:%M:%S")
    return {
        "Status": "Connected" if connected else "Disconnected",
        "TimeReceived": now_str,
        "isControllerConnected": connected,
        "BatteryLevel": battery,
        "IsMock": bool(snap.get("is_mock", False)),
        "ActiveSource": active_src,
        "Server": "dualsense-bridge-udp",
        "Devices": [
            {
                "Index": 0,
                "MacAddress": "",
                "DeviceType": "DUALSENSE_EDGE" if dev_map.get("pid") == 0x0DF2 else "DUALSENSE",
                "ConnectionType": str(dev_map.get("connection_mode", "mock")).upper(),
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


@dataclass(slots=True)
class _PendingPacketState:
    triggers: dict[TriggerSide, tuple[TriggerEffect, int, int]] = field(default_factory=dict)
    thresholds: dict[TriggerSide, int] = field(default_factory=dict)
    threshold_count: int = 0
    lightbar_rgb: tuple[int, int, int] | None = None
    player_leds: int | None = None
    mute_led: MuteLedMode | None = None
    motor_left: int = 0
    motor_right: int = 0
    enable_rumble: bool = False
    preserve_audio_haptics: bool | None = None
    mod_count: int = 0
    mod_last_type: int = 0
    haptics: tuple[int, int] | None = None
    haptics_count: int = 0
    audio_b64: str | None = None

    def clear_mod(self) -> None:
        self.lightbar_rgb = self.player_leds = self.mute_led = None
        self.motor_left = self.motor_right = 0
        self.enable_rumble = False
        self.preserve_audio_haptics = None
        self.mod_count = self.mod_last_type = 0

    def reset(self) -> None:
        self.triggers.clear()
        self.thresholds.clear()
        self.threshold_count = 0
        self.clear_mod()
        self.haptics, self.haptics_count, self.audio_b64 = None, 0, None


def _stage_led_trigger_or_rumble(
    itype: DsxInstructionType, p: list[Any], state: _PendingPacketState
) -> None:
    if itype == DsxInstructionType.TRIGGER_UPDATE:
        side = _dsx_trigger_side(_as_int(p, 1, 2))
        effect = translate_dsx_trigger(_as_int(p, 2, 0), p[3:])
        prev = state.triggers.get(side)
        state.triggers[side] = (effect, (prev[1] if prev else 0) + 1, int(itype))
        return
    if itype == DsxInstructionType.TRIGGER_THRESHOLD:
        side_t = _dsx_trigger_side(_as_int(p, 1, 2))
        state.thresholds[side_t] = _clamp(_as_int(p, 2, 0), 0, 255)
        state.threshold_count += 1
        return
    if itype == DsxInstructionType.RGB_UPDATE:
        state.lightbar_rgb = (
            _clamp(_as_int(p, 1, 0), 0, 255),
            _clamp(_as_int(p, 2, 0), 0, 255),
            _clamp(_as_int(p, 3, 0), 0, 255),
        )
    elif itype == DsxInstructionType.PLAYER_LED:
        state.player_leds = sum((1 << bit) for bit in range(5) if _as_bool_flag(p, 1 + bit, False))
    elif itype == DsxInstructionType.MIC_LED:
        state.mute_led = _DSX_MIC_LED_MAP.get(_as_int(p, 1, 2), MuteLedMode.OFF)
    elif itype == DsxInstructionType.PLAYER_LED_NEW_REVISION:
        state.player_leds = _NEW_REV_PLAYER_LEDS.get(_as_int(p, 1, 0), 0x04)
    else:
        left = _clamp(_as_int(p, 1, 0), 0, 255)
        right = _clamp(_as_int(p, 2, 0), 0, 255)
        state.motor_left, state.motor_right = left, right
        state.enable_rumble = True
        state.preserve_audio_haptics = True
    state.mod_count += 1
    state.mod_last_type = int(itype)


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


def _flush_pending_controls(
    engine: DualSenseWorkbenchEngine,
    state: _PendingPacketState,
    ttl_seconds: float,
    errors: list[str],
) -> int:
    flushed = 0
    for side in ("left", "right"):
        trig_side: TriggerSide = side
        entry = state.triggers.pop(trig_side, None)
        if entry is None:
            continue
        effect, count, last_type = entry
        try:
            engine.apply_trigger(trig_side, effect, source="MOD_UDP", ttl_seconds=ttl_seconds)
            flushed += count
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            scrubbed = scrub_windows_paths(str(exc))
            _LOGGER.warning("HID error handling DSX instruction type %s: %s", last_type, scrubbed)
            errors.append(scrub_windows_paths(f"Instruction type {last_type} HID error: {exc}"))
    if state.threshold_count > 0:
        flushed += state.threshold_count
        state.thresholds.clear()
        state.threshold_count = 0
    if state.mod_count > 0:
        cmd = OutputCommand(
            lightbar_rgb=state.lightbar_rgb, player_leds=state.player_leds,
            mute_led=state.mute_led, motor_left=state.motor_left, motor_right=state.motor_right,
            enable_rumble=state.enable_rumble, preserve_audio_haptics=state.preserve_audio_haptics,
        )
        count, last_type = state.mod_count, state.mod_last_type
        state.clear_mod()
        try:
            engine.apply_mod_command(cmd, ttl_seconds=ttl_seconds)
            flushed += count
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            scrubbed = scrub_windows_paths(str(exc))
            _LOGGER.warning("HID error handling DSX instruction type %s: %s", last_type, scrubbed)
            errors.append(scrub_windows_paths(f"Instruction type {last_type} HID error: {exc}"))
    return flushed


def _prevalidate_dsx_json_text(raw_bytes: bytes) -> str:
    """Enforce datagram byte cap, UTF-8 validity, object root & nesting depth BEFORE json.loads."""
    if len(raw_bytes) > MAX_UDP_PACKET_BYTES:
        raise ValueError("Packet exceeds 64 KiB safety cap")
    text = raw_bytes.decode("utf-8")
    stripped = text.lstrip(" \t\r\n")
    if not stripped:
        raise ValueError("Empty DSX JSON packet")
    if stripped[0] != "{":
        raise ValueError("DSX JSON root must be an object")
    in_string = escaped = False
    depth = 1
    for ch in stripped[1:]:
        if in_string:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
            continue
        if ch in ("{", "["):
            depth += 1
            if depth > _MAX_DSX_JSON_DEPTH:
                raise ValueError(
                    f"DSX JSON nesting depth exceeds maximum of {_MAX_DSX_JSON_DEPTH}"
                )
            continue
        if ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("Malformed DSX JSON structure")
    return text


def _parse_dsx_packet(raw_bytes: bytes) -> DsxPacketModel:
    text = _prevalidate_dsx_json_text(raw_bytes)
    raw_obj = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
    )
    data = _normalize_dsx_json(raw_obj)
    return DsxPacketModel.model_validate(data)


def _flush_coalesced_haptics(
    engine: DualSenseWorkbenchEngine,
    pending_haptics: tuple[int, int] | None,
    errors: list[str],
) -> bool:
    if pending_haptics is None:
        return False
    try:
        engine.run_haptics_pipeline(
            [], rumble_left=pending_haptics[0], rumble_right=pending_haptics[1]
        )
        return True
    except (OSError, RuntimeError) as exc:
        scrubbed = scrub_windows_paths(str(exc))
        _LOGGER.warning("HID error running coalesced DSX haptics: %s", scrubbed)
        errors.append(scrub_windows_paths(f"DSX coalesced haptics HID error: {exc}"))
        return False


def _flush_coalesced_audio(
    engine: DualSenseWorkbenchEngine, pending_audio_b64: str | None,
    on_base64_audio: Callable[[str], None] | None, errors: list[str],
) -> bool:
    if pending_audio_b64 is None:
        return False
    try:
        if on_base64_audio is not None:
            on_base64_audio(pending_audio_b64)
        else:
            engine.process_base64_haptic_audio(pending_audio_b64)
        return True
    except (ValueError, TypeError, struct.error) as exc:
        tid = int(DsxInstructionType.AUDIO_PLAY_BASE64)
        errors.append(scrub_windows_paths(f"Instruction type {tid} error: {exc}"))
        return False
    except (OSError, RuntimeError) as exc:
        tid = int(DsxInstructionType.AUDIO_PLAY_BASE64)
        _LOGGER.warning("HID error handling coalesced DSX audio: %s", scrub_windows_paths(str(exc)))
        errors.append(scrub_windows_paths(f"Instruction type {tid} HID error: {exc}"))
        return False


def _safe_build_status_reply(
    engine: DualSenseWorkbenchEngine, errors: list[str]
) -> dict[str, Any] | None:
    try:
        return _build_status_reply(engine)
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        scrubbed = scrub_windows_paths(str(exc))
        _LOGGER.warning("Error building DSX status reply: %s", scrubbed)
        errors.append(scrub_windows_paths(f"DSX status reply error: {exc}"))
        return None


_COALESCED_CONTROL_TYPES = frozenset(
    {
        DsxInstructionType.TRIGGER_UPDATE,
        DsxInstructionType.RGB_UPDATE,
        DsxInstructionType.PLAYER_LED,
        DsxInstructionType.TRIGGER_THRESHOLD,
        DsxInstructionType.MIC_LED,
        DsxInstructionType.PLAYER_LED_NEW_REVISION,
        DsxInstructionType.RUMBLE_UPDATE,
    }
)


def _apply_single_dsx_instruction(
    instr: DsxInstructionModel,
    engine: DualSenseWorkbenchEngine,
    state: _PendingPacketState,
    valid_ttl: float,
    errors: list[str],
) -> tuple[int, bool]:
    """Apply or stage one validated DSX instruction; return (applied_delta, need_status)."""
    itype = DsxInstructionType(instr.type)
    p = instr.parameters
    if itype == DsxInstructionType.INVALID:
        return 0, False
    _validate_controller_index(
        p, allow_missing=(itype == DsxInstructionType.GET_CONTROLLER_STATUS)
    )
    if itype in _COALESCED_CONTROL_TYPES:
        _stage_led_trigger_or_rumble(itype, p, state)
        return 0, False
    if itype == DsxInstructionType.HAPTIC_FEEDBACK:
        state.haptics = (_clamp(_as_int(p, 1, 128), 0, 255), _clamp(_as_int(p, 2, 128), 0, 255))
        state.haptics_count += 1
        return 0, False
    if itype == DsxInstructionType.AUDIO_PLAY_BASE64:
        if len(p) < 2 or not isinstance(p[1], str):
            raise ValueError("AUDIO_PLAY_BASE64 requires a base64 string at Parameters[1]")
        state.audio_b64 = _validate_base64_audio_payload(p[1])
        return 0, False
    if itype == DsxInstructionType.RESET_TO_USER_SETTINGS:
        superseded = (
            state.mod_count + state.haptics_count + state.threshold_count
            + sum(c for _, c, _ in state.triggers.values())
        )
        state.reset()
        engine.reset_mod_override()
        return superseded + 1, False
    flushed = _flush_pending_controls(engine, state, valid_ttl, errors)
    if _flush_coalesced_haptics(engine, state.haptics, errors):
        flushed += state.haptics_count
    state.haptics, state.haptics_count = None, 0
    return flushed, True


def _run_packet_instructions(
    packet: DsxPacketModel,
    engine: DualSenseWorkbenchEngine,
    *,
    valid_ttl: float,
    on_base64_audio: Callable[[str], None] | None,
) -> DsxProcessResult:
    applied = blocked = status_requests = 0
    errors: list[str] = []
    state = _PendingPacketState()

    for instr in packet.instructions:
        try:
            delta, wants_status = _apply_single_dsx_instruction(
                instr, engine, state, valid_ttl, errors
            )
            applied += delta
            if wants_status:
                status_requests += 1
        except UnsafeTriggerOpcodeError as exc:
            blocked += 1
            errors.append(scrub_windows_paths(str(exc)))
        except (ValueError, TypeError) as exc:
            errors.append(scrub_windows_paths(f"Instruction type {instr.type} error: {exc}"))
        except (OSError, RuntimeError) as exc:
            scrubbed = scrub_windows_paths(str(exc))
            _LOGGER.warning("HID error handling DSX instruction type %s: %s", instr.type, scrubbed)
            errors.append(scrub_windows_paths(f"Instruction type {instr.type} HID error: {exc}"))

    applied += _flush_pending_controls(engine, state, valid_ttl, errors)
    if _flush_coalesced_haptics(engine, state.haptics, errors):
        applied += state.haptics_count
    if _flush_coalesced_audio(engine, state.audio_b64, on_base64_audio, errors):
        applied += 1
    status_reply = _safe_build_status_reply(engine, errors) if status_requests > 0 else None
    if status_reply is not None:
        applied += status_requests
    instr_types = tuple(i.type for i in packet.instructions)
    return DsxProcessResult(
        applied, blocked, tuple(errors), status_reply, len(packet.instructions), instr_types
    )


def _format_validation_error(exc: ValidationError) -> str:
    """Format Pydantic schema validation errors without exposing internal model class names."""
    errors = exc.errors()
    if not errors:
        return "schema validation failed"
    first = errors[0]
    msg = str(first.get("msg") or "schema validation failed")
    loc = ".".join(str(part) for part in first.get("loc", ()))
    return f"{loc}: {msg}" if loc else msg


def process_dsx_packet(
    raw_bytes: bytes, engine: DualSenseWorkbenchEngine, *,
    ttl_seconds: float = 5.0, on_base64_audio: Callable[[str], None] | None = None,
) -> DsxProcessResult:
    """Validate and dispatch a DSX Legacy UDP JSON packet into the workbench engine."""
    valid_ttl = _validate_ttl_seconds(ttl_seconds)
    if len(raw_bytes) > MAX_UDP_PACKET_BYTES:
        return DsxProcessResult(0, 0, ("Packet exceeds 64 KiB safety cap",))
    try:
        packet = _parse_dsx_packet(raw_bytes)
    except ValidationError as exc:
        detail = _format_validation_error(exc)
        return DsxProcessResult(0, 0, (scrub_windows_paths(f"Invalid DSX JSON packet: {detail}"),))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return DsxProcessResult(0, 0, (scrub_windows_paths(f"Invalid DSX JSON packet: {exc}"),))
    return _run_packet_instructions(
        packet, engine, valid_ttl=valid_ttl, on_base64_audio=on_base64_audio)
