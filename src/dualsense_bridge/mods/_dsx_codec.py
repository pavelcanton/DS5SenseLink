"""DSX Legacy UDP v2/v3 wire schema, trigger translation & packet dispatcher (Layer 3)."""

from __future__ import annotations

import datetime
import json
import logging
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods._fs_safe import scrub_windows_paths
from dualsense_bridge.protocol.constants import MuteLedMode, TriggerOpcode
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    TriggerSide,
    UnsafeTriggerOpcodeError,
    validate_trigger_opcode,
)

MAX_UDP_PACKET_BYTES: int = 65_535
MAX_DSX_INSTRUCTIONS: int = 64
MAX_DSX_PARAMS: int = 32
MAX_DSX_PARAM_STR_LEN: int = 256
MAX_BASE64_AUDIO_CHARS: int = 65_536
MAX_TTL_SECONDS: float = 86_400.0
_LOGGER = logging.getLogger(__name__)
_BASE64_COMPACT_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_B64_BAD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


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


def _validate_ttl_seconds(ttl_seconds: float) -> float:
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, (int, float))
        or not math.isfinite(ttl_seconds)
        or ttl_seconds <= 0.0
        or ttl_seconds > MAX_TTL_SECONDS
    ):
        raise ValueError(
            f"ttl_seconds must be a finite number in (0, {MAX_TTL_SECONDS}], got {ttl_seconds!r}"
        )
    return float(ttl_seconds)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid non-standard JSON constant: {token}")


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
    custom_opcode: Any = int(TriggerOpcode.OFF) if not extra else extra[0]
    if isinstance(custom_opcode, bool) or not isinstance(custom_opcode, int):
        raise UnsafeTriggerOpcodeError(
            f"Custom trigger opcode must be an integer, got {type(custom_opcode).__name__}"
        )
    validate_trigger_opcode(custom_opcode, allow_unofficial=True)
    args = extra[1:]
    if custom_opcode == TriggerOpcode.OFF:
        return TriggerEffect(mode="off")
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
    if mode in (DsxTriggerMode.AUTOMATIC_GUN, DsxTriggerMode.VIBRATE_TRIGGER):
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
    if isinstance(val, str):
        _check_string_safe(val, limit, f"at index {idx}")
        return
    if isinstance(val, list):
        for elem in val:
            if isinstance(elem, str):
                _check_string_safe(elem, MAX_DSX_PARAM_STR_LEN, f"nested at index {idx}")
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str):
                _check_string_safe(k, MAX_DSX_PARAM_STR_LEN, f"key at index {idx}")
            if isinstance(v, str):
                _check_string_safe(v, MAX_DSX_PARAM_STR_LEN, f"value at index {idx}")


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
    return compact


def _build_status_reply(engine: DualSenseWorkbenchEngine) -> dict[str, Any]:
    snap = engine.get_snapshot()
    connected = bool(snap.get("connected", False))
    inp = snap.get("input")
    battery = int(inp.get("battery_percent", 0)) if isinstance(inp, dict) else 0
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
        mask = sum((1 << bit) for bit in range(5) if _as_bool_flag(p, 1 + bit, False))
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
) -> tuple[int, int]:
    if itype == DsxInstructionType.RUMBLE_UPDATE:
        left = _clamp(_as_int(p, 1, 0), 0, 255)
        right = _clamp(_as_int(p, 2, 0), 0, 255)
        engine.apply_mod_command(
            OutputCommand(
                motor_left=left,
                motor_right=right,
                enable_rumble=True,
                preserve_audio_haptics=True,
            ),
            ttl_seconds=ttl_seconds,
        )
        return left, right
    left = _clamp(_as_int(p, 1, 128), 0, 255)
    right = _clamp(_as_int(p, 2, 128), 0, 255)
    return left, right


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
    emit_status_reply: bool = True,
) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
    itype = DsxInstructionType(instr.type)
    p = instr.parameters
    if itype == DsxInstructionType.INVALID:
        return None, None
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
        return None, None
    if itype == DsxInstructionType.RESET_TO_USER_SETTINGS:
        engine.reset_mod_override()
        return None, None
    if itype in (DsxInstructionType.RUMBLE_UPDATE, DsxInstructionType.HAPTIC_FEEDBACK):
        return None, _dispatch_rumble_or_haptics(itype, p, engine, ttl_seconds)
    if itype == DsxInstructionType.AUDIO_PLAY_BASE64:
        if len(p) < 2 or not isinstance(p[1], str):
            raise ValueError("AUDIO_PLAY_BASE64 requires a base64 string at Parameters[1]")
        compact_b64 = _validate_base64_audio_payload(p[1])
        if on_base64_audio is not None:
            on_base64_audio(compact_b64)
        else:
            engine.process_base64_haptic_audio(compact_b64)
        return None, None
    return (_build_status_reply(engine) if emit_status_reply else None), None


def _parse_dsx_packet(raw_bytes: bytes) -> DsxPacketModel:
    raw_obj = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    data = _normalize_dsx_json(raw_obj)
    return DsxPacketModel.model_validate(data)


def _flush_coalesced_haptics(
    engine: DualSenseWorkbenchEngine,
    pending_haptics: tuple[int, int] | None,
    errors: list[str],
) -> None:
    if pending_haptics is None:
        return
    try:
        engine.run_haptics_pipeline(
            [], rumble_left=pending_haptics[0], rumble_right=pending_haptics[1]
        )
    except OSError as exc:
        _LOGGER.warning("HID I/O error running coalesced DSX haptics: %s", exc)
        errors.append(scrub_windows_paths(f"DSX coalesced haptics HID I/O error: {exc}"))


def _last_status_index(instructions: list[DsxInstructionModel]) -> int:
    status_type = DsxInstructionType.GET_CONTROLLER_STATUS
    return max((i for i, ins in enumerate(instructions) if ins.type == status_type), default=-1)


def _run_packet_instructions(
    packet: DsxPacketModel,
    engine: DualSenseWorkbenchEngine,
    *,
    valid_ttl: float,
    on_base64_audio: Callable[[str], None] | None,
) -> DsxProcessResult:
    last_status_idx = _last_status_index(packet.instructions)
    applied = 0
    blocked = 0
    errors: list[str] = []
    status_reply: dict[str, Any] | None = None
    pending_haptics: tuple[int, int] | None = None

    for idx, instr in enumerate(packet.instructions):
        try:
            reply, haptics_pair = _dispatch_instruction(
                instr,
                engine,
                ttl_seconds=valid_ttl,
                on_base64_audio=on_base64_audio,
                emit_status_reply=(idx == last_status_idx),
            )
            if instr.type != DsxInstructionType.INVALID:
                applied += 1
            if reply is not None:
                status_reply = reply
            if haptics_pair is not None:
                pending_haptics = haptics_pair
        except UnsafeTriggerOpcodeError as exc:
            blocked += 1
            errors.append(scrub_windows_paths(str(exc)))
        except (ValueError, TypeError) as exc:
            errors.append(scrub_windows_paths(f"Instruction type {instr.type} error: {exc}"))
        except OSError as exc:
            _LOGGER.warning("HID I/O error handling DSX instruction type %s: %s", instr.type, exc)
            errors.append(
                scrub_windows_paths(f"Instruction type {instr.type} HID I/O error: {exc}")
            )

    _flush_coalesced_haptics(engine, pending_haptics, errors)
    return DsxProcessResult(applied, blocked, tuple(errors), status_reply)


def process_dsx_packet(
    raw_bytes: bytes,
    engine: DualSenseWorkbenchEngine,
    *,
    ttl_seconds: float = 5.0,
    on_base64_audio: Callable[[str], None] | None = None,
) -> DsxProcessResult:
    """Validate and dispatch a DSX Legacy UDP JSON packet into the workbench engine."""
    valid_ttl = _validate_ttl_seconds(ttl_seconds)
    if len(raw_bytes) > MAX_UDP_PACKET_BYTES:
        return DsxProcessResult(0, 0, ("Packet exceeds 64 KiB safety cap",))
    try:
        packet = _parse_dsx_packet(raw_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return DsxProcessResult(0, 0, (scrub_windows_paths(f"Invalid DSX JSON packet: {exc}"),))
    return _run_packet_instructions(
        packet, engine, valid_ttl=valid_ttl, on_base64_audio=on_base64_audio
    )
