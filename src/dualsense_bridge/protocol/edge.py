"""Strictly read-only DualSense Edge (PID 0x0DF2) input telemetry decoder (Layer 0)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_INPUT,
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    BT_INPUT_SUBTYPE_GAMEPLAY,
    BT_INPUT_SUBTYPE_GAMEPLAY_ALT,
    DUALSENSE_EDGE_PID,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    _validate_byte_buffer,
    verify_bt_crc32,
)

TriggerStopLevel = Literal["full", "medium", "short", "unknown"]

# InputState.buttons_2 bitmasks (standard DualSense bits 0..2 + Edge bits 4..7)
DS_BUTTONS2_PS: int = 0x01
DS_BUTTONS2_TOUCHPAD: int = 0x02
DS_BUTTONS2_MUTE: int = 0x04
EDGE_BUTTONS2_FN_L: int = 0x10
EDGE_BUTTONS2_FN_R: int = 0x20
EDGE_BUTTONS2_PADDLE_LEFT: int = 0x40
EDGE_BUTTONS2_PADDLE_RIGHT: int = 0x80

# Read-only DualSense Edge offsets inside the 63-byte common input payload
# (USB 0x01: common starts at byte 1; BT 0x31 gameplay: common starts at byte 2).
# Note: buttons_2 bits 0x10..0x80 are the authoritative hid-playstation.c Edge inputs;
# trailing raw status/stop bytes degrade safely to 0/"unknown" when unset or unauthenticated.
EDGE_COMMON_PROFILE_OFFSET: int = 54
EDGE_COMMON_TRIGGER_STOP_OFFSET: int = 55
EDGE_MAX_PROFILE_SLOT: int = 3

_BT_GAMEPLAY_SUBTYPES: frozenset[int] = frozenset(
    {BT_INPUT_SUBTYPE_GAMEPLAY_ALT, BT_INPUT_SUBTYPE_GAMEPLAY}
)
_TRIGGER_STOP_NIBBLE_MAP: dict[int, TriggerStopLevel] = {
    1: "full",
    2: "medium",
    3: "short",
}


@dataclass(frozen=True, slots=True)
class EdgeTelemetryState:
    """Immutable read-only DualSense Edge hardware button, profile, and trigger-stop state."""

    is_edge: bool = False
    fn_left: bool = False
    fn_right: bool = False
    paddle_left: bool = False
    paddle_right: bool = False
    active_profile_slot: int = 0
    left_trigger_stop: TriggerStopLevel = "unknown"
    right_trigger_stop: TriggerStopLevel = "unknown"

    def to_dict(self) -> dict[str, Any]:
        """Return a strict JSON-serializable dictionary representation."""
        return {
            "is_edge": self.is_edge,
            "fn_left": self.fn_left,
            "fn_right": self.fn_right,
            "paddle_left": self.paddle_left,
            "paddle_right": self.paddle_right,
            "active_profile_slot": self.active_profile_slot,
            "left_trigger_stop": self.left_trigger_stop,
            "right_trigger_stop": self.right_trigger_stop,
        }


def is_dualsense_edge_pid(pid: int) -> bool:
    """Return True strictly when pid is an int equal to DUALSENSE_EDGE_PID (0x0DF2)."""
    return not isinstance(pid, bool) and isinstance(pid, int) and pid == DUALSENSE_EDGE_PID


def is_mute_button_pressed(state: InputState) -> bool:
    """Return True when the DualSense hardware Mute button bit (0x04) is set."""
    if not isinstance(state, InputState):
        raise TypeError(f"state must be InputState, got {type(state).__name__}")
    return bool(state.buttons_2 & DS_BUTTONS2_MUTE)


def _as_byte_sequence(raw_report: object) -> bytes | bytearray | memoryview | None:
    if not isinstance(raw_report, (bytes, bytearray, memoryview)):
        return None
    try:
        return _validate_byte_buffer(raw_report, "raw_report")
    except (TypeError, ValueError):
        return None


def _verify_bt_frame_crc(buf: bytes | bytearray | memoryview) -> bool:
    if len(buf) == BT_INPUT_REPORT_SIZE:
        return verify_bt_crc32(buf, seed=BT_CRC_SEED_INPUT)
    if isinstance(buf, memoryview):
        with buf[:BT_INPUT_REPORT_SIZE] as frame:
            return verify_bt_crc32(frame, seed=BT_CRC_SEED_INPUT)
    with memoryview(buf) as view, view[:BT_INPUT_REPORT_SIZE] as frame:
        return verify_bt_crc32(frame, seed=BT_CRC_SEED_INPUT)


def _resolve_common_offset(buf: bytes | bytearray | memoryview) -> int | None:
    length = len(buf)
    if length < 1:
        return None
    report_id = buf[0]
    if report_id == USB_INPUT_REPORT_ID:
        return 1 if length >= USB_INPUT_REPORT_SIZE else None
    if report_id == BT_INPUT_REPORT_ID:
        if length < BT_INPUT_REPORT_SIZE or (buf[1] & 0x0F) not in _BT_GAMEPLAY_SUBTYPES:
            return None
        return 2 if _verify_bt_frame_crc(buf) else None
    return None


def _decode_raw_edge_fields(raw_report: object) -> tuple[int, TriggerStopLevel, TriggerStopLevel]:
    buf = _as_byte_sequence(raw_report)
    if buf is None:
        return 0, "unknown", "unknown"
    common_offset = _resolve_common_offset(buf)
    if common_offset is None:
        return 0, "unknown", "unknown"
    raw_profile = buf[common_offset + EDGE_COMMON_PROFILE_OFFSET] & 0x0F
    profile_slot = raw_profile if raw_profile <= EDGE_MAX_PROFILE_SLOT else 0
    stop_byte = buf[common_offset + EDGE_COMMON_TRIGGER_STOP_OFFSET]
    left_stop = _TRIGGER_STOP_NIBBLE_MAP.get(stop_byte & 0x0F, "unknown")
    right_stop = _TRIGGER_STOP_NIBBLE_MAP.get((stop_byte >> 4) & 0x0F, "unknown")
    return profile_slot, left_stop, right_stop


def decode_edge_telemetry(
    state: InputState,
    *,
    pid: int,
    raw_report: bytes | bytearray | memoryview | None = None,
) -> EdgeTelemetryState:
    """Decode read-only DualSense Edge telemetry; always returns clean defaults for non-Edge."""
    if not isinstance(state, InputState):
        raise TypeError(f"state must be InputState, got {type(state).__name__}")
    if not is_dualsense_edge_pid(pid):
        return EdgeTelemetryState()
    b2 = state.buttons_2
    profile_slot, left_stop, right_stop = _decode_raw_edge_fields(raw_report)
    return EdgeTelemetryState(
        is_edge=True,
        fn_left=bool(b2 & EDGE_BUTTONS2_FN_L),
        fn_right=bool(b2 & EDGE_BUTTONS2_FN_R),
        paddle_left=bool(b2 & EDGE_BUTTONS2_PADDLE_LEFT),
        paddle_right=bool(b2 & EDGE_BUTTONS2_PADDLE_RIGHT),
        active_profile_slot=profile_slot,
        left_trigger_stop=left_stop,
        right_trigger_stop=right_stop,
    )


__all__ = [
    "DS_BUTTONS2_MUTE",
    "DS_BUTTONS2_PS",
    "DS_BUTTONS2_TOUCHPAD",
    "EDGE_BUTTONS2_FN_L",
    "EDGE_BUTTONS2_FN_R",
    "EDGE_BUTTONS2_PADDLE_LEFT",
    "EDGE_BUTTONS2_PADDLE_RIGHT",
    "EDGE_COMMON_PROFILE_OFFSET",
    "EDGE_COMMON_TRIGGER_STOP_OFFSET",
    "EDGE_MAX_PROFILE_SLOT",
    "EdgeTelemetryState",
    "TriggerStopLevel",
    "decode_edge_telemetry",
    "is_dualsense_edge_pid",
    "is_mute_button_pressed",
]
