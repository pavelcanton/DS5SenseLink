"""Strictly read-only DualSense Edge (PID 0x0DF2) input telemetry decoder (Layer 0)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID
from dualsense_bridge.protocol.reports import InputState

TriggerStopLevel = Literal["full", "medium", "short", "unknown", "unsupported"]

# InputState.buttons_2 bitmasks (DualSense bits 0..2 + Edge bits 4..7 per hid-playstation.c)
DS_BUTTONS2_PS: int = 0x01
DS_BUTTONS2_TOUCHPAD: int = 0x02
DS_BUTTONS2_MUTE: int = 0x04
EDGE_BUTTONS2_FN_L: int = 0x10
EDGE_BUTTONS2_FN_R: int = 0x20
EDGE_BUTTONS2_PADDLE_LEFT: int = 0x40
EDGE_BUTTONS2_PADDLE_RIGHT: int = 0x80


@dataclass(frozen=True, slots=True)
class EdgeTelemetryState:
    """Immutable read-only DualSense Edge hardware button and capability state.

    Upstream DualSense Edge (0x0DF2) standard USB 0x01 / BT 0x31 input reports expose
    only buttons_2 bits 0x10..0x80 (FnL, FnR, PaddleL, PaddleR). Rear 3-stage trigger
    stops are purely mechanical (not electronically reported in standard input frames)
    and active onboard profile slots are not present in standard input common bytes.
    """

    is_edge: bool = False
    fn_left: bool = False
    fn_right: bool = False
    paddle_left: bool = False
    paddle_right: bool = False
    active_profile_slot: int | None = None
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


def decode_edge_telemetry(
    state: InputState,
    *,
    pid: int,
    raw_report: bytes | bytearray | memoryview | None = None,
) -> EdgeTelemetryState:
    """Decode read-only DualSense Edge telemetry without fabricating unsupported fields.

    ``raw_report`` is accepted for caller compatibility and safely ignored: standard
    0x01/0x31 input frames do not carry onboard profile slots or mechanical trigger stop
    positions.
    """
    if not isinstance(state, InputState):
        raise TypeError(f"state must be InputState, got {type(state).__name__}")
    del raw_report
    if not is_dualsense_edge_pid(pid):
        return EdgeTelemetryState()
    b2 = state.buttons_2
    return EdgeTelemetryState(
        is_edge=True,
        fn_left=bool(b2 & EDGE_BUTTONS2_FN_L),
        fn_right=bool(b2 & EDGE_BUTTONS2_FN_R),
        paddle_left=bool(b2 & EDGE_BUTTONS2_PADDLE_LEFT),
        paddle_right=bool(b2 & EDGE_BUTTONS2_PADDLE_RIGHT),
        active_profile_slot=None,
        left_trigger_stop="unsupported",
        right_trigger_stop="unsupported",
    )


__all__ = [
    "DS_BUTTONS2_MUTE",
    "DS_BUTTONS2_PS",
    "DS_BUTTONS2_TOUCHPAD",
    "EDGE_BUTTONS2_FN_L",
    "EDGE_BUTTONS2_FN_R",
    "EDGE_BUTTONS2_PADDLE_LEFT",
    "EDGE_BUTTONS2_PADDLE_RIGHT",
    "EdgeTelemetryState",
    "TriggerStopLevel",
    "decode_edge_telemetry",
    "is_dualsense_edge_pid",
    "is_mute_button_pressed",
]
