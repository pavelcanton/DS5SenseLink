"""Pure DualSense HID protocol engine (Layer 0 — zero OS dependencies)."""

from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_input_report,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect

__all__ = [
    "InputState",
    "OutputCommand",
    "TriggerEffect",
    "build_bt_output_report",
    "build_usb_output_report",
    "parse_bt_input_report",
    "parse_usb_input_report",
]
