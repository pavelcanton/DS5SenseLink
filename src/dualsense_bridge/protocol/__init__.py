"""Pure DualSense HID protocol engine (Layer 0 — zero OS dependencies)."""

from dualsense_bridge.protocol.reports import (
    FirmwareInfo,
    InputState,
    OutputCommand,
    PairingInfo,
    build_bt_haptics_report,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_input_report,
    parse_feature_firmware_info,
    parse_feature_pairing_info,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect

__all__ = [
    "FirmwareInfo",
    "InputState",
    "OutputCommand",
    "PairingInfo",
    "TriggerEffect",
    "build_bt_haptics_report",
    "build_bt_output_report",
    "build_usb_output_report",
    "parse_bt_input_report",
    "parse_feature_firmware_info",
    "parse_feature_pairing_info",
    "parse_usb_input_report",
]
