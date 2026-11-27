"""Controller transport layer (Layer 2a — native Windows HID + deterministic mock)."""

from __future__ import annotations

from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport, enumerate_dualsense_hid_devices


def open_transport(
    *, prefer_mock: bool = False, mock_wire_mode: ConnectionMode = "usb"
) -> ControllerTransport:
    """Open the first physical DualSense controller, or fall back to MockDualSenseTransport."""
    if not prefer_mock:
        devices = enumerate_dualsense_hid_devices()
        if devices:
            transport: ControllerTransport = Win32HidTransport(devices[0])
            transport.open()
            return transport
    mock = MockDualSenseTransport(wire_mode=mock_wire_mode)
    mock.open()
    return mock


__all__ = [
    "ConnectionMode",
    "ControllerTransport",
    "DeviceInfo",
    "MockDualSenseTransport",
    "Win32HidTransport",
    "enumerate_dualsense_hid_devices",
    "open_transport",
]
