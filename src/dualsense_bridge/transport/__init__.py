"""Controller transport layer (Layer 2a — native Windows HID + deterministic mock)."""

from __future__ import annotations

import logging

from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport, _validate_wire_mode
from dualsense_bridge.transport.win32_hid import Win32HidTransport, enumerate_dualsense_hid_devices

logger = logging.getLogger(__name__)


def open_transport(
    *, prefer_mock: bool = False, mock_wire_mode: ConnectionMode = "usb"
) -> ControllerTransport:
    """Open the first usable physical DualSense controller, or fall back to Mock."""
    validated_mock_mode = _validate_wire_mode(mock_wire_mode)
    if not prefer_mock:
        try:
            devices = enumerate_dualsense_hid_devices()
        except OSError as exc:
            logger.warning(
                "Could not enumerate DualSense HID devices: %s. Falling back to Mock transport.",
                exc,
            )
            devices = []
        for dev in devices:
            transport: ControllerTransport = Win32HidTransport(dev)
            try:
                transport.open()
                return transport
            except OSError as exc:
                logger.warning(
                    "Could not open %s (%s): %s. Check Steam Input, DS4Windows, or HidHide "
                    "exclusive access, or retry with --mock.",
                    dev.product_name,
                    dev.connection_mode,
                    exc,
                )
    mock = MockDualSenseTransport(wire_mode=validated_mock_mode)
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
