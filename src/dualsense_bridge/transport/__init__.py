"""Controller transport layer (Layer 2a — native Windows HID + deterministic mock)."""

from __future__ import annotations

import logging
import re

from dualsense_bridge.protocol._validation import strip_control_chars
from dualsense_bridge.transport.base import (
    BtHapticsTransport,
    ConnectionMode,
    ControllerTransport,
    DeviceInfo,
    validate_wire_mode,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport, enumerate_dualsense_hid_devices

logger = logging.getLogger(__name__)

_WIN32_PATH_RE = re.compile(
    r"\\\\[^\s\"'<>|,;)]+"
    r"|\\\?\?\\[^\s\"'<>|,;)]+"
    r"|(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s\"'<>|,;)]+"
    r"|(?<![A-Za-z0-9])(?:hid|usb|bth|bthenum|bthle)[#\\][^\s\"'<>|,;)]+",
    re.IGNORECASE,
)
_MAC_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
_HEX12_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")


def _sanitize_transport_error(exc: OSError, dev: DeviceInfo | None = None) -> str:
    """Scrub raw HID device paths, MACs, serials, and control characters from log messages."""
    msg = strip_control_chars(str(exc))
    if dev is not None:
        for secret in (dev.path, dev.serial, dev.mac_address):
            cleaned = strip_control_chars(secret).strip()
            if cleaned and not cleaned.startswith("mock://"):
                msg = re.sub(re.escape(cleaned), "<redacted>", msg, flags=re.IGNORECASE)
    msg = _WIN32_PATH_RE.sub("<redacted-path>", msg)
    msg = _MAC_RE.sub("<redacted-mac>", msg)
    msg = _HEX12_RE.sub("<redacted-id>", msg)
    msg = msg.strip()
    if len(msg) > 200:
        msg = msg[:200] + "..."
    return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__


def open_transport(
    *, prefer_mock: bool = False, mock_wire_mode: ConnectionMode = "usb"
) -> ControllerTransport:
    """Open the first usable physical DualSense controller, or fall back to Mock."""
    validated_mock_mode = validate_wire_mode(mock_wire_mode)
    hid_open_blocked = False
    if not prefer_mock:
        try:
            devices = enumerate_dualsense_hid_devices()
        except OSError as exc:
            logger.warning(
                "Could not enumerate DualSense HID devices: %s. Falling back to Mock transport.",
                _sanitize_transport_error(exc),
            )
            devices = []
        open_failed = False
        for dev in devices:
            transport: ControllerTransport = Win32HidTransport(dev)
            try:
                transport.open()
                return transport
            except OSError as exc:
                open_failed = True
                safe_name = strip_control_chars(dev.product_name).strip()
                logger.warning(
                    "Could not open %s (%s): %s. Check Steam Input, DS4Windows, or HidHide "
                    "exclusive access, or retry with --mock.",
                    safe_name,
                    dev.connection_mode,
                    _sanitize_transport_error(exc, dev),
                )
        hid_open_blocked = bool(devices and open_failed)
    mock = MockDualSenseTransport(
        wire_mode=validated_mock_mode,
        hid_open_blocked=hid_open_blocked,
    )
    mock.open()
    return mock


__all__ = [
    "BtHapticsTransport",
    "ConnectionMode",
    "ControllerTransport",
    "DeviceInfo",
    "MockDualSenseTransport",
    "Win32HidTransport",
    "enumerate_dualsense_hid_devices",
    "open_transport",
]
