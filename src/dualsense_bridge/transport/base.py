"""Abstract controller transport contract and device descriptors (Layer 2a)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol

from dualsense_bridge.protocol._validation import mask_mac_address, strip_control_chars
from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID
from dualsense_bridge.protocol.reports import InputState, OutputCommand

ConnectionMode = Literal["usb", "bluetooth", "mock"]

_VALID_WIRE_MODES: frozenset[str] = frozenset({"usb", "bluetooth"})


def validate_wire_mode(wire_mode: ConnectionMode) -> ConnectionMode:
    """Validate a physical or simulated DualSense wire mode ('usb' or 'bluetooth')."""
    if wire_mode not in _VALID_WIRE_MODES:
        raise ValueError(f"wire_mode must be 'usb' or 'bluetooth', got {wire_mode!r}")
    return wire_mode


def _clean_public_str(value: str) -> str:
    return strip_control_chars(value).strip()


def _redact_path(path: str) -> str:
    if not path.strip():
        return ""
    if path.startswith("mock://"):
        return _clean_public_str(path)
    return "<redacted>"


def _redact_serial(serial: str) -> str:
    return "<redacted>" if serial.strip() else ""


@dataclass(frozen=True, slots=True)
class DeviceInfo:
    """Immutable identity of a discovered DualSense controller (raw fields internal-only)."""

    path: str
    vid: int
    pid: int
    product_name: str
    connection_mode: ConnectionMode
    serial: str = ""
    mac_address: str = ""
    firmware_version: str = ""
    update_version: str = ""
    hardware_info: str = ""
    build_date: str = ""

    @property
    def is_edge(self) -> bool:
        """Return True if this controller is a DualSense Edge (PID 0x0DF2)."""
        return self.pid == DUALSENSE_EDGE_PID

    def __repr__(self) -> str:
        """Zero-PII repr redacting raw Win32 paths, serials, and Bluetooth MAC addresses."""
        return (
            f"DeviceInfo(path={_redact_path(self.path)!r}, "
            f"vid=0x{self.vid:04X}, pid=0x{self.pid:04X}, "
            f"product_name={_clean_public_str(self.product_name)!r}, "
            f"connection_mode={self.connection_mode!r}, "
            f"serial={_redact_serial(self.serial)!r}, "
            f"mac_address={mask_mac_address(self.mac_address)!r}, "
            f"firmware_version={_clean_public_str(self.firmware_version)!r}, "
            f"update_version={_clean_public_str(self.update_version)!r}, "
            f"hardware_info={_clean_public_str(self.hardware_info)!r}, "
            f"build_date={_clean_public_str(self.build_date)!r})"
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Return a Zero-PII public dictionary safe for API, WebSocket, and CLI output."""
        return {
            "path": _redact_path(self.path),
            "vid": self.vid,
            "pid": self.pid,
            "product_name": _clean_public_str(self.product_name),
            "connection_mode": self.connection_mode,
            "serial": _redact_serial(self.serial),
            "mac_address": mask_mac_address(self.mac_address),
            "firmware_version": _clean_public_str(self.firmware_version),
            "update_version": _clean_public_str(self.update_version),
            "hardware_info": _clean_public_str(self.hardware_info),
            "build_date": _clean_public_str(self.build_date),
            "is_edge": self.is_edge,
        }


class ControllerTransport(Protocol):
    """Narrow transport interface hiding USB HID, Bluetooth HID, or mock simulation."""

    @property
    def device_info(self) -> DeviceInfo:
        """Return descriptor for the attached controller."""

    @property
    def is_connected(self) -> bool:
        """Return True when the transport handle is open and ready."""

    @property
    def raw_imu_calibration(self) -> bytes | None:
        """Return raw Feature Report 0x05 IMU calibration bytes, or None if unavailable."""

    def open(self) -> None:
        """Open connection to the controller."""

    def close(self) -> None:
        """Close connection and release OS handles."""

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        """Read the next parsed gameplay input state, or None on timeout."""

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        """Wait for input, drain queued FIFO packets without blocking, and return newest state."""

    def send_output(self, command: OutputCommand) -> bytes:
        """Encode and transmit an OutputCommand; return the raw wire bytes sent."""


class BtHapticsTransport(Protocol):
    """Transport capability protocol for Bluetooth 0x32 3 kHz VCM haptic streaming."""

    def prime_bt_audio(self) -> bytes:
        """Send the mandatory 142-byte BT 0x32 audio/haptics prime report."""

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        """Send a 142-byte BT 0x32 frame carrying a 64-byte 3 kHz int8 stereo haptic payload."""


__all__ = [
    "BtHapticsTransport",
    "ConnectionMode",
    "ControllerTransport",
    "DeviceInfo",
    "validate_wire_mode",
]
