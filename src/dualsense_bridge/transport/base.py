"""Abstract controller transport contract and device descriptors (Layer 2a)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID
from dualsense_bridge.protocol.reports import InputState, OutputCommand

ConnectionMode = Literal["usb", "bluetooth", "mock"]


@dataclass(frozen=True, slots=True)
class DeviceInfo:
    """Immutable identity of a discovered DualSense controller."""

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
