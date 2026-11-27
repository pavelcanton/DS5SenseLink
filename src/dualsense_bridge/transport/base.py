"""Abstract controller transport contract and device descriptors (Layer 2a)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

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

    @property
    def is_edge(self) -> bool:
        """Return True if this controller is a DualSense Edge (PID 0x0DF2)."""
        return self.pid == 0x0DF2


class ControllerTransport(Protocol):
    """Narrow transport interface hiding USB HID, Bluetooth HID, or mock simulation."""

    @property
    def device_info(self) -> DeviceInfo:
        """Return descriptor for the attached controller."""

    @property
    def is_connected(self) -> bool:
        """Return True when the transport handle is open and ready."""

    def open(self) -> None:
        """Open connection to the controller."""

    def close(self) -> None:
        """Close connection and release OS handles."""

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        """Read the latest parsed gameplay input state, or None on timeout."""

    def send_output(self, command: OutputCommand) -> bytes:
        """Encode and transmit an OutputCommand; return the raw wire bytes sent."""
