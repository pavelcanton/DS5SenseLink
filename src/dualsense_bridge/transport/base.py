"""Abstract controller transport contract and device descriptors (Layer 2a)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol

from dualsense_bridge.protocol import reports as _reports_mod
from dualsense_bridge.protocol._validation import mask_mac_address, strip_control_chars
from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID
from dualsense_bridge.protocol.reports import InputState, OutputCommand

ConnectionMode = Literal["usb", "bluetooth", "mock"]

_VALID_WIRE_MODES: frozenset[str] = frozenset({"usb", "bluetooth"})
_BDM_REV_MAP: dict[int, str] = {
    0x03: "BDM-010",
    0x04: "BDM-020",
    0x05: "BDM-030",
    0x06: "BDM-040",
    0x07: "BDM-050",
    0x08: "BDM-050",
    0x09: "BDM-060R",
    0x11: "BDM-060M",
    0x13: "BDM-060X",
}
_MIRRORED_LED_HW_CODES: frozenset[int] = frozenset({0x06, 0x07, 0x08, 0x09, 0x11, 0x13})


def _parse_hex_u32(raw: str) -> int | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        return int(cleaned, 16) if cleaned.lower().startswith("0x") else int(cleaned, 16)
    except ValueError:
        return None


def decode_device_board_revision(info: DeviceInfo) -> dict[str, Any] | None:
    """Pure zero-I/O board revision decoder from Feature 0x20 hardware_info/update_version."""
    hw_int = _parse_hex_u32(info.hardware_info)
    if hw_int is None and not info.is_edge:
        return None
    hw_val = 0 if hw_int is None else hw_int
    upd_val = _parse_hex_u32(info.update_version) or 0
    proto_fn = getattr(_reports_mod, "decode_board_revision", None)
    if callable(proto_fn):
        decoded = proto_fn(hw_val, info.pid, upd_val)
        to_pub = getattr(decoded, "to_public_dict", None)
        if callable(to_pub):
            res: dict[str, Any] = to_pub()
            return res
    hw_rev_code = (hw_val >> 8) & 0xFF
    bdm = (
        "DualSense Edge"
        if info.is_edge
        else _BDM_REV_MAP.get(hw_rev_code, f"Unknown (0x{hw_rev_code:02X})")
    )
    advisory = (
        "Доступна более новая прошивка DualSense — обновите через официальное приложение "
        "PlayStation Accessories."
        if (0 < upd_val < 0x0224)
        else None
    )
    return {
        "bdm_revision": bdm,
        "hw_rev_code": hw_rev_code,
        "is_edge": info.is_edge,
        "player_led_layout": "mirrored" if hw_rev_code in _MIRRORED_LED_HW_CODES else "full",
        "supports_improved_rumble": upd_val >= 0x0224,
        "firmware_advisory": advisory,
    }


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
        board = decode_device_board_revision(self)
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
            "bdm_revision": str(board["bdm_revision"]) if board is not None else "",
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
    "decode_device_board_revision",
    "validate_wire_mode",
]
