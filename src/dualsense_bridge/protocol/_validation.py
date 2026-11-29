"""Shared Layer-0 validation, single-snapshot buffer, and Zero-PII helpers (zero local imports)."""

from __future__ import annotations

import re

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MAC_ADDRESS_RE = re.compile(
    r"^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})"
    r"[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})$"
)


def validate_byte_buffer(
    data: bytes | bytearray | memoryview, name: str = "buffer"
) -> bytes | bytearray | memoryview:
    """Validate a 1D C-contiguous unsigned-byte buffer without pinning bytearray exports."""
    t = type(data)
    if t is bytes or t is bytearray:
        return data
    if isinstance(data, memoryview):
        if data.ndim != 1 or data.format not in ("B", "@B") or not data.c_contiguous:
            raise ValueError(
                f"{name} memoryview must be 1D C-contiguous unsigned bytes ('B'), "
                f"got ndim={data.ndim}, format={data.format!r}, c_contiguous={data.c_contiguous}"
            )
        return data
    if isinstance(data, (bytes, bytearray)):
        with memoryview(data) as mv:
            return mv.tobytes()
    raise TypeError(f"{name} must be bytes, bytearray, or memoryview, got {t.__name__}")


def snapshot_byte_buffer(data: bytes | bytearray | memoryview, name: str = "buffer") -> bytes:
    """Validate and snapshot a byte buffer once to immutable bytes (zero-copy for exact bytes)."""
    buf = validate_byte_buffer(data, name)
    if type(buf) is bytes:
        return buf
    if isinstance(buf, memoryview):
        return buf.tobytes()
    with memoryview(buf) as mv:
        return mv.tobytes()


def require_bool(name: str, value: object) -> bool:
    """Validate that value is strictly a bool."""
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be bool, got {type(value).__name__}")
    return value


def require_int(name: str, value: object) -> int:
    """Validate that value is strictly an int (rejecting bool)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    return value


def require_non_negative_int(name: str, value: object) -> int:
    """Validate that value is a non-negative strict int."""
    val = require_int(name, value)
    if val < 0:
        raise ValueError(f"{name} must be >= 0, got {val}")
    return val


def check_range(name: str, value: object, low: int, high: int) -> int:
    """Validate that value is a strict int within [low, high]."""
    val = require_int(name, value)
    if not low <= val <= high:
        raise ValueError(f"{name} must be in [{low}, {high}], got {val}")
    return val


def strip_control_chars(text: str) -> str:
    """Strip ANSI CSI/OSC escape sequences and ASCII/C1 control characters (<0x20, 0x7F..0x9F)."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _CONTROL_CHARS_RE.sub("", cleaned)


def mask_mac_address(mac: str) -> str:
    """Mask MAC address to AA:BB:CC:**:**:FF (empty -> '', malformed -> '<redacted>')."""
    stripped = mac.strip()
    if not stripped:
        return ""
    match = _MAC_ADDRESS_RE.match(stripped)
    if match is None:
        return "<redacted>"
    g1, g2, g3, _g4, _g5, g6 = match.groups()
    return f"{g1.upper()}:{g2.upper()}:{g3.upper()}:**:**:{g6.upper()}"


__all__ = [
    "check_range",
    "mask_mac_address",
    "require_bool",
    "require_int",
    "require_non_negative_int",
    "snapshot_byte_buffer",
    "strip_control_chars",
    "validate_byte_buffer",
]
