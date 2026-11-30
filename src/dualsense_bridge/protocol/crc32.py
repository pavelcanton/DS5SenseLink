"""DualSense Bluetooth IEEE 802.3 CRC-32 calculation and verification."""

from __future__ import annotations

import struct
import zlib

from dualsense_bridge.protocol._validation import require_int, snapshot_byte_buffer
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_FEATURE_GET,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
)

_U32_LE = struct.Struct("<I")


def _crc32_prefix(buf: bytes | memoryview, length: int, seed: int) -> int:
    if type(buf) is bytes:
        return zlib.crc32(buf[:length], seed) & 0xFFFFFFFF
    if isinstance(buf, memoryview):
        with buf[:length] as body:
            return zlib.crc32(body, seed) & 0xFFFFFFFF
    return zlib.crc32(buf[:length], seed) & 0xFFFFFFFF


def _validate_seed(seed: int) -> int:
    val = require_int("CRC-32 seed", seed)
    if not 0 <= val <= 0xFFFFFFFF:
        raise ValueError(f"CRC-32 seed must be in [0, 0xFFFFFFFF], got {val}")
    return val


def _validate_frame_size(name: str, size: int) -> int:
    val = require_int(name, size)
    if val < 5:
        raise ValueError(f"{name} must be >= 5, got {val}")
    return val


def compute_bt_crc32(payload: bytes | bytearray | memoryview, seed: int) -> int:
    """Compute IEEE 802.3 CRC-32 starting from a DualSense HIDP header pre-seed."""
    buf = payload if type(payload) is bytes else snapshot_byte_buffer(payload, "payload")
    seed_val = (
        seed if type(seed) is int and 0 <= seed <= 0xFFFFFFFF else _validate_seed(seed)
    )
    return zlib.crc32(buf, seed_val) & 0xFFFFFFFF


def compute_bt_output_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth output report (HIDP 0xA2 -> seed 0xEADA2D49)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_OUTPUT)


def compute_bt_input_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth input report (HIDP 0xA1 -> seed 0x73D37CF3)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_INPUT)


def compute_bt_feature_get_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth GET_REPORT feature response (HIDP 0xA3 -> 0x9DDD1DDF)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_FEATURE_GET)


def write_bt_crc32_into(buf: bytearray, seed: int = BT_CRC_SEED_OUTPUT) -> bytes:
    """Write trailing 4-byte little-endian CRC-32 in-place into buf and return immutable bytes."""
    if not isinstance(buf, bytearray):
        raise TypeError(f"buf must be bytearray, got {type(buf).__name__}")
    seed_val = (
        seed if type(seed) is int and 0 <= seed <= 0xFFFFFFFF else _validate_seed(seed)
    )
    if type(buf) is bytearray:
        buf_len = len(buf)
        body_len = buf_len - 4
        if body_len < 1:
            raise ValueError(
                f"BT report buffer must be >= 5 bytes for in-place CRC, got {buf_len}"
            )
        _U32_LE.pack_into(buf, body_len, zlib.crc32(buf[:body_len], seed_val) & 0xFFFFFFFF)
        return bytes(buf)
    with memoryview(buf) as mv:
        buf_len = len(mv)
        body_len = buf_len - 4
        if body_len < 1:
            raise ValueError(
                f"BT report buffer must be >= 5 bytes for in-place CRC, got {buf_len}"
            )
        crc = _crc32_prefix(mv, body_len, seed_val)
        _U32_LE.pack_into(mv, body_len, crc)
        return mv.tobytes()


def append_bt_crc32(
    report_without_crc: bytes | bytearray | memoryview,
    seed: int = BT_CRC_SEED_OUTPUT,
) -> bytes:
    """Return a new immutable bytes buffer with the 4-byte little-endian CRC-32 appended."""
    buf = (
        report_without_crc
        if type(report_without_crc) is bytes
        else snapshot_byte_buffer(report_without_crc, "report_without_crc")
    )
    seed_val = (
        seed if type(seed) is int and 0 <= seed <= 0xFFFFFFFF else _validate_seed(seed)
    )
    if len(buf) < 1:
        raise ValueError("BT report body must be >= 1 byte before appending CRC-32")
    crc = zlib.crc32(buf, seed_val) & 0xFFFFFFFF
    return buf + _U32_LE.pack(crc)


def verify_bt_crc32(
    full_report: bytes | bytearray | memoryview,
    seed: int = BT_CRC_SEED_INPUT,
) -> bool:
    """Verify the trailing 4-byte little-endian CRC-32 on a complete BT HID report."""
    buf = (
        full_report
        if type(full_report) is bytes
        else snapshot_byte_buffer(full_report, "full_report")
    )
    seed_val = (
        seed if type(seed) is int and 0 <= seed <= 0xFFFFFFFF else _validate_seed(seed)
    )
    n = len(buf)
    if n < 5:
        return False
    body_len = n - 4
    expected = zlib.crc32(buf[:body_len], seed_val) & 0xFFFFFFFF
    actual: int = _U32_LE.unpack_from(buf, body_len)[0]
    return expected == actual


def verify_bt_frame_crc32(
    data: bytes | bytearray | memoryview,
    frame_size: int,
    seed: int = BT_CRC_SEED_INPUT,
) -> bool:
    """Verify the trailing 4-byte CRC-32 of a fixed-size BT frame prefix (zero TOCTOU)."""
    buf = data if type(data) is bytes else snapshot_byte_buffer(data, "data")
    size = (
        frame_size
        if type(frame_size) is int and frame_size >= 5
        else _validate_frame_size("frame_size", frame_size)
    )
    seed_val = (
        seed if type(seed) is int and 0 <= seed <= 0xFFFFFFFF else _validate_seed(seed)
    )
    if len(buf) < size:
        return False
    body_len = size - 4
    expected = zlib.crc32(buf[:body_len], seed_val) & 0xFFFFFFFF
    actual: int = _U32_LE.unpack_from(buf, body_len)[0]
    return expected == actual


def extract_bt_feature_report(
    data: bytes | bytearray | memoryview,
    min_len: int,
    seed: int = BT_CRC_SEED_FEATURE_GET,
) -> bytes | None:
    """Extract and CRC-verify a BT GET_REPORT feature payload (exact min_len or padded buffer)."""
    buf = snapshot_byte_buffer(data, "data")
    size = _validate_frame_size("min_len", min_len)
    seed_val = _validate_seed(seed)
    if len(buf) < size:
        return None
    if verify_bt_frame_crc32(buf, size, seed=seed_val):
        return buf[:size]
    if len(buf) > size and verify_bt_crc32(buf, seed=seed_val):
        return buf
    return None
