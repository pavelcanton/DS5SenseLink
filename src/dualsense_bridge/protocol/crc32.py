"""DualSense Bluetooth IEEE 802.3 CRC-32 calculation and verification."""

from __future__ import annotations

import struct
import zlib

from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_FEATURE_GET,
    BT_CRC_SEED_FEATURE_SET,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
)

_U32_LE = struct.Struct("<I")


def compute_bt_crc32(payload: bytes | bytearray | memoryview, seed: int) -> int:
    """Compute IEEE 802.3 CRC-32 starting from a DualSense HIDP header pre-seed."""
    return zlib.crc32(payload, seed) & 0xFFFFFFFF


def compute_bt_output_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth output report (HIDP 0xA2 -> seed 0xEADA2D49)."""
    return zlib.crc32(report_without_crc, BT_CRC_SEED_OUTPUT) & 0xFFFFFFFF


def compute_bt_input_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth input report (HIDP 0xA1 -> seed 0x73D37CF3)."""
    return zlib.crc32(report_without_crc, BT_CRC_SEED_INPUT) & 0xFFFFFFFF


def compute_bt_feature_set_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth SET_REPORT feature frame (HIDP 0x53 -> 0x2060EFC3)."""
    return zlib.crc32(report_without_crc, BT_CRC_SEED_FEATURE_SET) & 0xFFFFFFFF


def compute_bt_feature_get_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth GET_REPORT feature response (HIDP 0xA3 -> 0x9DDD1DDF)."""
    return zlib.crc32(report_without_crc, BT_CRC_SEED_FEATURE_GET) & 0xFFFFFFFF


def write_bt_crc32_into(buf: bytearray, seed: int = BT_CRC_SEED_OUTPUT) -> bytes:
    """Write trailing 4-byte little-endian CRC-32 in-place into buf and return immutable bytes."""
    body_len = len(buf) - 4
    if body_len < 1:
        raise ValueError(f"BT report buffer must be >= 5 bytes for in-place CRC, got {len(buf)}")
    crc = zlib.crc32(memoryview(buf)[:body_len], seed) & 0xFFFFFFFF
    _U32_LE.pack_into(buf, body_len, crc)
    return bytes(buf)


def append_bt_crc32(report_without_crc: bytes | bytearray, seed: int = BT_CRC_SEED_OUTPUT) -> bytes:
    """Return a new immutable bytes buffer with the 4-byte little-endian CRC-32 appended."""
    crc = zlib.crc32(report_without_crc, seed) & 0xFFFFFFFF
    return bytes(report_without_crc) + _U32_LE.pack(crc)


def verify_bt_crc32(full_report: bytes | bytearray, seed: int = BT_CRC_SEED_INPUT) -> bool:
    """Verify the trailing 4-byte little-endian CRC-32 on a complete BT HID report."""
    n = len(full_report)
    if n < 5:
        return False
    body_len = n - 4
    expected = zlib.crc32(memoryview(full_report)[:body_len], seed) & 0xFFFFFFFF
    actual: int = _U32_LE.unpack_from(full_report, body_len)[0]
    return expected == actual
