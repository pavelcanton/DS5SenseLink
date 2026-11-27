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


def compute_bt_crc32(payload: bytes | bytearray | memoryview, seed: int) -> int:
    """Compute IEEE 802.3 CRC-32 starting from a DualSense HIDP header pre-seed."""
    return zlib.crc32(payload, seed) & 0xFFFFFFFF


def compute_bt_output_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth output report (HIDP 0xA2 -> seed 0xEADA2D49)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_OUTPUT)


def compute_bt_input_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth input report (HIDP 0xA1 -> seed 0x73D37CF3)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_INPUT)


def compute_bt_feature_set_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth SET_REPORT feature frame (HIDP 0x53 -> 0x2060EFC3)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_FEATURE_SET)


def compute_bt_feature_get_crc32(report_without_crc: bytes | bytearray | memoryview) -> int:
    """Compute CRC-32 for a Bluetooth GET_REPORT feature response (HIDP 0xA3 -> 0x9DDD1DDF)."""
    return compute_bt_crc32(report_without_crc, BT_CRC_SEED_FEATURE_GET)


def append_bt_crc32(report_without_crc: bytes | bytearray, seed: int = BT_CRC_SEED_OUTPUT) -> bytes:
    """Return a new immutable bytes buffer with the 4-byte little-endian CRC-32 appended."""
    crc = compute_bt_crc32(report_without_crc, seed)
    return bytes(report_without_crc) + struct.pack("<I", crc)


def verify_bt_crc32(full_report: bytes | bytearray, seed: int = BT_CRC_SEED_INPUT) -> bool:
    """Verify the trailing 4-byte little-endian CRC-32 on a complete BT HID report."""
    if len(full_report) < 5:
        return False
    expected = compute_bt_crc32(memoryview(full_report)[:-4], seed)
    actual: int = struct.unpack_from("<I", full_report, len(full_report) - 4)[0]
    return expected == actual
