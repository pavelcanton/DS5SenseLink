"""Red-team protocol verification suite built from independent first-principles oracles.

Every expected wire byte, IEEE 802.3 CRC-32 checksum, Linux hid-playstation.c battery/input/
output/feature offset, and Nielk1 10-zone adaptive trigger bit-packing vector in this module is
derived independently from hardware specifications and pure mathematical reference routines —
never copied from ``src/dualsense_bridge/protocol/``.
"""

from __future__ import annotations

import inspect
import math
import struct
import threading
import time
from collections.abc import Sequence
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock

import dualsense_bridge.protocol as protocol_pkg
import dualsense_bridge.protocol.crc32 as crc32_mod
import dualsense_bridge.protocol.reports as reports_mod
import dualsense_bridge.transport._win32_api as win32_api_mod
import dualsense_bridge.transport.win32_hid as win32_hid_mod
from dualsense_bridge.protocol._validation import mask_mac_address, strip_control_chars
from dualsense_bridge.protocol.calibration import (
    DEFAULT_ACCEL_SCALE_G_PER_LSB,
    DEFAULT_GYRO_SCALE_DPS_PER_LSB,
    calibrate_input_state,
    parse_feature_calibration,
)
from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_NOISE_CANCEL_ENABLE,
    AUDIO_CONTROL_SPEAKER_AND_HP,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    AUDIO_CONTROL_SPEAKER_ONLY,
    BT_CRC_HEADER_FEATURE_GET,
    BT_CRC_HEADER_FEATURE_SET,
    BT_CRC_HEADER_INPUT,
    BT_CRC_HEADER_OUTPUT,
    BT_CRC_SEED_FEATURE_GET,
    BT_CRC_SEED_FEATURE_SET,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    BT_OUTPUT_REPORT_SIZES,
    BT_TLV_DUAL_FRAME_FLAG,
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    FEATURE_REPORT_CALIBRATION_ID,
    FEATURE_REPORT_CALIBRATION_SIZE,
    FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
    FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    FEATURE_REPORT_FIRMWARE_ID,
    FEATURE_REPORT_FIRMWARE_SIZE,
    FEATURE_REPORT_PAIRING_ID,
    FEATURE_REPORT_PAIRING_SIZE,
    LIGHTBAR_SETUP_LIGHT_ON,
    LIGHTBAR_SETUP_LIGHT_OUT,
    OFFICIAL_TRIGGER_OPCODES,
    SONY_VID,
    SUPPORTED_PIDS,
    TRIGGER_BLOCK_SIZE,
    UNOFFICIAL_EXTENDED_TRIGGER_OPCODES,
    USB_AUDIO_CHANNEL_MASK,
    USB_AUDIO_IN_CHANNELS,
    USB_AUDIO_OUT_CHANNELS,
    USB_AUDIO_SAMPLE_RATE,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_ID,
    USB_OUTPUT_REPORT_SIZE,
    BtTlvTag,
    LedBrightness,
    MuteControl,
    MuteLedMode,
    TriggerOpcode,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import (
    append_bt_crc32,
    compute_bt_crc32,
    compute_bt_feature_get_crc32,
    compute_bt_input_crc32,
    compute_bt_output_crc32,
    extract_bt_feature_report,
    verify_bt_crc32,
    verify_bt_frame_crc32,
    write_bt_crc32_into,
)
from dualsense_bridge.protocol.edge import (
    EDGE_BUTTONS2_FN_L,
    EDGE_BUTTONS2_FN_R,
    EDGE_BUTTONS2_PADDLE_LEFT,
    EDGE_BUTTONS2_PADDLE_RIGHT,
    EdgeTelemetryState,
    decode_edge_telemetry,
)
from dualsense_bridge.protocol.reports import (
    BoardRevisionInfo,
    BtMicPacket,
    DS5DongleSnapshot,
    FirmwareInfo,
    InputState,
    OutputCommand,
    PairingInfo,
    _append_sized_tlv,
    _decode_battery,
    build_bt_audio_sync,
    build_bt_haptics_report,
    build_bt_output_report,
    build_common_output_payload,
    build_usb_output_report,
    compute_ds5_dongle_warnings,
    decode_board_revision,
    parse_bt_compat_input_report,
    parse_bt_input_report,
    parse_ds5_dongle_config,
    parse_ds5_dongle_telemetry,
    parse_ds5_dongle_version,
    parse_feature_firmware_info,
    parse_feature_pairing_info,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    validate_raw_trigger_block,
    validate_trigger_opcode,
)

# =============================================================================
# INDEPENDENT FIRST-PRINCIPLES ORACLES (NO zlib.crc32, NO src/ FORMULAS)
# =============================================================================

_IEEE_802_3_REFLECTED_POLY = 0xEDB88320


def _oracle_ieee8023_crc32(data: bytes | bytearray, init: int = 0) -> int:
    """Pure bit-by-bit IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320)."""
    crc = (init ^ 0xFFFFFFFF) & 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ _IEEE_802_3_REFLECTED_POLY
            else:
                crc >>= 1
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _oracle_bt_hidp_crc32(hidp_header: int, report_body: bytes | bytearray) -> int:
    """Compute Sony BT HIDP CRC-32 over [hidp_header] + report_body bit-by-bit."""
    return _oracle_ieee8023_crc32(bytes([hidp_header]) + bytes(report_body))


def _oracle_sign_bt_report(hidp_header: int, body: bytes | bytearray) -> bytes:
    """Append trailing little-endian IEEE 802.3 CRC-32 using independent bit-by-bit oracle."""
    crc = _oracle_bt_hidp_crc32(hidp_header, body)
    return bytes(body) + bytes(
        [
            crc & 0xFF,
            (crc >> 8) & 0xFF,
            (crc >> 16) & 0xFF,
            (crc >> 24) & 0xFF,
        ]
    )


def _oracle_i16_le(value: int) -> bytes:
    """Encode signed 16-bit integer as two's complement little-endian bytes manually."""
    assert -32768 <= value <= 32767
    raw = value & 0xFFFF
    return bytes([raw & 0xFF, (raw >> 8) & 0xFF])


def _oracle_u32_le(value: int) -> bytes:
    """Encode unsigned 32-bit integer as little-endian bytes manually."""
    assert 0 <= value <= 0xFFFFFFFF
    return bytes(
        [
            value & 0xFF,
            (value >> 8) & 0xFF,
            (value >> 16) & 0xFF,
            (value >> 24) & 0xFF,
        ]
    )


def _oracle_pack_touch_point(active: bool, contact_id: int, x: int, y: int) -> bytes:
    """Pack DualSense 4-byte touchpad contact per Linux hid-playstation.c bit layout.

    Byte 0: bit 7 = 0 when finger touching (active), 1 when released; bits 0..6 = contact ID.
    Byte 1: X[7:0].
    Byte 2: low nibble = X[11:8]; high nibble = Y[3:0].
    Byte 3: Y[11:4].
    """
    assert 0 <= contact_id <= 0x7F
    assert 0 <= x <= 0xFFF
    assert 0 <= y <= 0xFFF
    b0 = (0x00 if active else 0x80) | contact_id
    b1 = x & 0xFF
    b2 = ((x >> 8) & 0x0F) | ((y & 0x0F) << 4)
    b3 = (y >> 4) & 0xFF
    return bytes([b0, b1, b2, b3])


def _oracle_hid_playstation_battery(status_byte: int) -> tuple[int, int, str]:
    """Independent Linux drivers/hid/hid-playstation.c dualsense_parse_report battery oracle."""
    level_nibble = status_byte & 0x0F
    charging_nibble = (status_byte >> 4) & 0x0F
    if charging_nibble == 0x0:
        pct = level_nibble * 10 + 5
        return level_nibble, 100 if pct > 100 else pct, "discharging"
    if charging_nibble == 0x1:
        pct = level_nibble * 10 + 5
        return level_nibble, 100 if pct > 100 else pct, "charging"
    if charging_nibble == 0x2:
        return level_nibble, 100, "full"
    if charging_nibble in (0xA, 0xB, 0xF):
        return level_nibble, 0, "error"
    return level_nibble, 0, "unknown"


def _oracle_pack_10_zones_nielk1(zones: Sequence[int]) -> bytes:
    """Independent Nielk1 10-zone bit-shift packer (10-bit enable mask + 30-bit 3-bit forces)."""
    assert len(zones) == 10
    mask = 0
    forces_30b = 0
    for i in range(10):
        lvl = zones[i]
        assert 0 <= lvl <= 8
        if lvl > 0:
            mask |= 1 << i
            forces_30b |= (lvl - 1) << (3 * i)
    return bytes(
        [
            mask & 0xFF,
            (mask >> 8) & 0xFF,
            forces_30b & 0xFF,
            (forces_30b >> 8) & 0xFF,
            (forces_30b >> 16) & 0xFF,
            (forces_30b >> 24) & 0xFF,
        ]
    )


def _oracle_build_feature_0x05_calibration(
    *,
    gyro_bias: tuple[int, int, int],
    gyro_pitch_pm: tuple[int, int],
    gyro_yaw_pm: tuple[int, int],
    gyro_roll_pm: tuple[int, int],
    gyro_speed_pm: tuple[int, int],
    accel_x_pm: tuple[int, int],
    accel_y_pm: tuple[int, int],
    accel_z_pm: tuple[int, int],
    total_size: int = 41,
    sign_bt_crc: bool = False,
) -> bytes:
    """Construct a raw DualSense Feature Report 0x05 (41B or 64B) per Linux hid-playstation.c."""
    assert total_size >= 41
    buf = bytearray(total_size)
    buf[0] = 0x05
    vals = [
        gyro_bias[0],
        gyro_bias[1],
        gyro_bias[2],
        gyro_pitch_pm[0],
        gyro_pitch_pm[1],
        gyro_yaw_pm[0],
        gyro_yaw_pm[1],
        gyro_roll_pm[0],
        gyro_roll_pm[1],
        gyro_speed_pm[0],
        gyro_speed_pm[1],
        accel_x_pm[0],
        accel_x_pm[1],
        accel_y_pm[0],
        accel_y_pm[1],
        accel_z_pm[0],
        accel_z_pm[1],
    ]
    for idx, val in enumerate(vals):
        off = 1 + 2 * idx
        buf[off : off + 2] = _oracle_i16_le(val)
    if sign_bt_crc:
        crc = _oracle_bt_hidp_crc32(0xA3, buf[:-4])
        buf[-4:] = _oracle_u32_le(crc)
    return bytes(buf)


def _oracle_calibrate_imu_linux(
    feature_0x05: bytes,
    raw_gyro: tuple[int, int, int],
    raw_accel: tuple[int, int, int],
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    """Independent Linux hid-playstation.c dualsense_get_calibration_data math (deg/s and g).

    Includes explicit zero-denominator guards matching upstream kernel safety checks.
    """
    assert len(feature_0x05) >= 41 and feature_0x05[0] == 0x05
    fields = [struct.unpack_from("<h", feature_0x05, 1 + 2 * i)[0] for i in range(17)]
    pitch_bias, yaw_bias, roll_bias = fields[0], fields[1], fields[2]
    pitch_p, pitch_m = fields[3], fields[4]
    yaw_p, yaw_m = fields[5], fields[6]
    roll_p, roll_m = fields[7], fields[8]
    speed_p, speed_m = fields[9], fields[10]
    ax_p, ax_m = fields[11], fields[12]
    ay_p, ay_m = fields[13], fields[14]
    az_p, az_m = fields[15], fields[16]

    speed_2x = speed_p + speed_m
    gyro_axes = (
        (raw_gyro[0], pitch_bias, pitch_p, pitch_m),
        (raw_gyro[1], yaw_bias, yaw_p, yaw_m),
        (raw_gyro[2], roll_bias, roll_p, roll_m),
    )
    gyro_dps: list[float] = []
    for raw_v, raw_bias, plus_v, minus_v in gyro_axes:
        plus_delta = plus_v - raw_bias
        minus_delta = minus_v - raw_bias
        sens_denom = abs(plus_delta) + abs(minus_delta)
        if speed_p <= 0 or speed_m <= 0 or speed_2x <= 0 or plus_delta * minus_delta >= 0:
            gyro_dps.append(raw_v * DEFAULT_GYRO_SCALE_DPS_PER_LSB)
        else:
            # Linux 6.3+ hid-playstation.c: firmware already zero-biases streamed gyro (bias=0)
            gyro_dps.append(raw_v * (speed_2x / sens_denom))

    accel_axes = (
        (raw_accel[0], ax_p, ax_m),
        (raw_accel[1], ay_p, ay_m),
        (raw_accel[2], az_p, az_m),
    )
    accel_g: list[float] = []
    for raw_v, plus_v, minus_v in accel_axes:
        range_2g = plus_v - minus_v
        if range_2g <= 0:
            accel_g.append(raw_v * DEFAULT_ACCEL_SCALE_G_PER_LSB)
        else:
            bias_a = plus_v - (range_2g / 2.0)
            accel_g.append((raw_v - bias_a) * (2.0 / range_2g))

    return (gyro_dps[0], gyro_dps[1], gyro_dps[2]), (accel_g[0], accel_g[1], accel_g[2])


# =============================================================================
# 1. INDEPENDENT IEEE 802.3 CRC-32 ORACLE & BIT-FLIP TORTURE
# =============================================================================


@pytest.mark.unit
class TestIndependentCrc32Oracle:
    def test_oracle_matches_ieee8023_standard_check_value(self) -> None:
        # Standard IEEE 802.3 / ISO 3309 check value: CRC-32("123456789") == 0xCBF43926
        assert _oracle_ieee8023_crc32(b"123456789") == 0xCBF43926

    def test_hidp_preseeds_match_bit_by_bit_oracle(self) -> None:
        assert BT_CRC_HEADER_INPUT == 0xA1
        assert BT_CRC_HEADER_OUTPUT == 0xA2
        assert BT_CRC_HEADER_FEATURE_GET == 0xA3
        assert BT_CRC_HEADER_FEATURE_SET == 0x53

        assert _oracle_ieee8023_crc32(bytes([0xA1])) == BT_CRC_SEED_INPUT
        assert _oracle_ieee8023_crc32(bytes([0xA2])) == BT_CRC_SEED_OUTPUT
        assert _oracle_ieee8023_crc32(bytes([0xA3])) == BT_CRC_SEED_FEATURE_GET
        assert _oracle_ieee8023_crc32(bytes([0x53])) == BT_CRC_SEED_FEATURE_SET

    def test_all_crc_helpers_match_independent_oracle(self) -> None:
        samples = [
            b"",
            b"\x31",
            bytes([0x31, 0x00, 0x10]) + bytes(range(71)),
            bytes(range(256)),
            bytes([0xFF] * 138),
        ]
        for body in samples:
            assert compute_bt_input_crc32(body) == _oracle_bt_hidp_crc32(0xA1, body)
            assert compute_bt_output_crc32(body) == _oracle_bt_hidp_crc32(0xA2, body)
            assert compute_bt_feature_get_crc32(body) == _oracle_bt_hidp_crc32(0xA3, body)
            assert compute_bt_crc32(body, BT_CRC_SEED_OUTPUT) == _oracle_bt_hidp_crc32(0xA2, body)

        # Sliced memoryview and bytearray immutability
        backing = bytearray(b"PREFIX" + bytes(range(64)) + b"SUFFIX")
        snap = bytes(backing)
        mv = memoryview(backing)[6:-6]
        assert compute_bt_output_crc32(mv) == _oracle_bt_hidp_crc32(0xA2, bytes(range(64)))
        signed = append_bt_crc32(backing, seed=BT_CRC_SEED_OUTPUT)
        assert isinstance(signed, bytes)
        assert bytes(backing) == snap
        assert signed == _oracle_sign_bt_report(0xA2, snap)

    def test_in_place_write_min_lengths_and_cross_seed_isolation(self) -> None:
        # Length boundaries: <5 bytes rejected by both write_bt_crc32_into and verify_bt_crc32
        for bad_len in range(5):
            with pytest.raises(ValueError, match=">= 5 bytes"):
                write_bt_crc32_into(bytearray(bad_len), seed=BT_CRC_SEED_OUTPUT)
            assert verify_bt_crc32(bytes(bad_len), seed=BT_CRC_SEED_INPUT) is False

        # Exact 5-byte minimum (1-byte body + 4-byte LE CRC)
        buf5 = bytearray([0x31, 0, 0, 0, 0])
        out5 = write_bt_crc32_into(buf5, seed=BT_CRC_SEED_OUTPUT)
        assert out5 == _oracle_sign_bt_report(0xA2, b"\x31")
        assert bytes(buf5) == out5
        assert verify_bt_crc32(out5, seed=BT_CRC_SEED_OUTPUT) is True
        # Cross-seed isolation: signed with 0xA2 MUST fail under 0xA1, 0xA3, 0x53
        assert verify_bt_crc32(out5, seed=BT_CRC_SEED_INPUT) is False
        assert verify_bt_crc32(out5, seed=BT_CRC_SEED_FEATURE_GET) is False
        assert verify_bt_crc32(out5, seed=BT_CRC_SEED_FEATURE_SET) is False

    def test_single_bit_flip_rejected_at_every_byte_of_78b_bt_0x31(self) -> None:
        cmd = OutputCommand(
            motor_left=180,
            motor_right=90,
            lightbar_rgb=(12, 34, 56),
            player_leds=0x15,
            left_trigger=TriggerEffect(mode="feedback", position=2, strength=6),
            right_trigger=TriggerEffect(mode="weapon", position=2, end_position=6, strength=7),
        )
        pkt78 = build_bt_output_report(cmd, seq=7, report_id=0x31)
        assert len(pkt78) == 78
        assert pkt78[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, pkt78[:74]))
        assert verify_bt_crc32(pkt78, seed=BT_CRC_SEED_OUTPUT) is True

        for byte_idx in range(78):
            for bit_mask in (0x01, 0x80):
                corrupted = bytearray(pkt78)
                corrupted[byte_idx] ^= bit_mask
                assert verify_bt_crc32(corrupted, seed=BT_CRC_SEED_OUTPUT) is False, (
                    f"Undetected bit flip at BT 0x31 byte {byte_idx} mask 0x{bit_mask:02X}"
                )

    def test_single_bit_flip_rejected_at_every_byte_of_142b_bt_0x32(self) -> None:
        frame_64b = bytes([(i * 13 + 7) & 0xFF for i in range(64)])
        pkt142 = build_bt_haptics_report(seq=11, pkt_counter=0xA5, tlv_64b=frame_64b)
        assert len(pkt142) == 142
        assert pkt142[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, pkt142[:138]))
        assert verify_bt_crc32(pkt142, seed=BT_CRC_SEED_OUTPUT) is True

        for byte_idx in range(142):
            for bit_mask in (0x01, 0x40):
                corrupted = bytearray(pkt142)
                corrupted[byte_idx] ^= bit_mask
                assert verify_bt_crc32(corrupted, seed=BT_CRC_SEED_OUTPUT) is False, (
                    f"Undetected bit flip at BT 0x32 byte {byte_idx} mask 0x{bit_mask:02X}"
                )

    def test_crc_default_seeds_empty_body_memoryview_and_type_guards(self) -> None:
        # M11: Default seeds (NO seed kwarg) & non-zero prefilled tail overwrite + M12 non-alias
        buf5 = bytearray(b"\x31\xff\xaa\x55\xee")
        out5 = write_bt_crc32_into(buf5)
        expected_out = _oracle_sign_bt_report(0xA2, b"\x31")
        assert type(out5) is bytes
        assert out5 == expected_out
        buf5[0] = 0xFC
        assert out5 == expected_out

        appended = append_bt_crc32(b"\x31")
        assert type(appended) is bytes and appended == expected_out

        ba_body = bytearray(b"\x31\x01")
        appended_ba = append_bt_crc32(ba_body)
        ba_body[0] = 0xFC
        assert type(appended_ba) is bytes
        assert appended_ba == _oracle_sign_bt_report(0xA2, b"\x31\x01")

        signed_in = _oracle_sign_bt_report(0xA1, b"\x31\x01")
        assert verify_bt_crc32(signed_in) is True
        assert verify_bt_crc32(expected_out) is False

        # Valid sliced 1D 'B' memoryview accepted by append_bt_crc32 & verify_bt_crc32
        padded = bytearray(b"XX" + signed_in + b"YY")
        mv_signed = memoryview(padded)[2:-2]
        assert verify_bt_crc32(mv_signed, seed=BT_CRC_SEED_INPUT) is True
        mv_body = memoryview(padded)[2:-6]
        assert append_bt_crc32(mv_body, seed=BT_CRC_SEED_INPUT) == signed_in

        # Empty body rejected by append_bt_crc32 (round-trip >=5B contract), accepted by compute_*
        with pytest.raises(ValueError, match=">= 1 byte"):
            append_bt_crc32(b"")
        with pytest.raises(ValueError, match=">= 1 byte"):
            append_bt_crc32(memoryview(b""))
        assert compute_bt_output_crc32(b"") == _oracle_bt_hidp_crc32(0xA2, b"")

        # Non-bytes-like rejected with TypeError
        for bad_buf in ("12345", [0x31, 0, 0, 0, 0], None, 42):
            bad_any = cast(Any, bad_buf)
            with pytest.raises(TypeError):
                compute_bt_crc32(bad_any, BT_CRC_SEED_OUTPUT)
            with pytest.raises(TypeError):
                compute_bt_output_crc32(bad_any)
            with pytest.raises(TypeError):
                compute_bt_input_crc32(bad_any)
            with pytest.raises(TypeError):
                compute_bt_feature_get_crc32(bad_any)
            with pytest.raises(TypeError):
                append_bt_crc32(bad_any)
            with pytest.raises(TypeError):
                verify_bt_crc32(bad_any)

        # Non-1D / non-'B' / non-C-contiguous memoryviews rejected with ValueError
        bad_views = (
            memoryview(bytes(16)).cast("H"),
            memoryview(bytes(16)).cast("b"),
            memoryview(bytes(16)).cast("B", shape=(4, 4)),
            memoryview(bytes(1)).cast("B", shape=()),
            memoryview(bytearray(32))[::2],
            memoryview(bytes(16))[::-1],
        )
        for bad_mv in bad_views:
            with pytest.raises(ValueError):
                compute_bt_crc32(bad_mv, BT_CRC_SEED_OUTPUT)
            with pytest.raises(ValueError):
                compute_bt_output_crc32(bad_mv)
            with pytest.raises(ValueError):
                append_bt_crc32(bad_mv)
            with pytest.raises(ValueError):
                verify_bt_crc32(bad_mv)

        # write_bt_crc32_into strictly requires bytearray
        for bad_mut in (
            bytes(10),
            memoryview(bytearray(10)),
            memoryview(bytearray(10)).cast("H"),
            [1] * 10,
            "12345",
        ):
            with pytest.raises(TypeError):
                write_bt_crc32_into(cast(Any, bad_mut))

        # Seed validation: bool/non-int -> TypeError; outside [0, 0xFFFFFFFF] -> ValueError
        for bad_seed_type in (True, False, 1.5, "0", None):
            seed_any = cast(Any, bad_seed_type)
            with pytest.raises(TypeError):
                compute_bt_crc32(b"\x31", seed_any)
            with pytest.raises(TypeError):
                write_bt_crc32_into(bytearray(5), seed=seed_any)
            with pytest.raises(TypeError):
                append_bt_crc32(b"\x31", seed=seed_any)
            with pytest.raises(TypeError):
                verify_bt_crc32(b"\x31", seed=seed_any)

        for bad_seed_val in (-1, -0x100, 1 << 32):
            with pytest.raises(ValueError):
                compute_bt_crc32(b"\x31", bad_seed_val)
            with pytest.raises(ValueError):
                write_bt_crc32_into(bytearray(5), seed=bad_seed_val)
            with pytest.raises(ValueError):
                append_bt_crc32(b"\x31", seed=bad_seed_val)
            with pytest.raises(ValueError):
                verify_bt_crc32(b"\x31", seed=bad_seed_val)

        # Boundary seeds 0 and 0xFFFFFFFF (kills 1 <= seed <= 0xFFFFFFFE off-by-one mutants)
        assert compute_bt_crc32(b"123456789", 0) == 0xCBF43926
        for edge_seed in (0, 0xFFFFFFFF):
            expected_crc = _oracle_ieee8023_crc32(b"\x31\x42", init=edge_seed)
            expected_pkt = b"\x31\x42" + _oracle_u32_le(expected_crc)
            assert compute_bt_crc32(b"\x31\x42", edge_seed) == expected_crc
            assert append_bt_crc32(b"\x31\x42", seed=edge_seed) == expected_pkt
            assert write_bt_crc32_into(bytearray(b"\x31\x42\x00\x00\x00\x00"), seed=edge_seed) == (
                expected_pkt
            )
            assert verify_bt_crc32(expected_pkt, seed=edge_seed) is True

        # Native '@B' memoryview accepted; caller memoryview stays alive; LyingBytes defeated
        mv_at_b = memoryview(expected_out).cast("@B")
        assert verify_bt_crc32(mv_at_b, seed=BT_CRC_SEED_OUTPUT) is True
        assert mv_at_b[0] == 0x31
        assert compute_bt_output_crc32(memoryview(b"\x31").cast("@B")) == _oracle_bt_hidp_crc32(
            0xA2, b"\x31"
        )

        class _LyingBytes(bytes):
            def __len__(self) -> int:
                return 11

        assert len(append_bt_crc32(_LyingBytes(b"\x31\x02"))) == 6

        # Unreleased memoryview export regression: caller bytearray remains resizable in except
        ba_empty = bytearray()
        try:
            append_bt_crc32(ba_empty)
        except ValueError:
            ba_empty.append(0x31)
            ba_empty.clear()
        ba_short = bytearray(b"\x31\x00\x00")
        try:
            write_bt_crc32_into(ba_short)
        except ValueError:
            ba_short.clear()
        ba_seed = bytearray(b"\x31\x00\x00\x00\x00")
        try:
            verify_bt_crc32(ba_seed, seed=-1)
        except ValueError:
            ba_seed.clear()


# =============================================================================
# 2. INDEPENDENT SONY / LINUX hid-playstation.c HARDWARE CONSTANTS
# =============================================================================


@pytest.mark.unit
class TestSonyHardwareSpecConstants:
    def test_usb_ids_report_sizes_and_flag_bitmasks(self) -> None:
        assert SONY_VID == 0x054C
        assert DUALSENSE_PID == 0x0CE6
        assert DUALSENSE_EDGE_PID == 0x0DF2
        assert frozenset({0x0CE6, 0x0DF2}) == SUPPORTED_PIDS

        assert USB_INPUT_REPORT_ID == 0x01 and USB_INPUT_REPORT_SIZE == 64
        assert USB_OUTPUT_REPORT_ID == 0x02 and USB_OUTPUT_REPORT_SIZE == 48
        assert BT_INPUT_REPORT_ID == 0x31 and BT_INPUT_REPORT_SIZE == 78
        assert BT_OUTPUT_REPORT_SIZES == {0x31: 78, 0x32: 142, 0x36: 398, 0x39: 547}
        assert FEATURE_REPORT_CALIBRATION_ID == 0x05 and FEATURE_REPORT_CALIBRATION_SIZE == 41
        assert FEATURE_REPORT_PAIRING_ID == 0x09 and FEATURE_REPORT_PAIRING_SIZE == 20
        assert FEATURE_REPORT_FIRMWARE_ID == 0x20 and FEATURE_REPORT_FIRMWARE_SIZE == 64
        assert TRIGGER_BLOCK_SIZE == 11

        assert USB_AUDIO_SAMPLE_RATE == 48_000
        assert USB_AUDIO_OUT_CHANNELS == 4
        assert USB_AUDIO_CHANNEL_MASK == 0x0033
        assert USB_AUDIO_IN_CHANNELS == 2

        assert int(ValidFlag0.COMPATIBLE_VIBRATION) == 0x01
        assert int(ValidFlag0.HAPTICS_SELECT) == 0x02
        assert int(ValidFlag0.RIGHT_TRIGGER) == 0x04
        assert int(ValidFlag0.LEFT_TRIGGER) == 0x08
        assert int(ValidFlag0.HEADPHONE_VOLUME) == 0x10
        assert int(ValidFlag0.SPEAKER_VOLUME) == 0x20
        assert int(ValidFlag0.MIC_VOLUME) == 0x40
        assert int(ValidFlag0.AUDIO_CONTROL) == 0x80

        assert int(ValidFlag1.MUTE_LED) == 0x01
        assert int(ValidFlag1.POWER_SAVE_MUTE) == 0x02
        assert int(ValidFlag1.LIGHTBAR) == 0x04
        assert int(ValidFlag1.RELEASE_LEDS) == 0x08
        assert int(ValidFlag1.PLAYER_INDICATORS) == 0x10
        assert int(ValidFlag1.HAPTIC_LPF) == 0x20
        assert int(ValidFlag1.MOTOR_POWER_REDUCTION) == 0x40
        assert int(ValidFlag1.AUDIO_CONTROL2) == 0x80

        assert int(ValidFlag2.LED_BRIGHTNESS_CONTROL) == 0x01
        assert int(ValidFlag2.LIGHTBAR_SETUP_CONTROL) == 0x02
        assert int(ValidFlag2.COMPATIBLE_VIBRATION2) == 0x04
        assert LIGHTBAR_SETUP_LIGHT_ON == 0x01
        assert LIGHTBAR_SETUP_LIGHT_OUT == 0x02
        assert set(protocol_pkg.__all__) >= {
            "FirmwareInfo",
            "InputState",
            "OutputCommand",
            "PairingInfo",
            "TriggerEffect",
            "build_usb_output_report",
            "build_bt_output_report",
            "build_bt_haptics_report",
            "parse_usb_input_report",
            "parse_bt_input_report",
            "parse_feature_firmware_info",
            "parse_feature_pairing_info",
        }

    def test_hardcoded_audio_tlv_brightness_constants_and_immutable_maps(self) -> None:
        # M6 & M7: Hardcoded spec constants (never self-compared)
        assert int(LedBrightness.HIGH) == 0x00
        assert int(LedBrightness.MEDIUM) == 0x01
        assert int(LedBrightness.LOW) == 0x02
        assert AUDIO_CONTROL_NOISE_CANCEL_ENABLE == 0x08
        assert AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS == 0x08
        assert AUDIO_CONTROL_SPEAKER_AND_HP == 0x28
        assert AUDIO_CONTROL_SPEAKER_ONLY == 0x38
        assert AUDIO_CONTROL2_DEFAULT == 0x00
        assert BT_TLV_DUAL_FRAME_FLAG == 0x40
        assert FEATURE_REPORT_DS5_DONGLE_CONFIG_ID == 0xF7
        assert FEATURE_REPORT_DS5_DONGLE_VERSION_ID == 0xF8
        assert FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID == 0xF9
        assert int(MuteControl.NONE) == 0x00
        assert int(MuteControl.TOUCH_POWER_SAVE) == 0x01
        assert int(MuteControl.MOTION_POWER_SAVE) == 0x02
        assert int(MuteControl.HAPTIC_POWER_SAVE) == 0x04
        assert int(MuteControl.AUDIO_POWER_SAVE) == 0x08
        assert int(MuteControl.MIC_MUTE) == 0x10
        assert int(MuteControl.SPEAKER_MUTE) == 0x20
        assert int(MuteControl.HEADPHONE_MUTE) == 0x40
        assert int(MuteControl.HAPTIC_MUTE) == 0x80

        # Immutable module-level maps (MappingProxyType) and inlined battery map
        with pytest.raises(TypeError):
            cast(Any, BT_OUTPUT_REPORT_SIZES)[0x31] = 0
        with pytest.raises(TypeError):
            cast(Any, TRIGGER_PRESETS)["injected"] = TriggerEffect()
        assert not hasattr(reports_mod, "_BATTERY_STATUS_MAP")


# =============================================================================
# 3. USB 0x02 (48B), BT 0x31 (78B), BT 0x32 (142B), AND BT 0x36/0x39 OUTPUTS
# =============================================================================


@pytest.mark.unit
class TestOutputReportsIndependentSpec:
    def test_usb_0x02_and_bt_0x31_exact_byte_offsets_and_plus2_shift(self) -> None:
        r2_eff = TriggerEffect(mode="weapon", position=2, end_position=6, strength=7)
        l2_eff = TriggerEffect(mode="feedback", zones=(0, 0, 3, 4, 5, 6, 7, 8, 8, 8))
        cmd = OutputCommand(
            right_trigger=r2_eff,
            left_trigger=l2_eff,
            motor_right=0x55,
            motor_left=0xAA,
            enable_rumble=True,
            preserve_audio_haptics=True,
            headphone_volume=0x7F,
            speaker_volume=0xC0,
            mic_volume=0x30,
            audio_control=AUDIO_CONTROL_SPEAKER_AND_HP,
            audio_control2=0x07,
            motor_power_reduction=0x23,
            mute_led=MuteLedMode.PULSE,
            player_leds=0x15,
            player_leds_instant=True,
            led_brightness=LedBrightness.MEDIUM,
            lightbar_rgb=(0x11, 0x22, 0x33),
        )

        usb = build_usb_output_report(cmd)
        bt = build_bt_output_report(cmd, seq=9, report_id=0x31)

        # Exact wire sizes
        assert len(usb) == 48
        assert len(bt) == 78

        # USB header & BT header + +2 byte common payload shift
        assert usb[0] == 0x02
        assert bt[0] == 0x31
        assert bt[1] == (9 << 4)  # High nibble = seq, low nibble strictly 0x00!
        assert (bt[1] & 0x0F) == 0x00
        assert bt[2] == 0x10  # Unsized BT state TLV tag
        assert bt[3:50] == usb[1:48]  # Exact +2 byte shift!
        assert bt[50:74] == bytes(24)  # Reserved zero padding
        assert bt[74:78] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, bt[:74]))

        # Verify EVERY byte offset against Linux hid-playstation.c dualsense_output_report_common
        # valid_flag0 at USB[1] / BT[3]: v2 rumble sets HAPTICS_SELECT(0x02) without legacy 0x01
        assert usb[1] == 0xFE and bt[3] == 0xFE
        # valid_flag1 at USB[2] / BT[4]: MUTE(0x01)|LIGHTBAR(0x04)|PLAYER(0x10)|MPR(0x40)|AC2(0x80)
        expected_f1 = 0x01 | 0x04 | 0x10 | 0x40 | 0x80
        assert usb[2] == expected_f1 and bt[4] == expected_f1
        # Motors: right at USB[3]/BT[5], left at USB[4]/BT[6]
        assert usb[3] == 0x55 and bt[5] == 0x55
        assert usb[4] == 0xAA and bt[6] == 0xAA
        # Audio volumes & routing
        assert usb[5] == 0x7F and bt[7] == 0x7F  # headphone_volume
        assert usb[6] == 0xC0 and bt[8] == 0xC0  # speaker_volume
        assert usb[7] == 0x30 and bt[9] == 0x30  # mic_volume
        assert usb[8] == 0x28 and bt[10] == 0x28  # audio_control (NoiseCancelEnable 0x08 | 0x20)
        # Mute LED at USB[9] / BT[11]
        assert usb[9] == 0x02 and bt[11] == 0x02
        # Power save control untouched at USB[10] / BT[12]
        assert usb[10] == 0x00 and bt[12] == 0x00
        # R2 trigger 11B block at USB[11..21] / BT[13..23]
        expected_r2 = bytes([0x25, (1 << 2) | (1 << 6), 0x00, 6, 0, 0, 0, 0, 0, 0, 0])
        assert usb[11:22] == expected_r2 and bt[13:24] == expected_r2
        # L2 trigger 11B block at USB[22..32] / BT[24..34]
        expected_l2 = (
            bytes([0x21])
            + _oracle_pack_10_zones_nielk1((0, 0, 3, 4, 5, 6, 7, 8, 8, 8))
            + bytes(4)
        )
        assert usb[22:33] == expected_l2 and bt[24:35] == expected_l2
        # Motor power reduction at USB[37] / BT[39], audio_control2 at USB[38] / BT[40]
        assert usb[37] == 0x23 and bt[39] == 0x23
        assert usb[38] == 0x07 and bt[40] == 0x07
        # valid_flag2 at USB[39] / BT[41]: LED_BRIGHTNESS(0x01) | COMPAT_VIB2(0x04)
        assert usb[39] == 0x05 and bt[41] == 0x05
        # lightbar_setup at USB[42] / BT[44] MUST stay 0x00 on normal RGB update
        assert usb[42] == 0x00 and bt[44] == 0x00
        # led_brightness at USB[43] / BT[45]
        assert usb[43] == 0x01 and bt[45] == 0x01
        # player_leds at USB[44] / BT[46] with instant bit 0x20
        assert usb[44] == (0x15 | 0x20) and bt[46] == (0x15 | 0x20)
        # RGB lightbar at USB[45..47] / BT[47..49]
        assert usb[45:48] == bytes([0x11, 0x22, 0x33])
        assert bt[47:50] == bytes([0x11, 0x22, 0x33])

    def test_rumble_coexistence_led_brightness_player_instant_and_light_out(self) -> None:
        # Empty command sets zero flags
        empty = build_usb_output_report(OutputCommand())
        assert empty[0] == 0x02 and empty[1:] == bytes(47)

        # Rumble guard: v2 (0x02 + flag2:0x04) vs legacy v1 (0x03) are mutually exclusive;
        # idle motors (0, 0) with preserve_audio_haptics != False clear rumble to restore audio.
        for preserve, expect_v2 in ((None, True), (True, True), (False, False)):
            for m_l, m_r, en in ((100, 0, False), (0, 50, False), (0, 0, True)):
                raw = build_usb_output_report(
                    OutputCommand(
                        motor_left=m_l,
                        motor_right=m_r,
                        enable_rumble=en,
                        preserve_audio_haptics=preserve,
                    )
                )
                # BUG-005: v2 rumble (0x02 + flag2:0x04) sends explicit (0, 0) stop frame while
                # preserving audio haptics (never clearing valid_flag0/2 to 0x00 which leaves
                # firmware motors latched running).
                if expect_v2:
                    assert (raw[1] & 0x03) == 0x02
                    assert (raw[39] & 0x04) == 0x04
                else:
                    assert (raw[1] & 0x03) == 0x03
                    assert (raw[39] & 0x04) == 0x00
                assert raw[3] == m_r and raw[4] == m_l

        # Smooth player LED transition (instant=False) clears bit 0x20; sets valid_flag2 |= 0x01
        smooth = build_usb_output_report(
            OutputCommand(
                player_leds=0x0E,
                player_leds_instant=False,
                led_brightness=LedBrightness.LOW,
            )
        )
        assert smooth[2] == 0x10  # PLAYER_INDICATORS
        assert smooth[39] == 0x01  # LED_BRIGHTNESS_CONTROL
        assert smooth[43] == 0x02  # LOW
        assert smooth[44] == 0x0E  # bit 0x20 clear

        # Standalone non-HIGH brightness without player_leds sets valid_flag2=0x01 only
        dim = build_usb_output_report(OutputCommand(led_brightness=LedBrightness.MEDIUM))
        assert dim[2] == 0x00
        assert dim[39] == 0x01
        assert dim[43] == 0x01

        # Explicit one-shot BT fade-out clears boot lightbar animation (LIGHT_OUT = 0x02)
        fade = build_usb_output_report(OutputCommand(lightbar_fade_out=True))
        assert fade[39] == 0x02
        assert fade[42] == 0x02

        # Audio routing constants & mute LED modes
        for route in (
            AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            AUDIO_CONTROL_SPEAKER_AND_HP,
            AUDIO_CONTROL_SPEAKER_ONLY,
        ):
            common = build_common_output_payload(
                OutputCommand(audio_control=route, audio_control2=AUDIO_CONTROL2_DEFAULT)
            )
            assert common[0] == 0x80 and common[7] == route
            assert common[1] == 0x80 and common[37] == 0x00

        for mode, expected_byte in (
            (MuteLedMode.OFF, 0x00),
            (MuteLedMode.ON, 0x01),
            (MuteLedMode.PULSE, 0x02),
        ):
            common = build_common_output_payload(OutputCommand(mute_led=mode))
            assert common[1] == 0x01 and common[8] == expected_byte

    def test_bt_0x31_seq_nibble_never_corrupts_low_nibble_across_0_to_255(self) -> None:
        cmd = OutputCommand(lightbar_rgb=(255, 128, 64))
        for seq in range(256):
            pkt = build_bt_output_report(cmd, seq=seq, report_id=0x31)
            assert len(pkt) == 78
            assert pkt[0] == 0x31
            assert pkt[1] == ((seq & 0x0F) << 4)
            assert (pkt[1] & 0x0F) == 0x00  # NEVER 0x10 or any nonzero low nibble
            assert pkt[2] == 0x10
            assert pkt[74:78] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, pkt[:74]))

    def test_bt_0x32_haptics_142b_header_seq_wrap_0_to_255_and_crc32(self) -> None:
        for step in range(257):
            # Signed int8 interleaved L/R haptic samples (32 stereo frames = 64 bytes)
            l_val = (step - 128) & 0xFF
            r_val = (127 - step) & 0xFF
            frame_64b = bytes([l_val, r_val] * 32)
            pkt = build_bt_haptics_report(seq=step, pkt_counter=step, tlv_64b=frame_64b)

            assert len(pkt) == 142
            assert pkt[0] == 0x32
            assert pkt[1] == ((step & 0x0F) << 4)
            assert (pkt[1] & 0x0F) == 0x00
            # Sized TLV 0x11 (AUDIO_SYNC | 0x80 = 0x91), len=7: [0xFE, 0x40*5, pkt_counter & 0xFF]
            assert pkt[2:11] == bytes([0x91, 0x07, 0xFE, 0x40, 0x40, 0x40, 0x40, 0x40, step & 0xFF])
            # Sized TLV 0x12 (HAPTICS_3KHZ | 0x80 = 0x92), len=64 + 64B L/R haptic payload
            assert pkt[11:13] == bytes([0x92, 0x40])
            assert pkt[13:77] == frame_64b
            assert pkt[77:138] == bytes(61)
            assert pkt[138:142] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, pkt[:138]))

            # Exact wire parity with generic build_bt_output_report on wrap boundaries
            if step in (0, 15, 16, 255, 256):
                ref = build_bt_output_report(
                    OutputCommand(),
                    seq=step,
                    report_id=0x32,
                    audio_sync=build_bt_audio_sync(step),
                    haptics_tlv_64b=frame_64b,
                    include_state=False,
                )
                assert pkt == ref

        with pytest.raises(ValueError, match="64 bytes"):
            build_bt_haptics_report(0, 0, bytes(63))

    def test_bt_multi_tlv_0x31_0x32_0x36_0x39_layouts_and_guards(self) -> None:
        cmd = OutputCommand(lightbar_rgb=(1, 2, 3))
        sync = build_bt_audio_sync(0x42)
        hap = bytes([0x5A] * 64)
        opus_spk = bytes([0xA5] * 200)
        opus_hs = bytes([0x3C] * 200)

        # 0x31 with include_state=False emits zero body + valid CRC
        r31_empty = build_bt_output_report(cmd, seq=2, report_id=0x31, include_state=False)
        assert len(r31_empty) == 78 and r31_empty[2:74] == bytes(72)
        assert r31_empty[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, r31_empty[:74]))

        # 0x32 with sized state (0x90 0x3F + 63B) + haptics (0x92 0x40 + 64B)
        r32 = build_bt_output_report(cmd, seq=4, report_id=0x32, haptics_tlv_64b=hap)
        assert len(r32) == 142
        assert r32[2:4] == bytes([0x90, 0x3F])
        assert r32[4:51] == build_common_output_payload(cmd)
        assert r32[51:67] == bytes(16)
        assert r32[67:69] == bytes([0x92, 0x40])
        assert r32[69:133] == hap
        assert r32[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, r32[:138]))

        # 0x32 empty (include_state=False, no TLVs)
        r32_empty = build_bt_output_report(cmd, report_id=0x32, include_state=False)
        assert r32_empty[2:138] == bytes(136)

        # 0x36 full combined: sync + state + haptics + speaker Opus
        r36 = build_bt_output_report(
            cmd,
            seq=3,
            report_id=0x36,
            audio_sync=sync,
            haptics_tlv_64b=hap,
            speaker_opus_200b=opus_spk,
        )
        assert len(r36) == 398
        assert r36[2:4] == bytes([0x91, 0x07]) and r36[4:11] == sync
        assert r36[11:13] == bytes([0x90, 0x3F])
        assert r36[76:78] == bytes([0x92, 0x40]) and r36[78:142] == hap
        assert r36[142:144] == bytes([0x93, 0xC8]) and r36[144:344] == opus_spk
        assert r36[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, r36[:394]))

        # 0x39 (547B) with sync + haptics + speaker + headset Opus (include_state=False)
        r39 = build_bt_output_report(
            cmd,
            seq=15,
            report_id=0x39,
            audio_sync=sync,
            haptics_tlv_64b=hap,
            speaker_opus_200b=opus_spk,
            headset_opus_200b=opus_hs,
            include_state=False,
        )
        assert len(r39) == 547 and r39[1] == 0xF0
        assert r39[279:281] == bytes([0x96, 0xC8]) and r39[281:481] == opus_hs
        assert r39[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, r39[:543]))

        # Error guards: unsupported ID, wrong TLV lengths, capacity overflows, >255B TLV
        with pytest.raises(ValueError, match="Unsupported BT"):
            build_bt_output_report(cmd, report_id=0x33)
        with pytest.raises(ValueError, match="7 bytes"):
            build_bt_output_report(cmd, report_id=0x32, audio_sync=bytes(6))
        with pytest.raises(ValueError, match="64 bytes"):
            build_bt_output_report(cmd, report_id=0x32, haptics_tlv_64b=bytes(65))
        with pytest.raises(ValueError, match="200 bytes"):
            build_bt_output_report(cmd, report_id=0x36, speaker_opus_200b=bytes(199))
        with pytest.raises(ValueError, match="200 bytes"):
            build_bt_output_report(cmd, report_id=0x36, headset_opus_200b=bytes(201))
        with pytest.raises(ValueError, match="0x32"):
            build_bt_output_report(cmd, report_id=0x31, haptics_tlv_64b=hap)
        with pytest.raises(ValueError, match="capacity"):
            build_bt_output_report(
                cmd, report_id=0x32, audio_sync=sync, haptics_tlv_64b=hap, include_state=True
            )
        with pytest.raises(ValueError, match="capacity"):
            build_bt_output_report(
                cmd,
                report_id=0x39,
                audio_sync=sync,
                haptics_tlv_64b=hap,
                speaker_opus_200b=opus_spk,
                headset_opus_200b=opus_hs,
                include_state=True,
            )
        with pytest.raises(ValueError, match="exceeds 255 bytes"):
            _append_sized_tlv(bytearray(300), 2, BtTlvTag.SPEAKER_OPUS, bytes(256), 300)

    def test_output_command_validation_errors(self) -> None:
        bad_kwargs: list[dict[str, Any]] = [
            {"motor_left": -1},
            {"motor_left": 256},
            {"motor_right": -1},
            {"motor_right": 256},
            {"lightbar_rgb": (1, 2)},
            {"lightbar_rgb": (1, 2, 3, 4)},
            {"lightbar_rgb": (-1, 0, 0)},
            {"lightbar_rgb": (0, 256, 0)},
            {"lightbar_rgb": (0, 0, -5)},
            {"lightbar_rgb": (0, 0, 256)},
            {"player_leds": -1},
            {"player_leds": 32},
            {"speaker_volume": -1},
            {"speaker_volume": 256},
            {"headphone_volume": -1},
            {"headphone_volume": 128},
            {"mic_volume": -1},
            {"mic_volume": 65},
            {"audio_control": -1},
            {"audio_control": 256},
            {"audio_control2": -1},
            {"audio_control2": 256},
            {"motor_power_reduction": -1},
            {"motor_power_reduction": 256},
        ]
        for kw in bad_kwargs:
            with pytest.raises(ValueError):
                OutputCommand(**kw)

        # OutputCommand propagates allow_unofficial_triggers=False firewall to both triggers
        bow = TriggerEffect(mode="bow", position=1, end_position=6, strength=5, snap_force=6)
        with pytest.raises(UnsafeTriggerOpcodeError):
            build_usb_output_report(
                OutputCommand(left_trigger=bow, allow_unofficial_triggers=False)
            )
        with pytest.raises(UnsafeTriggerOpcodeError):
            build_usb_output_report(
                OutputCommand(right_trigger=bow, allow_unofficial_triggers=False)
            )

    def test_single_field_isolation_zero_values_boundaries_and_trigger_flags(self) -> None:
        # M1, M3, M6: Every single field alone (including 0 values) sets exact flags & bytes only
        def _usb_with(updates: dict[int, int]) -> bytes:
            exp = bytearray(48)
            exp[0] = 0x02
            for idx, val in updates.items():
                exp[idx] = val
            return bytes(exp)

        single_cases: list[tuple[dict[str, Any], dict[int, int]]] = [
            ({"headphone_volume": 0}, {1: 0x10, 5: 0x00}),
            ({"headphone_volume": 127}, {1: 0x10, 5: 0x7F}),
            ({"speaker_volume": 0}, {1: 0x20, 6: 0x00}),
            ({"speaker_volume": 255}, {1: 0x20, 6: 0xFF}),
            ({"mic_volume": 0}, {1: 0x40, 7: 0x00}),
            ({"mic_volume": 64}, {1: 0x40, 7: 0x40}),
            ({"audio_control": 0}, {1: 0x80, 8: 0x00}),
            ({"audio_control": 0x30}, {1: 0x80, 8: 0x30}),
            ({"mute_led": MuteLedMode.OFF}, {2: 0x01, 9: 0x00}),
            ({"mute_led": MuteLedMode.ON}, {2: 0x01, 9: 0x01}),
            ({"motor_power_reduction": 0}, {2: 0x40, 37: 0x00}),
            ({"motor_power_reduction": 0x77}, {2: 0x40, 37: 0x77}),
            ({"audio_control2": 0}, {2: 0x80, 38: 0x00}),
            ({"audio_control2": 0x05}, {2: 0x80, 38: 0x05}),
            (
                {"player_leds": 0, "player_leds_instant": True},
                {2: 0x10, 39: 0x01, 43: 0x00, 44: 0x20},
            ),
            (
                {"player_leds": 0, "player_leds_instant": False},
                {2: 0x10, 39: 0x01, 43: 0x00, 44: 0x00},
            ),
            (
                {"player_leds": 0x04, "led_brightness": LedBrightness.HIGH},
                {2: 0x10, 39: 0x01, 43: 0x00, 44: 0x24},
            ),
            ({"lightbar_rgb": (0, 0, 0)}, {2: 0x04, 45: 0, 46: 0, 47: 0}),
            ({"lightbar_rgb": (255, 255, 255)}, {2: 0x04, 45: 255, 46: 255, 47: 255}),
        ]
        for kw, expected_bytes in single_cases:
            raw = build_usb_output_report(OutputCommand(**kw))
            assert type(raw) is bytes
            assert raw == _usb_with(expected_bytes), f"Mismatch for {kw}"

        # M2: Right trigger alone (0x04) vs Left trigger alone (0x08) never swapped
        eff = TriggerEffect(mode="weapon", position=2, end_position=5, strength=4)
        exp_block = bytes([0x25, (1 << 2) | (1 << 5), 0x00, 3, 0, 0, 0, 0, 0, 0, 0])
        usb_r = build_usb_output_report(OutputCommand(right_trigger=eff))
        assert usb_r[1] == 0x04 and usb_r[11:22] == exp_block and usb_r[22:33] == bytes(11)
        usb_l = build_usb_output_report(OutputCommand(left_trigger=eff))
        assert usb_l[1] == 0x08 and usb_l[11:22] == bytes(11) and usb_l[22:33] == exp_block

        # M10: Exact min/max boundary acceptance & missing bad RGB channels (256,0,0), (0,-1,0)
        max_cmd = OutputCommand(
            motor_left=255,
            motor_right=255,
            lightbar_rgb=(255, 255, 255),
            player_leds=31,
            speaker_volume=255,
            headphone_volume=127,
            mic_volume=64,
            audio_control=255,
            audio_control2=255,
            motor_power_reduction=255,
        )
        assert type(build_common_output_payload(max_cmd)) is bytes
        for bad_rgb in ((256, 0, 0), (0, -1, 0)):
            with pytest.raises(ValueError):
                OutputCommand(lightbar_rgb=bad_rgb)

    def test_bt_multi_tlv_edge_matrix_zero_padding_and_append_tlv_guards(self) -> None:
        cmd = OutputCommand(lightbar_rgb=(0x0A, 0x14, 0x1E))
        # Independent 47B common payload oracle for cmd (flag1=0x04 at [1], RGB at [44:47])
        expected_common = bytearray(47)
        expected_common[1] = 0x04
        expected_common[44:47] = bytes([0x0A, 0x14, 0x1E])
        expected_common_b = bytes(expected_common)

        sync = build_bt_audio_sync(0x33)
        hap = bytes([(i * 7) & 0xFF for i in range(64)])
        opus_spk = bytes([0xA5] * 200)
        opus_hs = bytes([0x3C] * 200)
        assert type(sync) is bytes

        # PROTO-010: BT 0x31 is state-only and rejects all sized audio/haptics/sync TLVs
        for inc in (False, True):
            with pytest.raises(ValueError, match="0x32"):
                build_bt_output_report(
                    cmd, seq=5, report_id=0x31, audio_sync=sync, include_state=inc
                )
            with pytest.raises(ValueError, match="0x32"):
                build_bt_output_report(
                    cmd, seq=6, report_id=0x31, haptics_tlv_64b=hap, include_state=inc
                )
            with pytest.raises(ValueError, match="0x32"):
                build_bt_output_report(
                    cmd, report_id=0x31, speaker_opus_200b=opus_spk, include_state=inc
                )
            with pytest.raises(ValueError, match="0x32"):
                build_bt_output_report(
                    cmd, report_id=0x31, headset_opus_200b=opus_hs, include_state=inc
                )

        # §4.7: 0x32 with audio_sync + state (76B <= 138B) + M16 zero padding & independent oracle
        r32_sync_st = build_bt_output_report(
            cmd, seq=1, report_id=0x32, audio_sync=sync, include_state=True
        )
        assert len(r32_sync_st) == 142
        assert r32_sync_st[2:4] == bytes([0x91, 0x07]) and r32_sync_st[4:11] == sync
        assert r32_sync_st[11:13] == bytes([0x90, 0x3F])
        assert r32_sync_st[13:60] == expected_common_b
        assert r32_sync_st[60:76] == bytes(16)
        assert r32_sync_st[76:138] == bytes(62)
        assert r32_sync_st[-4:] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA2, r32_sync_st[:138]))

        # M16: Strict trailing zero-padding and independent state oracle on 0x32, 0x36, 0x39
        r32 = build_bt_output_report(cmd, seq=4, report_id=0x32, haptics_tlv_64b=hap)
        assert r32[4:51] == expected_common_b
        assert r32[133:138] == bytes(5)
        r36 = build_bt_output_report(
            cmd,
            seq=3,
            report_id=0x36,
            audio_sync=sync,
            haptics_tlv_64b=hap,
            speaker_opus_200b=opus_spk,
        )
        assert r36[13:60] == expected_common_b and r36[60:76] == bytes(16)
        assert r36[344:394] == bytes(50)
        r39 = build_bt_output_report(
            cmd,
            seq=15,
            report_id=0x39,
            audio_sync=sync,
            haptics_tlv_64b=hap,
            speaker_opus_200b=opus_spk,
            headset_opus_200b=opus_hs,
            include_state=False,
        )
        assert r39[481:543] == bytes(62)

        # §4.7: 0x36 full overflow (546B > 394B)
        with pytest.raises(ValueError, match="capacity"):
            build_bt_output_report(
                cmd,
                report_id=0x36,
                audio_sync=sync,
                haptics_tlv_64b=hap,
                speaker_opus_200b=opus_spk,
                headset_opus_200b=opus_hs,
                include_state=True,
            )

        # M9: _append_sized_tlv exact 255B payload and 0B slack boundary + type/range guards
        buf257 = bytearray(257)
        end = _append_sized_tlv(buf257, 0, BtTlvTag.SPEAKER_OPUS, bytes([0x77] * 255), 257)
        assert end == 257 and buf257[0] == 0x93 and buf257[1] == 255
        assert buf257[2:] == bytes([0x77] * 255)
        with pytest.raises(ValueError, match="capacity"):
            _append_sized_tlv(bytearray(257), 0, BtTlvTag.SPEAKER_OPUS, bytes(255), 256)
        with pytest.raises(TypeError):
            _append_sized_tlv(cast(Any, bytes(20)), 0, BtTlvTag.STATE, b"abc", 20)
        with pytest.raises(TypeError):
            _append_sized_tlv(bytearray(20), 0, cast(Any, 0x10), b"abc", 20)
        with pytest.raises(TypeError):
            _append_sized_tlv(bytearray(20), 0, cast(Any, 0xFF), b"abc", 20)
        with pytest.raises(TypeError):
            _append_sized_tlv(bytearray(20), cast(Any, True), BtTlvTag.STATE, b"abc", 20)
        with pytest.raises(ValueError):
            _append_sized_tlv(bytearray(20), -1, BtTlvTag.STATE, b"abc", 20)
        with pytest.raises(ValueError):
            _append_sized_tlv(bytearray(20), 0, BtTlvTag.STATE, b"abc", 21)
        with pytest.raises(ValueError):
            _append_sized_tlv(bytearray(20), 0, BtTlvTag.STATE, b"abc", -1)
        with pytest.raises(ValueError):
            _append_sized_tlv(bytearray(20), 0, BtTlvTag.STATE, memoryview(bytes(8)).cast("H"), 20)

    def test_output_firewall_immutability_memoryview_and_type_guards(self) -> None:
        # F1 / #162 #1: Duck-typed triggers rejected in OutputCommand.__post_init__
        class _DuckTrigger:
            def encode(self, *, allow_unofficial: bool = True) -> bytes:
                return b"\xfc" + bytes(10)

        with pytest.raises(TypeError):
            OutputCommand(right_trigger=cast(Any, _DuckTrigger()))
        with pytest.raises(TypeError):
            OutputCommand(left_trigger=cast(Any, _DuckTrigger()))

        # F1 / §4.1: TriggerEffect subclass returning dangerous/deprecated/wrong-length blocks
        def _make_evil_trigger(payload: Any) -> TriggerEffect:
            class _EvilTrigger(TriggerEffect):
                def encode(self, *, allow_unofficial: bool = True) -> bytes:
                    return cast(bytes, payload)

            return _EvilTrigger()

        for bad_block, exc_type in (
            (b"\xfc" + bytes(10), UnsafeTriggerOpcodeError),
            (b"\xfd" + bytes(10), UnsafeTriggerOpcodeError),
            (b"\xfe" + bytes(10), UnsafeTriggerOpcodeError),
            (b"\x01" + bytes(10), UnsafeTriggerOpcodeError),
            (b"\x05" * 6, ValueError),
            (b"\x05" * 10, ValueError),
            (b"\x05" * 12, ValueError),
            (memoryview(bytes([0x05, 0] + [0] * 20)).cast("H"), ValueError),
        ):
            evil = _make_evil_trigger(bad_block)
            for cmd_evil in (OutputCommand(right_trigger=evil), OutputCommand(left_trigger=evil)):
                with pytest.raises(exc_type):
                    build_usb_output_report(cmd_evil)
                with pytest.raises(exc_type):
                    build_bt_output_report(cmd_evil)
                with pytest.raises(exc_type):
                    build_common_output_payload(cmd_evil)

        # Unofficial 0x22 returned by subclass still blocked when allow_unofficial_triggers=False
        class _UnofficialSub(TriggerEffect):
            def encode(self, *, allow_unofficial: bool = True) -> bytes:
                return b"\x22" + bytes(10)

        with pytest.raises(UnsafeTriggerOpcodeError):
            build_usb_output_report(
                OutputCommand(right_trigger=_UnofficialSub(), allow_unofficial_triggers=False)
            )

        # Non-OutputCommand rejected at all output builders
        for bad_cmd in (None, {}, object()):
            bad_any = cast(Any, bad_cmd)
            with pytest.raises(TypeError):
                build_common_output_payload(bad_any)
            with pytest.raises(TypeError):
                build_usb_output_report(bad_any)
            with pytest.raises(TypeError):
                build_bt_output_report(bad_any)
            with pytest.raises(TypeError):
                build_bt_output_report(bad_any, include_state=False)

        # Finding #2: Non-byte / 2D / strided memoryview & non-bytes-like rejected in BT builders
        bad_hap_views = (
            memoryview(bytes(128)).cast("H"),
            memoryview(bytes(64)).cast("b"),
            memoryview(bytes(128)).cast("B", shape=(64, 2)),
            memoryview(bytes(128))[::2],
        )
        for bad_mv in bad_hap_views:
            with pytest.raises(ValueError):
                build_bt_haptics_report(0, 0, bad_mv)
            with pytest.raises(ValueError):
                build_bt_output_report(
                    OutputCommand(), report_id=0x32, haptics_tlv_64b=bad_mv, include_state=False
                )
        with pytest.raises(TypeError):
            build_bt_haptics_report(0, 0, cast(Any, [0] * 64))
        with pytest.raises(TypeError):
            build_bt_output_report(
                OutputCommand(), report_id=0x32, audio_sync=cast(Any, "1234567")
            )
        with pytest.raises(ValueError):
            build_bt_output_report(
                OutputCommand(),
                report_id=0x36,
                speaker_opus_200b=memoryview(bytes(400)).cast("H"),
                include_state=False,
            )
        with pytest.raises(ValueError):
            build_bt_output_report(
                OutputCommand(),
                report_id=0x36,
                headset_opus_200b=memoryview(bytes(400)).cast("B", shape=(200, 2)),
                include_state=False,
            )

        # Valid sliced 1D 'B' memoryview accepted in BT haptics & output builders
        hap_backing = bytearray(b"PAD" + bytes(range(64)) + b"END")
        hap_mv = memoryview(hap_backing)[3:-3]
        assert build_bt_haptics_report(2, 9, hap_mv) == build_bt_haptics_report(
            2, 9, bytes(range(64))
        )
        assert build_bt_output_report(
            OutputCommand(), report_id=0x32, haptics_tlv_64b=hap_mv, include_state=False
        ) == build_bt_output_report(
            OutputCommand(), report_id=0x32, haptics_tlv_64b=bytes(range(64)), include_state=False
        )

        # Finding #3: Frozen OutputCommand.lightbar_rgb rejects non-tuple & stays hashable
        bad_rgb_containers: tuple[Any, ...] = (
            [1, 2, 3],
            bytearray([1, 2, 3]),
            {1, 2, 3},
            {1: "a", 2: "b", 3: "c"},
        )
        for bad_rgb_container in bad_rgb_containers:
            with pytest.raises(TypeError):
                OutputCommand(lightbar_rgb=bad_rgb_container)
        hashable_cmd = OutputCommand(
            lightbar_rgb=(1, 2, 3),
            left_trigger=TriggerEffect(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8)),
        )
        assert hashable_cmd in {hashable_cmd}

        # Findings #4 & #5: Strict enum, bool, and int (not bool/float) checks in OutputCommand
        bad_type_kwargs: list[dict[str, Any]] = [
            {"mute_led": 0},
            {"mute_led": 1},
            {"mute_led": 99},
            {"mute_led": -1},
            {"mute_led": True},
            {"led_brightness": 0},
            {"led_brightness": 99},
            {"led_brightness": None},
            {"led_brightness": True},
            {"enable_rumble": 1},
            {"lightbar_fade_out": 0},
            {"player_leds_instant": 1},
            {"allow_unofficial_triggers": 0},
            {"preserve_audio_haptics": 0},
            {"preserve_audio_haptics": 1},
            {"preserve_audio_haptics": "yes"},
            {"motor_left": True},
            {"motor_left": 1.5},
            {"motor_right": False},
            {"motor_right": 2.0},
            {"lightbar_rgb": (True, 0, 0)},
            {"lightbar_rgb": (1.5, 2, 3)},
            {"player_leds": True},
            {"player_leds": 1.0},
            {"speaker_volume": True},
            {"headphone_volume": 10.5},
            {"mic_volume": False},
            {"audio_control": 0.0},
            {"audio_control2": True},
            {"motor_power_reduction": 1.2},
        ]
        for kw in bad_type_kwargs:
            with pytest.raises(TypeError, match="."):
                OutputCommand(**kw)

        # Finding #6: Negative & non-int counters / report_id / include_state
        with pytest.raises(ValueError):
            build_bt_audio_sync(-1)
        with pytest.raises(TypeError):
            build_bt_audio_sync(cast(Any, True))
        with pytest.raises(TypeError):
            build_bt_audio_sync(cast(Any, 1.0))
        with pytest.raises(ValueError):
            build_bt_haptics_report(-1, 0, bytes(64))
        with pytest.raises(ValueError):
            build_bt_haptics_report(0, -1, bytes(64))
        with pytest.raises(TypeError):
            build_bt_haptics_report(cast(Any, True), 0, bytes(64))
        with pytest.raises(TypeError):
            build_bt_haptics_report(0, cast(Any, 1.0), bytes(64))
        with pytest.raises(ValueError):
            build_bt_output_report(OutputCommand(), seq=-1)
        with pytest.raises(TypeError):
            build_bt_output_report(OutputCommand(), seq=cast(Any, False))
        for bad_rid in (True, 49.0, 51.5, "0x31", None):
            with pytest.raises(TypeError):
                build_bt_output_report(OutputCommand(), report_id=cast(Any, bad_rid))
        with pytest.raises(ValueError, match="Unsupported BT"):
            build_bt_output_report(OutputCommand(), report_id=-1)
        with pytest.raises(TypeError):
            build_bt_output_report(OutputCommand(), include_state=cast(Any, 1))


# =============================================================================
# 4. USB 0x01 (64B) & BT 0x31 (78B) INPUT REPORT INDEPENDENT DECODING ORACLES
# =============================================================================


@pytest.mark.unit
class TestInputReportsIndependentOracle:
    @staticmethod
    def _wrap_usb(common_63b: bytes | bytearray) -> bytes:
        assert len(common_63b) == 63
        return bytes([0x01]) + bytes(common_63b)

    @staticmethod
    def _wrap_bt_gameplay(
        common_63b: bytes | bytearray, *, seq_hi: int = 0x50, subtype: int = 0x01
    ) -> bytes:
        assert len(common_63b) == 63
        body = bytes([0x31, (seq_hi & 0xF0) | (subtype & 0x0F)]) + bytes(common_63b) + bytes(9)
        assert len(body) == 74
        return _oracle_sign_bt_report(0xA1, body)

    def test_sticks_triggers_dpad_0_to_8_and_all_16_plus_button_bits_usb_and_bt(self) -> None:
        # 1. Sticks (0, 128, 255) & L2/R2 across USB 0x01 and BT 0x31 (subtypes 0x00 & 0x01)
        for lx, ly, rx, ry, l2, r2, seq in (
            (0, 0, 0, 0, 0, 0, 0),
            (128, 128, 128, 128, 128, 128, 127),
            (255, 255, 255, 255, 255, 255, 255),
            (0, 255, 128, 0, 255, 1, 42),
        ):
            common = bytearray(63)
            common[0:7] = bytes([lx, ly, rx, ry, l2, r2, seq])
            usb_st = parse_usb_input_report(self._wrap_usb(common))
            bt0_st = parse_bt_input_report(self._wrap_bt_gameplay(common, subtype=0x00))
            bt1_st = parse_bt_input_report(self._wrap_bt_gameplay(common, subtype=0x01))
            assert isinstance(bt0_st, InputState) and isinstance(bt1_st, InputState)
            for st in (usb_st, bt0_st, bt1_st):
                assert (st.lx, st.ly, st.rx, st.ry) == (lx, ly, rx, ry)
                assert (st.l2, st.r2, st.seq) == (l2, r2, seq)

        # 2. D-pad 0..8 verified cleanly without leaking into buttons_0
        for dpad in range(9):
            common = bytearray(63)
            common[7] = dpad | 0xA0  # Cross + Triangle held simultaneously
            st = parse_usb_input_report(self._wrap_usb(common))
            assert st.dpad == dpad
            assert st.buttons_0 == 0xA0

        # 3. Walking single-bit test across ALL button bits:
        #    buttons_0 bits 4..7 (4 face), buttons_1 bits 0..7 (8 shoulder/menu/stick),
        #    buttons_2 bits 0..7 (PS, Touch, Mute + DualSense Edge FnL/FnR/BLP/BRP)
        for bit in range(4, 8):
            common = bytearray(63)
            common[7] = (1 << bit) | 0x08  # neutral D-pad
            st = parse_usb_input_report(self._wrap_usb(common))
            assert st.buttons_0 == (1 << bit) and st.dpad == 8
            assert st.buttons_1 == 0 and st.buttons_2 == 0

        for bit in range(8):
            common = bytearray(63)
            common[7] = 0x08
            common[8] = 1 << bit
            st = parse_usb_input_report(self._wrap_usb(common))
            assert st.buttons_0 == 0 and st.buttons_1 == (1 << bit) and st.buttons_2 == 0

        for bit in range(8):
            common = bytearray(63)
            common[7] = 0x08
            common[9] = 1 << bit
            st = parse_usb_input_report(self._wrap_usb(common))
            assert st.buttons_0 == 0 and st.buttons_1 == 0 and st.buttons_2 == (1 << bit)

    def test_signed_16bit_le_gyro_accel_extremes_timestamp_temp_and_plug_bits(self) -> None:
        extremes = [
            (-32768, -1, 0, 32767, -32768, -1),
            (32767, 0, -32768, -1, 0, 32767),
            (-1, -1, -1, 1, -32768, 32767),
        ]
        for gx, gy, gz, ax, ay, az in extremes:
            common = bytearray(63)
            common[15:17] = _oracle_i16_le(gx)
            common[17:19] = _oracle_i16_le(gy)
            common[19:21] = _oracle_i16_le(gz)
            common[21:23] = _oracle_i16_le(ax)
            common[23:25] = _oracle_i16_le(ay)
            common[25:27] = _oracle_i16_le(az)
            common[27:31] = _oracle_u32_le(0xDEADBEEF)
            common[31] = (-40) & 0xFF  # signed int8 temperature = -40 C
            common[41] = 0xB4  # R2 trigger feedback status
            common[42] = 0x4B  # L2 trigger feedback status

            usb_st = parse_usb_input_report(self._wrap_usb(common))
            bt_st = parse_bt_input_report(self._wrap_bt_gameplay(common))
            assert isinstance(bt_st, InputState)
            for st in (usb_st, bt_st):
                assert st.gyro == (gx, gy, gz)
                assert st.accel == (ax, ay, az)
                assert st.sensor_timestamp == 0xDEADBEEF
                assert st.temperature == -40
                assert st.r2_feedback_status == 0xB4
                assert st.l2_feedback_status == 0x4B

        # Walk all 5 plug status bits individually
        flag_attrs = (
            (0x01, "headphones_connected"),
            (0x02, "mic_connected"),
            (0x04, "mic_muted"),
            (0x08, "usb_data"),
            (0x10, "usb_power"),
        )
        for mask, active_attr in flag_attrs:
            common = bytearray(63)
            common[53] = mask
            st = parse_usb_input_report(self._wrap_usb(common))
            for _m, attr in flag_attrs:
                assert getattr(st, attr) is (attr == active_attr)

    def test_12bit_packed_touchpad_coordinates_active_and_contact_ids(self) -> None:
        vectors = [
            (True, 0, 0, 0, False, 127, 4095, 4095),
            (True, 1, 1919, 1079, True, 63, 1000, 500),
            (True, 42, 0xAAA, 0x555, True, 85, 0x555, 0xAAA),
            (False, 0, 255, 256, True, 127, 256, 15),
            (True, 127, 4095, 0, True, 0, 0, 4095),
        ]
        for a0, id0, x0, y0, a1, id1, x1, y1 in vectors:
            common = bytearray(63)
            common[32:36] = _oracle_pack_touch_point(a0, id0, x0, y0)
            common[36:40] = _oracle_pack_touch_point(a1, id1, x1, y1)

            usb_st = parse_usb_input_report(self._wrap_usb(common))
            bt_st = parse_bt_input_report(self._wrap_bt_gameplay(common))
            assert isinstance(bt_st, InputState)
            for st in (usb_st, bt_st):
                assert (st.touch_0.active, st.touch_0.contact_id, st.touch_0.x, st.touch_0.y) == (
                    a0,
                    id0,
                    x0,
                    y0,
                )
                assert (st.touch_1.active, st.touch_1.contact_id, st.touch_1.x, st.touch_1.y) == (
                    a1,
                    id1,
                    x1,
                    y1,
                )

    def test_exhaustive_256_battery_nibbles_against_linux_hid_playstation_oracle(self) -> None:
        # ALL 16 status nibbles (0x0..0xF) x ALL 16 level nibbles (0x0..0xF) = 256 combinations!
        for status_nibble in range(16):
            for level_nibble in range(16):
                bat_byte = (status_nibble << 4) | level_nibble
                exp_raw, exp_pct, exp_status = _oracle_hid_playstation_battery(bat_byte)

                assert _decode_battery(bat_byte) == (exp_raw, exp_pct, exp_status)

                common = bytearray(63)
                common[52] = bat_byte
                st = parse_usb_input_report(self._wrap_usb(common))
                assert st.battery_raw == exp_raw
                assert st.battery_percent == exp_pct
                assert st.battery_status == exp_status

    def test_bt_0x31_crc_check_mic_packets_compat_0x01_and_error_guards(self) -> None:
        # BT 0x31 gameplay CRC single-bit-flip rejected when verify_crc=True, accepted when False
        common = bytearray(63)
        common[0] = 177
        valid_bt = self._wrap_bt_gameplay(common, seq_hi=0xA0, subtype=0x01)
        corrupted = bytearray(valid_bt)
        corrupted[12] ^= 0x04
        with pytest.raises(ValueError, match="CRC-32"):
            parse_bt_input_report(corrupted, verify_crc=True)
        parsed_unchecked = parse_bt_input_report(corrupted, verify_crc=False)
        assert isinstance(parsed_unchecked, InputState) and parsed_unchecked.lx == 177

        # BT 0x31 mic subtype 0x02: 12-bit sequence & 71B Opus frame
        for seq_12b in (0x000, 0x123, 0xFFF):
            mic_body = bytearray(74)
            mic_body[0] = 0x31
            mic_body[1] = ((seq_12b & 0x0F) << 4) | 0x02
            mic_body[2] = (seq_12b >> 4) & 0xFF
            opus = bytes([(i ^ (seq_12b & 0xFF)) for i in range(71)])
            mic_body[3:74] = opus
            signed_mic = _oracle_sign_bt_report(0xA1, mic_body)
            pkt = parse_bt_input_report(signed_mic, verify_crc=True)
            assert isinstance(pkt, BtMicPacket)
            assert pkt.sequence == seq_12b
            assert pkt.opus_frame == opus
            assert pkt.crc_valid is True

        # Bad CRC mic packet with verify_crc=False reports crc_valid=False
        bad_mic = bytearray(signed_mic)
        bad_mic[70] ^= 0x01
        pkt_bad = parse_bt_input_report(bad_mic, verify_crc=False)
        assert isinstance(pkt_bad, BtMicPacket) and pkt_bad.crc_valid is False

        # PROTO-004: bit-1 clear (0x00,0x01,0x04,0x05,0x08,0x09,0x0C,0x0D) parses as InputState;
        # bit-1 set (0x02,0x03,0x06,0x07,0x0A,0x0B,0x0E,0x0F) routes to BtMicPacket.
        for sub_flag in range(0x03, 0x10):
            gp_body = bytearray(74)
            gp_body[0] = 0x31
            gp_body[1] = 0x40 | sub_flag
            gp_body[2:65] = common
            gp_body[3] = 44
            gp_pkt = _oracle_sign_bt_report(0xA1, gp_body)
            gp_st = parse_bt_input_report(gp_pkt, verify_crc=True)
            if sub_flag & 0x02:
                assert isinstance(gp_st, BtMicPacket) and gp_st.crc_valid is True
            else:
                assert isinstance(gp_st, InputState) and gp_st.lx == 177 and gp_st.ly == 44

        # Oversized USB & BT buffers accepted cleanly
        assert parse_usb_input_report(self._wrap_usb(common) + bytes(16)).lx == 177
        bt_over = parse_bt_input_report(valid_bt + bytes(16), verify_crc=True)
        assert isinstance(bt_over, InputState) and bt_over.lx == 177

        # Truncated / empty / wrong-ID guards
        for bad_usb in (b"", bytes([0x01] * 63), bytes([0x02] + [0] * 63)):
            with pytest.raises(ValueError):
                parse_usb_input_report(bad_usb)
        for bad_bt in (b"", bytes([0x31] * 77), bytes([0x32] + [0] * 77)):
            with pytest.raises(ValueError):
                parse_bt_input_report(bad_bt)

        # 10-byte BT 0x01 compatibility report (before Feature 0x05 switch)
        compat = bytes([0x01, 10, 20, 200, 220, 0xA3, 0xC5, (0x3F << 2) | 0x03, 111, 222])
        st_c = parse_bt_compat_input_report(compat)
        assert (st_c.lx, st_c.ly, st_c.rx, st_c.ry) == (10, 20, 200, 220)
        assert (st_c.l2, st_c.r2) == (111, 222)
        assert st_c.dpad == 0x03 and st_c.buttons_0 == 0xA0 and st_c.buttons_1 == 0xC5
        assert st_c.seq == 0x3F and st_c.buttons_2 == 0x03
        assert st_c.usb_data is False and st_c.usb_power is False
        for bad_c in (b"", bytes([0x01] * 9), bytes([0x31] + [0] * 9)):
            with pytest.raises(ValueError):
                parse_bt_compat_input_report(bad_c)

    def test_bt_compat_honesty_asymmetric_byte7_and_input_buffer_guards(self) -> None:
        # F2 / §4.5: BT compat 0x01 carries no battery/temp -> honest unknown/0 telemetry
        compat_neutral = bytes([0x01, 128, 128, 128, 128, 0x08, 0, 0, 0, 0])
        st_n = parse_bt_compat_input_report(compat_neutral)
        assert st_n.battery_raw == 0
        assert st_n.battery_percent == 0
        assert st_n.battery_status == "unknown"
        assert st_n.temperature == 0
        assert st_n.usb_data is False and st_n.usb_power is False

        # M4: Asymmetric byte 7 kills seq/buttons_2 bit-shift vs mask swaps
        for seq_val, btn2_val in ((0x2A, 0x01), (0x15, 0x02)):
            compat_asym = bytes([0x01, 1, 2, 3, 4, 0x08, 0, (seq_val << 2) | btn2_val, 5, 6])
            st_a = parse_bt_compat_input_report(compat_asym)
            assert st_a.seq == seq_val and st_a.buttons_2 == btn2_val

        # Valid sliced 1D 'B' memoryviews accepted across all 3 input parsers
        common = bytearray(63)
        common[0] = 99
        usb_pkt = self._wrap_usb(common)
        bt_pkt = self._wrap_bt_gameplay(common)
        assert parse_usb_input_report(memoryview(b"XX" + usb_pkt + b"YY")[2:-2]).lx == 99
        compat_mv = memoryview(b"X" + compat_neutral + b"Y")[1:-1]
        assert parse_bt_compat_input_report(compat_mv).lx == 128
        bt_mv_res = parse_bt_input_report(memoryview(b"XX" + bt_pkt + b"YY")[2:-2])
        assert isinstance(bt_mv_res, InputState) and bt_mv_res.lx == 99

        # M12: Mic opus_frame is an independent bytes copy (mutating bytearray does not alias)
        mic_body = bytearray(74)
        mic_body[0] = 0x31
        mic_body[1] = 0x02
        mic_body[3:74] = bytes(range(71))
        mic_ba = bytearray(_oracle_sign_bt_report(0xA1, mic_body))
        mic_pkt = parse_bt_input_report(mic_ba, verify_crc=True)
        assert isinstance(mic_pkt, BtMicPacket) and type(mic_pkt.opus_frame) is bytes
        mic_ba[3] = 0xFC
        assert mic_pkt.opus_frame[0] == 0

        # Non-bytes-like (list, str) -> TypeError; non-1D/non-'B'/strided memoryview -> ValueError
        for bad_non_bytes in ([0x01, -999, 99999, 0, 0, 0x08, 0, 1000, 0, 0], "\x01" * 78):
            bad_any = cast(Any, bad_non_bytes)
            with pytest.raises(TypeError):
                parse_usb_input_report(bad_any)
            with pytest.raises(TypeError):
                parse_bt_compat_input_report(bad_any)
            with pytest.raises(TypeError):
                parse_bt_input_report(bad_any)

        for bad_mv in (
            memoryview(bytes([1, 0] + [0xFF, 1] * 79)).cast("H"),
            memoryview(bytes(80)).cast("b"),
            memoryview(bytes(160)).cast("B", shape=(80, 2)),
            memoryview(bytearray(160))[::2],
        ):
            with pytest.raises(ValueError):
                parse_usb_input_report(bad_mv)
            with pytest.raises(ValueError):
                parse_bt_compat_input_report(bad_mv)
            with pytest.raises(ValueError):
                parse_bt_input_report(bad_mv)

        with pytest.raises(TypeError):
            parse_bt_input_report(bt_pkt, verify_crc=cast(Any, 1))

        # Oversized caller memoryview (len > 78) parses cleanly and remains unreleased
        bt_over_mv = memoryview(bt_pkt + bytes(16)).cast("@B")
        bt_over_st = parse_bt_input_report(bt_over_mv, verify_crc=True)
        assert isinstance(bt_over_st, InputState) and bt_over_st.lx == 99
        assert bt_over_mv[0] == 0x31

        # _decode_battery rejects bool/non-int with TypeError and out-of-range with ValueError
        for bad_bat_type in (True, False, 1.0, "0", None):
            with pytest.raises(TypeError):
                _decode_battery(cast(Any, bad_bat_type))
        for bad_bat_val in (-1, 256, -128):
            with pytest.raises(ValueError):
                _decode_battery(bad_bat_val)

        # Unreleased export regression: caller bytearray remains resizable inside except blocks
        bad_bt_crc = bytearray(bt_pkt + bytes(8))
        bad_bt_crc[10] ^= 0xFF
        export_cases: list[tuple[Any, bytearray]] = [
            (parse_usb_input_report, bytearray(b"\x01" + bytes(10))),
            (parse_bt_compat_input_report, bytearray(b"\x01" + bytes(5))),
            (parse_bt_input_report, bytearray(b"\x31" + bytes(10))),
            (parse_bt_input_report, bad_bt_crc),
            (parse_feature_firmware_info, bytearray(b"\x20" + bytes(10))),
            (parse_feature_pairing_info, bytearray(b"\x09" + bytes(5))),
            (validate_raw_trigger_block, bytearray(b"\xfc" + bytes(10))),
            (validate_raw_trigger_block, bytearray(b"\x05" * 4)),
            (lambda b: build_bt_haptics_report(0, 0, b), bytearray(10)),
            (
                lambda b: build_bt_output_report(
                    OutputCommand(), report_id=0x31, haptics_tlv_64b=b
                ),
                bytearray(64),
            ),
            (
                lambda b: _append_sized_tlv(bytearray(10), 0, BtTlvTag.STATE, b, 10),
                bytearray(20),
            ),
        ]
        for fn, rx_buf in export_cases:
            try:
                fn(rx_buf)
            except ValueError:
                rx_buf.append(0)
                rx_buf.clear()
            else:
                pytest.fail(f"Expected ValueError from {fn}")

    @allow_mock("WAIVER-035")
    def test_reserved_0xff_poison_plug_upper_bits_temp_extremes_and_crc_skip(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # §4.3 & M16: Poison all unused/pad bytes with 0xFF, plug_byte=0xE0, int8 temp -128/+127
        for temp_signed in (-128, 127):
            common = bytearray([0xFF] * 63)
            common[0:10] = bytes([128, 128, 128, 128, 0, 0, 7, 0x08, 0, 0])
            common[15:27] = bytes(12)
            common[27:31] = _oracle_u32_le(0x12345678)
            common[31] = temp_signed & 0xFF
            common[32:40] = _oracle_pack_touch_point(False, 0, 0, 0) * 2
            common[41:43] = bytes([0x12, 0x34])
            common[52] = 0x2A  # full battery
            common[53] = 0xE0  # upper unused plug bits set; bits 0..4 all clear

            usb_st = parse_usb_input_report(self._wrap_usb(common))
            # Also poison BT trailing bytes [65:74] with 0xFF
            bt_body0 = bytes([0x31, 0x50]) + bytes(common) + bytes([0xFF] * 9)
            bt_body1 = bytes([0x31, 0x51]) + bytes(common) + bytes([0xFF] * 9)
            bt0_st = parse_bt_input_report(_oracle_sign_bt_report(0xA1, bt_body0))
            bt1_st = parse_bt_input_report(_oracle_sign_bt_report(0xA1, bt_body1))
            assert isinstance(bt0_st, InputState) and isinstance(bt1_st, InputState)

            for st in (usb_st, bt0_st, bt1_st):
                assert st.temperature == temp_signed
                assert st.gyro == (0, 0, 0) and st.accel == (0, 0, 0)
                assert st.sensor_timestamp == 0x12345678
                assert st.r2_feedback_status == 0x12 and st.l2_feedback_status == 0x34
                assert st.headphones_connected is False
                assert st.mic_connected is False
                assert st.mic_muted is False
                assert st.usb_data is False
                assert st.usb_power is False

        # Item 7: verify_crc=False skips CRC computation on gameplay subtypes, still runs on mic
        calls = 0

        def _counting_verify(
            data: bytes | bytearray | memoryview,
            frame_size: int,
            seed: int = BT_CRC_SEED_INPUT,
        ) -> bool:
            nonlocal calls
            calls += 1
            return verify_bt_frame_crc32(data, frame_size, seed)

        monkeypatch.setattr(reports_mod, "verify_bt_frame_crc32", _counting_verify)
        bt_gp = self._wrap_bt_gameplay(bytearray(63), subtype=0x01)
        res_gp = parse_bt_input_report(bt_gp, verify_crc=False)
        assert isinstance(res_gp, InputState)
        assert calls == 0

        mic_body = bytearray(74)
        mic_body[0] = 0x31
        mic_body[1] = 0x02
        signed_mic = _oracle_sign_bt_report(0xA1, mic_body)
        res_mic = parse_bt_input_report(signed_mic, verify_crc=False)
        assert isinstance(res_mic, BtMicPacket) and res_mic.crc_valid is True
        assert calls == 1


# =============================================================================
# 5. FEATURE REPORTS: 0x05 (IMU CALIBRATION), 0x20 (FIRMWARE), 0x09 (PAIRING)
# =============================================================================


@pytest.mark.unit
class TestFeatureReportsIndependentSpec:
    def test_feature_0x05_41b_and_64b_crc32_and_analytical_imu_calibration_math(self) -> None:
        # Build synthetic 41B and 64B DualSense Feature 0x05 reports and verify production
        # parse_feature_calibration + calibrate_input_state directly against Linux 6.3+ oracle:
        # Gyro speed_2x = 540 + 540 = 1080 deg/s across |5410-10|+|-5390-10| = 10800 -> 0.1 dps/LSB
        # Runtime gyro_bias MUST be (0.0, 0.0, 0.0) because DualSense firmware already zero-biases!
        for size in (41, 64):
            f05 = _oracle_build_feature_0x05_calibration(
                gyro_bias=(10, -20, 30),
                gyro_pitch_pm=(5410, -5390),  # denom = 10800
                gyro_yaw_pm=(5380, -5420),  # denom = 10800
                gyro_roll_pm=(5430, -5370),  # denom = 10800
                gyro_speed_pm=(540, 540),  # speed_2x = 1080
                accel_x_pm=(8292, -8092),  # bias = +100, range_2g = 16384
                accel_y_pm=(8092, -8292),  # bias = -100, range_2g = 16384
                accel_z_pm=(8192, -8192),  # bias = 0, range_2g = 16384
                total_size=size,
                sign_bt_crc=True,
            )
            assert len(f05) == size
            assert f05[0] == FEATURE_REPORT_CALIBRATION_ID
            # Verify Feature GET CRC-32 (seed 0xA3) acceptance & bit-flip rejection across all bytes
            assert verify_bt_crc32(f05, seed=BT_CRC_SEED_FEATURE_GET) is True
            for idx in range(size):
                flipped = bytearray(f05)
                flipped[idx] ^= 0x01
                assert verify_bt_crc32(flipped, seed=BT_CRC_SEED_FEATURE_GET) is False

            cal = parse_feature_calibration(f05, verify_bt_crc=True)
            assert cal.is_valid is True
            assert cal.gyro_bias == (0.0, 0.0, 0.0)
            assert cal.raw_gyro_bias == (10, -20, 30)

            # Stationary gyro=(0,0,0) with non-zero factory raw_bias MUST output 0.0 deg/s!
            stationary = calibrate_input_state(
                InputState(gyro=(0, 0, 0), accel=(100, -100, 0)), cal
            )
            assert stationary.calibrated is True
            assert stationary.gyro_dps == (0.0, 0.0, 0.0)
            assert stationary.accel_g == (0.0, 0.0, 0.0)

            # Active motion sample matches Linux 6.3+ oracle directly through production code
            sample = calibrate_input_state(
                InputState(gyro=(1000, -500, 250), accel=(8292, -100, -8192)), cal
            )
            exp_gyro, exp_accel = _oracle_calibrate_imu_linux(
                f05, raw_gyro=(1000, -500, 250), raw_accel=(8292, -100, -8192)
            )
            for got, exp in zip(sample.gyro_dps, exp_gyro, strict=True):
                assert math.isclose(got, exp, abs_tol=1e-9)
            for got, exp in zip(sample.accel_g, exp_accel, strict=True):
                assert math.isclose(got, exp, abs_tol=1e-9)
            assert math.isclose(sample.gyro_dps[0], 100.0, abs_tol=1e-9)
            assert math.isclose(sample.gyro_dps[1], -50.0, abs_tol=1e-9)
            assert math.isclose(sample.gyro_dps[2], 25.0, abs_tol=1e-9)
            assert math.isclose(sample.accel_g[0], 1.0, abs_tol=1e-9)
            assert math.isclose(sample.accel_g[1], 0.0, abs_tol=1e-9)
            assert math.isclose(sample.accel_g[2], -1.0, abs_tol=1e-9)

        # Inverted gyro spans with non-zero raw_bias (Linux 6.3+ abs denom + bias=0)
        f05_inv = _oracle_build_feature_0x05_calibration(
            gyro_bias=(50, -75, 120),
            gyro_pitch_pm=(-5350, 5450),
            gyro_yaw_pm=(-5475, 5325),
            gyro_roll_pm=(-5280, 5520),
            gyro_speed_pm=(540, 540),
            accel_x_pm=(8192, -8192),
            accel_y_pm=(8192, -8192),
            accel_z_pm=(8192, -8192),
            total_size=41,
            sign_bt_crc=True,
        )
        cal_inv = parse_feature_calibration(f05_inv, verify_bt_crc=True)
        assert cal_inv.is_valid is True and cal_inv.gyro_bias == (0.0, 0.0, 0.0)
        st_inv = calibrate_input_state(InputState(gyro=(0, 0, 0)), cal_inv)
        assert st_inv.gyro_dps == (0.0, 0.0, 0.0)
        act_inv = calibrate_input_state(InputState(gyro=(100, -200, 300)), cal_inv)
        assert math.isclose(act_inv.gyro_dps[0], 10.0, abs_tol=1e-9)
        assert math.isclose(act_inv.gyro_dps[1], -20.0, abs_tol=1e-9)
        assert math.isclose(act_inv.gyro_dps[2], 30.0, abs_tol=1e-9)

        # Zero-denominator safety: corrupted/zeroed factory EEPROM falls back safely in production
        f05_zero = _oracle_build_feature_0x05_calibration(
            gyro_bias=(5, 5, 5),
            gyro_pitch_pm=(100, 100),  # denom == 0!
            gyro_yaw_pm=(0, 0),  # denom == 0!
            gyro_roll_pm=(-50, -50),  # denom == 0!
            gyro_speed_pm=(0, 0),  # speed_2x == 0!
            accel_x_pm=(42, 42),  # range_2g == 0!
            accel_y_pm=(0, 0),  # range_2g == 0!
            accel_z_pm=(-10, -10),  # range_2g == 0!
            total_size=41,
            sign_bt_crc=True,
        )
        cal_zero = parse_feature_calibration(f05_zero, verify_bt_crc=True)
        assert cal_zero.is_valid is False
        smp_zero = calibrate_input_state(
            InputState(gyro=(160, -320, 0), accel=(8192, -8192, 0)), cal_zero
        )
        assert smp_zero.calibrated is False
        assert smp_zero.gyro_dps == (10.0, -20.0, 0.0)
        assert smp_zero.accel_g == (1.0, -1.0, 0.0)
        assert all(math.isfinite(v) for v in (*smp_zero.gyro_dps, *smp_zero.accel_g))

        # §4.7: Real Sony 41B wire Feature 0x05 inside 64B Windows HID buffer ([0:37]->[37:41] CRC)
        f05_41 = _oracle_build_feature_0x05_calibration(
            gyro_bias=(10, -20, 30),
            gyro_pitch_pm=(5410, -5390),
            gyro_yaw_pm=(5380, -5420),
            gyro_roll_pm=(5430, -5370),
            gyro_speed_pm=(540, 540),
            accel_x_pm=(8292, -8092),
            accel_y_pm=(8092, -8292),
            accel_z_pm=(8192, -8192),
            total_size=41,
            sign_bt_crc=True,
        )
        f05_41_in_64 = f05_41 + bytes(23)
        assert len(f05_41_in_64) == 64
        assert f05_41_in_64[37:41] == _oracle_u32_le(_oracle_bt_hidp_crc32(0xA3, f05_41_in_64[:37]))
        assert f05_41_in_64[41:64] == bytes(23)
        cal_win = parse_feature_calibration(f05_41_in_64, verify_bt_crc=True)
        assert cal_win.is_valid is True and cal_win.gyro_bias == (0.0, 0.0, 0.0)
        smp_win = calibrate_input_state(
            InputState(gyro=(1000, -500, 0), accel=(8292, -100, -8192)), cal_win
        )
        assert math.isclose(smp_win.gyro_dps[0], 100.0, abs_tol=1e-9)
        assert math.isclose(smp_win.gyro_dps[1], -50.0, abs_tol=1e-9)
        assert math.isclose(smp_win.gyro_dps[2], 0.0, abs_tol=1e-9)
        assert math.isclose(smp_win.accel_g[0], 1.0, abs_tol=1e-9)
        for idx in range(41):
            flipped = bytearray(f05_41_in_64)
            flipped[idx] ^= 0x01
            with pytest.raises(ValueError):
                parse_feature_calibration(flipped, verify_bt_crc=True)

    def test_feature_0x20_firmware_info_offsets_strings_and_malformed_guards(self) -> None:
        raw = bytearray(64)
        raw[0] = 0x20
        raw[1:12] = b"Sep 21 2020"
        raw[12:20] = b"01:02:03"
        raw[20:22] = bytes([0x04, 0x00])  # fw_type = 0x0004 (LE16)
        raw[22:24] = bytes([0x02, 0x00])  # sw_series = 0x0002 (LE16)
        raw[24:28] = _oracle_u32_le(0x00FF0604)  # hardware_info @ 24 (Linux hid-playstation.c)
        raw[28:32] = _oracle_u32_le(0x01020304)  # firmware_version @ 28 (Linux hid-playstation.c)
        raw[44:46] = bytes([0x56, 0x04])  # update_version = 0x0456 @ 44 (Linux hid-playstation.c)

        fw = parse_feature_firmware_info(raw)
        assert isinstance(fw, FirmwareInfo)
        assert fw.build_date == "Sep 21 2020"
        assert fw.build_time == "01:02:03"
        assert fw.fw_type == 0x0004
        assert fw.sw_series == 0x0002
        assert fw.hardware_info == 0x00FF0604 and fw.hardware_info_hex == "0x00FF0604"
        assert fw.firmware_version == 0x01020304 and fw.firmware_version_hex == "0x01020304"
        assert fw.update_version == 0x0456 and fw.update_version_str == "0x0456"

        # Embedded NUL termination + trailing whitespace + non-ASCII replacement safety
        dirty = bytearray(64)
        dirty[0] = 0x20
        dirty[1:12] = b" May 01 \x00XX"
        dirty[12:20] = b"\xff\xfe09:00\x00"
        fw_dirty = parse_feature_firmware_info(dirty)
        assert fw_dirty.build_date == "May 01"
        assert "09:00" in fw_dirty.build_time

        # Truncated / empty / wrong report ID rejected
        for bad in (b"", bytes([0x20] * 63), bytes([0x09] + [0] * 63)):
            with pytest.raises(ValueError):
                parse_feature_firmware_info(bad)

    def test_feature_0x09_pairing_mac_reversal_and_malformed_guards(self) -> None:
        raw_body = bytearray(16)
        raw_body[0] = 0x09
        # Controller MAC stored reversed (little-endian) at bytes 1..6
        raw_body[1:7] = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        # Bytes 7..9 class-of-device / padding MUST NOT leak into either MAC
        raw_body[7:10] = bytes([0xDE, 0xAD, 0xBE])
        # Host MAC stored reversed (little-endian) at bytes 10..15
        raw_body[10:16] = bytes([0x06, 0x05, 0x04, 0x03, 0x02, 0x01])
        signed_20b = _oracle_sign_bt_report(0xA3, raw_body)

        assert len(signed_20b) == 20
        assert verify_bt_crc32(signed_20b, seed=BT_CRC_SEED_FEATURE_GET) is True
        info = parse_feature_pairing_info(signed_20b)
        assert isinstance(info, PairingInfo)
        assert info.mac_address == "11:22:33:44:55:66"
        assert info.host_mac_address == "01:02:03:04:05:06"

        # Oversized 64B Windows BT feature buffer also parses cleanly
        info_64 = parse_feature_pairing_info(signed_20b + bytes(44))
        assert info_64 == info

        # Truncated / empty / wrong report ID rejected
        for bad in (b"", bytes([0x09] * 19), bytes([0x20] + [0] * 19)):
            with pytest.raises(ValueError):
                parse_feature_pairing_info(bad)

    def test_feature_0x20_msb1_hex_case_0x09_leading_zeros_and_buffer_guards(self) -> None:
        # M5: Feature 0x20 MSB=1 unsigned integers (kills signed struct format mutant)
        raw_msb = bytearray(64)
        raw_msb[0] = 0x20
        raw_msb[20:22] = bytes([0x01, 0x80])  # fw_type = 0x8001
        raw_msb[22:24] = bytes([0xFF, 0xFF])  # sw_series = 0xFFFF
        raw_msb[24:28] = _oracle_u32_le(0x80000001)
        raw_msb[28:32] = _oracle_u32_le(0xFFFFFFFF)
        raw_msb[44:46] = bytes([0xBC, 0x9A])  # update_version = 0x9ABC
        fw_msb = parse_feature_firmware_info(memoryview(b"X" + bytes(raw_msb) + b"Y")[1:-1])
        assert fw_msb.fw_type == 0x8001
        assert fw_msb.sw_series == 0xFFFF
        assert fw_msb.hardware_info == 0x80000001 and fw_msb.hardware_info_hex == "0x80000001"
        assert fw_msb.firmware_version == 0xFFFFFFFF and fw_msb.firmware_version_hex == "0xFFFFFFFF"
        assert fw_msb.update_version == 0x9ABC and fw_msb.update_version_str == "0x9ABC"

        # §4.2: Leading-zero & uppercase A-F hex formatters on Feature 0x20 & Feature 0x09
        raw_hex = bytearray(64)
        raw_hex[0] = 0x20
        raw_hex[24:28] = _oracle_u32_le(0x000A0B0C)
        raw_hex[28:32] = _oracle_u32_le(0x00AB0C0D)
        raw_hex[44:46] = bytes([0xAF, 0x00])
        fw_hex = parse_feature_firmware_info(raw_hex)
        assert fw_hex.hardware_info_hex == "0x000A0B0C"
        assert fw_hex.firmware_version_hex == "0x00AB0C0D"
        assert fw_hex.update_version_str == "0x00AF"

        pair_raw = bytearray(20)
        pair_raw[0] = 0x09
        pair_raw[1:7] = bytes([0x0F, 0xA0, 0x05, 0xBC, 0x01, 0xDE])
        pair_raw[10:16] = bytes([0x0A, 0x00, 0xF1, 0x09, 0xCE, 0x0B])
        pair_info = parse_feature_pairing_info(memoryview(b"Z" + bytes(pair_raw) + b"Z")[1:-1])
        assert pair_info.mac_address == "DE:01:BC:05:A0:0F"
        assert pair_info.host_mac_address == "0B:CE:09:F1:00:0A"

        # Buffer type/layout guards on Feature 0x20 & 0x09 parsers
        for bad_non_bytes in ("\x20" * 64, [0x20] * 64):
            with pytest.raises(TypeError):
                parse_feature_firmware_info(cast(Any, bad_non_bytes))
            with pytest.raises(TypeError):
                parse_feature_pairing_info(cast(Any, bad_non_bytes))
        for bad_mv in (
            memoryview(bytes(128)).cast("H"),
            memoryview(bytes(128)).cast("B", shape=(64, 2)),
            memoryview(bytearray(128))[::2],
        ):
            with pytest.raises(ValueError):
                parse_feature_firmware_info(bad_mv)
            with pytest.raises(ValueError):
                parse_feature_pairing_info(bad_mv)


# =============================================================================
# 6. ADAPTIVE TRIGGERS: INDEPENDENT BIT-SHIFT ORACLE, MONOTONICITY & FIREWALL
# =============================================================================


@pytest.mark.unit
class TestAdaptiveTriggersIndependentOracle:
    def test_10_zone_bit_packing_walking_single_zone_and_multi_zone_feedback_and_vibration(
        self,
    ) -> None:
        # Walk EVERY single zone index 0..9 across EVERY non-zero strength 1..8
        for zone_idx in range(10):
            for strength in range(1, 9):
                zones = tuple(strength if i == zone_idx else 0 for i in range(10))
                expected_6b = _oracle_pack_10_zones_nielk1(zones)

                fb = TriggerEffect(mode="feedback", zones=zones).encode()
                assert fb == bytes([0x21]) + expected_6b + bytes(4)

                vib = TriggerEffect(mode="vibration", zones=zones, frequency=37).encode()
                assert vib == bytes([0x26]) + expected_6b + bytes([0, 0, 37, 0])

        # Dense multi-zone patterns exercising all 30 force bits across bytes 3..6
        for zones in (
            (8, 8, 8, 8, 8, 8, 8, 8, 8, 8),  # mask=0x03FF, forces=0x3FFFFFFF
            (1, 1, 1, 1, 1, 1, 1, 1, 1, 1),  # mask=0x03FF, forces=0x00000000
            (8, 1, 7, 2, 6, 3, 5, 4, 8, 1),
            (0, 8, 0, 8, 0, 8, 0, 8, 0, 8),
            (8, 0, 8, 0, 8, 0, 8, 0, 8, 0),
        ):
            expected_6b = _oracle_pack_10_zones_nielk1(zones)
            assert TriggerEffect(mode="feedback", zones=zones).encode() == (
                bytes([0x21]) + expected_6b + bytes(4)
            )
            assert TriggerEffect(mode="vibration", zones=zones, frequency=255).encode() == (
                bytes([0x26]) + expected_6b + bytes([0, 0, 255, 0])
            )

        # Position-based feedback/vibration expands to zones [pos..9] = strength
        for pos in range(10):
            expected_zones = tuple(6 if i >= pos else 0 for i in range(10))
            assert TriggerEffect(mode="feedback", position=pos, strength=6).encode() == (
                bytes([0x21]) + _oracle_pack_10_zones_nielk1(expected_zones) + bytes(4)
            )
            assert TriggerEffect(
                mode="vibration", position=pos, strength=6, frequency=180
            ).encode() == (
                bytes([0x26])
                + _oracle_pack_10_zones_nielk1(expected_zones)
                + bytes([0, 0, 180, 0])
            )

    def test_off_weapon_bow_galloping_and_machine_independent_wire_encoding(self) -> None:
        off_expected = bytes([0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        assert TriggerEffect(mode="off").encode() == off_expected

        # Weapon (0x25): mask = (1<<start)|(1<<end), force = strength - 1
        for start, end, strength in ((2, 3, 1), (4, 6, 5), (7, 8, 8)):
            mask = (1 << start) | (1 << end)
            expected = bytes(
                [0x25, mask & 0xFF, (mask >> 8) & 0xFF, strength - 1, 0, 0, 0, 0, 0, 0, 0]
            )
            assert (
                TriggerEffect(mode="weapon", position=start, end_position=end, strength=strength)
                .encode(allow_unofficial=False)
                == expected
            )

        # Bow (0x22): mask = (1<<start)|(1<<end), byte3 = (strength-1) | ((snap-1)<<3)
        for start, end, strength, snap in ((0, 1, 1, 1), (2, 7, 6, 4), (7, 8, 8, 8)):
            mask = (1 << start) | (1 << end)
            force_pair = (strength - 1) | ((snap - 1) << 3)
            expected = bytes(
                [0x22, mask & 0xFF, (mask >> 8) & 0xFF, force_pair, 0, 0, 0, 0, 0, 0, 0]
            )
            eff = TriggerEffect(
                mode="bow", position=start, end_position=end, strength=strength, snap_force=snap
            )
            assert eff.encode(allow_unofficial=True) == expected
            with pytest.raises(UnsafeTriggerOpcodeError):
                eff.encode(allow_unofficial=False)

        # Galloping (0x23): mask, byte3 = second_foot | (first_foot << 3), byte4 = frequency
        for start, end, f1, f2, freq in ((0, 1, 0, 1, 1), (2, 8, 2, 5, 12), (8, 9, 6, 7, 255)):
            mask = (1 << start) | (1 << end)
            feet = f2 | (f1 << 3)
            expected = bytes(
                [0x23, mask & 0xFF, (mask >> 8) & 0xFF, feet, freq, 0, 0, 0, 0, 0, 0]
            )
            eff = TriggerEffect(
                mode="galloping",
                position=start,
                end_position=end,
                first_foot=f1,
                second_foot=f2,
                frequency=freq,
            )
            assert eff.encode(allow_unofficial=True) == expected
            with pytest.raises(UnsafeTriggerOpcodeError):
                eff.encode(allow_unofficial=False)

        # Machine (0x27): mask, byte3 = amp_a | (amp_b << 3), byte4 = freq, byte5 = period
        for start, end, a, b, freq, period in (
            (0, 1, 0, 7, 1, 0),
            (2, 8, 3, 7, 32, 3),
            (8, 9, 7, 0, 255, 255),
        ):
            mask = (1 << start) | (1 << end)
            amps = a | (b << 3)
            expected = bytes(
                [0x27, mask & 0xFF, (mask >> 8) & 0xFF, amps, freq, period, 0, 0, 0, 0, 0]
            )
            eff = TriggerEffect(
                mode="machine",
                position=start,
                end_position=end,
                amplitude_a=a,
                amplitude_b=b,
                frequency=freq,
                period=period,
            )
            assert eff.encode(allow_unofficial=True) == expected
            with pytest.raises(UnsafeTriggerOpcodeError):
                eff.encode(allow_unofficial=False)

        # Zero-force / zero-frequency degradation to OFF (0x05) even with allow_unofficial=False
        for degraded in (
            TriggerEffect(mode="feedback", position=2, strength=0),
            TriggerEffect(mode="feedback", zones=(0,) * 10),
            TriggerEffect(mode="weapon", position=2, end_position=6, strength=0),
            TriggerEffect(mode="vibration", position=2, strength=5, frequency=0),
            TriggerEffect(mode="vibration", zones=(0,) * 10, frequency=40),
            TriggerEffect(mode="bow", position=1, end_position=6, strength=0, snap_force=5),
            TriggerEffect(mode="bow", position=1, end_position=6, strength=5, snap_force=0),
            TriggerEffect(mode="galloping", position=1, end_position=6, frequency=0),
            TriggerEffect(
                mode="machine",
                position=1,
                end_position=6,
                amplitude_a=4,
                amplitude_b=7,
                frequency=0,
            ),
            TriggerEffect(
                mode="machine",
                position=1,
                end_position=6,
                amplitude_a=0,
                amplitude_b=0,
                frequency=20,
            ),
        ):
            assert degraded.encode(allow_unofficial=False) == off_expected
            assert degraded.sample_force_curve() == [0.0] * 10

    def test_force_curve_monotonicity_and_bounds(self) -> None:
        assert TriggerEffect(mode="off").sample_force_curve() == [0.0] * 10

        # Bow draw resistance MUST be monotonically non-decreasing across [start..end] and <= 1.0
        for start in range(0, 7):
            for end in range(start + 1, 9):
                for strength in (1, 4, 8):
                    curve = TriggerEffect(
                        mode="bow",
                        position=start,
                        end_position=end,
                        strength=strength,
                        snap_force=6,
                    ).sample_force_curve()
                    assert len(curve) == 10
                    assert all(0.0 <= pt <= 1.0 for pt in curve)
                    assert all(curve[i] == 0.0 for i in range(start))
                    assert all(curve[i] == 0.0 for i in range(end + 1, 10))
                    active_slice = curve[start : end + 1]
                    assert all(
                        active_slice[j] <= active_slice[j + 1] for j in range(len(active_slice) - 1)
                    )
                    assert math.isclose(active_slice[-1], strength / 8.0, abs_tol=1e-3)

        # Monotone feedback ramp (e.g. progressive brake pedal)
        brake_curve = TRIGGER_PRESETS["racing_brake"].sample_force_curve()
        assert all(brake_curve[i] <= brake_curve[i + 1] for i in range(9))
        assert brake_curve[0] == 0.0 and brake_curve[-1] == 1.0

        # Weapon releases cleanly at end_position (half-open [pos, end))
        wpn = TriggerEffect(
            mode="weapon", position=2, end_position=5, strength=4
        ).sample_force_curve()
        assert wpn == [0.0, 0.0, 0.5, 0.5, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0]

        # Vibration, galloping, machine active ranges
        vib = TriggerEffect(
            mode="vibration", position=8, strength=8, frequency=30
        ).sample_force_curve()
        assert vib == [0.0] * 8 + [1.0, 1.0]
        gal = TriggerEffect(
            mode="galloping", position=2, end_position=4, frequency=8
        ).sample_force_curve()
        assert gal == [0.0, 0.0, 0.75, 0.75, 0.75, 0.0, 0.0, 0.0, 0.0, 0.0]
        mach = TriggerEffect(
            mode="machine", position=1, end_position=3, amplitude_a=0, amplitude_b=7, frequency=15
        ).sample_force_curve()
        assert mach == [0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

    def test_hard_safety_proof_dangerous_debug_opcodes_0xfc_0xfd_0xfe_never_emitted(self) -> None:
        # 1. Exact Sony dangerous debug & deprecated legacy sets
        assert frozenset({0xFC, 0xFD, 0xFE}) == DANGEROUS_TRIGGER_OPCODES
        assert frozenset({0x01, 0x02, 0x06, 0x11, 0x12}) == DEPRECATED_TRIGGER_OPCODES
        assert frozenset({0x05, 0x21, 0x25, 0x26}) == OFFICIAL_TRIGGER_OPCODES
        assert frozenset({0x22, 0x23, 0x27}) == UNOFFICIAL_EXTENDED_TRIGGER_OPCODES
        assert ALLOWED_TRIGGER_OPCODES == (
            OFFICIAL_TRIGGER_OPCODES | UNOFFICIAL_EXTENDED_TRIGGER_OPCODES
        )

        # 2. Exhaustive 0x00..0xFF + out-of-range firewall audit
        for bad_op in (-1000, -1, 256, 0xFFFF):
            with pytest.raises(UnsafeTriggerOpcodeError, match="out of byte range"):
                validate_trigger_opcode(bad_op, allow_unofficial=True)
            with pytest.raises(UnsafeTriggerOpcodeError, match="out of byte range"):
                validate_trigger_opcode(bad_op, allow_unofficial=False)

        for opcode in range(256):
            raw_11b = bytes([opcode]) + bytes(10)
            if opcode in {0xFC, 0xFD, 0xFE}:
                with pytest.raises(UnsafeTriggerOpcodeError, match="dangerous debug"):
                    validate_trigger_opcode(opcode, allow_unofficial=True)
                with pytest.raises(UnsafeTriggerOpcodeError, match="dangerous debug"):
                    validate_raw_trigger_block(raw_11b, allow_unofficial=True)
            elif opcode in {0x01, 0x02, 0x06, 0x11, 0x12}:
                with pytest.raises(UnsafeTriggerOpcodeError, match="deprecated legacy"):
                    validate_trigger_opcode(opcode, allow_unofficial=True)
                with pytest.raises(UnsafeTriggerOpcodeError, match="deprecated legacy"):
                    validate_raw_trigger_block(raw_11b, allow_unofficial=False)
            elif opcode in {0x05, 0x21, 0x25, 0x26}:
                validate_trigger_opcode(opcode, allow_unofficial=False)
                assert validate_raw_trigger_block(raw_11b, allow_unofficial=False) == raw_11b
            elif opcode in {0x22, 0x23, 0x27}:
                validate_trigger_opcode(opcode, allow_unofficial=True)
                assert validate_raw_trigger_block(raw_11b, allow_unofficial=True) == raw_11b
                with pytest.raises(UnsafeTriggerOpcodeError, match="not permitted"):
                    validate_trigger_opcode(opcode, allow_unofficial=False)
            else:
                with pytest.raises(UnsafeTriggerOpcodeError, match="not permitted"):
                    validate_trigger_opcode(opcode, allow_unofficial=True)
                with pytest.raises(UnsafeTriggerOpcodeError, match="not permitted"):
                    validate_raw_trigger_block(raw_11b, allow_unofficial=True)

        # 3. Hard proof across ALL presets AND exhaustive builder parameter sweep
        emitted_opcodes: set[int] = set()
        for name, preset in TRIGGER_PRESETS.items():
            encoded = preset.encode(allow_unofficial=True)
            assert len(encoded) == 11, f"preset {name}"
            assert encoded[0] not in {0xFC, 0xFD, 0xFE}
            assert encoded[0] not in {0x01, 0x02, 0x06, 0x11, 0x12}
            validate_raw_trigger_block(encoded, allow_unofficial=True)
            emitted_opcodes.add(encoded[0])
            # Also verify wire embedding in USB & BT reports never corrupts opcode byte
            usb = build_usb_output_report(OutputCommand(right_trigger=preset, left_trigger=preset))
            bt = build_bt_output_report(OutputCommand(right_trigger=preset, left_trigger=preset))
            assert usb[11] == encoded[0] and usb[22] == encoded[0]
            assert bt[13] == encoded[0] and bt[24] == encoded[0]

        assert emitted_opcodes == {int(op) for op in TriggerOpcode}
        assert emitted_opcodes.isdisjoint({0xFC, 0xFD, 0xFE})

        # Unknown runtime mode rejected (cannot fall through to machine/garbage)
        with pytest.raises(UnsafeTriggerOpcodeError, match="Unsupported trigger mode"):
            TriggerEffect(mode=cast(Any, "debug_0xfc"))

    def test_trigger_boundary_validation_and_block_length_guards(self) -> None:
        for bad_len in (0, 1, 10, 12):
            with pytest.raises(ValueError, match="11 bytes"):
                validate_raw_trigger_block(bytes([0x05] * bad_len))

        invalid_effects: list[dict[str, Any]] = [
            {"mode": "feedback", "zones": ()},
            {"mode": "feedback", "zones": (1,) * 9},
            {"mode": "feedback", "zones": (1,) * 11},
            {"mode": "feedback", "zones": (-1,) + (0,) * 9},
            {"mode": "feedback", "zones": (0,) * 9 + (9,)},
            {"position": -1},
            {"position": 10},
            {"end_position": -1},
            {"end_position": 10},
            {"strength": -1},
            {"strength": 9},
            {"snap_force": -1},
            {"snap_force": 9},
            {"frequency": -1},
            {"frequency": 256},
            {"first_foot": -1},
            {"first_foot": 8},
            {"second_foot": -1},
            {"second_foot": 8},
            {"amplitude_a": -1},
            {"amplitude_a": 8},
            {"amplitude_b": -1},
            {"amplitude_b": 8},
            {"period": -1},
            {"period": 256},
            # Mode-specific bounds
            {"mode": "weapon", "position": 1, "end_position": 5, "strength": 1},
            {"mode": "weapon", "position": 8, "end_position": 9, "strength": 1},
            {"mode": "weapon", "position": 5, "end_position": 5, "strength": 1},
            {"mode": "weapon", "position": 7, "end_position": 9, "strength": 1},
            {"mode": "bow", "position": 8, "end_position": 9, "strength": 1, "snap_force": 1},
            {"mode": "bow", "position": 5, "end_position": 5, "strength": 1, "snap_force": 1},
            {"mode": "bow", "position": 5, "end_position": 9, "strength": 1, "snap_force": 1},
            {"mode": "galloping", "position": 9, "end_position": 9, "frequency": 1},
            {"mode": "galloping", "position": 4, "end_position": 4, "frequency": 1},
            {
                "mode": "galloping",
                "position": 1,
                "end_position": 5,
                "first_foot": 7,
                "second_foot": 7,
                "frequency": 1,
            },
            {
                "mode": "galloping",
                "position": 1,
                "end_position": 5,
                "first_foot": 4,
                "second_foot": 4,
                "frequency": 1,
            },
            {"mode": "machine", "position": 9, "end_position": 9, "frequency": 1},
            {"mode": "machine", "position": 4, "end_position": 4, "frequency": 1},
        ]
        for kw in invalid_effects:
            with pytest.raises(ValueError):
                TriggerEffect(**kw)

    def test_trigger_mutant_killers_immutability_type_guards_and_firewall(self) -> None:
        off_expected = bytes([0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])

        # M13: Inverted-order bounds (end < start, second_foot < first_foot) rejected
        inverted_cases: list[dict[str, Any]] = [
            {"mode": "weapon", "position": 5, "end_position": 3, "strength": 1},
            {"mode": "bow", "position": 5, "end_position": 2, "strength": 1, "snap_force": 1},
            {"mode": "galloping", "position": 5, "end_position": 2, "frequency": 1},
            {
                "mode": "galloping",
                "position": 1,
                "end_position": 5,
                "first_foot": 5,
                "second_foot": 2,
                "frequency": 1,
            },
            {
                "mode": "machine",
                "position": 5,
                "end_position": 2,
                "amplitude_a": 1,
                "amplitude_b": 0,
                "frequency": 1,
            },
            {
                "mode": "machine",
                "position": 5,
                "end_position": 2,
                "amplitude_a": 0,
                "amplitude_b": 1,
                "frequency": 1,
            },
        ]
        for inverted in inverted_cases:
            with pytest.raises(ValueError):
                TriggerEffect(**inverted)

        # Item 7 / F4.3: Degraded machine (amp_a=0, amp_b=0) ignores position order & encodes OFF
        degraded_mach = TriggerEffect(
            mode="machine", position=5, end_position=2, amplitude_a=0, amplitude_b=0, frequency=20
        )
        assert degraded_mach.encode(allow_unofficial=False) == off_expected
        assert degraded_mach.sample_force_curve() == [0.0] * 10

        # M14: Official feedback & vibration succeed with allow_unofficial=False
        fb_raw = TriggerEffect(mode="feedback", position=2, strength=6).encode(
            allow_unofficial=False
        )
        assert type(fb_raw) is bytes and fb_raw[0] == 0x21
        vib_raw = TriggerEffect(mode="vibration", position=2, strength=6, frequency=30).encode(
            allow_unofficial=False
        )
        assert type(vib_raw) is bytes and vib_raw[0] == 0x26

        # M15: Machine force curve with amplitude_a=7, amplitude_b=0 uses max(a, b)
        mach_a = TriggerEffect(
            mode="machine", position=1, end_position=3, amplitude_a=7, amplitude_b=0, frequency=15
        ).sample_force_curve()
        assert mach_a == [0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

        # M12: validate_raw_trigger_block returns independent immutable bytes (no bytearray alias)
        raw_ba = bytearray([0x21] + [0] * 10)
        validated = validate_raw_trigger_block(raw_ba)
        raw_ba[0] = 0xFC
        assert type(validated) is bytes and validated[0] == 0x21

        # Valid sliced 1D 'B' memoryview accepted; str/list -> TypeError; bad view -> ValueError
        mv_ok = memoryview(b"XX" + bytes([0x21] + [0] * 10) + b"YY")[2:-2]
        assert validate_raw_trigger_block(mv_ok) == bytes([0x21] + [0] * 10)
        for bad_non_bytes in ("\x21" + "\x00" * 10, [0x21] + [0] * 10, None):
            with pytest.raises(TypeError):
                validate_raw_trigger_block(cast(Any, bad_non_bytes))
        for bad_mv in (
            memoryview(bytes([0x05, 0] + [0] * 20)).cast("H"),
            memoryview(bytes([0x05] + [0] * 10)).cast("b"),
            memoryview(bytes(22)).cast("B", shape=(11, 2)),
            memoryview(bytearray(22))[::2],
        ):
            with pytest.raises(ValueError):
                validate_raw_trigger_block(bad_mv)
        with pytest.raises(TypeError):
            validate_raw_trigger_block(off_expected, allow_unofficial=cast(Any, 1))

        # F1 / Item 1: Unconditional firewall in TriggerEffect.encode() & _encode_unchecked()
        class _BadUncheckedOpcode(TriggerEffect):
            def _encode_unchecked(self) -> bytes:
                return b"\xfd" + bytes(10)

        with pytest.raises(UnsafeTriggerOpcodeError):
            _BadUncheckedOpcode().encode(allow_unofficial=True)

        class _BadUncheckedLen(TriggerEffect):
            def _encode_unchecked(self) -> bytes:
                return b"\x05" * 6

        with pytest.raises(ValueError, match="11 bytes"):
            _BadUncheckedLen().encode(allow_unofficial=True)

        class _CorruptModeEffect(TriggerEffect):
            def __init__(self) -> None:
                pass

            @property
            def mode(self) -> Any:
                return "corrupt_mode"

        with pytest.raises(UnsafeTriggerOpcodeError, match="Unsupported trigger mode"):
            _CorruptModeEffect()._encode_unchecked()
        with pytest.raises(UnsafeTriggerOpcodeError, match="Unsupported trigger mode"):
            _CorruptModeEffect().sample_force_curve()

        # LyingBytes subclass cannot spoof trigger block length
        class _LyingTriggerBytes(bytes):
            def __len__(self) -> int:
                return 11

        with pytest.raises(ValueError, match="11 bytes"):
            validate_raw_trigger_block(_LyingTriggerBytes(b"\x05\x00"))

        # Item 3 / #162 #3: Frozen TriggerEffect.zones rejects non-tuple & stays hashable
        for bad_zones in ([0] * 10, bytearray(10), {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}):
            with pytest.raises(TypeError):
                TriggerEffect(mode="feedback", zones=cast(Any, bad_zones))
        eff_hashable = TriggerEffect(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8))
        assert eff_hashable in {eff_hashable}

        # Item 4 / F3.2-F3.3: validate_trigger_opcode rejects bool/float/str cleanly
        for bad_op in (True, False, 5.0, 5.5, 252.0, "0x05", None):
            with pytest.raises(UnsafeTriggerOpcodeError):
                validate_trigger_opcode(cast(Any, bad_op))
        with pytest.raises(TypeError):
            validate_trigger_opcode(0x05, allow_unofficial=cast(Any, "yes"))

        # Unhashable / non-str mode raises UnsafeTriggerOpcodeError cleanly
        with pytest.raises(UnsafeTriggerOpcodeError):
            TriggerEffect(mode=cast(Any, ["off"]))

        # bool / float rejected with TypeError across ALL TriggerEffect int fields & zones
        bad_int_fields: list[dict[str, Any]] = [
            {"mode": "feedback", "zones": (True,) + (0,) * 9},
            {"mode": "feedback", "zones": (1.5,) + (0,) * 9},
            {"position": True},
            {"position": 2.5},
            {"end_position": False},
            {"end_position": 6.0},
            {"strength": True},
            {"strength": 4.5},
            {"snap_force": True},
            {"frequency": False},
            {"first_foot": True},
            {"second_foot": 5.0},
            {"amplitude_a": True},
            {"amplitude_b": 2.5},
            {"period": False},
        ]
        for kw in bad_int_fields:
            with pytest.raises(TypeError):
                TriggerEffect(**kw)


@pytest.mark.unit
class TestWave1ProtocolHardeningRegressions:
    def test_zero_flash_minimal_surface_no_feature_set_signer_or_binding(self) -> None:
        assert not hasattr(crc32_mod, "compute_bt_feature_set_crc32")
        api_src = inspect.getsource(win32_api_mod)
        hid_src = inspect.getsource(win32_hid_mod)
        for forbidden in (
            "HidD_SetFeature",
            "IOCTL_HID_SET_FEATURE",
            "0x000B0191",
            "HidD_GetFeature",
        ):
            assert forbidden not in api_src
            assert forbidden not in hid_src

    def test_pairing_info_zero_pii_repr_and_firmware_control_char_stripping(self) -> None:
        info = PairingInfo(mac_address="11:22:33:44:55:66", host_mac_address="AA:BB:CC:DD:EE:FF")
        rendered = repr(info)
        assert "11:22:33:**:**:66" in rendered
        assert "AA:BB:CC:**:**:FF" in rendered
        assert "44:55" not in rendered
        assert "DD:EE" not in rendered

        assert mask_mac_address("") == ""
        assert mask_mac_address("   ") == ""
        assert mask_mac_address("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:**:**:FF"
        assert mask_mac_address("not-a-valid-mac") == "<redacted>"
        assert strip_control_chars("\x1b[31mRed\x1b[0m\x07\r\n\x7f\x9bOK") == "RedOK"

        dirty_fw = bytearray(64)
        dirty_fw[0] = 0x20
        dirty_fw[1:12] = b"\x1b[31mSep21\x07"
        dirty_fw[12:20] = b"\x01\x0212:34\x7f\x0a"
        fw = parse_feature_firmware_info(dirty_fw)
        assert fw.build_date == "Sep21"
        assert fw.build_time == "12:34"

    def test_feature_0x09_and_0x20_bt_crc_verification_and_shared_helpers(self) -> None:
        raw_09_body = bytearray(16)
        raw_09_body[0] = 0x09
        raw_09_body[1:7] = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        raw_09_body[10:16] = bytes([0x06, 0x05, 0x04, 0x03, 0x02, 0x01])
        signed_09 = _oracle_sign_bt_report(0xA3, raw_09_body)
        assert parse_feature_pairing_info(signed_09, verify_bt_crc=True).mac_address == (
            "11:22:33:44:55:66"
        )
        assert (
            parse_feature_pairing_info(signed_09 + bytes(44), verify_bt_crc=True).mac_address
            == "11:22:33:44:55:66"
        )
        bad_09 = bytearray(signed_09)
        bad_09[5] ^= 0x01
        with pytest.raises(ValueError, match="CRC-32"):
            parse_feature_pairing_info(bad_09, verify_bt_crc=True)
        with pytest.raises(TypeError, match="verify_bt_crc"):
            parse_feature_pairing_info(signed_09, verify_bt_crc=cast(Any, 1))

        raw_20_body = bytearray(60)
        raw_20_body[0] = 0x20
        raw_20_body[1:12] = b"Oct 10 2024"
        signed_20 = _oracle_sign_bt_report(0xA3, raw_20_body)
        assert (
            parse_feature_firmware_info(signed_20, verify_bt_crc=True).build_date == "Oct 10 2024"
        )
        assert parse_feature_firmware_info(
            signed_20 + bytes(16), verify_bt_crc=True
        ).build_date == "Oct 10 2024"
        bad_20 = bytearray(signed_20)
        bad_20[10] ^= 0x80
        with pytest.raises(ValueError, match="CRC-32"):
            parse_feature_firmware_info(bad_20, verify_bt_crc=True)
        with pytest.raises(TypeError, match="verify_bt_crc"):
            parse_feature_firmware_info(signed_20, verify_bt_crc=cast(Any, "yes"))

        assert verify_bt_frame_crc32(b"\x31\x00", 78) is False
        assert extract_bt_feature_report(b"\x05" * 10, 41) is None
        with pytest.raises(ValueError, match=">= 5"):
            verify_bt_frame_crc32(signed_09, 4)
        with pytest.raises(ValueError, match=">= 5"):
            extract_bt_feature_report(signed_09, 4)

    def test_output_command_haptic_lpf_flag_and_validation(self) -> None:
        cmd = OutputCommand(haptic_lpf=True, motor_power_reduction=0)
        usb = build_usb_output_report(cmd)
        assert usb[2] & int(ValidFlag1.HAPTIC_LPF)
        assert usb[2] & int(ValidFlag1.MOTOR_POWER_REDUCTION)
        assert usb[40] == 0x01  # W2-BUG-01: common[39] = 0x01 enables HW LPF
        bt31 = build_bt_output_report(cmd, seq=2, report_id=0x31)
        assert bt31[4] & int(ValidFlag1.HAPTIC_LPF)
        assert bt31[42] == 0x01
        bt32 = build_bt_output_report(cmd, seq=3, report_id=0x32, include_state=True)
        assert bt32[5] & int(ValidFlag1.HAPTIC_LPF)
        assert bt32[43] == 0x01
        default_usb = build_usb_output_report(OutputCommand())
        assert (default_usb[2] & int(ValidFlag1.HAPTIC_LPF)) == 0 and default_usb[40] == 0x00
        off_usb = build_usb_output_report(OutputCommand(haptic_lpf=False))
        assert (off_usb[2] & int(ValidFlag1.HAPTIC_LPF)) == int(ValidFlag1.HAPTIC_LPF)
        assert off_usb[40] == 0x00
        with pytest.raises(TypeError, match="haptic_lpf"):
            OutputCommand(haptic_lpf=cast(Any, 1))

    def test_honest_edge_telemetry_and_single_snapshot_crc_toctou_safety(self) -> None:
        std = decode_edge_telemetry(InputState(buttons_2=0xFF), pid=DUALSENSE_PID)
        assert std == EdgeTelemetryState()
        assert std.is_edge is False and std.active_profile_slot is None
        assert std.left_trigger_stop == "unknown" and std.right_trigger_stop == "unknown"

        edge = decode_edge_telemetry(
            InputState(
                buttons_2=EDGE_BUTTONS2_FN_L
                | EDGE_BUTTONS2_FN_R
                | EDGE_BUTTONS2_PADDLE_LEFT
                | EDGE_BUTTONS2_PADDLE_RIGHT
            ),
            pid=DUALSENSE_EDGE_PID,
            raw_report=b"\x01" + b"\xff" * 63,
        )
        assert edge.is_edge is True
        assert edge.fn_left and edge.fn_right and edge.paddle_left and edge.paddle_right
        assert edge.active_profile_slot is None
        assert edge.left_trigger_stop == "unsupported"
        assert edge.right_trigger_stop == "unsupported"

        # Single-snapshot TOCTOU safety on concurrent mutating bytearray across CRC & parse
        body = bytearray(b"\x31\x01" + bytes(72))
        stop = threading.Event()

        @allow_mock("WAIVER-034")
        def _flipper() -> None:
            i = 0
            while not stop.is_set():
                body[10] = i & 0xFF
                i += 1
                if i % 64 == 0:
                    time.sleep(0)

        t = threading.Thread(target=_flipper)
        t.start()
        try:
            for _ in range(150):
                signed = append_bt_crc32(body, seed=BT_CRC_SEED_INPUT)
                assert verify_bt_crc32(signed, seed=BT_CRC_SEED_INPUT) is True
        finally:
            stop.set()
            t.join(2.0)

        # Concurrent shrink on mutable bytearray in verify_bt_crc32 never raises struct.error
        shrink_ba = bytearray(_oracle_sign_bt_report(0xA1, bytes([0x31, 0x01]) + bytes(72)))
        orig_len = len(shrink_ba)
        stop2 = threading.Event()

        def _shrinker() -> None:
            while not stop2.is_set():
                shrink_ba[:] = shrink_ba[:2]
                shrink_ba.extend(bytes(orig_len - 2))

        t2 = threading.Thread(target=_shrinker)
        t2.start()
        try:
            for _ in range(150):
                res = verify_bt_crc32(shrink_ba, seed=BT_CRC_SEED_INPUT)
                assert isinstance(res, bool)
        finally:
            stop2.set()
            t2.join(2.0)


@pytest.mark.unit
class TestV064ProtocolAdditions:
    """Wave 4A protocol regressions & decoders: W2-BUG-01..02, T1-HW-01..04."""

    def test_mute_control_wire_offsets_and_validation(self) -> None:
        cmd = OutputCommand(
            mute_control=MuteControl.SPEAKER_MUTE | MuteControl.MIC_MUTE,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
        )
        usb = build_usb_output_report(cmd)
        bt = build_bt_output_report(cmd, seq=4, report_id=0x31)
        assert usb[1] & int(ValidFlag0.AUDIO_CONTROL)
        assert usb[8] == 0x08 and bt[10] == 0x08
        assert usb[2] & int(ValidFlag1.POWER_SAVE_MUTE)
        assert bt[4] & int(ValidFlag1.POWER_SAVE_MUTE)
        assert usb[10] == 0x30 and bt[12] == 0x30
        with pytest.raises(TypeError):
            OutputCommand(mute_control=cast(Any, True))
        with pytest.raises(ValueError):
            OutputCommand(mute_control=256)

    def test_input_state_plug_byte_dock_usb_power_on_bt_and_common54_bits(self) -> None:
        common = bytearray(63)
        common[52] = 0x15
        common[53] = 0x20 | 0x40 | 0x01  # headphones + usb_power_on_bt + dock_detected
        common[54] = 0x01 | 0x02  # external_mic_active + haptic_lpf_active
        usb_st = parse_usb_input_report(bytes([0x01]) + bytes(common))
        bt_body = bytes([0x31, 0x01]) + bytes(common) + bytes(9)
        bt_st = parse_bt_input_report(_oracle_sign_bt_report(0xA1, bt_body))
        assert isinstance(bt_st, InputState)
        for st in (usb_st, bt_st):
            assert st.headphones_connected is True
            assert st.usb_power_on_bt is True
            assert st.dock_detected is True
            assert st.external_mic_active is True
            assert st.haptic_lpf_active is True

        # Clear bits individually to kill mask mutants
        for bit_idx, attr in ((53, "usb_power_on_bt"), (53, "dock_detected")):
            c2 = bytearray(63)
            c2[bit_idx] = 0x20 if attr == "usb_power_on_bt" else 0x40
            s2 = parse_usb_input_report(bytes([0x01]) + bytes(c2))
            assert getattr(s2, attr) is True
            other = "dock_detected" if attr == "usb_power_on_bt" else "usb_power_on_bt"
            assert getattr(s2, other) is False
        for mask, attr in ((0x01, "external_mic_active"), (0x02, "haptic_lpf_active")):
            c3 = bytearray(63)
            c3[54] = mask
            s3 = parse_usb_input_report(bytes([0x01]) + bytes(c3))
            assert getattr(s3, attr) is True
            other = "haptic_lpf_active" if attr == "external_mic_active" else "external_mic_active"
            assert getattr(s3, other) is False

    def test_ds5_dongle_read_only_parsers_and_warnings(self) -> None:
        # 0xF8 firmware version sanitization
        raw_f8 = bytes([0xF8]) + b"0.8.0\x01\x02\x00trailing"
        assert parse_ds5_dongle_version(raw_f8) == "0.8.0"
        with pytest.raises(ValueError):
            parse_ds5_dongle_version(b"\x200.8.0")
        with pytest.raises(ValueError):
            parse_ds5_dongle_version(b"\xf8")

        # 0xF7 strict Config_body v5 >= 31B + fallback on v4/v6/short
        body = bytearray(31)
        body[0] = 5  # config_version
        body[15] = 2  # mic_select = headphone
        body[16] = 3  # speaker_select = disable
        body[18] = 4  # trigger_reduce = 4
        body[19] = 1  # lock_volume = HID
        cfg = parse_ds5_dongle_config(bytes([0xF7]) + bytes(body))
        assert cfg == {
            "config_version": 5,
            "mic_select": 2,
            "speaker_select": 3,
            "trigger_reduce": 4,
            "lock_volume": 1,
        }
        # Future v6 or truncated body degrades gracefully to config_version only
        body_v6 = bytearray(body)
        body_v6[0] = 6
        assert parse_ds5_dongle_config(bytes([0xF7]) + bytes(body_v6))["lock_volume"] is None
        assert parse_ds5_dongle_config(bytes([0xF7]) + bytes(body[:20]))["trigger_reduce"] is None
        with pytest.raises(ValueError):
            parse_ds5_dongle_config(bytes([0xF6]) + bytes(body))

        # 0xF9 live telemetry (signed int8 RSSI + valid marker 0x80 for mic/spk flags)
        assert parse_ds5_dongle_telemetry(bytes([0xF9, 0xCA, 0x83])) == (-54, True, True)
        assert parse_ds5_dongle_telemetry(bytes([0xF9, 0xAA, 0x03])) == (-86, False, False)
        assert parse_ds5_dongle_telemetry(bytes([0xF9, 0xD0])) == (-48, False, False)
        with pytest.raises(ValueError):
            parse_ds5_dongle_telemetry(b"\xf8\xca\x80")

        warns = compute_ds5_dongle_warnings(
            firmware_version="0.7.9",
            rssi_dbm=-82,
            lock_volume=2,
            trigger_reduce=3,
            mic_select=3,
            speaker_select=1,
        )
        assert set(warns) == {
            "DONGLE_LOCK_VOLUME",
            "DONGLE_TRIGGER_REDUCE",
            "DONGLE_FORCED_MIC",
            "DONGLE_FORCED_SPEAKER",
            "DONGLE_OUTDATED_FW",
            "DONGLE_WEAK_RSSI",
        }
        snap = DS5DongleSnapshot(
            detected=True,
            feature_0xf8_supported=True,
            firmware_version="0.8.0",
            config_version=5,
            rssi_dbm=-54,
            warnings=(),
        )
        pub = snap.to_public_dict()
        assert pub["detected"] is True and pub["firmware_version"] == "0.8.0"
        assert pub["rssi_dbm"] == -54 and pub["warnings"] == []

    def test_decode_board_revision_bdm_edge_unknown_and_advisory(self) -> None:
        expected = [
            (0x03, "BDM-010", "full"),
            (0x04, "BDM-020", "mirrored"),
            (0x05, "BDM-030", "mirrored"),
            (0x06, "BDM-040", "mirrored"),
            (0x07, "BDM-050", "mirrored"),
            (0x08, "BDM-050", "mirrored"),
            (0x09, "BDM-060R", "mirrored"),
            (0x11, "BDM-060M", "mirrored"),
            (0x13, "BDM-060X", "mirrored"),
            (0x2A, "Unknown (0x2A)", "full"),
        ]
        for code, label, layout in expected:
            info = decode_board_revision(code << 8, DUALSENSE_PID, update_version=0x0402)
            assert isinstance(info, BoardRevisionInfo)
            assert info.bdm_revision == label
            assert info.hw_rev_code == code
            assert info.is_edge is False
            assert info.player_led_layout == layout
            assert info.supports_improved_rumble is True
            assert info.firmware_advisory is None

        edge = decode_board_revision(0x00000900, DUALSENSE_EDGE_PID, update_version=0x0200)
        assert edge.bdm_revision == "DualSense Edge"
        assert edge.is_edge is True
        assert edge.player_led_layout == "full"
        assert edge.supports_improved_rumble is True
        assert edge.firmware_advisory is None
        assert decode_board_revision(0x0300, DUALSENSE_PID, 0x0224).supports_improved_rumble is True
        old_std = decode_board_revision(0x0300, DUALSENSE_PID, 0x0223)
        assert old_std.supports_improved_rumble is False
        assert old_std.firmware_advisory is not None
        assert "PlayStation Accessories" in old_std.firmware_advisory
        assert edge.to_public_dict()["bdm_revision"] == "DualSense Edge"
        with pytest.raises(TypeError):
            decode_board_revision(cast(Any, True), DUALSENSE_PID)
