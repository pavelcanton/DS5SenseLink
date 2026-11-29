"""DualSense Feature Report 0x05 IMU factory calibration parser and sample calibrator (Layer 0)."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass

from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_FEATURE_GET,
    FEATURE_REPORT_CALIBRATION_ID,
    FEATURE_REPORT_CALIBRATION_SIZE,
)
from dualsense_bridge.protocol.crc32 import (
    _validate_byte_buffer,
    verify_bt_crc32,
    write_bt_crc32_into,
)
from dualsense_bridge.protocol.reports import InputState

DEFAULT_GYRO_SCALE_DPS_PER_LSB: float = 1.0 / 16.0
DEFAULT_ACCEL_SCALE_G_PER_LSB: float = 1.0 / 8192.0
SENSOR_TIMESTAMP_TICKS_PER_US: int = 3

_CALIB_FIELDS_STRUCT = struct.Struct("<17h")
_INT16_MIN = -32768
_INT16_MAX = 32767


@dataclass(frozen=True, slots=True)
class ImuCalibration:
    """Parsed DualSense Feature Report 0x05 IMU calibration parameters."""

    gyro_bias: tuple[float, float, float]
    gyro_scale: tuple[float, float, float]
    accel_bias: tuple[float, float, float]
    accel_scale: tuple[float, float, float]
    is_valid: bool
    speed_2x: int

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable snapshot of calibration parameters."""
        return {
            "gyro_bias": list(self.gyro_bias),
            "gyro_scale": list(self.gyro_scale),
            "accel_bias": list(self.accel_bias),
            "accel_scale": list(self.accel_scale),
            "is_valid": self.is_valid,
            "speed_2x": self.speed_2x,
        }


@dataclass(frozen=True, slots=True)
class CalibratedImuSample:
    """Calibrated DualSense IMU sample in physical deg/s and g units."""

    gyro_dps: tuple[float, float, float]
    accel_g: tuple[float, float, float]
    sensor_timestamp_us: int
    calibrated: bool


DEFAULT_IMU_CALIBRATION: ImuCalibration = ImuCalibration(
    gyro_bias=(0.0, 0.0, 0.0),
    gyro_scale=(DEFAULT_GYRO_SCALE_DPS_PER_LSB,) * 3,
    accel_bias=(0.0, 0.0, 0.0),
    accel_scale=(DEFAULT_ACCEL_SCALE_G_PER_LSB,) * 3,
    is_valid=False,
    speed_2x=0,
)


def _require_int16(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    if not _INT16_MIN <= value <= _INT16_MAX:
        raise ValueError(f"{name} must be in [{_INT16_MIN}, {_INT16_MAX}], got {value}")
    return value


def _require_int16_tuple(name: str, values: object, expected_len: int) -> tuple[int, ...]:
    if not isinstance(values, tuple) or len(values) != expected_len:
        raise ValueError(f"{name} must be a {expected_len}-tuple of int16 values")
    return tuple(_require_int16(f"{name}[{i}]", v) for i, v in enumerate(values))


def build_feature_calibration_report(
    *,
    gyro_bias: tuple[int, int, int] = (0, 0, 0),
    gyro_pitch_pm: tuple[int, int] = (8640, -8640),
    gyro_yaw_pm: tuple[int, int] = (8640, -8640),
    gyro_roll_pm: tuple[int, int] = (8640, -8640),
    gyro_speed_pm: tuple[int, int] = (540, 540),
    accel_x_pm: tuple[int, int] = (8192, -8192),
    accel_y_pm: tuple[int, int] = (8192, -8192),
    accel_z_pm: tuple[int, int] = (8192, -8192),
    total_size: int = FEATURE_REPORT_CALIBRATION_SIZE,
    sign_bt_crc: bool = False,
) -> bytes:
    """Build a valid DualSense Feature Report 0x05 payload (>=41 bytes) with optional BT CRC-32."""
    if isinstance(total_size, bool) or not isinstance(total_size, int):
        raise TypeError(f"total_size must be an int (not bool), got {type(total_size).__name__}")
    if total_size < FEATURE_REPORT_CALIBRATION_SIZE:
        raise ValueError(
            f"total_size must be >= {FEATURE_REPORT_CALIBRATION_SIZE}, got {total_size}"
        )
    if not isinstance(sign_bt_crc, bool):
        raise TypeError(f"sign_bt_crc must be bool, got {type(sign_bt_crc).__name__}")

    fields = (
        *_require_int16_tuple("gyro_bias", gyro_bias, 3),
        *_require_int16_tuple("gyro_pitch_pm", gyro_pitch_pm, 2),
        *_require_int16_tuple("gyro_yaw_pm", gyro_yaw_pm, 2),
        *_require_int16_tuple("gyro_roll_pm", gyro_roll_pm, 2),
        *_require_int16_tuple("gyro_speed_pm", gyro_speed_pm, 2),
        *_require_int16_tuple("accel_x_pm", accel_x_pm, 2),
        *_require_int16_tuple("accel_y_pm", accel_y_pm, 2),
        *_require_int16_tuple("accel_z_pm", accel_z_pm, 2),
    )
    buf = bytearray(total_size)
    buf[0] = FEATURE_REPORT_CALIBRATION_ID
    _CALIB_FIELDS_STRUCT.pack_into(buf, 1, *fields)
    if sign_bt_crc:
        return write_bt_crc32_into(buf, seed=BT_CRC_SEED_FEATURE_GET)
    return bytes(buf)


def _verify_calibration_bt_crc(buf: bytes | bytearray | memoryview) -> bool:
    if len(buf) == FEATURE_REPORT_CALIBRATION_SIZE:
        return verify_bt_crc32(buf, seed=BT_CRC_SEED_FEATURE_GET)
    if isinstance(buf, memoryview):
        with buf[:FEATURE_REPORT_CALIBRATION_SIZE] as prefix:
            if verify_bt_crc32(prefix, seed=BT_CRC_SEED_FEATURE_GET):
                return True
    else:
        with memoryview(buf) as view, view[:FEATURE_REPORT_CALIBRATION_SIZE] as prefix:
            if verify_bt_crc32(prefix, seed=BT_CRC_SEED_FEATURE_GET):
                return True
    return verify_bt_crc32(buf, seed=BT_CRC_SEED_FEATURE_GET)


def _compute_gyro_axis(
    raw_bias: int, plus_val: int, minus_val: int, speed_2x: int, *, speed_ok: bool
) -> tuple[float, float, bool]:
    plus_delta = plus_val - raw_bias
    minus_delta = minus_val - raw_bias
    if speed_ok and speed_2x > 0 and plus_delta * minus_delta < 0:
        denom = abs(plus_delta) + abs(minus_delta)
        scale = speed_2x / denom
        bias = float(raw_bias)
        if math.isfinite(scale) and math.isfinite(bias):
            return bias, scale, True
    return 0.0, DEFAULT_GYRO_SCALE_DPS_PER_LSB, False


def _compute_accel_axis(plus_val: int, minus_val: int) -> tuple[float, float, bool]:
    range_2g = plus_val - minus_val
    if range_2g > 0:
        bias = (plus_val + minus_val) / 2.0
        scale = 2.0 / range_2g
        if math.isfinite(scale) and math.isfinite(bias):
            return bias, scale, True
    return 0.0, DEFAULT_ACCEL_SCALE_G_PER_LSB, False


def parse_feature_calibration(
    raw: bytes | bytearray | memoryview,
    *,
    verify_bt_crc: bool = False,
) -> ImuCalibration:
    """Parse DualSense Feature Report 0x05 IMU calibration with zero-denominator guards."""
    if not isinstance(verify_bt_crc, bool):
        raise TypeError(f"verify_bt_crc must be bool, got {type(verify_bt_crc).__name__}")
    buf = _validate_byte_buffer(raw, "raw")
    if len(buf) < FEATURE_REPORT_CALIBRATION_SIZE:
        raise ValueError(
            f"Feature 0x05 calibration report requires >= {FEATURE_REPORT_CALIBRATION_SIZE} "
            f"bytes, got {len(buf)}"
        )
    if buf[0] != FEATURE_REPORT_CALIBRATION_ID:
        raise ValueError(f"Expected Feature report ID 0x05, got 0x{buf[0]:02X}")
    if verify_bt_crc and not _verify_calibration_bt_crc(buf):
        raise ValueError("Feature 0x05 calibration report failed Bluetooth CRC-32 verification")

    f = _CALIB_FIELDS_STRUCT.unpack_from(buf, 1)
    speed_ok = f[9] > 0 and f[10] > 0
    speed_2x = f[9] + f[10]
    g0_b, g0_s, g0_ok = _compute_gyro_axis(f[0], f[3], f[4], speed_2x, speed_ok=speed_ok)
    g1_b, g1_s, g1_ok = _compute_gyro_axis(f[1], f[5], f[6], speed_2x, speed_ok=speed_ok)
    g2_b, g2_s, g2_ok = _compute_gyro_axis(f[2], f[7], f[8], speed_2x, speed_ok=speed_ok)
    a0_b, a0_s, a0_ok = _compute_accel_axis(f[11], f[12])
    a1_b, a1_s, a1_ok = _compute_accel_axis(f[13], f[14])
    a2_b, a2_s, a2_ok = _compute_accel_axis(f[15], f[16])
    is_valid = speed_ok and speed_2x > 0 and g0_ok and g1_ok and g2_ok and a0_ok and a1_ok and a2_ok

    return ImuCalibration(
        gyro_bias=(g0_b, g1_b, g2_b),
        gyro_scale=(g0_s, g1_s, g2_s),
        accel_bias=(a0_b, a1_b, a2_b),
        accel_scale=(a0_s, a1_s, a2_s),
        is_valid=is_valid,
        speed_2x=speed_2x,
    )


def _apply_axis(raw_val: int, bias: float, scale: float) -> float:
    if not (math.isfinite(bias) and math.isfinite(scale)):
        return 0.0
    result = (raw_val - bias) * scale
    if not math.isfinite(result):
        return 0.0
    return 0.0 if result == 0.0 else result


def calibrate_input_state(
    state: InputState,
    calibration: ImuCalibration | None = None,
) -> CalibratedImuSample:
    """Convert raw InputState gyro/accel integers into calibrated deg/s and g units."""
    if not isinstance(state, InputState):
        raise TypeError(f"state must be InputState, got {type(state).__name__}")
    if calibration is not None and not isinstance(calibration, ImuCalibration):
        raise TypeError(
            f"calibration must be ImuCalibration or None, got {type(calibration).__name__}"
        )

    cal = calibration if calibration is not None else DEFAULT_IMU_CALIBRATION
    gyro_dps = (
        _apply_axis(state.gyro[0], cal.gyro_bias[0], cal.gyro_scale[0]),
        _apply_axis(state.gyro[1], cal.gyro_bias[1], cal.gyro_scale[1]),
        _apply_axis(state.gyro[2], cal.gyro_bias[2], cal.gyro_scale[2]),
    )
    accel_g = (
        _apply_axis(state.accel[0], cal.accel_bias[0], cal.accel_scale[0]),
        _apply_axis(state.accel[1], cal.accel_bias[1], cal.accel_scale[1]),
        _apply_axis(state.accel[2], cal.accel_bias[2], cal.accel_scale[2]),
    )
    sensor_ts_us = (int(state.sensor_timestamp) & 0xFFFFFFFF) // SENSOR_TIMESTAMP_TICKS_PER_US
    return CalibratedImuSample(
        gyro_dps=gyro_dps,
        accel_g=accel_g,
        sensor_timestamp_us=sensor_ts_us,
        calibrated=bool(calibration is not None and calibration.is_valid),
    )


__all__ = [
    "DEFAULT_ACCEL_SCALE_G_PER_LSB",
    "DEFAULT_GYRO_SCALE_DPS_PER_LSB",
    "DEFAULT_IMU_CALIBRATION",
    "SENSOR_TIMESTAMP_TICKS_PER_US",
    "CalibratedImuSample",
    "ImuCalibration",
    "build_feature_calibration_report",
    "calibrate_input_state",
    "parse_feature_calibration",
]
