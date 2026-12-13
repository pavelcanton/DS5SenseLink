"""DualSense Feature Report 0x05 IMU factory calibration parser and sample calibrator (Layer 0)."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass

from dualsense_bridge.protocol._validation import (
    check_range,
    require_bool,
    require_int,
    snapshot_byte_buffer,
)
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_FEATURE_GET,
    FEATURE_REPORT_CALIBRATION_ID,
    FEATURE_REPORT_CALIBRATION_SIZE,
)
from dualsense_bridge.protocol.crc32 import (
    extract_bt_feature_report,
    write_bt_crc32_into,
)
from dualsense_bridge.protocol.reports import InputState

DEFAULT_GYRO_SCALE_DPS_PER_LSB: float = 1.0 / 16.0
DEFAULT_ACCEL_SCALE_G_PER_LSB: float = 1.0 / 8192.0
SENSOR_TIMESTAMP_TICKS_PER_US: int = 3

_CALIB_FIELDS_STRUCT = struct.Struct("<17h")
_INT16_MIN = -32768
_INT16_MAX = 32767


def _safe_finite_float(val: object) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        num = float(val)
    except OverflowError:
        return None
    if not math.isfinite(num):
        return None
    return 0.0 if num == 0.0 else num


def _sanitize_axis_triple(values: tuple[float, float, float]) -> tuple[list[float], bool]:
    out: list[float] = []
    ok = True
    for val in values:
        clean = _safe_finite_float(val)
        if clean is None:
            out.append(0.0)
            ok = False
        else:
            out.append(clean)
    return out, ok


@dataclass(frozen=True, slots=True)
class ImuCalibration:
    """Parsed DualSense Feature Report 0x05 IMU calibration parameters."""

    gyro_bias: tuple[float, float, float]
    gyro_scale: tuple[float, float, float]
    accel_bias: tuple[float, float, float]
    accel_scale: tuple[float, float, float]
    is_valid: bool
    speed_2x: int
    raw_gyro_bias: tuple[int, int, int] = (0, 0, 0)

    def to_dict(self) -> dict[str, object]:
        """Return a strictly RFC-8259 JSON-serializable snapshot of calibration parameters."""
        gb, ok1 = _sanitize_axis_triple(self.gyro_bias)
        gs, ok2 = _sanitize_axis_triple(self.gyro_scale)
        ab, ok3 = _sanitize_axis_triple(self.accel_bias)
        asc, ok4 = _sanitize_axis_triple(self.accel_scale)
        return {
            "gyro_bias": gb,
            "gyro_scale": gs,
            "accel_bias": ab,
            "accel_scale": asc,
            "is_valid": bool(self.is_valid) and ok1 and ok2 and ok3 and ok4,
            "speed_2x": self.speed_2x,
            "raw_gyro_bias": list(self.raw_gyro_bias),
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


def _require_int16_tuple(name: str, values: object, expected_len: int) -> tuple[int, ...]:
    if not isinstance(values, tuple) or len(values) != expected_len:
        raise ValueError(f"{name} must be a {expected_len}-tuple of int16 values")
    return tuple(
        check_range(f"{name}[{i}]", v, _INT16_MIN, _INT16_MAX) for i, v in enumerate(values)
    )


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
    size_val = require_int("total_size", total_size)
    if size_val < FEATURE_REPORT_CALIBRATION_SIZE:
        raise ValueError(
            f"total_size must be >= {FEATURE_REPORT_CALIBRATION_SIZE}, got {size_val}"
        )
    require_bool("sign_bt_crc", sign_bt_crc)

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
    buf = bytearray(size_val)
    buf[0] = FEATURE_REPORT_CALIBRATION_ID
    _CALIB_FIELDS_STRUCT.pack_into(buf, 1, *fields)
    if sign_bt_crc:
        return write_bt_crc32_into(buf, seed=BT_CRC_SEED_FEATURE_GET)
    return bytes(buf)


def _compute_gyro_axis(
    raw_bias: int, plus_val: int, minus_val: int, speed_2x: int, *, speed_ok: bool
) -> tuple[float, float, bool]:
    """Compute gyro scale per Linux 6.3+ hid-playstation.c (runtime bias=0.0)."""
    plus_delta = plus_val - raw_bias
    minus_delta = minus_val - raw_bias
    if speed_ok and speed_2x > 0 and plus_delta * minus_delta < 0:
        denom = abs(plus_delta) + abs(minus_delta)
        scale = speed_2x / denom
        if math.isfinite(scale):
            # DualSense firmware already zero-biases streamed gyro samples; subtracting
            # raw_bias a second time introduces stationary drift (Linux 6.3+ hid-playstation.c).
            return 0.0, scale, True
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
    require_bool("verify_bt_crc", verify_bt_crc)
    buf = snapshot_byte_buffer(raw, "raw")
    if len(buf) < FEATURE_REPORT_CALIBRATION_SIZE:
        raise ValueError(
            f"Feature 0x05 calibration report requires >= {FEATURE_REPORT_CALIBRATION_SIZE} "
            f"bytes, got {len(buf)}"
        )
    if buf[0] != FEATURE_REPORT_CALIBRATION_ID:
        raise ValueError(f"Expected Feature report ID 0x05, got 0x{buf[0]:02X}")
    if verify_bt_crc and extract_bt_feature_report(buf, FEATURE_REPORT_CALIBRATION_SIZE) is None:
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
    if not is_valid:
        return ImuCalibration(
            gyro_bias=DEFAULT_IMU_CALIBRATION.gyro_bias,
            gyro_scale=DEFAULT_IMU_CALIBRATION.gyro_scale,
            accel_bias=DEFAULT_IMU_CALIBRATION.accel_bias,
            accel_scale=DEFAULT_IMU_CALIBRATION.accel_scale,
            is_valid=False,
            speed_2x=speed_2x,
            raw_gyro_bias=(f[0], f[1], f[2]),
        )

    return ImuCalibration(
        gyro_bias=(g0_b, g1_b, g2_b),
        gyro_scale=(g0_s, g1_s, g2_s),
        accel_bias=(a0_b, a1_b, a2_b),
        accel_scale=(a0_s, a1_s, a2_s),
        is_valid=True,
        speed_2x=speed_2x,
        raw_gyro_bias=(f[0], f[1], f[2]),
    )


def _apply_axis(raw_val: int, bias: float, scale: float) -> tuple[float, bool]:
    rf = _safe_finite_float(raw_val)
    bf = _safe_finite_float(bias)
    sf = _safe_finite_float(scale)
    if rf is None or bf is None or sf is None:
        return 0.0, False
    try:
        result = (rf - bf) * sf
    except OverflowError:
        return 0.0, False
    if not math.isfinite(result):
        return 0.0, False
    return (0.0 if result == 0.0 else result), True


def _apply_triple(
    raw: tuple[int, int, int],
    bias: tuple[float, float, float],
    scale: tuple[float, float, float],
) -> tuple[tuple[float, float, float], bool]:
    v0, ok0 = _apply_axis(raw[0], bias[0], scale[0])
    v1, ok1 = _apply_axis(raw[1], bias[1], scale[1])
    v2, ok2 = _apply_axis(raw[2], bias[2], scale[2])
    return (v0, v1, v2), (ok0 and ok1 and ok2)


def calibrate_input_state(
    state: InputState,
    calibration: ImuCalibration | None = None,
) -> CalibratedImuSample:
    """Convert raw InputState gyro/accel integers into calibrated deg/s and g units."""
    if type(state) is not InputState and not isinstance(state, InputState):
        raise TypeError(f"state must be InputState, got {type(state).__name__}")
    if calibration is None:
        cal, is_cal = DEFAULT_IMU_CALIBRATION, False
    else:
        if type(calibration) is not ImuCalibration and not isinstance(calibration, ImuCalibration):
            raise TypeError(
                f"calibration must be ImuCalibration or None, got {type(calibration).__name__}"
            )
        cal, is_cal = calibration, bool(calibration.is_valid)
    sensor_ts = require_int("state.sensor_timestamp", state.sensor_timestamp)

    gyro_dps, g_ok = _apply_triple(state.gyro, cal.gyro_bias, cal.gyro_scale)
    accel_g, a_ok = _apply_triple(state.accel, cal.accel_bias, cal.accel_scale)
    sensor_ts_us = (sensor_ts & 0xFFFFFFFF) // SENSOR_TIMESTAMP_TICKS_PER_US
    return CalibratedImuSample(gyro_dps, accel_g, sensor_ts_us, is_cal and g_ok and a_ok)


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
