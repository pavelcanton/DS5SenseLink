//! DualSense Feature Report 0x05 IMU factory calibration parser and sample calibrator.

use serde::{Deserialize, Serialize};

use crate::constants::{
    BT_CRC_SEED_FEATURE_GET, FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE,
};
use crate::crc32::{extract_bt_feature_report, write_bt_crc32_into};
use crate::error::ProtocolError;
use crate::reports::InputState;

pub const DEFAULT_GYRO_SCALE_DPS_PER_LSB: f64 = 1.0 / 16.0;
pub const DEFAULT_ACCEL_SCALE_G_PER_LSB: f64 = 1.0 / 8192.0;
pub const SENSOR_TIMESTAMP_TICKS_PER_US: u32 = 3;
/// Realistic physical stationary desk gyro bias limit (deg/s) for Zero-NVS desk tare (MATH-002 / BUG-011).
pub const MAX_DESK_STILLNESS_GYRO_BIAS_DPS: f64 = 15.0;
/// Maximum persisted software gyro tare bias magnitude permitted by settings schema (BUG-011).
pub const MAX_PERSISTED_GYRO_TARE_BIAS_DPS: f64 = 50.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImuCalibration {
    pub gyro_bias: [f64; 3],
    pub gyro_scale: [f64; 3],
    pub accel_bias: [f64; 3],
    pub accel_scale: [f64; 3],
    pub is_valid: bool,
    pub speed_2x: i32,
    pub raw_gyro_bias: [i16; 3],
}

impl Default for ImuCalibration {
    fn default() -> Self {
        Self {
            gyro_bias: [0.0; 3],
            gyro_scale: [DEFAULT_GYRO_SCALE_DPS_PER_LSB; 3],
            accel_bias: [0.0; 3],
            accel_scale: [DEFAULT_ACCEL_SCALE_G_PER_LSB; 3],
            is_valid: false,
            speed_2x: 0,
            raw_gyro_bias: [0; 3],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CalibratedImuSample {
    pub gyro_dps: [f64; 3],
    pub accel_g: [f64; 3],
    pub sensor_timestamp_us: u32,
    pub calibrated: bool,
}

/// Software-only residual gyro zero-bias tare captured on a still desk (Zero-NVS, QW-FEAT-03).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct GyroTareOffset {
    pub bias_dps: [f64; 3],
    pub sample_count: usize,
    pub max_stddev_dps: f64,
}

#[inline]
fn canonical_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Computes a safe software-only gyro zero-bias offset from stationary desk samples (Zero-NVS)
/// using Welford online mean/variance (MATH-002) and enforcing stationary bias bounds (BUG-011).
pub fn compute_desk_stillness_tare(
    samples_dps: &[[f64; 3]],
    min_samples: usize,
    max_stillness_stddev_dps: f64,
) -> Result<GyroTareOffset, ProtocolError> {
    if samples_dps.len() < min_samples.max(8) {
        return Err(ProtocolError::InvalidCalibration(
            "insufficient stationary gyro samples for desk tare",
        ));
    }
    if !max_stillness_stddev_dps.is_finite() || max_stillness_stddev_dps <= 0.0 {
        return Err(ProtocolError::InvalidCalibration(
            "invalid stillness threshold for gyro tare",
        ));
    }
    let mut count = 0usize;
    let mut mean = [0.0f64; 3];
    let mut m2 = [0.0f64; 3];
    for s in samples_dps {
        count += 1;
        let n = count as f64;
        for axis in 0..3 {
            let x = s[axis];
            if !x.is_finite() {
                return Err(ProtocolError::InvalidCalibration(
                    "non-finite gyro sample during desk tare",
                ));
            }
            let delta = x - mean[axis];
            mean[axis] += delta / n;
            let delta2 = x - mean[axis];
            m2[axis] += delta * delta2;
            if !mean[axis].is_finite() || !m2[axis].is_finite() {
                return Err(ProtocolError::InvalidCalibration(
                    "gyro sample magnitude overflowed Welford accumulator during desk tare",
                ));
            }
        }
    }
    let total_n = samples_dps.len() as f64;
    let mut max_sd = 0.0f64;
    for &m2_val in &m2 {
        let var = m2_val / total_n;
        if !var.is_finite() || var < 0.0 {
            return Err(ProtocolError::InvalidCalibration(
                "invalid gyro variance during desk tare",
            ));
        }
        let sd = var.sqrt();
        if !sd.is_finite() {
            return Err(ProtocolError::InvalidCalibration(
                "non-finite gyro stddev during desk tare",
            ));
        }
        if sd > max_sd {
            max_sd = sd;
        }
    }
    if max_sd > max_stillness_stddev_dps {
        return Err(ProtocolError::InvalidCalibration(
            "controller moved during desk stillness gyro tare",
        ));
    }
    for val in &mut mean {
        if !val.is_finite()
            || val.abs() > MAX_DESK_STILLNESS_GYRO_BIAS_DPS
            || val.abs() > MAX_PERSISTED_GYRO_TARE_BIAS_DPS
        {
            return Err(ProtocolError::InvalidCalibration(
                "gyro bias exceeds physical stationary desk limit",
            ));
        }
        *val = canonical_zero(*val);
    }
    Ok(GyroTareOffset {
        bias_dps: mean,
        sample_count: samples_dps.len(),
        max_stddev_dps: canonical_zero(max_sd),
    })
}

/// Atomically subtracts a software-only gyro tare bias from a calibrated IMU sample (Zero-NVS, MATH-014).
pub fn apply_gyro_tare(
    mut sample: CalibratedImuSample,
    tare: Option<GyroTareOffset>,
) -> CalibratedImuSample {
    if !sample.gyro_dps.iter().all(|v| v.is_finite())
        || !sample.accel_g.iter().all(|v| v.is_finite())
    {
        sample.calibrated = false;
        for v in &mut sample.gyro_dps {
            if v.is_finite() {
                *v = canonical_zero(*v);
            }
        }
        return sample;
    }
    if let Some(t) = tare {
        if !t.bias_dps.iter().all(|b| b.is_finite()) {
            sample.calibrated = false;
        } else {
            let mut next_gyro = [0.0f64; 3];
            let mut all_finite = true;
            for axis in 0..3 {
                let diff = sample.gyro_dps[axis] - t.bias_dps[axis];
                if !diff.is_finite() {
                    all_finite = false;
                }
                next_gyro[axis] = canonical_zero(diff);
            }
            if all_finite {
                sample.gyro_dps = next_gyro;
            } else {
                sample.calibrated = false;
            }
        }
    }
    for v in &mut sample.gyro_dps {
        *v = canonical_zero(*v);
    }
    for v in &mut sample.accel_g {
        *v = canonical_zero(*v);
    }
    sample
}

#[derive(Debug, Clone, Copy)]
pub struct CalibrationBuildParams {
    pub gyro_bias: [i16; 3],
    pub gyro_pitch_pm: [i16; 2],
    pub gyro_yaw_pm: [i16; 2],
    pub gyro_roll_pm: [i16; 2],
    pub gyro_speed_pm: [i16; 2],
    pub accel_x_pm: [i16; 2],
    pub accel_y_pm: [i16; 2],
    pub accel_z_pm: [i16; 2],
    pub total_size: usize,
    pub sign_bt_crc: bool,
}

impl Default for CalibrationBuildParams {
    fn default() -> Self {
        Self {
            gyro_bias: [0, 0, 0],
            gyro_pitch_pm: [8640, -8640],
            gyro_yaw_pm: [8640, -8640],
            gyro_roll_pm: [8640, -8640],
            gyro_speed_pm: [540, 540],
            accel_x_pm: [8192, -8192],
            accel_y_pm: [8192, -8192],
            accel_z_pm: [8192, -8192],
            total_size: FEATURE_REPORT_CALIBRATION_SIZE,
            sign_bt_crc: false,
        }
    }
}

pub fn build_feature_calibration_report(
    params: CalibrationBuildParams,
) -> Result<Vec<u8>, ProtocolError> {
    if params.total_size < FEATURE_REPORT_CALIBRATION_SIZE {
        return Err(ProtocolError::InvalidLength {
            kind: "feature_0x05",
            expected: FEATURE_REPORT_CALIBRATION_SIZE,
            actual: params.total_size,
        });
    }
    let fields: [i16; 17] = [
        params.gyro_bias[0],
        params.gyro_bias[1],
        params.gyro_bias[2],
        params.gyro_pitch_pm[0],
        params.gyro_pitch_pm[1],
        params.gyro_yaw_pm[0],
        params.gyro_yaw_pm[1],
        params.gyro_roll_pm[0],
        params.gyro_roll_pm[1],
        params.gyro_speed_pm[0],
        params.gyro_speed_pm[1],
        params.accel_x_pm[0],
        params.accel_x_pm[1],
        params.accel_y_pm[0],
        params.accel_y_pm[1],
        params.accel_z_pm[0],
        params.accel_z_pm[1],
    ];
    let mut buf = vec![0u8; params.total_size];
    buf[0] = FEATURE_REPORT_CALIBRATION_ID;
    for (idx, val) in fields.into_iter().enumerate() {
        let off = 1 + idx * 2;
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }
    if params.sign_bt_crc {
        write_bt_crc32_into(&mut buf, BT_CRC_SEED_FEATURE_GET)?;
    }
    Ok(buf)
}

fn compute_gyro_axis(
    raw_bias: i16,
    plus_val: i16,
    minus_val: i16,
    speed_2x: i32,
    speed_ok: bool,
) -> (f64, f64, bool) {
    let plus_delta = i64::from(plus_val) - i64::from(raw_bias);
    let minus_delta = i64::from(minus_val) - i64::from(raw_bias);
    if speed_ok && speed_2x > 0 && plus_delta * minus_delta < 0 {
        let denom = plus_delta.abs() + minus_delta.abs();
        let scale = f64::from(speed_2x) / (denom as f64);
        if scale.is_finite() {
            // DualSense firmware already zero-biases streamed gyro samples (Linux 6.3+ hid-playstation.c).
            return (0.0, scale, true);
        }
    }
    (0.0, DEFAULT_GYRO_SCALE_DPS_PER_LSB, false)
}

fn compute_accel_axis(plus_val: i16, minus_val: i16) -> (f64, f64, bool) {
    let range_2g = i32::from(plus_val) - i32::from(minus_val);
    if range_2g > 0 {
        let bias = f64::from(i32::from(plus_val) + i32::from(minus_val)) / 2.0;
        let scale = 2.0 / f64::from(range_2g);
        if scale.is_finite() && bias.is_finite() {
            return (bias, scale, true);
        }
    }
    (0.0, DEFAULT_ACCEL_SCALE_G_PER_LSB, false)
}

pub fn parse_feature_calibration(
    raw: &[u8],
    verify_bt_crc: bool,
) -> Result<ImuCalibration, ProtocolError> {
    if raw.len() < FEATURE_REPORT_CALIBRATION_SIZE {
        return Err(ProtocolError::InvalidLength {
            kind: "feature_0x05",
            expected: FEATURE_REPORT_CALIBRATION_SIZE,
            actual: raw.len(),
        });
    }
    if raw[0] != FEATURE_REPORT_CALIBRATION_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: FEATURE_REPORT_CALIBRATION_ID,
            actual: raw[0],
        });
    }
    if verify_bt_crc
        && extract_bt_feature_report(
            raw,
            FEATURE_REPORT_CALIBRATION_SIZE,
            BT_CRC_SEED_FEATURE_GET,
        )
        .is_none()
    {
        return Err(ProtocolError::CrcMismatch("feature_0x05"));
    }

    let mut f = [0i16; 17];
    for (idx, slot) in f.iter_mut().enumerate() {
        let off = 1 + idx * 2;
        *slot = i16::from_le_bytes([raw[off], raw[off + 1]]);
    }

    let speed_ok = f[9] > 0 && f[10] > 0;
    let speed_2x = i32::from(f[9]) + i32::from(f[10]);
    let (g0_b, g0_s, g0_ok) = compute_gyro_axis(f[0], f[3], f[4], speed_2x, speed_ok);
    let (g1_b, g1_s, g1_ok) = compute_gyro_axis(f[1], f[5], f[6], speed_2x, speed_ok);
    let (g2_b, g2_s, g2_ok) = compute_gyro_axis(f[2], f[7], f[8], speed_2x, speed_ok);
    let (a0_b, a0_s, a0_ok) = compute_accel_axis(f[11], f[12]);
    let (a1_b, a1_s, a1_ok) = compute_accel_axis(f[13], f[14]);
    let (a2_b, a2_s, a2_ok) = compute_accel_axis(f[15], f[16]);

    let is_valid = speed_ok && speed_2x > 0 && g0_ok && g1_ok && g2_ok && a0_ok && a1_ok && a2_ok;
    if !is_valid {
        return Ok(ImuCalibration {
            speed_2x,
            raw_gyro_bias: [f[0], f[1], f[2]],
            ..ImuCalibration::default()
        });
    }
    Ok(ImuCalibration {
        gyro_bias: [g0_b, g1_b, g2_b],
        gyro_scale: [g0_s, g1_s, g2_s],
        accel_bias: [a0_b, a1_b, a2_b],
        accel_scale: [a0_s, a1_s, a2_s],
        is_valid: true,
        speed_2x,
        raw_gyro_bias: [f[0], f[1], f[2]],
    })
}

fn apply_axis(raw_val: i16, bias: f64, scale: f64) -> (f64, bool) {
    if !bias.is_finite() || !scale.is_finite() {
        return (0.0, false);
    }
    let result = (f64::from(raw_val) - bias) * scale;
    if !result.is_finite() {
        return (0.0, false);
    }
    (if result == 0.0 { 0.0 } else { result }, true)
}

pub fn calibrate_input_state(
    state: &InputState,
    calibration: Option<&ImuCalibration>,
) -> CalibratedImuSample {
    let default_cal = ImuCalibration::default();
    let (cal, is_cal) = match calibration {
        Some(c) => (c, c.is_valid),
        None => (&default_cal, false),
    };
    let (gx, gx_ok) = apply_axis(state.gyro[0], cal.gyro_bias[0], cal.gyro_scale[0]);
    let (gy, gy_ok) = apply_axis(state.gyro[1], cal.gyro_bias[1], cal.gyro_scale[1]);
    let (gz, gz_ok) = apply_axis(state.gyro[2], cal.gyro_bias[2], cal.gyro_scale[2]);
    let (ax, ax_ok) = apply_axis(state.accel[0], cal.accel_bias[0], cal.accel_scale[0]);
    let (ay, ay_ok) = apply_axis(state.accel[1], cal.accel_bias[1], cal.accel_scale[1]);
    let (az, az_ok) = apply_axis(state.accel[2], cal.accel_bias[2], cal.accel_scale[2]);

    CalibratedImuSample {
        gyro_dps: [gx, gy, gz],
        accel_g: [ax, ay, az],
        sensor_timestamp_us: state.sensor_timestamp / SENSOR_TIMESTAMP_TICKS_PER_US,
        calibrated: is_cal && gx_ok && gy_ok && gz_ok && ax_ok && ay_ok && az_ok,
    }
}
