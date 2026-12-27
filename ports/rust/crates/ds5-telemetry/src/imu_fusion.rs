#![forbid(unsafe_code)]

//! IMU Sensor Fusion: Mahony AHRS quaternion orientation (for 3D DualSense tilt view),
//! automatic stationary gyro drift estimator, and opt-in low-latency 1-Euro filter for DSU.

use std::f64::consts::PI;

use serde::{Deserialize, Serialize};

use crate::models::canonical_zero;

pub const MAX_GYRO_DEADZONE_DPS: f64 = 25.0;
const MAX_TARE_BIAS_ABS_DPS: f64 = 1_000.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Quaternion {
    pub w: f64,
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Default for Quaternion {
    fn default() -> Self {
        Self {
            w: 1.0,
            x: 0.0,
            y: 0.0,
            z: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct EulerAngles {
    pub roll_deg: f64,
    pub pitch_deg: f64,
    pub yaw_deg: f64,
}

impl Quaternion {
    pub fn to_euler_deg(self) -> EulerAngles {
        let sinr_cosp = 2.0 * (self.w * self.x + self.y * self.z);
        let cosr_cosp = 1.0 - 2.0 * (self.x * self.x + self.y * self.y);
        let roll = sinr_cosp.atan2(cosr_cosp);

        let sinp = (2.0 * (self.w * self.y - self.z * self.x)).clamp(-1.0, 1.0);
        let pitch = sinp.asin();

        let siny_cosp = 2.0 * (self.w * self.z + self.x * self.y);
        let cosy_cosp = 1.0 - 2.0 * (self.y * self.y + self.z * self.z);
        let yaw = siny_cosp.atan2(cosy_cosp);

        EulerAngles {
            roll_deg: canonical_zero(roll.to_degrees()),
            pitch_deg: canonical_zero(pitch.to_degrees()),
            yaw_deg: canonical_zero(yaw.to_degrees()),
        }
    }
}

/// Mahony complementary AHRS filter fusing 3-axis accelerometer + 3-axis gyro into orientation.
#[derive(Debug, Clone)]
pub struct MahonyAhrs {
    q: Quaternion,
    kp: f64,
    ki: f64,
    integral_fb: [f64; 3],
}

impl Default for MahonyAhrs {
    fn default() -> Self {
        Self {
            q: Quaternion::default(),
            kp: 1.8,
            ki: 0.02,
            integral_fb: [0.0; 3],
        }
    }
}

impl MahonyAhrs {
    pub fn reset(&mut self) {
        self.q = Quaternion::default();
        self.integral_fb = [0.0; 3];
    }

    pub fn quaternion(&self) -> Quaternion {
        self.q
    }

    pub fn euler_deg(&self) -> EulerAngles {
        self.q.to_euler_deg()
    }

    /// Update orientation with accelerometer in `g` and gyroscope in `deg/s` over `dt_s`.
    /// Rejects non-finite `gyro_dps` or invalid `dt_s` BEFORE mutating `integral_fb` (`MATH-010`).
    pub fn update(&mut self, accel_g: [f64; 3], gyro_dps: [f64; 3], dt_s: f64) -> Quaternion {
        if !dt_s.is_finite()
            || dt_s <= 0.0
            || dt_s > 0.5
            || !gyro_dps.iter().all(|g| g.is_finite())
        {
            return self.q;
        }
        let mut gx = gyro_dps[0].to_radians();
        let mut gy = gyro_dps[1].to_radians();
        let mut gz = gyro_dps[2].to_radians();

        if accel_g.iter().all(|a| a.is_finite()) {
            let [ax, ay, az] = accel_g;
            let a_norm = ax.hypot(ay).hypot(az);
            if a_norm.is_finite() && a_norm > 0.1 {
                let ax = ax / a_norm;
                let ay = ay / a_norm;
                let az = az / a_norm;

                let vx = 2.0 * (self.q.x * self.q.z - self.q.w * self.q.y);
                let vy = 2.0 * (self.q.w * self.q.x + self.q.y * self.q.z);
                let vz = self.q.w * self.q.w - self.q.x * self.q.x - self.q.y * self.q.y
                    + self.q.z * self.q.z;

                let ex = ay * vz - az * vy;
                let ey = az * vx - ax * vz;
                let ez = ax * vy - ay * vx;

                if self.ki > 0.0 {
                    let next_i0 = self.integral_fb[0] + self.ki * ex * dt_s;
                    let next_i1 = self.integral_fb[1] + self.ki * ey * dt_s;
                    let next_i2 = self.integral_fb[2] + self.ki * ez * dt_s;
                    if next_i0.is_finite() && next_i1.is_finite() && next_i2.is_finite() {
                        self.integral_fb = [next_i0, next_i1, next_i2];
                    }
                    gx += self.integral_fb[0];
                    gy += self.integral_fb[1];
                    gz += self.integral_fb[2];
                }
                gx += self.kp * ex;
                gy += self.kp * ey;
                gz += self.kp * ez;
            }
        }

        let half_dt = 0.5 * dt_s;
        let qw = self.q.w;
        let qx = self.q.x;
        let qy = self.q.y;
        let qz = self.q.z;

        let nw = qw + (-qx * gx - qy * gy - qz * gz) * half_dt;
        let nx = qx + (qw * gx + qy * gz - qz * gy) * half_dt;
        let ny = qy + (qw * gy - qx * gz + qz * gx) * half_dt;
        let nz = qz + (qw * gz + qx * gy - qy * gx) * half_dt;

        let norm = nw.hypot(nx).hypot(ny).hypot(nz);
        if norm.is_finite() && norm > 1e-12 {
            self.q = Quaternion {
                w: canonical_zero(nw / norm),
                x: canonical_zero(nx / norm),
                y: canonical_zero(ny / norm),
                z: canonical_zero(nz / norm),
            };
        }
        self.q
    }
}

/// Automatic stationary gyro zero-rate bias estimator (active only when controller is at rest).
#[derive(Debug, Clone, Default)]
pub struct StationaryGyroDriftEstimator {
    bias_dps: [f64; 3],
    still_samples: u64,
}

impl StationaryGyroDriftEstimator {
    pub fn reset(&mut self) {
        self.bias_dps = [0.0; 3];
        self.still_samples = 0;
    }

    pub fn bias_dps(&self) -> [f64; 3] {
        self.bias_dps
    }

    pub fn update_and_correct(&mut self, accel_g: [f64; 3], gyro_dps: [f64; 3]) -> [f64; 3] {
        if !gyro_dps.iter().all(|g| g.is_finite()) {
            return [0.0; 3];
        }
        let g_mag = gyro_dps[0].hypot(gyro_dps[1]).hypot(gyro_dps[2]);
        let a_mag = if accel_g.iter().all(|a| a.is_finite()) {
            accel_g[0].hypot(accel_g[1]).hypot(accel_g[2])
        } else {
            f64::NAN
        };
        let is_still =
            g_mag.is_finite() && a_mag.is_finite() && g_mag < 2.0 && (a_mag - 1.0).abs() < 0.12;
        if is_still {
            self.still_samples = self.still_samples.saturating_add(1);
            let alpha = if self.still_samples < 50 { 0.05 } else { 0.004 };
            for i in 0..3 {
                let next_bias = self.bias_dps[i] + alpha * (gyro_dps[i] - self.bias_dps[i]);
                if next_bias.is_finite() {
                    self.bias_dps[i] = canonical_zero(next_bias);
                }
            }
        }
        let mut out = [0.0; 3];
        for i in 0..3 {
            let diff = gyro_dps[i] - self.bias_dps[i];
            out[i] = if diff.is_finite() {
                canonical_zero(diff)
            } else {
                0.0
            };
        }
        out
    }
}

#[derive(Debug, Clone)]
struct OneEuro1D {
    min_cutoff: f64,
    beta: f64,
    d_cutoff: f64,
    x_prev: Option<f64>,
    dx_prev: f64,
}

impl OneEuro1D {
    fn new(min_cutoff: f64, beta: f64, d_cutoff: f64) -> Self {
        Self {
            min_cutoff,
            beta,
            d_cutoff,
            x_prev: None,
            dx_prev: 0.0,
        }
    }

    fn reset(&mut self) {
        self.x_prev = None;
        self.dx_prev = 0.0;
    }

    fn alpha(cutoff: f64, dt_s: f64) -> f64 {
        let tau = 1.0 / (2.0 * PI * cutoff.max(1e-4));
        1.0 / (1.0 + tau / dt_s.max(1e-5))
    }

    fn filter(&mut self, x: f64, dt_s: f64) -> f64 {
        if !x.is_finite() || !dt_s.is_finite() || dt_s <= 0.0 {
            return self.x_prev.unwrap_or(0.0);
        }
        let clean_x = canonical_zero(x);
        let Some(prev) = self.x_prev else {
            self.x_prev = Some(clean_x);
            self.dx_prev = 0.0;
            return clean_x;
        };
        let dt_eff = dt_s.clamp(1e-5, 1.0);
        let diff = clean_x - prev;
        let dx = diff / dt_eff;
        if !diff.is_finite() || !dx.is_finite() {
            return prev;
        }
        let a_d = Self::alpha(self.d_cutoff, dt_eff);
        let dx_hat = a_d * dx + (1.0 - a_d) * self.dx_prev;
        let cutoff = self.min_cutoff + self.beta * dx_hat.abs();
        let a_x = Self::alpha(cutoff, dt_eff);
        let x_hat = a_x * clean_x + (1.0 - a_x) * prev;
        if !dx_hat.is_finite() || !cutoff.is_finite() || !x_hat.is_finite() {
            return prev;
        }
        let out = canonical_zero(x_hat);
        self.x_prev = Some(out);
        self.dx_prev = canonical_zero(dx_hat);
        out
    }
}

/// 3-axis adaptive 1-Euro jitter filter (opt-in for DSU gyro smoothing).
#[derive(Debug, Clone)]
pub struct OneEuroFilter3 {
    axes: [OneEuro1D; 3],
}

impl Default for OneEuroFilter3 {
    fn default() -> Self {
        Self {
            axes: [
                OneEuro1D::new(1.5, 0.03, 1.0),
                OneEuro1D::new(1.5, 0.03, 1.0),
                OneEuro1D::new(1.5, 0.03, 1.0),
            ],
        }
    }
}

impl OneEuroFilter3 {
    pub fn reset(&mut self) {
        for axis in &mut self.axes {
            axis.reset();
        }
    }

    pub fn filter(&mut self, v: [f64; 3], dt_s: f64) -> [f64; 3] {
        [
            self.axes[0].filter(v[0], dt_s),
            self.axes[1].filter(v[1], dt_s),
            self.axes[2].filter(v[2], dt_s),
        ]
    }
}

/// Per-profile gyro activation gate mode (`QW-FEAT-03`, Zero-NVS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GyroActivationGate {
    #[default]
    Always,
    L2Hold,
    TouchpadTouch,
    EdgePaddle,
}

/// Independent opt-in IMU filtering, software tare, and gyro gate config for DSU output
/// (defaults preserve raw factory-calibrated DualSense IMU).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ImuFilterConfig {
    #[serde(default)]
    pub drift_calibration: bool,
    #[serde(default)]
    pub one_euro_filter: bool,
    #[serde(default)]
    pub activation_gate: GyroActivationGate,
    #[serde(default)]
    pub gyro_deadzone_dps: f64,
    #[serde(default)]
    pub gyro_tare_bias_dps: [f64; 3],
}

impl ImuFilterConfig {
    /// Clamps and sanitizes non-finite deadzone and tare bias values (`BUG-010`).
    pub fn sanitized(mut self) -> Self {
        self.gyro_deadzone_dps = if self.gyro_deadzone_dps.is_finite() {
            canonical_zero(self.gyro_deadzone_dps.clamp(0.0, MAX_GYRO_DEADZONE_DPS))
        } else {
            0.0
        };
        for b in &mut self.gyro_tare_bias_dps {
            *b = if b.is_finite() {
                canonical_zero(b.clamp(-MAX_TARE_BIAS_ABS_DPS, MAX_TARE_BIAS_ABS_DPS))
            } else {
                0.0
            };
        }
        self
    }
}

/// Apply software-only desk tare subtraction, activation gate, and spherical deadzone (`QW-FEAT-03` / `MATH-010`).
pub fn apply_gyro_gate_and_deadzone(
    mut gyro_dps: [f64; 3],
    gate_active: bool,
    cfg: &ImuFilterConfig,
) -> [f64; 3] {
    for (g, &bias) in gyro_dps.iter_mut().zip(cfg.gyro_tare_bias_dps.iter()) {
        if !g.is_finite() {
            *g = 0.0;
        } else if bias.is_finite() {
            let diff = *g - bias;
            *g = if diff.is_finite() {
                canonical_zero(diff)
            } else {
                0.0
            };
        } else {
            *g = canonical_zero(*g);
        }
    }
    if !gate_active {
        return [0.0; 3];
    }
    let dz = if cfg.gyro_deadzone_dps.is_finite() {
        cfg.gyro_deadzone_dps.clamp(0.0, MAX_GYRO_DEADZONE_DPS)
    } else {
        0.0
    };
    if dz > 0.0 {
        let mag = gyro_dps[0].hypot(gyro_dps[1]).hypot(gyro_dps[2]);
        if !mag.is_finite() || mag < dz {
            return [0.0; 3];
        }
    }
    gyro_dps
}
