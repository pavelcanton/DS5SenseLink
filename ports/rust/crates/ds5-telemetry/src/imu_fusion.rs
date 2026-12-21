#![deny(unsafe_code)]

//! IMU Sensor Fusion: Mahony AHRS quaternion orientation (for 3D DualSense tilt view),
//! automatic stationary gyro drift estimator, and opt-in low-latency 1-Euro filter for DSU.

use std::f64::consts::PI;

use serde::{Deserialize, Serialize};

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
            roll_deg: roll.to_degrees(),
            pitch_deg: pitch.to_degrees(),
            yaw_deg: yaw.to_degrees(),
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
    pub fn update(&mut self, accel_g: [f64; 3], gyro_dps: [f64; 3], dt_s: f64) -> Quaternion {
        if !dt_s.is_finite() || dt_s <= 0.0 || dt_s > 0.5 {
            return self.q;
        }
        let mut gx = gyro_dps[0].to_radians();
        let mut gy = gyro_dps[1].to_radians();
        let mut gz = gyro_dps[2].to_radians();

        let [ax, ay, az] = accel_g;
        let a_norm = (ax * ax + ay * ay + az * az).sqrt();
        if a_norm.is_finite() && a_norm > 0.1 {
            let ax = ax / a_norm;
            let ay = ay / a_norm;
            let az = az / a_norm;

            // Estimated gravity vector from current quaternion
            let vx = 2.0 * (self.q.x * self.q.z - self.q.w * self.q.y);
            let vy = 2.0 * (self.q.w * self.q.x + self.q.y * self.q.z);
            let vz = self.q.w * self.q.w - self.q.x * self.q.x - self.q.y * self.q.y
                + self.q.z * self.q.z;

            // Error is cross product between measured and estimated gravity direction
            let ex = ay * vz - az * vy;
            let ey = az * vx - ax * vz;
            let ez = ax * vy - ay * vx;

            if self.ki > 0.0 {
                self.integral_fb[0] += self.ki * ex * dt_s;
                self.integral_fb[1] += self.ki * ey * dt_s;
                self.integral_fb[2] += self.ki * ez * dt_s;
                gx += self.integral_fb[0];
                gy += self.integral_fb[1];
                gz += self.integral_fb[2];
            }
            gx += self.kp * ex;
            gy += self.kp * ey;
            gz += self.kp * ez;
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

        let norm = (nw * nw + nx * nx + ny * ny + nz * nz).sqrt();
        if norm.is_finite() && norm > 1e-12 {
            self.q = Quaternion {
                w: nw / norm,
                x: nx / norm,
                y: ny / norm,
                z: nz / norm,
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
        let g_mag = (gyro_dps[0].powi(2) + gyro_dps[1].powi(2) + gyro_dps[2].powi(2)).sqrt();
        let a_mag = (accel_g[0].powi(2) + accel_g[1].powi(2) + accel_g[2].powi(2)).sqrt();
        let is_still =
            g_mag.is_finite() && a_mag.is_finite() && g_mag < 2.0 && (a_mag - 1.0).abs() < 0.12;
        if is_still {
            self.still_samples = self.still_samples.saturating_add(1);
            let alpha = if self.still_samples < 50 { 0.05 } else { 0.004 };
            for i in 0..3 {
                self.bias_dps[i] += alpha * (gyro_dps[i] - self.bias_dps[i]);
            }
        }
        [
            gyro_dps[0] - self.bias_dps[0],
            gyro_dps[1] - self.bias_dps[1],
            gyro_dps[2] - self.bias_dps[2],
        ]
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

    fn alpha(cutoff: f64, dt_s: f64) -> f64 {
        let tau = 1.0 / (2.0 * PI * cutoff.max(1e-4));
        1.0 / (1.0 + tau / dt_s.max(1e-5))
    }

    fn filter(&mut self, x: f64, dt_s: f64) -> f64 {
        if !x.is_finite() {
            return self.x_prev.unwrap_or(0.0);
        }
        let Some(prev) = self.x_prev else {
            self.x_prev = Some(x);
            return x;
        };
        let dx = (x - prev) / dt_s.max(1e-5);
        let a_d = Self::alpha(self.d_cutoff, dt_s);
        let dx_hat = a_d * dx + (1.0 - a_d) * self.dx_prev;
        let cutoff = self.min_cutoff + self.beta * dx_hat.abs();
        let a_x = Self::alpha(cutoff, dt_s);
        let x_hat = a_x * x + (1.0 - a_x) * prev;
        self.x_prev = Some(x_hat);
        self.dx_prev = dx_hat;
        x_hat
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
    pub fn filter(&mut self, v: [f64; 3], dt_s: f64) -> [f64; 3] {
        [
            self.axes[0].filter(v[0], dt_s),
            self.axes[1].filter(v[1], dt_s),
            self.axes[2].filter(v[2], dt_s),
        ]
    }
}

/// Per-profile gyro activation gate mode (QW-FEAT-03, Zero-NVS).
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

/// Apply software-only desk tare subtraction, activation gate, and spherical deadzone (QW-FEAT-03).
pub fn apply_gyro_gate_and_deadzone(
    mut gyro_dps: [f64; 3],
    gate_active: bool,
    cfg: &ImuFilterConfig,
) -> [f64; 3] {
    for i in 0..3 {
        let bias = cfg.gyro_tare_bias_dps[i];
        if gyro_dps[i].is_finite() && bias.is_finite() {
            gyro_dps[i] -= bias;
        } else if !gyro_dps[i].is_finite() {
            gyro_dps[i] = 0.0;
        }
    }
    if !gate_active {
        return [0.0; 3];
    }
    let dz = if cfg.gyro_deadzone_dps.is_finite() {
        cfg.gyro_deadzone_dps.clamp(0.0, 25.0)
    } else {
        0.0
    };
    if dz > 0.0 {
        let mag =
            (gyro_dps[0] * gyro_dps[0] + gyro_dps[1] * gyro_dps[1] + gyro_dps[2] * gyro_dps[2])
                .sqrt();
        if mag < dz {
            return [0.0; 3];
        }
    }
    gyro_dps
}
