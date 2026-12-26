//! Software-only 2-second desk-stillness gyro tare collector (Zero-NVS, QW-FEAT-03).

use ds5_protocol::calibration::compute_desk_stillness_tare;
use ds5_safety::pii::scrub_pii;
use ds5_transport::DeviceInfo;

const TARE_DURATION_S: f64 = 2.0;
const TARE_INPUT_STALL_GRACE_S: f64 = 0.5;
const TARE_MIN_SAMPLES: usize = 16;
const TARE_MAX_SAMPLES: usize = 512;
const TARE_MAX_STILLNESS_STDDEV_DPS: f64 = 2.0;
const MAX_TARE_BIAS_DPS: f64 = 50.0;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TareStepOutcome {
    Idle,
    Collecting { progress: f32 },
    Completed { bias_dps: [f64; 3], stddev_dps: f64 },
    Failed(String),
}

/// Encapsulates stationary desk-tare sample collection without leaking internal buffers.
#[derive(Debug, Default)]
pub(crate) struct GyroTareCollector {
    started_at_s: Option<f64>,
    samples: Vec<[f64; 3]>,
    active_bias_dps: [f64; 3],
}

impl GyroTareCollector {
    pub(crate) fn set_active_bias(&mut self, bias_dps: [f64; 3]) {
        if bias_dps
            .iter()
            .all(|v| v.is_finite() && v.abs() <= MAX_TARE_BIAS_DPS)
        {
            self.active_bias_dps = bias_dps;
        }
    }

    pub(crate) fn active_bias(&self) -> [f64; 3] {
        self.active_bias_dps
    }

    pub(crate) fn is_active(&self) -> bool {
        self.started_at_s.is_some()
    }

    pub(crate) fn progress(&self, now_s: f64) -> f32 {
        let Some(t0) = self.started_at_s else {
            return 0.0;
        };
        ((now_s - t0).max(0.0) / TARE_DURATION_S).clamp(0.0, 1.0) as f32
    }

    pub(crate) fn start(&mut self, now_s: f64) {
        self.started_at_s = Some(now_s);
        self.samples.clear();
    }

    pub(crate) fn cancel(&mut self) {
        self.started_at_s = None;
        self.samples.clear();
    }

    pub(crate) fn clear_bias(&mut self) {
        self.cancel();
        self.active_bias_dps = [0.0; 3];
    }

    fn finalize_samples(&mut self) -> TareStepOutcome {
        self.started_at_s = None;
        let res = compute_desk_stillness_tare(
            &self.samples,
            TARE_MIN_SAMPLES,
            TARE_MAX_STILLNESS_STDDEV_DPS,
        );
        self.samples.clear();
        match res {
            Ok(offset)
                if offset
                    .bias_dps
                    .iter()
                    .all(|v| v.is_finite() && v.abs() <= MAX_TARE_BIAS_DPS) =>
            {
                self.active_bias_dps = offset.bias_dps;
                TareStepOutcome::Completed {
                    bias_dps: offset.bias_dps,
                    stddev_dps: offset.max_stddev_dps,
                }
            }
            Ok(_) => TareStepOutcome::Failed(
                "gyro tare bias exceeds +-50 deg/s safety bound".to_string(),
            ),
            Err(e) => TareStepOutcome::Failed(e.to_string()),
        }
    }

    pub(crate) fn feed_sample(&mut self, gyro_dps: [f64; 3], now_s: f64) -> TareStepOutcome {
        let Some(t0) = self.started_at_s else {
            return TareStepOutcome::Idle;
        };
        if self.samples.len() < TARE_MAX_SAMPLES {
            self.samples.push(gyro_dps);
        }
        let elapsed = (now_s - t0).max(0.0);
        if elapsed < TARE_DURATION_S && self.samples.len() < TARE_MAX_SAMPLES {
            return TareStepOutcome::Collecting {
                progress: (elapsed / TARE_DURATION_S).clamp(0.0, 1.0) as f32,
            };
        }
        self.finalize_samples()
    }

    pub(crate) fn poll_timeout(&mut self, now_s: f64) -> Option<TareStepOutcome> {
        let t0 = self.started_at_s?;
        let elapsed = (now_s - t0).max(0.0);
        if elapsed < TARE_DURATION_S {
            return None;
        }
        if self.samples.len() >= TARE_MIN_SAMPLES {
            return Some(self.finalize_samples());
        }
        if elapsed >= TARE_DURATION_S + TARE_INPUT_STALL_GRACE_S {
            self.cancel();
            return Some(TareStepOutcome::Failed(
                "gyro tare timed out waiting for HID input".to_string(),
            ));
        }
        None
    }
}

/// Stable Zero-PII per-device key (VID:PID:scrubbed-product) for software gyro tare persistence.
pub(crate) fn device_tare_key(dev: &DeviceInfo) -> String {
    let prod = scrub_pii(dev.product_name.trim());
    let clean_prod = if prod.is_empty() {
        "dualsense".to_string()
    } else {
        prod.to_ascii_lowercase()
    };
    format!("{:04x}:{:04x}:{clean_prod}", dev.vid, dev.pid)
}
