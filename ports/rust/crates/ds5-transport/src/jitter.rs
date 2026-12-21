//! Microsecond polling frequency and jitter analyzer (USB 1000 Hz & BT 800 Hz ACL aware).

use serde::{Deserialize, Serialize};

const BT_ACL_SLOT_US: f64 = 1250.0; // 800 Hz Bluetooth ACL frame cadence
const BT_ACL_TOLERANCE_US: f64 = 180.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct JitterSnapshot {
    pub sample_count: u64,
    pub polling_hz: f64,
    pub avg_interval_us: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_jitter_us: u64,
    pub bt_acl_quantized_pct: f64,
}

pub struct JitterTracker {
    window: Vec<u64>,
    cursor: usize,
    filled: usize,
    total_samples: u64,
    last_ts_us: Option<u64>,
}

impl JitterTracker {
    pub fn new(capacity: usize) -> Self {
        Self {
            window: vec![0; capacity.max(16)],
            cursor: 0,
            filled: 0,
            total_samples: 0,
            last_ts_us: None,
        }
    }

    pub fn record_timestamp_us(&mut self, ts_us: u64) {
        if let Some(prev) = self.last_ts_us
            && ts_us > prev
        {
            let delta = ts_us - prev;
            // Ignore idle pauses (> 250 ms) so reconnects/sleeps don't distort live polling stats.
            if delta <= 250_000 {
                self.window[self.cursor] = delta;
                self.cursor = (self.cursor + 1) % self.window.len();
                if self.filled < self.window.len() {
                    self.filled += 1;
                }
                self.total_samples = self.total_samples.saturating_add(1);
            }
        }
        self.last_ts_us = Some(ts_us);
    }

    pub fn reset(&mut self) {
        self.cursor = 0;
        self.filled = 0;
        self.total_samples = 0;
        self.last_ts_us = None;
    }

    pub fn snapshot(&self, is_bluetooth: bool) -> JitterSnapshot {
        if self.filled == 0 {
            return JitterSnapshot::default();
        }
        let mut sorted: Vec<u64> = self.window[..self.filled].to_vec();
        sorted.sort_unstable();
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let avg_us = (sum as f64) / (sorted.len() as f64);
        let polling_hz = if avg_us > 0.0 {
            1_000_000.0 / avg_us
        } else {
            0.0
        };

        let pct_idx =
            |num: usize, den: usize| -> usize { ((sorted.len().saturating_sub(1)) * num) / den };
        let p50 = sorted[pct_idx(50, 100)];
        let p95 = sorted[pct_idx(95, 100)];
        let p99 = sorted[pct_idx(99, 100)];
        let max_jitter = sorted.iter().map(|&v| v.abs_diff(p50)).max().unwrap_or(0);

        let bt_acl_quantized_pct = if is_bluetooth {
            let quantized = sorted
                .iter()
                .filter(|&&v| {
                    let slots = ((v as f64) / BT_ACL_SLOT_US).round().max(1.0);
                    ((v as f64) - slots * BT_ACL_SLOT_US).abs() <= BT_ACL_TOLERANCE_US
                })
                .count();
            (quantized as f64) * 100.0 / (sorted.len() as f64)
        } else {
            0.0
        };

        JitterSnapshot {
            sample_count: self.total_samples,
            polling_hz,
            avg_interval_us: avg_us,
            p50_us: p50,
            p95_us: p95,
            p99_us: p99,
            max_jitter_us: max_jitter,
            bt_acl_quantized_pct,
        }
    }
}
