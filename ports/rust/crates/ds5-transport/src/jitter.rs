#![forbid(unsafe_code)]

//! Microsecond polling frequency and jitter analyzer (USB 1000 Hz & BT 800 Hz ACL aware).

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

pub const MIN_JITTER_WINDOW: usize = 16;
pub const MAX_JITTER_WINDOW: usize = 4096;
const MAX_ACTIVE_DELTA_US: u64 = 250_000;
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

struct SnapshotCache {
    cached: Option<(u64, bool, JitterSnapshot)>,
    scratch: Vec<u64>,
}

pub struct JitterTracker {
    window: Vec<u64>,
    cursor: usize,
    filled: usize,
    total_samples: u64,
    last_ts_us: Option<u64>,
    cache: Mutex<SnapshotCache>,
}

impl JitterTracker {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(MIN_JITTER_WINDOW, MAX_JITTER_WINDOW);
        Self {
            window: vec![0; cap],
            cursor: 0,
            filled: 0,
            total_samples: 0,
            last_ts_us: None,
            cache: Mutex::new(SnapshotCache {
                cached: None,
                scratch: Vec::with_capacity(cap),
            }),
        }
    }

    pub fn capacity(&self) -> usize {
        self.window.len()
    }

    pub fn record_timestamp_us(&mut self, ts_us: u64) {
        match self.last_ts_us {
            None => {
                self.last_ts_us = Some(ts_us);
            }
            Some(prev) if ts_us > prev => {
                let delta = ts_us - prev;
                self.last_ts_us = Some(ts_us);
                // Ignore idle pauses (> 250 ms) so reconnects/sleeps don't distort live polling stats.
                if delta <= MAX_ACTIVE_DELTA_US {
                    self.window[self.cursor] = delta;
                    self.cursor = (self.cursor + 1) % self.window.len();
                    if self.filled < self.window.len() {
                        self.filled += 1;
                    }
                    self.total_samples = self.total_samples.saturating_add(1);
                    self.cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .cached = None;
                }
            }
            Some(_) => {
                // Ignore non-monotonic / duplicate timestamps without regressing `last_ts_us` (MATH-016).
            }
        }
    }

    pub fn reset(&mut self) {
        self.cursor = 0;
        self.filled = 0;
        self.total_samples = 0;
        self.last_ts_us = None;
        self.cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cached = None;
    }

    pub fn snapshot(&self, is_bluetooth: bool) -> JitterSnapshot {
        if self.filled == 0 {
            return JitterSnapshot::default();
        }
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((samples, bt_mode, snap)) = cache.cached
            && samples == self.total_samples
            && bt_mode == is_bluetooth
        {
            return snap;
        }

        cache.scratch.clear();
        cache.scratch.extend_from_slice(&self.window[..self.filled]);
        let sorted = &mut cache.scratch;
        sorted.sort_unstable();

        // Every recorded delta satisfies `delta >= 1` (`ts_us > prev`), so `avg_us > 0.0` always holds.
        let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
        let avg_us = (sum as f64) / (sorted.len() as f64);
        let polling_hz = 1_000_000.0 / avg_us;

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

        let snap = JitterSnapshot {
            sample_count: self.total_samples,
            polling_hz,
            avg_interval_us: avg_us,
            p50_us: p50,
            p95_us: p95,
            p99_us: p99,
            max_jitter_us: max_jitter,
            bt_acl_quantized_pct,
        };
        cache.cached = Some((self.total_samples, is_bluetooth, snap));
        snap
    }
}
