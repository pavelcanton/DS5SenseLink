//! Crisp tactile micro-detents triggered when L2/R2 crosses configurable travel thresholds.

use ds5_protocol::reports::InputState;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerDetentsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_stops")]
    pub stops: Vec<u8>,
    #[serde(default = "default_intensity")]
    pub intensity: f32,
}

fn default_stops() -> Vec<u8> {
    vec![64, 140, 220]
}
fn default_intensity() -> f32 {
    0.45
}

impl Default for TriggerDetentsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stops: default_stops(),
            intensity: default_intensity(),
        }
    }
}

pub struct TriggerDetentsEngine {
    config: TriggerDetentsConfig,
    prev_l2: u8,
    prev_r2: u8,
}

impl TriggerDetentsEngine {
    pub fn new(config: TriggerDetentsConfig) -> Self {
        Self {
            config,
            prev_l2: 0,
            prev_r2: 0,
        }
    }

    pub fn config(&self) -> TriggerDetentsConfig {
        self.config.clone()
    }

    /// Apply sanitized detent configuration (clamping intensity, sorting/deduping stops, resetting edge state).
    pub fn reconfigure(&mut self, mut config: TriggerDetentsConfig) {
        config.intensity = if config.intensity.is_finite() {
            config.intensity.clamp(0.0, 1.0)
        } else {
            0.0
        };
        config.stops.sort_unstable();
        config.stops.dedup();
        config.stops.truncate(16);
        if !config.enabled {
            self.prev_l2 = 0;
            self.prev_r2 = 0;
        }
        self.config = config;
    }

    /// Returns `(left_impulse, right_impulse)` in `0.0..=1.0` when a detent threshold is crossed.
    pub fn step(&mut self, input: &InputState) -> (f32, f32) {
        let mut l_imp = 0.0_f32;
        let mut r_imp = 0.0_f32;
        if self.config.enabled {
            let amp = self.config.intensity.clamp(0.0, 1.0);
            for &stop in &self.config.stops {
                if crossed(self.prev_l2, input.l2, stop) {
                    l_imp = amp;
                }
                if crossed(self.prev_r2, input.r2, stop) {
                    r_imp = amp;
                }
            }
        }
        self.prev_l2 = input.l2;
        self.prev_r2 = input.r2;
        (l_imp, r_imp)
    }
}

fn crossed(prev: u8, cur: u8, stop: u8) -> bool {
    (prev < stop && cur >= stop) || (prev >= stop && cur < stop)
}
