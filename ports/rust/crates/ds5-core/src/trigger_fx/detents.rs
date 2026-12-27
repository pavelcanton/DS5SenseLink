//! Crisp tactile micro-detents triggered when L2/R2 crosses configurable travel thresholds,
//! with constructor sanitization, stop hysteresis/cooldown, disable reset, and timed 20 ms
//! HID/VCM pulse hold (`BUG-021`, `BUG-022`).

use ds5_protocol::reports::InputState;
use serde::{Deserialize, Serialize};

const DETENT_HYSTERESIS: u8 = 4;
const DETENT_COOLDOWN_STEPS: u8 = 2;
const DETENT_PULSE_HOLD_S: f64 = 0.020;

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

fn sanitize_detents_config(mut config: TriggerDetentsConfig) -> TriggerDetentsConfig {
    config.intensity = if config.intensity.is_finite() {
        config.intensity.clamp(0.0, 1.0)
    } else {
        0.0
    };
    config.stops.sort_unstable();
    config.stops.dedup();
    config.stops.truncate(16);
    config
}

pub struct TriggerDetentsEngine {
    config: TriggerDetentsConfig,
    initialized: bool,
    prev_l2: u8,
    prev_r2: u8,
    latched_stop_l2: Option<u8>,
    latched_stop_r2: Option<u8>,
    cooldown_l2: u8,
    cooldown_r2: u8,
    pulse_l: Option<(u8, f64)>,
    pulse_r: Option<(u8, f64)>,
}

impl TriggerDetentsEngine {
    pub fn new(config: TriggerDetentsConfig) -> Self {
        Self {
            config: sanitize_detents_config(config),
            initialized: false,
            prev_l2: 0,
            prev_r2: 0,
            latched_stop_l2: None,
            latched_stop_r2: None,
            cooldown_l2: 0,
            cooldown_r2: 0,
            pulse_l: None,
            pulse_r: None,
        }
    }

    pub fn config(&self) -> TriggerDetentsConfig {
        self.config.clone()
    }

    pub fn reset(&mut self) {
        self.initialized = false;
        self.prev_l2 = 0;
        self.prev_r2 = 0;
        self.latched_stop_l2 = None;
        self.latched_stop_r2 = None;
        self.cooldown_l2 = 0;
        self.cooldown_r2 = 0;
        self.pulse_l = None;
        self.pulse_r = None;
    }

    /// Apply sanitized detent configuration (clamping intensity, sorting/deduping stops, resetting edge state).
    pub fn reconfigure(&mut self, config: TriggerDetentsConfig) {
        let sanitized = sanitize_detents_config(config);
        if !sanitized.enabled {
            self.reset();
        } else {
            self.latched_stop_l2 = None;
            self.latched_stop_r2 = None;
            self.cooldown_l2 = 0;
            self.cooldown_r2 = 0;
        }
        self.config = sanitized;
    }

    /// Returns `(left_impulse, right_impulse)` in `0.0..=1.0` when a detent threshold is crossed.
    pub fn step(&mut self, input: &InputState) -> (f32, f32) {
        if !self.config.enabled {
            self.reset();
            return (0.0, 0.0);
        }
        if !self.initialized {
            self.initialized = true;
            self.prev_l2 = input.l2;
            self.prev_r2 = input.r2;
            if self.prev_l2 == 0 && self.prev_r2 == 0 {
                return (0.0, 0.0);
            }
        }

        if let Some(st) = self.latched_stop_l2
            && input.l2.abs_diff(st) >= DETENT_HYSTERESIS
        {
            self.latched_stop_l2 = None;
        }
        if let Some(st) = self.latched_stop_r2
            && input.r2.abs_diff(st) >= DETENT_HYSTERESIS
        {
            self.latched_stop_r2 = None;
        }

        let mut l_imp = 0.0_f32;
        let mut r_imp = 0.0_f32;
        let amp = self.config.intensity.clamp(0.0, 1.0);

        if self.cooldown_l2 > 0 {
            self.cooldown_l2 -= 1;
        } else {
            for &stop in &self.config.stops {
                if self.latched_stop_l2 != Some(stop) && crossed(self.prev_l2, input.l2, stop) {
                    l_imp = amp;
                    self.latched_stop_l2 = Some(stop);
                    self.cooldown_l2 = DETENT_COOLDOWN_STEPS;
                    break;
                }
            }
        }

        if self.cooldown_r2 > 0 {
            self.cooldown_r2 -= 1;
        } else {
            for &stop in &self.config.stops {
                if self.latched_stop_r2 != Some(stop) && crossed(self.prev_r2, input.r2, stop) {
                    r_imp = amp;
                    self.latched_stop_r2 = Some(stop);
                    self.cooldown_r2 = DETENT_COOLDOWN_STEPS;
                    break;
                }
            }
        }

        self.prev_l2 = input.l2;
        self.prev_r2 = input.r2;
        (l_imp, r_imp)
    }

    /// Evaluates detents and arms a 20 ms motor pulse so HID rumble renders tactile detents
    /// cleanly even when Live Haptics is stopped (`BUG-022`).
    pub fn step_timed(&mut self, input: &InputState, now_s: f64) -> (f32, f32) {
        let (l, r) = self.step(input);
        if now_s.is_finite() {
            if l > 0.0 {
                let m = (l.clamp(0.0, 1.0) * 180.0).round() as u8;
                if m > 0 {
                    self.pulse_l = Some((m, now_s + DETENT_PULSE_HOLD_S));
                }
            }
            if r > 0.0 {
                let m = (r.clamp(0.0, 1.0) * 180.0).round() as u8;
                if m > 0 {
                    self.pulse_r = Some((m, now_s + DETENT_PULSE_HOLD_S));
                }
            }
        }
        (l, r)
    }

    /// Returns active `(motor_left, motor_right)` detent rumble values at `now_s`.
    pub fn active_motors(&mut self, now_s: f64) -> (u8, u8) {
        if !self.config.enabled || !now_s.is_finite() {
            self.pulse_l = None;
            self.pulse_r = None;
            return (0, 0);
        }
        let ml = match self.pulse_l {
            Some((m, until)) if now_s < until => m,
            _ => {
                self.pulse_l = None;
                0
            }
        };
        let mr = match self.pulse_r {
            Some((m, until)) if now_s < until => m,
            _ => {
                self.pulse_r = None;
                0
            }
        };
        (ml, mr)
    }
}

fn crossed(prev: u8, cur: u8, stop: u8) -> bool {
    (prev < stop && cur >= stop) || (prev >= stop && cur < stop)
}
