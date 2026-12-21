//! Dynamic DualSense lightbar LED effects (Battery, Audio Pulse, Trigger Heat, Rainbow, Static).

use ds5_protocol::reports::InputState;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicLightbarMode {
    #[default]
    Static,
    Battery,
    AudioPulse,
    TriggerHeat,
    Rainbow,
}

#[derive(Debug, Clone, Default)]
pub struct LedEffectsEngine {
    mode: DynamicLightbarMode,
    base_rgb: [u8; 3],
}

impl LedEffectsEngine {
    pub fn new(mode: DynamicLightbarMode, base_rgb: [u8; 3]) -> Self {
        Self { mode, base_rgb }
    }

    pub fn mode(&self) -> DynamicLightbarMode {
        self.mode
    }

    pub fn base_rgb(&self) -> [u8; 3] {
        self.base_rgb
    }

    pub fn set_base_rgb(&mut self, rgb: [u8; 3]) {
        self.base_rgb = rgb;
    }

    pub fn set_mode(&mut self, mode: DynamicLightbarMode, rgb: Option<[u8; 3]>) {
        self.mode = mode;
        if let Some(c) = rgb {
            self.base_rgb = c;
        }
    }

    pub fn compute_rgb(&self, input: &InputState, audio_peak: f32, now_s: f64) -> [u8; 3] {
        match self.mode {
            DynamicLightbarMode::Static => self.base_rgb,
            DynamicLightbarMode::Battery => {
                let pct = input.battery_percent;
                if pct >= 60 {
                    [20, 210, 95]
                } else if pct >= 25 {
                    [245, 165, 10]
                } else {
                    [235, 45, 55]
                }
            }
            DynamicLightbarMode::AudioPulse => {
                let k = (0.25 + 0.75 * audio_peak.clamp(0.0, 1.0)).clamp(0.0, 1.0);
                [
                    (f32::from(self.base_rgb[0]) * k) as u8,
                    (f32::from(self.base_rgb[1]) * k) as u8,
                    (f32::from(self.base_rgb[2]) * k) as u8,
                ]
            }
            DynamicLightbarMode::TriggerHeat => {
                let heat = f32::from(input.l2.max(input.r2)) / 255.0;
                let r = (255.0 * heat) as u8;
                let g = (110.0 * (1.0 - heat)) as u8;
                let b = (240.0 * (1.0 - heat)) as u8;
                [r, g, b]
            }
            DynamicLightbarMode::Rainbow => {
                let h = ((now_s * 0.25) % 1.0).abs() * 6.0;
                let x = (1.0 - ((h % 2.0) - 1.0).abs()) * 255.0;
                let (r, g, b) = match h as u8 {
                    0 => (255.0, x, 0.0),
                    1 => (x, 255.0, 0.0),
                    2 => (0.0, 255.0, x),
                    3 => (0.0, x, 255.0),
                    4 => (x, 0.0, 255.0),
                    _ => (255.0, 0.0, x),
                };
                [r as u8, g as u8, b as u8]
            }
        }
    }
}
