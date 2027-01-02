//! Dynamic DualSense lightbar LED effects (Battery, Audio Pulse, Trigger Heat, Rainbow, Static)
//! with transport-aware rate limiting (`<= 10 Hz` on Bluetooth, bounded on USB) & RGB channel-delta
//! guard (`HW-006`) and non-finite / negative timestamp & audio guards (`MATH-019`).

use ds5_protocol::hardware::PlayerLedLayout;
use ds5_protocol::reports::InputState;
use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};

const BT_MIN_LED_INTERVAL_S: f64 = 0.100; // <= 10 Hz over Bluetooth
const USB_MIN_LED_INTERVAL_S: f64 = 1.0 / 30.0; // <= 30 Hz over USB
const RGB_CHANNEL_DELTA_THRESHOLD: u8 = 3;

/// Mirrors the 5-bit DualSense player indicator mask (`bits 0..=4`) for BDM-020..BDM-060
/// controllers whose hardware LED routing is reversed (`PROTO-003`).
pub const fn mirror_player_led_mask(mask: u8) -> u8 {
    let m = mask & 0x1F;
    ((m & 0x01) << 4)
        | ((m & 0x02) << 2)
        | (m & 0x04)
        | ((m & 0x08) >> 2)
        | ((m & 0x10) >> 4)
}

/// Maps DualSense battery percentage (`0..=100`) to Sony's 5-LED symmetric fuel bar bitmask:
/// - `<= 5%`: `0x00` (0 LEDs)
/// - `<= 20%`: `0x04` (1 LED)
/// - `<= 40%`: `0x0A` (2 LEDs)
/// - `<= 60%`: `0x15` (3 LEDs)
/// - `<= 80%`: `0x1B` (4 LEDs)
/// - `> 80%`: `0x1F` (5 LEDs)
///
/// Honors `PlayerLedLayout::Mirrored` (BDM-020..BDM-060) via 5-bit reversal.
pub const fn battery_percent_to_fuel_bar(
    battery_percent: u8,
    layout: Option<PlayerLedLayout>,
) -> u8 {
    let raw = if battery_percent <= 5 {
        0x00
    } else if battery_percent <= 20 {
        0x04
    } else if battery_percent <= 40 {
        0x0A
    } else if battery_percent <= 60 {
        0x15
    } else if battery_percent <= 80 {
        0x1B
    } else {
        0x1F
    };
    match layout {
        Some(PlayerLedLayout::Mirrored) => mirror_player_led_mask(raw),
        Some(PlayerLedLayout::Full) | None => raw,
    }
}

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
    last_emitted_rgb: Option<[u8; 3]>,
    last_emit_s: Option<f64>,
}

impl LedEffectsEngine {
    pub fn new(mode: DynamicLightbarMode, base_rgb: [u8; 3]) -> Self {
        Self {
            mode,
            base_rgb,
            last_emitted_rgb: None,
            last_emit_s: None,
        }
    }

    pub fn mode(&self) -> DynamicLightbarMode {
        self.mode
    }

    pub fn base_rgb(&self) -> [u8; 3] {
        self.base_rgb
    }

    pub fn set_base_rgb(&mut self, rgb: [u8; 3]) {
        if self.base_rgb != rgb {
            self.base_rgb = rgb;
            self.last_emitted_rgb = None;
            self.last_emit_s = None;
        }
    }

    pub fn set_mode(&mut self, mode: DynamicLightbarMode, rgb: Option<[u8; 3]>) {
        let next_rgb = rgb.unwrap_or(self.base_rgb);
        if self.mode != mode || self.base_rgb != next_rgb {
            self.mode = mode;
            self.base_rgb = next_rgb;
            self.last_emitted_rgb = None;
            self.last_emit_s = None;
        }
    }

    #[cfg(test)]
    pub fn reset_rate_limiter(&mut self) {
        self.last_emitted_rgb = None;
        self.last_emit_s = None;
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
                // MATH-019: sanitize NaN/Inf audio_peak so lightbar never blacks out on NaN.
                let safe_peak = if audio_peak.is_finite() {
                    audio_peak.clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let k = (0.25 + 0.75 * safe_peak).clamp(0.0, 1.0);
                [
                    (f32::from(self.base_rgb[0]) * k).round() as u8,
                    (f32::from(self.base_rgb[1]) * k).round() as u8,
                    (f32::from(self.base_rgb[2]) * k).round() as u8,
                ]
            }
            DynamicLightbarMode::TriggerHeat => {
                let heat = f32::from(input.l2.max(input.r2)) / 255.0;
                let r = (255.0 * heat).round() as u8;
                let g = (110.0 * (1.0 - heat)).round() as u8;
                let b = (240.0 * (1.0 - heat)).round() as u8;
                [r, g, b]
            }
            DynamicLightbarMode::Rainbow => {
                // MATH-019: Euclidean modulo wraps periodic hue cleanly across negative timestamps;
                // non-finite timestamps fall back to phase 0.0.
                let phase = if now_s.is_finite() {
                    (now_s * 0.25).rem_euclid(1.0)
                } else {
                    0.0
                };
                let h = phase * 6.0;
                let x = (1.0 - (h.rem_euclid(2.0) - 1.0).abs()) * 255.0;
                let (r, g, b) = match (h.floor() as u8).min(5) {
                    0 => (255.0, x, 0.0),
                    1 => (x, 255.0, 0.0),
                    2 => (0.0, 255.0, x),
                    3 => (0.0, x, 255.0),
                    4 => (x, 0.0, 255.0),
                    _ => (255.0, 0.0, x),
                };
                [r.round() as u8, g.round() as u8, b.round() as u8]
            }
        }
    }

    /// Transport-aware rate-limited RGB evaluator (`HW-006`): caps cosmetic animations to `<= 10 Hz`
    /// over Bluetooth (`<= 30 Hz` over USB) and requires `>= 3` LSB RGB channel delta so Bluetooth
    /// HID bandwidth stays free for 3 kHz `0x32` audio haptics.
    pub fn evaluate_transport(
        &mut self,
        input: &InputState,
        audio_peak: f32,
        mode: ConnectionMode,
        now_s: f64,
    ) -> [u8; 3] {
        if self.mode == DynamicLightbarMode::Static {
            return self.base_rgb;
        }
        let target = self.compute_rgb(input, audio_peak, now_s);
        let Some(prev_rgb) = self.last_emitted_rgb else {
            self.last_emitted_rgb = Some(target);
            if now_s.is_finite() {
                self.last_emit_s = Some(now_s);
            }
            return target;
        };
        if !now_s.is_finite() {
            return prev_rgb;
        }
        let max_delta = target[0]
            .abs_diff(prev_rgb[0])
            .max(target[1].abs_diff(prev_rgb[1]))
            .max(target[2].abs_diff(prev_rgb[2]));
        if max_delta < RGB_CHANNEL_DELTA_THRESHOLD {
            return prev_rgb;
        }
        let min_interval = match mode {
            ConnectionMode::Bluetooth => BT_MIN_LED_INTERVAL_S,
            ConnectionMode::Usb | ConnectionMode::Mock => USB_MIN_LED_INTERVAL_S,
        };
        if let Some(last_ts) = self.last_emit_s
            && (now_s < last_ts || (now_s - last_ts) < min_interval)
        {
            return prev_rgb;
        }
        self.last_emitted_rgb = Some(target);
        self.last_emit_s = Some(now_s);
        target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn led_effects_bt_rate_limiter_negative_wrap_and_nan_guards() {
        let inp = InputState {
            battery_percent: 80,
            l2: 128,
            r2: 255,
            ..InputState::default()
        };
        let mut eng = LedEffectsEngine::new(DynamicLightbarMode::Static, [10, 20, 30]);
        assert_eq!(eng.mode(), DynamicLightbarMode::Static);
        assert_eq!(eng.base_rgb(), [10, 20, 30]);
        assert_eq!(
            eng.evaluate_transport(&inp, 0.5, ConnectionMode::Bluetooth, 0.0),
            [10, 20, 30]
        );

        eng.set_mode(DynamicLightbarMode::Battery, None);
        assert_eq!(eng.compute_rgb(&inp, 0.0, 0.0), [20, 210, 95]);
        assert_eq!(
            eng.compute_rgb(
                &InputState {
                    battery_percent: 40,
                    ..inp.clone()
                },
                0.0,
                0.0
            ),
            [245, 165, 10]
        );
        assert_eq!(
            eng.compute_rgb(
                &InputState {
                    battery_percent: 10,
                    ..inp.clone()
                },
                0.0,
                0.0
            ),
            [235, 45, 55]
        );

        // MATH-019: NaN audio_peak rests at 25% base_rgb instead of [0, 0, 0].
        eng.set_mode(DynamicLightbarMode::AudioPulse, Some([200, 100, 40]));
        assert_eq!(eng.compute_rgb(&inp, f32::NAN, 1.0), [50, 25, 10]);

        eng.set_mode(DynamicLightbarMode::TriggerHeat, None);
        assert_eq!(eng.compute_rgb(&inp, 0.0, 1.0), [255, 0, 0]);

        // MATH-019: Rainbow negative timestamp matches periodic +4.0s cycle via rem_euclid!
        eng.set_mode(DynamicLightbarMode::Rainbow, None);
        assert_eq!(
            eng.compute_rgb(&inp, 0.0, -0.5),
            eng.compute_rgb(&inp, 0.0, 3.5)
        );
        assert_eq!(
            eng.compute_rgb(&inp, 0.0, f64::NAN),
            eng.compute_rgb(&inp, 0.0, 0.0)
        );

        // HW-006: Over 1.0 second at 125 Hz (125 ticks), Bluetooth emits <= 11 RGB updates!
        eng.reset_rate_limiter();
        let mut distinct_emissions = 0usize;
        let mut prev: Option<[u8; 3]> = None;
        for step in 0..125 {
            let t = f64::from(step) * 0.008;
            let rgb = eng.evaluate_transport(&inp, 0.0, ConnectionMode::Bluetooth, t);
            if prev != Some(rgb) {
                distinct_emissions += 1;
                prev = Some(rgb);
            }
        }
        assert!(
            distinct_emissions <= 11,
            "HW-006: Bluetooth Rainbow emitted {distinct_emissions} updates in 1.0s (> 10 Hz cap)"
        );
    }
}
