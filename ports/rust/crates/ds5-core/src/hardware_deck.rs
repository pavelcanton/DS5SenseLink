//! Hardware audio/LED deck bridging controller internal mixer + Windows master endpoint volume,
//! plus per-profile Edge paddle & touchpad-zone trigger mode shift (QW-FEAT-02, Zero-SendInput).

use std::sync::Arc;

use ds5_audio::AudioEndpointController;
use ds5_protocol::constants::{LedBrightness, MuteLedMode};
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use serde::{Deserialize, Serialize};

use crate::arbiter::TRIGGER_GEAR_SAFE_THRESHOLD;
use crate::error::CoreError;
use crate::profiles::{DeckAction, DeckOverrides};

#[derive(Debug, Clone, PartialEq)]
pub enum DeckOverrideOutcome {
    ApplyTriggerShift {
        command: OutputCommand,
        label: String,
    },
    CyclePreset(String),
}

/// Edge-triggered evaluator for Edge paddles (`buttons_2` bits 4..5 / LB=0x10, RB=0x20) and
/// touchpad left/right zones (`touch_0.active`, `x < 960` vs `x >= 960`), strictly release-gated.
#[derive(Debug, Default)]
pub struct DeckOverrideEvaluator {
    prev_lb: bool,
    prev_rb: bool,
    prev_tp_left: bool,
    prev_tp_right: bool,
    shift_active: bool,
    cycle_index: usize,
}

impl DeckOverrideEvaluator {
    pub fn reset(&mut self) {
        self.prev_lb = false;
        self.prev_rb = false;
        self.prev_tp_left = false;
        self.prev_tp_right = false;
        self.shift_active = false;
    }

    pub fn is_shift_active(&self) -> bool {
        self.shift_active
    }

    /// Evaluates deck overrides on live `InputState`. Returns `None` while triggers are pulled
    /// (`l2 >= 16 || r2 >= 16`) or when `yield_active` is true (gear safety + yield invariant).
    pub fn step(
        &mut self,
        overrides: Option<&DeckOverrides>,
        input: &InputState,
        yield_active: bool,
    ) -> Option<DeckOverrideOutcome> {
        // DualSense Edge back paddles map to buttons_2 bits 6 (0x40 LB) and 7 (0x80 RB),
        // matching ds5_protocol::hardware::EDGE_BUTTONS2_PADDLE_LEFT/RIGHT (0x10/0x20 are Fn keys).
        let lb = (input.buttons_2 & 0x40) != 0;
        let rb = (input.buttons_2 & 0x80) != 0;
        let tp_click = (input.buttons_2 & 0x02) != 0 && input.touch_0.active;
        let tp_left = tp_click && input.touch_0.x < 960;
        let tp_right = tp_click && input.touch_0.x >= 960;

        let lb_edge = lb && !self.prev_lb;
        let rb_edge = rb && !self.prev_rb;
        let tpl_edge = tp_left && !self.prev_tp_left;
        let tpr_edge = tp_right && !self.prev_tp_right;

        self.prev_lb = lb;
        self.prev_rb = rb;
        self.prev_tp_left = tp_left;
        self.prev_tp_right = tp_right;

        if yield_active {
            return None;
        }
        // Gear-safety guard: NEVER mutate trigger resistance while either trigger is mid-pull (>= 16).
        if input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD || input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD {
            return None;
        }
        let ov = overrides?;

        let triggered_action = if lb_edge {
            Some(&ov.edge_left_paddle)
        } else if rb_edge {
            Some(&ov.edge_right_paddle)
        } else if tpl_edge {
            Some(&ov.touchpad_left_zone)
        } else if tpr_edge {
            Some(&ov.touchpad_right_zone)
        } else {
            None
        }?;

        match triggered_action {
            DeckAction::None => None,
            DeckAction::TriggerShift {
                left_trigger,
                right_trigger,
                label,
            } => {
                self.shift_active = !self.shift_active;
                let mut cmd = OutputCommand::new();
                cmd.allow_unofficial_triggers = false;
                cmd.preserve_audio_haptics = Some(true);
                if self.shift_active {
                    cmd.left_trigger = left_trigger.clone();
                    cmd.right_trigger = right_trigger.clone();
                } else {
                    cmd.left_trigger = Some(TriggerEffect {
                        mode: TriggerMode::Off,
                        ..TriggerEffect::off()
                    });
                    cmd.right_trigger = Some(TriggerEffect {
                        mode: TriggerMode::Off,
                        ..TriggerEffect::off()
                    });
                }
                let lbl = if label.is_empty() {
                    "deck_trigger_shift".to_string()
                } else {
                    label.clone()
                };
                Some(DeckOverrideOutcome::ApplyTriggerShift {
                    command: cmd,
                    label: lbl,
                })
            }
            DeckAction::CycleTriggerPreset { presets } => {
                if presets.is_empty() {
                    return None;
                }
                let chosen = presets[self.cycle_index % presets.len()].clone();
                self.cycle_index = self.cycle_index.wrapping_add(1);
                Some(DeckOverrideOutcome::CyclePreset(chosen))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareDeckState {
    pub speaker_volume: u8,
    pub headphone_volume: u8,
    pub mic_volume: u8,
    pub mic_muted: bool,
    pub led_brightness: u8,
    pub system_master_volume: f32,
    pub system_master_muted: bool,
}

impl Default for HardwareDeckState {
    fn default() -> Self {
        Self {
            speaker_volume: 100,
            headphone_volume: 90,
            mic_volume: 48,
            mic_muted: false,
            led_brightness: 0,
            system_master_volume: 0.8,
            system_master_muted: false,
        }
    }
}

pub struct HardwareDeck {
    state: HardwareDeckState,
    endpoint: Arc<dyn AudioEndpointController>,
}

impl HardwareDeck {
    pub fn new(endpoint: Arc<dyn AudioEndpointController>) -> Self {
        let mut state = HardwareDeckState::default();
        if let Ok(v) = endpoint.get_master_volume_scalar() {
            state.system_master_volume = v;
        }
        if let Ok(m) = endpoint.get_mute() {
            state.system_master_muted = m;
        }
        Self { state, endpoint }
    }

    pub fn state(&self) -> &HardwareDeckState {
        &self.state
    }

    pub fn set_system_volume(&mut self, level: f32) -> Result<(), CoreError> {
        let clamped = level.clamp(0.0, 1.0);
        self.endpoint.set_master_volume_scalar(clamped)?;
        self.state.system_master_volume = clamped;
        Ok(())
    }

    pub fn set_system_mute(&mut self, muted: bool) -> Result<(), CoreError> {
        self.endpoint.set_mute(muted)?;
        self.state.system_master_muted = muted;
        Ok(())
    }

    pub fn set_controller_audio(
        &mut self,
        speaker: Option<u8>,
        headphone: Option<u8>,
        mic: Option<u8>,
        mic_muted: Option<bool>,
        led_brightness: Option<u8>,
    ) -> OutputCommand {
        if let Some(s) = speaker {
            self.state.speaker_volume = s;
        }
        if let Some(h) = headphone {
            self.state.headphone_volume = h.min(127);
        }
        if let Some(m) = mic {
            self.state.mic_volume = m.min(64);
        }
        if let Some(mm) = mic_muted {
            self.state.mic_muted = mm;
        }
        if let Some(lb) = led_brightness {
            self.state.led_brightness = lb.min(2);
        }
        let mut cmd = OutputCommand::new();
        cmd.speaker_volume = Some(self.state.speaker_volume);
        cmd.headphone_volume = Some(self.state.headphone_volume);
        cmd.mic_volume = Some(self.state.mic_volume);
        cmd.mute_led = Some(if self.state.mic_muted {
            MuteLedMode::On
        } else {
            MuteLedMode::Off
        });
        cmd.led_brightness = match self.state.led_brightness {
            1 => LedBrightness::Medium,
            2 => LedBrightness::Low,
            _ => LedBrightness::High,
        };
        cmd.explicit_led_brightness = true;
        cmd
    }
}
