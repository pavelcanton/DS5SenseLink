//! Hardware audio/LED deck bridging controller internal mixer + Windows master endpoint volume
//! (`HW-007`), plus per-profile Edge paddle & touchpad-zone trigger mode shift (`QW-FEAT-02`,
//! `BUG-021`, Zero-SendInput).

use std::sync::Arc;

use ds5_audio::AudioEndpointController;
use ds5_protocol::constants::{LedBrightness, MuteLedMode, mute_control};
use ds5_protocol::reports::{InputState, OutputCommand};
use serde::{Deserialize, Serialize};

use crate::arbiter::TRIGGER_GEAR_SAFE_THRESHOLD;
use crate::error::CoreError;
use crate::profiles::{DeckAction, DeckOverrides};

const MASK_LB: u8 = 1 << 0;
const MASK_RB: u8 = 1 << 1;
const MASK_TP_L: u8 = 1 << 2;
const MASK_TP_R: u8 = 1 << 3;
const MASK_ALL: u8 = MASK_LB | MASK_RB | MASK_TP_L | MASK_TP_R;

#[derive(Debug, Clone, PartialEq)]
pub enum DeckOverrideOutcome {
    ApplyTriggerShift {
        command: OutputCommand,
        label: String,
    },
    /// Clears the `TriggerShift` `ManualLab` layer on toggle-OFF instead of stamping `Off` over lower layers (`BUG-021`).
    ClearTriggerShift {
        label: String,
    },
    CyclePreset(String),
}

/// Edge-triggered evaluator for Edge paddles (`buttons_2` bits 6..7 / LB=0x40, RB=0x80) and
/// touchpad left/right zones (`touch_0.active`, `x < 960` vs `x >= 960`), strictly release-gated.
#[derive(Debug, Default)]
pub struct DeckOverrideEvaluator {
    prev_lb: bool,
    prev_rb: bool,
    prev_tp_left: bool,
    prev_tp_right: bool,
    /// Suppresses synthetic rising edges on buttons held across `reset()` / Panic Reset (`BUG-021`).
    suppress_until_release: u8,
    shift_active: bool,
    active_shift_label: String,
    cycle_index: usize,
}

impl DeckOverrideEvaluator {
    pub fn reset(&mut self) {
        self.prev_lb = false;
        self.prev_rb = false;
        self.prev_tp_left = false;
        self.prev_tp_right = false;
        self.suppress_until_release = MASK_ALL;
        self.shift_active = false;
        self.active_shift_label.clear();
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
        let lb = (input.buttons_2 & 0x40) != 0;
        let rb = (input.buttons_2 & 0x80) != 0;
        let tp_click = (input.buttons_2 & 0x02) != 0 && input.touch_0.active;
        let tp_left = tp_click && input.touch_0.x < 960;
        let tp_right = tp_click && input.touch_0.x >= 960;

        if !lb {
            self.suppress_until_release &= !MASK_LB;
        }
        if !rb {
            self.suppress_until_release &= !MASK_RB;
        }
        if !tp_left {
            self.suppress_until_release &= !MASK_TP_L;
        }
        if !tp_right {
            self.suppress_until_release &= !MASK_TP_R;
        }

        let lb_edge = lb && !self.prev_lb && (self.suppress_until_release & MASK_LB) == 0;
        let rb_edge = rb && !self.prev_rb && (self.suppress_until_release & MASK_RB) == 0;
        let tpl_edge =
            tp_left && !self.prev_tp_left && (self.suppress_until_release & MASK_TP_L) == 0;
        let tpr_edge =
            tp_right && !self.prev_tp_right && (self.suppress_until_release & MASK_TP_R) == 0;

        self.prev_lb = lb;
        self.prev_rb = rb;
        self.prev_tp_left = tp_left;
        self.prev_tp_right = tp_right;

        if yield_active {
            return None;
        }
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
                let lbl = if label.is_empty() {
                    "deck_trigger_shift".to_string()
                } else {
                    label.clone()
                };
                self.shift_active = !self.shift_active;
                if self.shift_active {
                    self.active_shift_label = lbl.clone();
                    let mut cmd = OutputCommand::new();
                    cmd.allow_unofficial_triggers = false;
                    cmd.preserve_audio_haptics = Some(true);
                    cmd.left_trigger = left_trigger.clone();
                    cmd.right_trigger = right_trigger.clone();
                    Some(DeckOverrideOutcome::ApplyTriggerShift {
                        command: cmd,
                        label: lbl,
                    })
                } else {
                    let clear_lbl = if self.active_shift_label.is_empty() {
                        lbl
                    } else {
                        std::mem::take(&mut self.active_shift_label)
                    };
                    Some(DeckOverrideOutcome::ClearTriggerShift { label: clear_lbl })
                }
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
    configured_speaker: Option<u8>,
    configured_headphone: Option<u8>,
    configured_mic: Option<u8>,
    configured_mic_muted: Option<bool>,
    configured_led_brightness: Option<u8>,
    endpoint: Arc<dyn AudioEndpointController>,
}

impl HardwareDeck {
    pub fn new(endpoint: Arc<dyn AudioEndpointController>) -> Self {
        let mut state = HardwareDeckState::default();
        // HW-007: sanitize endpoint volume finiteness and [0.0, 1.0] range on construction.
        if let Ok(v) = endpoint.get_master_volume_scalar()
            && v.is_finite()
        {
            state.system_master_volume = v.clamp(0.0, 1.0);
        }
        if let Ok(m) = endpoint.get_mute() {
            state.system_master_muted = m;
        }
        Self {
            state,
            configured_speaker: None,
            configured_headphone: None,
            configured_mic: None,
            configured_mic_muted: None,
            configured_led_brightness: None,
            endpoint,
        }
    }

    pub fn state(&self) -> &HardwareDeckState {
        &self.state
    }

    pub fn set_system_volume(&mut self, level: f32) -> Result<(), CoreError> {
        // HW-007: check finiteness BEFORE clamp (+Inf.clamp(0, 1) == 1.0 would blast OS volume to 100%!).
        if !level.is_finite() {
            return Err(CoreError::InvalidInput(
                "system master volume must be finite in 0.0..=1.0".into(),
            ));
        }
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

    /// Updates only explicitly specified controller audio/LED controls while preserving prior
    /// configured fields and leaving never-configured fields as `None` (`HW-007`, `BUG-021`).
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
            self.configured_speaker = Some(s);
        }
        if let Some(h) = headphone {
            let clamped = h.min(127);
            self.state.headphone_volume = clamped;
            self.configured_headphone = Some(clamped);
        }
        if let Some(m) = mic {
            let clamped = m.min(64);
            self.state.mic_volume = clamped;
            self.configured_mic = Some(clamped);
        }
        if let Some(mm) = mic_muted {
            self.state.mic_muted = mm;
            self.configured_mic_muted = Some(mm);
        }
        if let Some(lb) = led_brightness {
            let clamped = lb.min(2);
            self.state.led_brightness = clamped;
            self.configured_led_brightness = Some(clamped);
        }

        let mut cmd = OutputCommand::new();
        cmd.allow_unofficial_triggers = false;
        cmd.speaker_volume = self.configured_speaker;
        cmd.headphone_volume = self.configured_headphone;
        cmd.mic_volume = self.configured_mic;
        if let Some(mm) = self.configured_mic_muted {
            cmd.mute_led = Some(if mm {
                MuteLedMode::On
            } else {
                MuteLedMode::Off
            });
            // HW-007: assert physical hardware mic mute bit (0x10) alongside mute LED!
            cmd.mute_control = Some(if mm {
                mute_control::MIC_MUTE
            } else {
                mute_control::NONE
            });
        }
        if let Some(lb) = self.configured_led_brightness {
            cmd.led_brightness = match lb {
                1 => LedBrightness::Medium,
                2 => LedBrightness::Low,
                _ => LedBrightness::High,
            };
            cmd.explicit_led_brightness = true;
        }
        cmd
    }
}
