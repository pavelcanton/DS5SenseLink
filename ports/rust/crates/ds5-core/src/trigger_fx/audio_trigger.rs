//! Opt-in Audio-to-Trigger (A2T) transient recoil synthesizer (official opcodes only,
//! exact fractional Bluetooth rate & inter-pulse spacing guard, `PROTO-023` & `BUG-021`).

use std::collections::VecDeque;

use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};

use crate::arbiter::TRIGGER_GEAR_SAFE_THRESHOLD;
use crate::error::CoreError;

const ADS_L2_THRESHOLD: u8 = 96;
const EMA_ALPHA: f64 = 0.12;
const USB_MAX_HZ: f64 = 30.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioTriggerTarget {
    #[default]
    R2,
    L2,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioTriggerStyle {
    #[default]
    RecoilKick,
    VibrationBurst,
    HeavyWall,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioTriggerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub target: AudioTriggerTarget,
    #[serde(default)]
    pub effect_style: AudioTriggerStyle,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_delta")]
    pub transient_delta: f64,
    #[serde(default = "default_strength")]
    pub strength: u8,
    #[serde(default = "default_cooldown_ms")]
    pub cooldown_ms: u32,
    #[serde(default = "default_pulse_ms")]
    pub pulse_ms: u32,
    #[serde(default = "default_bt_hz")]
    pub bt_max_hz: f64,
    #[serde(default = "default_true")]
    pub release_safe_gate: bool,
    #[serde(default)]
    pub require_ads_l2: bool,
}

fn default_threshold() -> f64 {
    0.35
}
fn default_delta() -> f64 {
    0.12
}
fn default_strength() -> u8 {
    6
}
fn default_cooldown_ms() -> u32 {
    160
}
fn default_pulse_ms() -> u32 {
    220
}
fn default_bt_hz() -> f64 {
    10.0
}
fn default_true() -> bool {
    true
}

impl Default for AudioTriggerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target: AudioTriggerTarget::R2,
            effect_style: AudioTriggerStyle::RecoilKick,
            threshold: default_threshold(),
            transient_delta: default_delta(),
            strength: default_strength(),
            cooldown_ms: default_cooldown_ms(),
            pulse_ms: default_pulse_ms(),
            bt_max_hz: default_bt_hz(),
            release_safe_gate: true,
            require_ads_l2: false,
        }
    }
}

impl AudioTriggerConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        if !self.threshold.is_finite() || !(0.05..=0.95).contains(&self.threshold) {
            return Err(CoreError::InvalidInput("A2T threshold out of range".into()));
        }
        if !self.transient_delta.is_finite() || !(0.0..=0.8).contains(&self.transient_delta) {
            return Err(CoreError::InvalidInput(
                "A2T transient_delta out of range".into(),
            ));
        }
        if !(1..=8).contains(&self.strength) {
            return Err(CoreError::InvalidInput("A2T strength must be 1..=8".into()));
        }
        if !(50..=2000).contains(&self.cooldown_ms) || !(60..=1000).contains(&self.pulse_ms) {
            return Err(CoreError::InvalidInput(
                "A2T cooldown_ms or pulse_ms out of range".into(),
            ));
        }
        if !self.bt_max_hz.is_finite() || !(1.0..=10.0).contains(&self.bt_max_hz) {
            return Err(CoreError::InvalidInput(
                "A2T bt_max_hz must be in 1.0..=10.0".into(),
            ));
        }
        if self.target == AudioTriggerTarget::L2 && self.require_ads_l2 && self.release_safe_gate {
            return Err(CoreError::InvalidInput(
                "target=l2 cannot combine require_ads_l2 with release_safe_gate".into(),
            ));
        }
        Ok(())
    }
}

pub struct AudioTriggerEngine {
    config: AudioTriggerConfig,
    ema_floor: f64,
    last_fire_s: Option<f64>,
    last_seen_now_s: Option<f64>,
    fire_timestamps: VecDeque<f64>,
    fire_count: u64,
}

impl AudioTriggerEngine {
    pub fn new(config: AudioTriggerConfig) -> Result<Self, CoreError> {
        config.validate()?;
        Ok(Self {
            config,
            ema_floor: 0.0,
            last_fire_s: None,
            last_seen_now_s: None,
            fire_timestamps: VecDeque::with_capacity(64),
            fire_count: 0,
        })
    }

    pub fn config(&self) -> &AudioTriggerConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: AudioTriggerConfig) -> Result<(), CoreError> {
        config.validate()?;
        self.config = config;
        Ok(())
    }

    pub fn fire_count(&self) -> u64 {
        self.fire_count
    }

    pub fn ema_floor(&self) -> f32 {
        self.ema_floor as f32
    }

    /// Evaluate audio peak envelope and optionally emit an official-only recoil `OutputCommand` + TTL.
    pub fn evaluate(
        &mut self,
        audio_peak: f32,
        input: &InputState,
        mode: ConnectionMode,
        now_s: f64,
    ) -> Option<(OutputCommand, f64)> {
        // BUG-021 / PROTO-023: reject non-finite or backward now_s BEFORE mutating EMA or rate-limiter queues.
        if !self.config.enabled
            || !audio_peak.is_finite()
            || !now_s.is_finite()
            || self.last_seen_now_s.is_some_and(|prev| now_s < prev)
        {
            return None;
        }
        self.last_seen_now_s = Some(now_s);

        let level = f64::from(audio_peak.clamp(0.0, 1.0));
        let delta = level - self.ema_floor;
        self.ema_floor += EMA_ALPHA * (level - self.ema_floor);

        if level < self.config.threshold || delta < self.config.transient_delta {
            return None;
        }
        if self.config.require_ads_l2 && input.l2 < ADS_L2_THRESHOLD {
            return None;
        }

        let max_hz = match mode {
            ConnectionMode::Bluetooth => self.config.bt_max_hz,
            ConnectionMode::Usb | ConnectionMode::Mock => USB_MAX_HZ,
        };
        let cooldown_s = f64::from(self.config.cooldown_ms) / 1000.0;
        // PROTO-023: enforce minimum inter-pulse spacing (1.0 / max_hz) so cooldown_ms=50 cannot
        // emit 20 Hz bursts over Bluetooth when bt_max_hz <= 10.0.
        let min_spacing_s = cooldown_s.max(1.0 / max_hz);
        if self
            .last_fire_s
            .is_some_and(|last| now_s - last < min_spacing_s)
        {
            return None;
        }

        // Sliding 1.0-second transport rate guard using exact floor budget (fixes fractional bt_max_hz off-by-one).
        while self
            .fire_timestamps
            .front()
            .is_some_and(|&ts| now_s - ts > 1.0)
        {
            self.fire_timestamps.pop_front();
        }
        let max_per_sec = (max_hz.floor() as usize).max(1);
        if self.fire_timestamps.len() >= max_per_sec {
            return None;
        }

        let eff = match self.config.effect_style {
            AudioTriggerStyle::RecoilKick => TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 5,
                strength: self.config.strength,
                ..TriggerEffect::off()
            },
            AudioTriggerStyle::VibrationBurst => TriggerEffect {
                mode: TriggerMode::Vibration,
                position: 2,
                strength: self.config.strength,
                frequency: 36,
                ..TriggerEffect::off()
            },
            AudioTriggerStyle::HeavyWall => TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: self.config.strength,
                ..TriggerEffect::off()
            },
        };

        let mut cmd = OutputCommand::new();
        cmd.allow_unofficial_triggers = false;
        let apply_l2 = matches!(
            self.config.target,
            AudioTriggerTarget::L2 | AudioTriggerTarget::Both
        ) && (!self.config.release_safe_gate
            || input.l2 < TRIGGER_GEAR_SAFE_THRESHOLD);
        let apply_r2 = matches!(
            self.config.target,
            AudioTriggerTarget::R2 | AudioTriggerTarget::Both
        ) && (!self.config.release_safe_gate
            || input.r2 < TRIGGER_GEAR_SAFE_THRESHOLD);

        if !apply_l2 && !apply_r2 {
            return None;
        }
        if apply_l2 {
            cmd.left_trigger = Some(eff.clone());
        }
        if apply_r2 {
            cmd.right_trigger = Some(eff);
        }

        self.last_fire_s = Some(now_s);
        self.fire_timestamps.push_back(now_s);
        self.fire_count = self.fire_count.saturating_add(1);
        let ttl_s = f64::from(self.config.pulse_ms) / 1000.0;
        Some((cmd, ttl_s))
    }
}
