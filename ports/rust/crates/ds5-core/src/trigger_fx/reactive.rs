//! Reactive ADS L2 -> R2 trigger resistance engine (hardens R2 break point while aiming with L2)
//! with Bluetooth minimum-interval rate guard and deferred config sync (HW-002).

use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};

use crate::arbiter::TRIGGER_GEAR_SAFE_THRESHOLD;

pub const DEFAULT_MIN_BT_INTERVAL_S: f64 = 0.060;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReactiveTriggerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ads_threshold")]
    pub ads_l2_threshold: u8,
    #[serde(default = "default_ads_strength")]
    pub r2_ads_strength: u8,
    #[serde(default = "default_hip_strength")]
    pub r2_hip_strength: u8,
    #[serde(default = "default_bt_interval")]
    pub min_bt_interval_s: f64,
}

fn default_ads_threshold() -> u8 {
    96
}
fn default_ads_strength() -> u8 {
    7
}
fn default_hip_strength() -> u8 {
    3
}
fn default_bt_interval() -> f64 {
    DEFAULT_MIN_BT_INTERVAL_S
}

impl Default for ReactiveTriggerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ads_l2_threshold: default_ads_threshold(),
            r2_ads_strength: default_ads_strength(),
            r2_hip_strength: default_hip_strength(),
            min_bt_interval_s: default_bt_interval(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReactiveEvalMeta {
    pub rate_limited: bool,
    pub pending_config_sync: bool,
}

#[derive(Debug, Default)]
pub struct ReactiveTriggerEngine {
    config: ReactiveTriggerConfig,
    ads_active: bool,
    pending_config_sync: bool,
    last_emit_ts: Option<f64>,
    last_emitted_strength: Option<u8>,
}

impl ReactiveTriggerEngine {
    pub fn new(config: ReactiveTriggerConfig) -> Self {
        Self {
            config,
            ads_active: false,
            pending_config_sync: false,
            last_emit_ts: None,
            last_emitted_strength: None,
        }
    }

    pub fn config(&self) -> ReactiveTriggerConfig {
        self.config.clone()
    }

    /// Apply sanitized reactive ADS configuration and arm deferred config sync (HW-002).
    pub fn reconfigure(&mut self, mut config: ReactiveTriggerConfig) {
        config.r2_ads_strength = config.r2_ads_strength.clamp(1, 8);
        config.r2_hip_strength = config.r2_hip_strength.min(8);
        if !config.min_bt_interval_s.is_finite() || config.min_bt_interval_s < 0.0 {
            config.min_bt_interval_s = DEFAULT_MIN_BT_INTERVAL_S;
        }
        if !config.enabled {
            self.ads_active = false;
        }
        self.config = config;
        self.pending_config_sync = true;
    }

    pub fn is_ads_active(&self) -> bool {
        self.ads_active
    }

    pub fn has_pending_config_sync(&self) -> bool {
        self.pending_config_sync
    }

    /// Evaluate reactive ADS state with Bluetooth minimum-interval rate limiting (HW-002).
    pub fn evaluate_timed(
        &mut self,
        input: &InputState,
        mode: ConnectionMode,
        now_s: f64,
    ) -> (Option<OutputCommand>, ReactiveEvalMeta) {
        let bt_guarded = mode == ConnectionMode::Bluetooth && self.config.min_bt_interval_s > 0.0;
        let rate_blocked = bt_guarded
            && self
                .last_emit_ts
                .is_some_and(|prev| (now_s - prev).max(0.0) < self.config.min_bt_interval_s);

        if !self.config.enabled {
            self.ads_active = false;
            if self.pending_config_sync {
                if input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD {
                    return (
                        None,
                        ReactiveEvalMeta {
                            rate_limited: false,
                            pending_config_sync: true,
                        },
                    );
                }
                if rate_blocked {
                    return (
                        None,
                        ReactiveEvalMeta {
                            rate_limited: true,
                            pending_config_sync: true,
                        },
                    );
                }
                self.pending_config_sync = false;
                self.last_emit_ts = Some(now_s);
                self.last_emitted_strength = Some(0);
                let mut off = OutputCommand::new();
                off.right_trigger = Some(TriggerEffect::off());
                off.allow_unofficial_triggers = false;
                return (
                    Some(off),
                    ReactiveEvalMeta {
                        rate_limited: false,
                        pending_config_sync: false,
                    },
                );
            }
            return (
                None,
                ReactiveEvalMeta {
                    rate_limited: false,
                    pending_config_sync: false,
                },
            );
        }

        let aimed = input.l2 >= self.config.ads_l2_threshold;
        self.ads_active = aimed;
        let desired_strength = if aimed {
            self.config.r2_ads_strength.clamp(1, 8)
        } else {
            self.config.r2_hip_strength.clamp(0, 8)
        };

        // Deferred config sync waits for R2 release (< 16) AND obeys BT min_bt_interval_s (HW-002).
        if self.pending_config_sync && input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD {
            return (
                None,
                ReactiveEvalMeta {
                    rate_limited: false,
                    pending_config_sync: true,
                },
            );
        }

        let changed =
            self.last_emitted_strength != Some(desired_strength) || self.pending_config_sync;
        if changed && rate_blocked {
            return (
                None,
                ReactiveEvalMeta {
                    rate_limited: true,
                    pending_config_sync: self.pending_config_sync,
                },
            );
        }

        if changed {
            self.last_emit_ts = Some(now_s);
            self.last_emitted_strength = Some(desired_strength);
            self.pending_config_sync = false;
        }

        let mut cmd = OutputCommand::new();
        cmd.right_trigger = Some(if desired_strength == 0 {
            TriggerEffect::off()
        } else {
            TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 5,
                strength: desired_strength,
                ..TriggerEffect::off()
            }
        });
        cmd.allow_unofficial_triggers = false;
        (
            Some(cmd),
            ReactiveEvalMeta {
                rate_limited: false,
                pending_config_sync: false,
            },
        )
    }

    pub fn evaluate(&mut self, input: &InputState) -> Option<OutputCommand> {
        self.evaluate_timed(input, ConnectionMode::Usb, 0.0).0
    }
}
