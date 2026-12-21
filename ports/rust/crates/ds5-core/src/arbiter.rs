//! 6-level deterministic trigger/output priority arbiter and gear-safe R2/L2 deferred gate.

use std::collections::BTreeMap;

use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerSide};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// R2/L2 mid-pull threshold above which sudden trigger gear mode shifts are deferred.
pub const TRIGGER_GEAR_SAFE_THRESHOLD: u8 = 16;

/// 6-level arbitration precedence (highest -> lowest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrioritySource {
    Default = 0,
    GameProfile = 1,
    AudioTrigger = 2,
    Telemetry = 3,
    ManualLab = 4,
    ModUdp = 5,
}

impl PrioritySource {
    pub const ORDER_LOW_TO_HIGH: [Self; 6] = [
        Self::Default,
        Self::GameProfile,
        Self::AudioTrigger,
        Self::Telemetry,
        Self::ManualLab,
        Self::ModUdp,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "DEFAULT",
            Self::GameProfile => "GAME_PROFILE",
            Self::AudioTrigger => "AUDIO_TRIGGER",
            Self::Telemetry => "TELEMETRY",
            Self::ManualLab => "MANUAL_LAB",
            Self::ModUdp => "MOD_UDP",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct ArbitrationSlot {
    source: PrioritySource,
    label: String,
    command: OutputCommand,
    expires_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedArbitration {
    pub active_source: PrioritySource,
    pub label: String,
    pub command: OutputCommand,
    pub active_layers: Vec<PrioritySource>,
    pub r2_deferred: bool,
    pub l2_deferred: bool,
}

/// Merges `overlay` onto `base` field-by-field (`Some` values override `base`).
pub fn merge_output_commands(base: &OutputCommand, overlay: &OutputCommand) -> OutputCommand {
    let mut out = base.clone();
    if overlay.motor_left > 0 || overlay.motor_right > 0 || overlay.enable_rumble {
        out.motor_left = overlay.motor_left;
        out.motor_right = overlay.motor_right;
        out.enable_rumble = overlay.enable_rumble;
    }
    if overlay.left_trigger.is_some() {
        out.left_trigger = overlay.left_trigger.clone();
    }
    if overlay.right_trigger.is_some() {
        out.right_trigger = overlay.right_trigger.clone();
    }
    if overlay.lightbar_rgb.is_some() {
        out.lightbar_rgb = overlay.lightbar_rgb;
    }
    if overlay.player_leds.is_some() {
        out.player_leds = overlay.player_leds;
    }
    if overlay.explicit_led_brightness {
        out.led_brightness = overlay.led_brightness;
        out.explicit_led_brightness = true;
    }
    if overlay.mute_led.is_some() {
        out.mute_led = overlay.mute_led;
    }
    if overlay.speaker_volume.is_some() {
        out.speaker_volume = overlay.speaker_volume;
    }
    if overlay.headphone_volume.is_some() {
        out.headphone_volume = overlay.headphone_volume;
    }
    if overlay.mic_volume.is_some() {
        out.mic_volume = overlay.mic_volume;
    }
    if overlay.audio_control.is_some() {
        out.audio_control = overlay.audio_control;
    }
    if overlay.audio_control2.is_some() {
        out.audio_control2 = overlay.audio_control2;
    }
    if overlay.motor_power_reduction.is_some() {
        out.motor_power_reduction = overlay.motor_power_reduction;
    }
    if overlay.preserve_audio_haptics.is_some() {
        out.preserve_audio_haptics = overlay.preserve_audio_haptics;
    }
    if overlay.allow_unofficial_triggers {
        out.allow_unofficial_triggers = true;
    }
    out
}

fn validate_command_firewall(source: PrioritySource, cmd: &OutputCommand) -> Result<(), CoreError> {
    let allow_unofficial = match source {
        // Audio-to-Trigger strictly permits official opcodes only.
        PrioritySource::AudioTrigger => false,
        _ => cmd.allow_unofficial_triggers,
    };
    if let Some(ref eff) = cmd.left_trigger {
        eff.encode(allow_unofficial)?;
    }
    if let Some(ref eff) = cmd.right_trigger {
        eff.encode(allow_unofficial)?;
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<String, CoreError> {
    if label.len() > 128 {
        return Err(CoreError::InvalidInput(
            "arbiter label exceeds 128 chars".into(),
        ));
    }
    if label.chars().any(|c| c.is_control()) {
        return Err(CoreError::InvalidInput(
            "arbiter label must not contain control chars".into(),
        ));
    }
    Ok(label.to_string())
}

/// Deterministic 6-level priority arbiter with TTL expiry, restore-previous, and gear-safe R2/L2 gate.
pub struct CommandArbiter {
    slots: BTreeMap<PrioritySource, ArbitrationSlot>,
    restore_slots: BTreeMap<PrioritySource, ArbitrationSlot>,
    committed_l2: Option<TriggerEffect>,
    committed_r2: Option<TriggerEffect>,
}

impl CommandArbiter {
    pub fn new(
        default_cmd: OutputCommand,
        default_label: impl Into<String>,
    ) -> Result<Self, CoreError> {
        validate_command_firewall(PrioritySource::Default, &default_cmd)?;
        let label = validate_label(&default_label.into())?;
        let mut slots = BTreeMap::new();
        slots.insert(
            PrioritySource::Default,
            ArbitrationSlot {
                source: PrioritySource::Default,
                label: if label.is_empty() {
                    "default".to_string()
                } else {
                    label
                },
                command: default_cmd,
                expires_at: None,
            },
        );
        Ok(Self {
            slots,
            restore_slots: BTreeMap::new(),
            committed_l2: None,
            committed_r2: None,
        })
    }

    pub fn set_layer(
        &mut self,
        source: PrioritySource,
        mut command: OutputCommand,
        label: &str,
        ttl_seconds: Option<f64>,
        restore_previous: bool,
        now_s: f64,
    ) -> Result<(), CoreError> {
        if !now_s.is_finite() {
            return Err(CoreError::InvalidInput("now_s must be finite".into()));
        }
        if source == PrioritySource::AudioTrigger {
            command.allow_unofficial_triggers = false;
        }
        validate_command_firewall(source, &command)?;
        let clean_label = validate_label(label)?;

        let expires_at = match (source, ttl_seconds) {
            (PrioritySource::Default, _) | (_, None) => None,
            (_, Some(ttl)) => {
                if !ttl.is_finite() || ttl < 0.0 {
                    return Err(CoreError::InvalidInput(
                        "ttl_seconds must be finite >= 0".into(),
                    ));
                }
                Some(now_s + ttl)
            }
        };

        if restore_previous && source != PrioritySource::Default && expires_at.is_some() {
            if let Some(saved) = self.restore_slots.get(&source)
                && saved.expires_at.is_some_and(|e| now_s >= e)
            {
                self.restore_slots.remove(&source);
            }
            if !self.restore_slots.contains_key(&source)
                && let Some(prev) = self.active_slot(source, now_s)
            {
                self.restore_slots.insert(source, prev);
            }
        } else {
            self.restore_slots.remove(&source);
        }

        self.slots.insert(
            source,
            ArbitrationSlot {
                source,
                label: if clean_label.is_empty() {
                    source.as_str().to_ascii_lowercase()
                } else {
                    clean_label
                },
                command,
                expires_at,
            },
        );
        Ok(())
    }

    pub fn select_default_profile(
        &mut self,
        command: OutputCommand,
        label: &str,
    ) -> Result<(), CoreError> {
        validate_command_firewall(PrioritySource::Default, &command)?;
        let clean_label = validate_label(label)?;
        self.slots.insert(
            PrioritySource::Default,
            ArbitrationSlot {
                source: PrioritySource::Default,
                label: if clean_label.is_empty() {
                    "default".to_string()
                } else {
                    clean_label
                },
                command,
                expires_at: None,
            },
        );
        self.slots.remove(&PrioritySource::ManualLab);
        self.restore_slots.remove(&PrioritySource::ManualLab);
        Ok(())
    }

    pub fn clear_layer(&mut self, source: PrioritySource) {
        if source != PrioritySource::Default {
            self.slots.remove(&source);
            self.restore_slots.remove(&source);
        }
    }

    /// Force-commits `TriggerEffect::off()` on both sides (used by atomic Panic Reset, BUG-018)
    /// so releasing a depressed trigger after Panic Reset never re-arms a deferred effect.
    pub fn force_commit_disarmed(&mut self) {
        self.committed_l2 = Some(TriggerEffect::off());
        self.committed_r2 = Some(TriggerEffect::off());
    }

    pub fn clear_layer_if_label(&mut self, source: PrioritySource, expected_label: &str) -> bool {
        if source == PrioritySource::Default {
            return false;
        }
        if self
            .slots
            .get(&source)
            .is_some_and(|s| s.label == expected_label)
        {
            self.slots.remove(&source);
            self.restore_slots.remove(&source);
            true
        } else {
            false
        }
    }

    pub fn clear_layer_if_prefix(&mut self, source: PrioritySource, prefix: &str) -> bool {
        if source == PrioritySource::Default {
            return false;
        }
        if self
            .slots
            .get(&source)
            .is_some_and(|s| s.label.starts_with(prefix))
        {
            self.slots.remove(&source);
            self.restore_slots.remove(&source);
            true
        } else {
            false
        }
    }

    /// Update one side of the `ManualLab` trigger layer while preserving the opposite side
    /// if a non-expired `ManualLab` layer is already active.
    pub fn set_manual_trigger_side(
        &mut self,
        side: TriggerSide,
        effect: TriggerEffect,
        label: &str,
        ttl_seconds: Option<f64>,
        now_s: f64,
    ) -> Result<(), CoreError> {
        let mut out = self
            .active_slot(PrioritySource::ManualLab, now_s)
            .map(|s| s.command)
            .unwrap_or_default();
        match side {
            TriggerSide::Left => out.left_trigger = Some(effect),
            TriggerSide::Right => out.right_trigger = Some(effect),
        }
        out.allow_unofficial_triggers = out
            .left_trigger
            .as_ref()
            .is_some_and(|t| t.mode.is_unofficial())
            || out
                .right_trigger
                .as_ref()
                .is_some_and(|t| t.mode.is_unofficial());
        self.set_layer(
            PrioritySource::ManualLab,
            out,
            label,
            ttl_seconds,
            false,
            now_s,
        )
    }

    fn active_slot(&mut self, source: PrioritySource, now_s: f64) -> Option<ArbitrationSlot> {
        let expired = self
            .slots
            .get(&source)
            .and_then(|s| s.expires_at)
            .is_some_and(|exp| now_s >= exp);
        if expired {
            self.slots.remove(&source);
            if let Some(prev) = self.restore_slots.remove(&source)
                && prev.expires_at.is_none_or(|exp| now_s < exp)
            {
                self.slots.insert(source, prev.clone());
                return Some(prev);
            }
            return None;
        }
        self.slots.get(&source).cloned()
    }

    /// Resolve composited OutputCommand in 6-level priority order without trigger gating.
    pub fn resolve(&mut self, now_s: f64) -> ResolvedArbitration {
        let mut active = Vec::with_capacity(6);
        for src in PrioritySource::ORDER_LOW_TO_HIGH {
            if let Some(slot) = self.active_slot(src, now_s) {
                active.push(slot);
            }
        }
        let mut merged = active
            .first()
            .map(|s| s.command.clone())
            .unwrap_or_default();
        for slot in active.iter().skip(1) {
            merged = merge_output_commands(&merged, &slot.command);
        }
        let (active_source, label) = active
            .last()
            .map(|s| (s.source, s.label.clone()))
            .unwrap_or((PrioritySource::Default, "default".to_string()));
        let active_layers = active.iter().rev().map(|s| s.source).collect();
        ResolvedArbitration {
            active_source,
            label,
            command: merged,
            active_layers,
            r2_deferred: false,
            l2_deferred: false,
        }
    }

    /// Resolve composited OutputCommand and apply the gear-safe release gate when R2/L2 is pulled
    /// (`>= 16`). Deferring sudden trigger transitions while pulled protects DualSense trigger gears.
    pub fn resolve_gear_safe(
        &mut self,
        now_s: f64,
        input: &InputState,
        release_safe_gate: bool,
    ) -> ResolvedArbitration {
        let mut res = self.resolve(now_s);
        if !release_safe_gate {
            self.committed_l2 = res.command.left_trigger.clone();
            self.committed_r2 = res.command.right_trigger.clone();
            return res;
        }

        if input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD && res.command.right_trigger != self.committed_r2
        {
            res.command.right_trigger = self.committed_r2.clone();
            res.r2_deferred = true;
        } else {
            self.committed_r2 = res.command.right_trigger.clone();
        }

        if input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD && res.command.left_trigger != self.committed_l2
        {
            res.command.left_trigger = self.committed_l2.clone();
            res.l2_deferred = true;
        } else {
            self.committed_l2 = res.command.left_trigger.clone();
        }

        res
    }
}
