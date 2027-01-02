//! 6-level deterministic trigger/output priority arbiter and gear-safe R2/L2 deferred gate
//! (`HW-001`, `BUG-018`, `PROTO-014`, `PROTO-018..020`, `MATH-018`).

use std::collections::BTreeMap;

use ds5_protocol::constants::LedBrightness;
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerSide};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, is_disallowed_text_char};

/// R2/L2 mid-pull threshold above which sudden trigger gear mode shifts are deferred.
pub const TRIGGER_GEAR_SAFE_THRESHOLD: u8 = 16;

const TRANSIENT_MANUAL_LAB_LABELS: &[&str] = &[
    "panic_reset",
    "actuator_bench",
    "playground",
    "hardware_deck",
    "replay",
];

/// 6-level arbitration precedence (lowest -> highest).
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

/// Merges all 22 `OutputCommand` fields from `overlay` onto `base`, scoping `allow_unofficial_triggers`
/// strictly to layers whose trigger actually wins (`PROTO-020`).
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
        out.lightbar_fade_out = overlay.lightbar_fade_out;
    } else if overlay.lightbar_fade_out {
        out.lightbar_fade_out = true;
    }
    if overlay.player_leds.is_some() {
        out.player_leds = overlay.player_leds;
        out.player_leds_instant = overlay.player_leds_instant;
    }
    if overlay.explicit_led_brightness || overlay.led_brightness != LedBrightness::High {
        out.led_brightness = overlay.led_brightness;
        out.explicit_led_brightness =
            overlay.explicit_led_brightness || overlay.led_brightness != LedBrightness::High;
    }
    if overlay.mute_led.is_some() {
        out.mute_led = overlay.mute_led;
    }
    if overlay.mute_control.is_some() {
        out.mute_control = overlay.mute_control;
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
    if overlay.haptic_lpf.is_some() {
        out.haptic_lpf = overlay.haptic_lpf;
    }
    if overlay.preserve_audio_haptics.is_some() {
        out.preserve_audio_haptics = overlay.preserve_audio_haptics;
    }

    // PROTO-020: Scope allow_unofficial_triggers strictly to the owning layer of each winning trigger.
    let (win_l_unoff, l_owner_allows) = if let Some(ref lt) = overlay.left_trigger {
        (lt.mode.is_unofficial(), overlay.allow_unofficial_triggers)
    } else if let Some(ref lt) = base.left_trigger {
        (lt.mode.is_unofficial(), base.allow_unofficial_triggers)
    } else {
        (false, true)
    };
    let (win_r_unoff, r_owner_allows) = if let Some(ref rt) = overlay.right_trigger {
        (rt.mode.is_unofficial(), overlay.allow_unofficial_triggers)
    } else if let Some(ref rt) = base.right_trigger {
        (rt.mode.is_unofficial(), base.allow_unofficial_triggers)
    } else {
        (false, true)
    };
    let left_ok = !win_l_unoff || l_owner_allows;
    let right_ok = !win_r_unoff || r_owner_allows;
    out.allow_unofficial_triggers = left_ok && right_ok && (win_l_unoff || win_r_unoff);
    out
}

fn validate_command_firewall(source: PrioritySource, cmd: &OutputCommand) -> Result<(), CoreError> {
    // PROTO-018 / BUG-018: always enforce OutputCommand::validate() (player_leds <= 0x1F, volumes, triggers)
    // before accepting any layer into arbiter slots.
    cmd.validate()?;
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
    // BUG-018: count Unicode scalar values rather than UTF-8 byte length so 65-80 char Cyrillic/CJK names pass.
    if label.chars().count() > 128 {
        return Err(CoreError::InvalidInput(
            "arbiter label exceeds 128 chars".into(),
        ));
    }
    if label.chars().any(is_disallowed_text_char) {
        return Err(CoreError::InvalidInput(
            "arbiter label must not contain control or BiDi chars".into(),
        ));
    }
    Ok(label.to_string())
}

fn compute_expiry(
    source: PrioritySource,
    ttl_seconds: Option<f64>,
    now_s: f64,
) -> Result<Option<f64>, CoreError> {
    match (source, ttl_seconds) {
        (PrioritySource::Default, _) | (_, None) => Ok(None),
        (_, Some(ttl)) => {
            if !ttl.is_finite() || ttl < 0.0 {
                return Err(CoreError::InvalidInput(
                    "ttl_seconds must be finite >= 0".into(),
                ));
            }
            if ttl == 0.0 {
                return Ok(Some(now_s));
            }
            let mut exp = now_s + ttl;
            // MATH-018: prevent positive TTL from collapsing to now_s at large float magnitudes.
            if exp <= now_s {
                exp = now_s.next_up();
            }
            if !exp.is_finite() {
                return Err(CoreError::InvalidInput(
                    "now_s + ttl_seconds overflows finite f64".into(),
                ));
            }
            Ok(Some(exp))
        }
    }
}

/// Deterministic 6-level priority arbiter with TTL expiry, restore-previous, and gear-safe R2/L2 gate.
pub struct CommandArbiter {
    slots: BTreeMap<PrioritySource, ArbitrationSlot>,
    restore_slots: BTreeMap<PrioritySource, ArbitrationSlot>,
    committed_l2: Option<TriggerEffect>,
    committed_r2: Option<TriggerEffect>,
    /// Dedicated R2-only Reactive ADS overlay at `GameProfile` precedence (`BUG-022`: never wipes GameProfile L2/RGB).
    reactive_r2: Option<TriggerEffect>,
    /// Dedicated mixer/LED-brightness/haptic-LPF HardwareDeck overlay (`BUG-022`: never touches ManualLab triggers or Panic Reset).
    audio_deck_overlay: Option<OutputCommand>,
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
            reactive_r2: None,
            audio_deck_overlay: None,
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
        let expires_at = compute_expiry(source, ttl_seconds, now_s)?;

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

    /// Incrementally merge `delta` onto an active non-expired `source` layer (`PROTO-014` for DSX UDP).
    pub fn merge_layer(
        &mut self,
        source: PrioritySource,
        mut delta: OutputCommand,
        label: &str,
        ttl_seconds: Option<f64>,
        now_s: f64,
    ) -> Result<(), CoreError> {
        if !now_s.is_finite() {
            return Err(CoreError::InvalidInput("now_s must be finite".into()));
        }
        if source == PrioritySource::AudioTrigger {
            delta.allow_unofficial_triggers = false;
        }
        validate_command_firewall(source, &delta)?;
        let _ = validate_label(label)?;
        let _ = compute_expiry(source, ttl_seconds, now_s)?;

        let combined = match self.active_slot(source, now_s) {
            Some(prev) => merge_output_commands(&prev.command, &delta),
            None => delta,
        };
        self.set_layer(source, combined, label, ttl_seconds, false, now_s)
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
            if source == PrioritySource::GameProfile {
                self.reactive_r2 = None;
            }
        }
    }

    /// Set or clear the official-only Reactive ADS R2 override at `GameProfile` precedence (`BUG-022`).
    pub fn set_reactive_r2(&mut self, effect: Option<TriggerEffect>) -> Result<(), CoreError> {
        if let Some(ref eff) = effect {
            eff.encode(false)?;
        }
        self.reactive_r2 = effect;
        Ok(())
    }

    /// Set or clear the mixer/LED-brightness HardwareDeck overlay (`BUG-022`), preserving any
    /// active hardware `haptic_lpf` policy on the overlay.
    pub fn set_audio_deck_overlay(&mut self, overlay: Option<OutputCommand>) -> Result<(), CoreError> {
        let prev_lpf = self.audio_deck_overlay.as_ref().and_then(|o| o.haptic_lpf);
        if let Some(mut cmd) = overlay {
            // Strictly strip any trigger/motor fields so audio deck NEVER affects triggers or rumble.
            cmd.left_trigger = None;
            cmd.right_trigger = None;
            cmd.motor_left = 0;
            cmd.motor_right = 0;
            cmd.enable_rumble = false;
            cmd.allow_unofficial_triggers = false;
            if cmd.haptic_lpf.is_none() {
                cmd.haptic_lpf = prev_lpf;
            }
            cmd.validate()?;
            self.audio_deck_overlay = Some(cmd);
        } else if let Some(lpf) = prev_lpf {
            let mut cmd = OutputCommand::new();
            cmd.allow_unofficial_triggers = false;
            cmd.haptic_lpf = Some(lpf);
            self.audio_deck_overlay = Some(cmd);
        } else {
            self.audio_deck_overlay = None;
        }
        Ok(())
    }

    /// Set or clear the hardware haptic low-pass filter (`haptic_lpf`) policy on the overlay
    /// without disturbing HardwareDeck audio/LED controls or trigger layers.
    pub fn set_haptic_lpf_override(&mut self, enabled: Option<bool>) {
        match (&mut self.audio_deck_overlay, enabled) {
            (Some(cmd), lpf) => {
                cmd.haptic_lpf = lpf;
            }
            (None, Some(lpf)) => {
                let mut cmd = OutputCommand::new();
                cmd.allow_unofficial_triggers = false;
                cmd.haptic_lpf = Some(lpf);
                self.audio_deck_overlay = Some(cmd);
            }
            (None, None) => {}
        }
    }

    /// Returns the non-expired manual `ManualLab` lightbar RGB if a non-transient manual command set it.
    pub fn active_manual_lightbar_rgb(&self, now_s: f64) -> Option<[u8; 3]> {
        let slot = self.slots.get(&PrioritySource::ManualLab)?;
        if TRANSIENT_MANUAL_LAB_LABELS.contains(&slot.label.as_str()) {
            return None;
        }
        if let Some(exp) = slot.expires_at
            && (!now_s.is_finite() || now_s >= exp)
        {
            return None;
        }
        slot.command.lightbar_rgb
    }

    pub fn has_slot_label(&self, source: PrioritySource, expected_label: &str) -> bool {
        self.slots
            .get(&source)
            .is_some_and(|s| s.label == expected_label)
    }

    /// Force-commits `TriggerEffect::off()` on both sides (`HW-001`, `BUG-018`) so waking from
    /// yield, `IdleDisarm`, suspend/resume, Panic Reset, or reconnect while `l2/r2 >= 16` ALWAYS
    /// defers non-`Off` resistance until physical trigger release.
    pub fn force_commit_disarmed(&mut self) {
        self.committed_l2 = Some(TriggerEffect::off());
        self.committed_r2 = Some(TriggerEffect::off());
    }

    pub fn clear_layer_if_label(&mut self, source: PrioritySource, expected_label: &str) -> bool {
        if source == PrioritySource::Default {
            return false;
        }
        let mut cleared = false;
        if self
            .slots
            .get(&source)
            .is_some_and(|s| s.label == expected_label)
        {
            self.slots.remove(&source);
            self.restore_slots.remove(&source);
            cleared = true;
        } else if self
            .restore_slots
            .get(&source)
            .is_some_and(|s| s.label == expected_label)
        {
            self.restore_slots.remove(&source);
            cleared = true;
        }
        cleared
    }

    pub fn clear_layer_if_prefix(&mut self, source: PrioritySource, prefix: &str) -> bool {
        if source == PrioritySource::Default {
            return false;
        }
        let mut cleared = false;
        if self
            .slots
            .get(&source)
            .is_some_and(|s| s.label.starts_with(prefix))
        {
            self.slots.remove(&source);
            self.restore_slots.remove(&source);
            cleared = true;
        } else if self
            .restore_slots
            .get(&source)
            .is_some_and(|s| s.label.starts_with(prefix))
        {
            self.restore_slots.remove(&source);
            cleared = true;
        }
        cleared
    }

    /// Update one side of the `ManualLab` trigger layer while preserving ONLY the opposite trigger
    /// side from a non-expired, non-transient `ManualLab` trigger curve (`BUG-018`).
    pub fn set_manual_trigger_side(
        &mut self,
        side: TriggerSide,
        effect: TriggerEffect,
        label: &str,
        ttl_seconds: Option<f64>,
        now_s: f64,
    ) -> Result<(), CoreError> {
        if !now_s.is_finite() {
            return Err(CoreError::InvalidInput("now_s must be finite".into()));
        }
        effect.encode(true)?;
        let _ = validate_label(label)?;
        let _ = compute_expiry(PrioritySource::ManualLab, ttl_seconds, now_s)?;

        let mut out = OutputCommand::new();
        if let Some(prev) = self.active_slot(PrioritySource::ManualLab, now_s)
            && !TRANSIENT_MANUAL_LAB_LABELS.contains(&prev.label.as_str())
        {
            out.left_trigger = prev.command.left_trigger;
            out.right_trigger = prev.command.right_trigger;
        }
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

    /// Fail-safe non-mutating resolution when `now_s` is `NaN`/`+Inf`/`-Inf` (`MATH-018`):
    /// never purges `self.slots` or `self.restore_slots`, and skips unverified finite-TTL layers
    /// so expired pulses are never frozen active.
    fn resolve_non_finite_readonly(&self) -> ResolvedArbitration {
        let mut active = Vec::with_capacity(6);
        for src in PrioritySource::ORDER_LOW_TO_HIGH {
            if let Some(slot) = self.slots.get(&src)
                && slot.expires_at.is_none()
            {
                active.push(slot.clone());
            }
        }
        self.compose_active_slots(&active)
    }

    fn compose_active_slots(&self, active: &[ArbitrationSlot]) -> ResolvedArbitration {
        let mut merged = OutputCommand::new();
        merged.allow_unofficial_triggers = false;
        let mut reactive_applied = false;

        for slot in active {
            if slot.source > PrioritySource::GameProfile && !reactive_applied {
                if let Some(ref rx_r2) = self.reactive_r2 {
                    let mut rx_cmd = OutputCommand::new();
                    rx_cmd.right_trigger = Some(rx_r2.clone());
                    rx_cmd.allow_unofficial_triggers = false;
                    merged = merge_output_commands(&merged, &rx_cmd);
                }
                reactive_applied = true;
            }
            merged = merge_output_commands(&merged, &slot.command);
        }
        if !reactive_applied
            && let Some(ref rx_r2) = self.reactive_r2
        {
            let mut rx_cmd = OutputCommand::new();
            rx_cmd.right_trigger = Some(rx_r2.clone());
            rx_cmd.allow_unofficial_triggers = false;
            merged = merge_output_commands(&merged, &rx_cmd);
        }

        if let Some(ref audio_ov) = self.audio_deck_overlay {
            merged = merge_output_commands(&merged, audio_ov);
        }

        let (mut active_source, mut label) = active
            .last()
            .map(|s| (s.source, s.label.clone()))
            .unwrap_or((PrioritySource::Default, "default".to_string()));
        let mut active_layers: Vec<PrioritySource> = active.iter().rev().map(|s| s.source).collect();

        if self.reactive_r2.is_some() {
            if !active_layers.contains(&PrioritySource::GameProfile) {
                let insert_pos = active_layers
                    .iter()
                    .position(|&s| s < PrioritySource::GameProfile)
                    .unwrap_or(active_layers.len());
                active_layers.insert(insert_pos, PrioritySource::GameProfile);
            }
            if active_source == PrioritySource::Default {
                active_source = PrioritySource::GameProfile;
                label = "reactive_ads".to_string();
            }
        }

        ResolvedArbitration {
            active_source,
            label,
            command: merged,
            active_layers,
            r2_deferred: false,
            l2_deferred: false,
        }
    }

    /// Resolve composited OutputCommand in 6-level priority order without trigger gating.
    pub fn resolve(&mut self, now_s: f64) -> ResolvedArbitration {
        if !now_s.is_finite() {
            return self.resolve_non_finite_readonly();
        }
        let mut active = Vec::with_capacity(6);
        for src in PrioritySource::ORDER_LOW_TO_HIGH {
            if let Some(slot) = self.active_slot(src, now_s) {
                active.push(slot);
            }
        }
        self.compose_active_slots(&active)
    }

    /// Resolve composited OutputCommand and apply the gear-safe release gate when R2/L2 is pulled
    /// (`>= 16`). Deferring sudden trigger transitions while pulled protects DualSense trigger gears.
    pub fn resolve_gear_safe(
        &mut self,
        now_s: f64,
        input: &InputState,
        release_safe_gate: bool,
    ) -> ResolvedArbitration {
        let valid_time = now_s.is_finite();
        let mut res = self.resolve(now_s);
        if !release_safe_gate {
            if valid_time {
                self.committed_l2 = res.command.left_trigger.clone();
                self.committed_r2 = res.command.right_trigger.clone();
            }
            return res;
        }

        if input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD && res.command.right_trigger != self.committed_r2
        {
            res.command.right_trigger = self
                .committed_r2
                .clone()
                .or_else(|| Some(TriggerEffect::off()));
            res.r2_deferred = true;
        } else if valid_time {
            self.committed_r2 = res.command.right_trigger.clone();
        }

        if input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD && res.command.left_trigger != self.committed_l2
        {
            res.command.left_trigger = self
                .committed_l2
                .clone()
                .or_else(|| Some(TriggerEffect::off()));
            res.l2_deferred = true;
        } else if valid_time {
            self.committed_l2 = res.command.left_trigger.clone();
        }

        // PROTO-019 / BUG-018: preserve allow_unofficial_triggers whenever a previously committed
        // unofficial trigger is retained by the gear-safe release gate.
        let l_unoff = res
            .command
            .left_trigger
            .as_ref()
            .is_some_and(|t| t.mode.is_unofficial());
        let r_unoff = res
            .command
            .right_trigger
            .as_ref()
            .is_some_and(|t| t.mode.is_unofficial());
        res.command.allow_unofficial_triggers = l_unoff || r_unoff;

        res
    }
}
