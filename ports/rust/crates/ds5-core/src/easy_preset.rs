//! Atomic Simple-mode Easy presets, strictly official safe trigger scaling (`PROTO-035`),
//! Eco dimming/power reduction & safe legacy migration (`BUG-020`), and Feel Playground.

use std::path::{Path, PathBuf};

use ds5_audio::{HapticsConfig, HapticsMode};
use ds5_protocol::constants::LedBrightness;
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use serde::{Deserialize, Serialize};

use crate::arbiter::TRIGGER_GEAR_SAFE_THRESHOLD;
use crate::config::{
    BoundedReadOutcome, DesktopPrefs, EasyModeState, EasyPresetId, MAX_CONFIG_BYTES,
    MAX_CONFIG_JSON_DEPTH, atomic_write_json_file, check_json_depth_iterative,
    check_raw_json_depth, read_bounded_json_classified, try_quarantine_corrupt_file,
};
use crate::error::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaygroundSensation {
    /// 1-click Instant Feel Tour: 6s safe dual-trigger (L2 Feedback + R2 Weapon) + haptic pulse (`QW-UI-01`).
    InstantFeelTour,
    Weapon,
    BowRamp,
    AbsBrake,
    RainVcm,
    Stop,
}

/// Consistent Feel Playground execution outcome with accurate L2/R2 deferral reporting (`UX-004`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaygroundOutcome {
    pub applied: bool,
    pub l2_deferred: bool,
    pub r2_deferred: bool,
    pub reason: String,
}

/// Evaluate trigger-pull gear safety for Feel Playground / Instant Feel Tour (`HW-001`, `BUG-020`).
pub fn evaluate_playground_safety(
    sensation: PlaygroundSensation,
    input: &InputState,
    yield_active: bool,
    connected: bool,
) -> PlaygroundOutcome {
    // BUG-020: Stop is always permitted (even during yield or disconnect) so active playground layers clear cleanly.
    if sensation == PlaygroundSensation::Stop {
        return PlaygroundOutcome {
            applied: true,
            l2_deferred: false,
            r2_deferred: false,
            reason: "stopped".into(),
        };
    }
    if !connected {
        return PlaygroundOutcome {
            applied: false,
            l2_deferred: false,
            r2_deferred: false,
            reason: "disconnected".into(),
        };
    }
    if yield_active {
        return PlaygroundOutcome {
            applied: false,
            l2_deferred: false,
            r2_deferred: false,
            reason: "yield_active".into(),
        };
    }
    let l2_def = input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD;
    let r2_def = input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD;
    if l2_def || r2_def {
        let reason = match (l2_def, r2_def) {
            (true, true) => "trigger_deferred",
            (true, false) => "l2_deferred",
            (false, true) => "r2_deferred",
            (false, false) => "ok",
        };
        return PlaygroundOutcome {
            applied: false,
            l2_deferred: l2_def,
            r2_deferred: r2_def,
            reason: reason.into(),
        };
    }
    PlaygroundOutcome {
        applied: true,
        l2_deferred: false,
        r2_deferred: false,
        reason: "ok".into(),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EasyPresetOutput {
    pub preset: EasyPresetId,
    pub label: String,
    pub command: OutputCommand,
    pub haptics_config: HapticsConfig,
    pub eco_mode: bool,
}

fn scale_force(raw: u8, factor: f64) -> u8 {
    if raw == 0 {
        0
    } else {
        (f64::from(raw) * factor).round().clamp(1.0, 8.0) as u8
    }
}

/// Scales an official `TriggerEffect` by `0..=100%` (`0% -> Off`; ALWAYS rejects unofficial
/// `Bow`/`Galloping`/`Machine` variants even when zero-force/zero-frequency, `PROTO-035`).
pub fn scale_trigger_effect(
    effect: &TriggerEffect,
    strength_pct: u8,
) -> Result<TriggerEffect, CoreError> {
    if strength_pct > 100 {
        return Err(CoreError::InvalidInput(
            "strength_pct must be in 0..=100".into(),
        ));
    }
    if effect.mode.is_unofficial() {
        let opcode = match effect.mode {
            TriggerMode::Bow => 0x22,
            TriggerMode::Galloping => 0x23,
            TriggerMode::Machine => 0x27,
            _ => 0xFF,
        };
        return Err(CoreError::Protocol(
            ds5_protocol::ProtocolError::UnsafeTriggerOpcode {
                opcode,
                reason: "Easy Mode strictly rejects unofficial trigger modes",
            },
        ));
    }
    effect.encode(false)?;
    if strength_pct == 0 || effect.mode == TriggerMode::Off {
        return Ok(TriggerEffect::off());
    }
    let factor = f64::from(strength_pct) / 100.0;
    let mut scaled = effect.clone();
    if matches!(scaled.mode, TriggerMode::Feedback | TriggerMode::Vibration)
        && let Some(zones) = scaled.zones
    {
        let mut new_zones = [0u8; 10];
        for (dst, &z) in new_zones.iter_mut().zip(zones.iter()) {
            *dst = scale_force(z, factor);
        }
        scaled.zones = Some(new_zones);
    } else {
        scaled.strength = scale_force(scaled.strength, factor);
    }
    scaled.encode(false)?;
    Ok(scaled)
}

pub fn playground_command(sensation: PlaygroundSensation) -> OutputCommand {
    let mut cmd = OutputCommand::new();
    cmd.allow_unofficial_triggers = false;
    match sensation {
        PlaygroundSensation::InstantFeelTour => {
            cmd.left_trigger = Some(TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 4,
                ..TriggerEffect::off()
            });
            cmd.right_trigger = Some(TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 5,
                strength: 6,
                ..TriggerEffect::off()
            });
            cmd.motor_left = 55;
            cmd.motor_right = 75;
            cmd.enable_rumble = true;
            cmd.preserve_audio_haptics = Some(true);
        }
        PlaygroundSensation::Weapon => {
            cmd.left_trigger = Some(TriggerEffect {
                mode: TriggerMode::Feedback,
                position: 2,
                strength: 4,
                ..TriggerEffect::off()
            });
            cmd.right_trigger = Some(TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 5,
                strength: 7,
                ..TriggerEffect::off()
            });
        }
        PlaygroundSensation::BowRamp => {
            let eff = TriggerEffect {
                mode: TriggerMode::Feedback,
                zones: Some([1, 2, 3, 4, 5, 6, 7, 8, 8, 8]),
                ..TriggerEffect::off()
            };
            cmd.left_trigger = Some(eff.clone());
            cmd.right_trigger = Some(eff);
        }
        PlaygroundSensation::AbsBrake => {
            let eff = TriggerEffect {
                mode: TriggerMode::Vibration,
                position: 3,
                strength: 6,
                frequency: 30,
                ..TriggerEffect::off()
            };
            cmd.left_trigger = Some(eff.clone());
            cmd.right_trigger = Some(eff);
        }
        PlaygroundSensation::RainVcm => {
            cmd.left_trigger = Some(TriggerEffect::off());
            cmd.right_trigger = Some(TriggerEffect::off());
            cmd.motor_left = 40;
            cmd.motor_right = 65;
            cmd.enable_rumble = true;
        }
        PlaygroundSensation::Stop => {
            cmd.left_trigger = Some(TriggerEffect::off());
            cmd.right_trigger = Some(TriggerEffect::off());
            cmd.enable_rumble = false;
        }
    }
    cmd
}

enum EasyLoadStatus {
    Loaded(EasyModeState),
    NotFound,
    QuarantinedCorrupt,
    LockedOrRefused,
}

fn parse_easy_json(txt: &str) -> Option<EasyModeState> {
    let clean = txt.strip_prefix('\u{feff}').unwrap_or(txt);
    check_raw_json_depth(clean, MAX_CONFIG_JSON_DEPTH).ok()?;
    let mut val: serde_json::Value = serde_json::from_str(clean).ok()?;
    check_json_depth_iterative(&val, MAX_CONFIG_JSON_DEPTH).ok()?;
    let obj = val.as_object_mut()?;
    let mut target = if let Some(inner) = obj.get("easy_mode").and_then(|v| v.as_object()) {
        let mut merged = inner.clone();
        if let Some(dp) = obj.get("desktop_prefs")
            && !merged.contains_key("desktop_prefs")
        {
            merged.insert("desktop_prefs".into(), dp.clone());
        }
        merged
    } else {
        obj.clone()
    };
    if !target.contains_key("preset")
        && let Some(raw_p) = target.get("easy_preset").and_then(|v| v.as_str())
    {
        let mapped = match raw_p.trim().to_ascii_lowercase().as_str() {
            "shooter" | "fps" => "fps",
            "racing" | "race" => "race",
            "story" | "cinema" => "story",
            "eco" | "battery" => "eco",
            _ => "auto",
        };
        target.insert("preset".into(), serde_json::Value::String(mapped.into()));
    }
    let mut state =
        serde_json::from_value::<EasyModeState>(serde_json::Value::Object(target)).ok()?;
    if state
        .desktop_prefs
        .ui_open_mode
        .eq_ignore_ascii_case("app_window")
    {
        state.desktop_prefs.ui_open_mode = "window".to_string();
    } else if state
        .desktop_prefs
        .ui_open_mode
        .eq_ignore_ascii_case("browser")
    {
        state.desktop_prefs.ui_open_mode = "native".to_string();
    }
    if state.desktop_prefs.validate().is_err() {
        state.desktop_prefs = DesktopPrefs::default();
    }
    state.validate().ok()?;
    Some(state)
}

fn load_easy_path(p: &Path) -> EasyLoadStatus {
    match read_bounded_json_classified(p, MAX_CONFIG_BYTES) {
        BoundedReadOutcome::NotFound => EasyLoadStatus::NotFound,
        BoundedReadOutcome::LockedOrIo(_) | BoundedReadOutcome::RefusedSafety => {
            EasyLoadStatus::LockedOrRefused
        }
        BoundedReadOutcome::Corrupt(_) => {
            let _ = try_quarantine_corrupt_file(p);
            EasyLoadStatus::QuarantinedCorrupt
        }
        BoundedReadOutcome::Text(txt) => {
            if let Some(st) = parse_easy_json(&txt) {
                EasyLoadStatus::Loaded(st)
            } else {
                let _ = try_quarantine_corrupt_file(p);
                EasyLoadStatus::QuarantinedCorrupt
            }
        }
    }
}

pub struct EasyPresetController {
    state: EasyModeState,
    prefs_path: Option<PathBuf>,
}

impl EasyPresetController {
    pub fn load_or_default(prefs_path: Option<PathBuf>) -> Self {
        Self::load_with_legacy_migration(prefs_path, None)
    }

    pub fn load_with_legacy_migration(
        prefs_path: Option<PathBuf>,
        legacy_root_path: Option<&Path>,
    ) -> Self {
        let state = if let Some(ref primary) = prefs_path {
            match load_easy_path(primary) {
                EasyLoadStatus::Loaded(st) => st,
                // BUG-020: ONLY fall back to legacy easy_prefs.json when primary is genuinely NotFound!
                // Never resurrect stale legacy prefs over a locked, symlink-refused, or corrupt primary file.
                EasyLoadStatus::NotFound => {
                    if let Some(legacy) = legacy_root_path
                        && let EasyLoadStatus::Loaded(migrated) = load_easy_path(legacy)
                    {
                        if let Ok(json) = serde_json::to_string_pretty(&migrated) {
                            let _ = atomic_write_json_file(primary, &json);
                        }
                        migrated
                    } else {
                        EasyModeState::default()
                    }
                }
                EasyLoadStatus::QuarantinedCorrupt | EasyLoadStatus::LockedOrRefused => {
                    EasyModeState::default()
                }
            }
        } else {
            EasyModeState::default()
        };
        Self { state, prefs_path }
    }

    pub fn snapshot(&self) -> EasyModeState {
        let mut s = self.state.clone();
        s.trigger_strength_pct = s.trigger_strength_pct.min(100);
        s.haptics_strength_pct = s.haptics_strength_pct.min(100);
        s
    }

    pub fn set_state(&mut self, next: EasyModeState) -> Result<EasyPresetOutput, CoreError> {
        next.validate()?;
        let prev = self.state.clone();
        self.state = next;
        if let Err(err) = self.persist_strict() {
            self.state = prev;
            return Err(err);
        }
        self.compute_output()
    }

    pub fn set_preset(&mut self, preset: EasyPresetId) -> Result<EasyPresetOutput, CoreError> {
        let prev = self.state.preset;
        self.state.preset = preset;
        if let Err(err) = self.persist_strict() {
            self.state.preset = prev;
            return Err(err);
        }
        self.compute_output()
    }

    pub fn cycle_preset(&mut self) -> Result<EasyPresetOutput, CoreError> {
        let prev = self.state.preset;
        self.state.preset = self.state.preset.next();
        if let Err(err) = self.persist_strict() {
            self.state.preset = prev;
            return Err(err);
        }
        self.compute_output()
    }

    pub fn compute_output(&self) -> Result<EasyPresetOutput, CoreError> {
        let (lt, rt, rgb, mode, crossover, duck, transient, eco) = match self.state.preset {
            EasyPresetId::Auto => (
                TriggerEffect::off(),
                TriggerEffect::off(),
                [0, 180, 216],
                HapticsMode::Standard,
                160.0,
                0.0,
                0.5,
                false,
            ),
            EasyPresetId::Fps => (
                TriggerEffect {
                    mode: TriggerMode::Feedback,
                    position: 2,
                    strength: 4,
                    ..TriggerEffect::off()
                },
                TriggerEffect {
                    mode: TriggerMode::Weapon,
                    position: 2,
                    end_position: 5,
                    strength: 7,
                    ..TriggerEffect::off()
                },
                [230, 57, 70],
                HapticsMode::TransientCenterDuck,
                180.0,
                0.65,
                1.4,
                false,
            ),
            EasyPresetId::Race => (
                TriggerEffect {
                    mode: TriggerMode::Feedback,
                    zones: Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 8]),
                    ..TriggerEffect::off()
                },
                TriggerEffect {
                    mode: TriggerMode::Vibration,
                    position: 4,
                    strength: 6,
                    frequency: 28,
                    ..TriggerEffect::off()
                },
                [245, 158, 11],
                HapticsMode::Standard,
                120.0,
                0.0,
                0.4,
                false,
            ),
            EasyPresetId::Story => (
                TriggerEffect {
                    mode: TriggerMode::Feedback,
                    position: 2,
                    strength: 4,
                    ..TriggerEffect::off()
                },
                TriggerEffect {
                    mode: TriggerMode::Weapon,
                    position: 2,
                    end_position: 6,
                    strength: 6,
                    ..TriggerEffect::off()
                },
                [147, 51, 234],
                HapticsMode::TransientCenterDuck,
                155.0,
                0.70,
                1.2,
                false,
            ),
            EasyPresetId::Eco => (
                TriggerEffect::off(),
                TriggerEffect::off(),
                [16, 185, 129],
                HapticsMode::Standard,
                160.0,
                0.0,
                0.0,
                true,
            ),
        };

        let scaled_l = scale_trigger_effect(&lt, self.state.trigger_strength_pct)?;
        let scaled_r = scale_trigger_effect(&rt, self.state.trigger_strength_pct)?;

        let mut command = OutputCommand::new();
        command.left_trigger = Some(scaled_l);
        command.right_trigger = Some(scaled_r);
        command.lightbar_rgb = Some(rgb);
        command.allow_unofficial_triggers = false;
        command.preserve_audio_haptics = Some(true);
        // BUG-020: wire EasyPresetId::Eco LED dimming and motor power reduction onto command.
        if eco {
            command.led_brightness = LedBrightness::Low;
            command.explicit_led_brightness = true;
            command.motor_power_reduction = Some(0x33);
        }

        let gain = if eco || self.state.haptics_strength_pct == 0 {
            0.0
        } else {
            (f64::from(self.state.haptics_strength_pct) / 100.0) * 1.5
        };

        let haptics_config = HapticsConfig {
            crossover_hz: crossover,
            haptics_gain: gain,
            audio_to_haptics_enabled: !eco && self.state.haptics_strength_pct > 0,
            haptics_mode: mode,
            center_duck_strength: duck,
            transient_boost: transient,
            ..HapticsConfig::default()
        };

        Ok(EasyPresetOutput {
            preset: self.state.preset,
            label: format!("easy_{}", self.state.preset.as_str()),
            command,
            haptics_config,
            eco_mode: eco,
        })
    }

    fn persist_strict(&self) -> Result<(), CoreError> {
        if let Some(ref path) = self.prefs_path {
            let json = serde_json::to_string_pretty(&self.state)
                .map_err(|e| CoreError::InvalidInput(format!("easy_prefs serialize: {e}")))?;
            atomic_write_json_file(path, &json)?;
        }
        Ok(())
    }
}
