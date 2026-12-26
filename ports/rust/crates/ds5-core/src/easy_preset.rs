//! Atomic Simple-mode Easy presets, strictly official safe trigger scaling, and Feel Playground.

use std::path::{Path, PathBuf};

use ds5_audio::{HapticsConfig, HapticsMode};
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use serde::{Deserialize, Serialize};

use crate::arbiter::TRIGGER_GEAR_SAFE_THRESHOLD;
use crate::config::{
    DesktopPrefs, EasyModeState, EasyPresetId, MAX_CONFIG_BYTES, atomic_write_json_file,
    quarantine_corrupt_file, read_bounded_json_file,
};
use crate::error::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaygroundSensation {
    /// 1-click Instant Feel Tour: 6s safe dual-trigger (L2 Feedback + R2 Weapon) + haptic pulse (QW-UI-01).
    InstantFeelTour,
    Weapon,
    BowRamp,
    AbsBrake,
    RainVcm,
    Stop,
}

/// Consistent Feel Playground execution outcome with accurate L2/R2 deferral reporting (UX-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaygroundOutcome {
    pub applied: bool,
    pub l2_deferred: bool,
    pub r2_deferred: bool,
    pub reason: String,
}

/// Evaluate trigger-pull gear safety for Feel Playground / Instant Feel Tour (HW-001, UX-004, QW-UI-01).
pub fn evaluate_playground_safety(
    sensation: PlaygroundSensation,
    input: &InputState,
    yield_active: bool,
    connected: bool,
) -> PlaygroundOutcome {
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
    if sensation == PlaygroundSensation::Stop {
        return PlaygroundOutcome {
            applied: true,
            l2_deferred: false,
            r2_deferred: false,
            reason: "stopped".into(),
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

/// Scales an official `TriggerEffect` by `0..=100%` (0% -> Off; ALWAYS `allow_unofficial = false`).
pub fn scale_trigger_effect(
    effect: &TriggerEffect,
    strength_pct: u8,
) -> Result<TriggerEffect, CoreError> {
    if strength_pct > 100 {
        return Err(CoreError::InvalidInput(
            "strength_pct must be in 0..=100".into(),
        ));
    }
    // Enforce official-only opcodes before and after scaling.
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

pub struct EasyPresetController {
    state: EasyModeState,
    prefs_path: Option<PathBuf>,
}

impl EasyPresetController {
    /// Load Easy-mode preferences gracefully (BUG-014: locked file falls back to defaults without
    /// aborting startup) and migrate legacy root `<data_dir>/easy_prefs.json` when present (BUG-029).
    pub fn load_or_default(prefs_path: Option<PathBuf>) -> Self {
        Self::load_with_legacy_migration(prefs_path, None)
    }

    pub fn load_with_legacy_migration(
        prefs_path: Option<PathBuf>,
        legacy_root_path: Option<&Path>,
    ) -> Self {
        let parse_easy = |txt: &str| -> Option<EasyModeState> {
            let clean = txt.strip_prefix('\u{feff}').unwrap_or(txt);
            let mut val: serde_json::Value = serde_json::from_str(clean).ok()?;
            let obj = val.as_object_mut()?;
            // Support legacy Python v0.8.3 nested `easy_mode` wrapper and `easy_preset: "shooter"` alias.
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
            let mut state = serde_json::from_value::<EasyModeState>(serde_json::Value::Object(target)).ok()?;
            if state.desktop_prefs.ui_open_mode.eq_ignore_ascii_case("app_window") {
                state.desktop_prefs.ui_open_mode = "window".to_string();
            } else if state.desktop_prefs.ui_open_mode.eq_ignore_ascii_case("browser") {
                state.desktop_prefs.ui_open_mode = "native".to_string();
            }
            if state.desktop_prefs.validate().is_err() {
                state.desktop_prefs = DesktopPrefs::default();
            }
            state.validate().ok()?;
            Some(state)
        };
        let try_load_or_quarantine = |p: &Path| -> Option<EasyModeState> {
            if ds5_safety::reparse::refuse_symlink_or_reparse(p).is_err()
                || !std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            {
                return None;
            }
            match read_bounded_json_file(p, MAX_CONFIG_BYTES) {
                Ok(txt) => {
                    if let Some(st) = parse_easy(&txt) {
                        Some(st)
                    } else {
                        // Preserve corrupt/truncated/incompatible easy_prefs.json before defaulting (W5-2-F02).
                        quarantine_corrupt_file(p);
                        None
                    }
                }
                Err(CoreError::InvalidInput(_)) => {
                    quarantine_corrupt_file(p);
                    None
                }
                Err(_) => None,
            }
        };
        let state = if let Some(ref primary) = prefs_path {
            if let Some(loaded) = try_load_or_quarantine(primary) {
                loaded
            } else if let Some(legacy) = legacy_root_path
                && let Some(migrated) = try_load_or_quarantine(legacy)
            {
                if let Ok(json) = serde_json::to_string_pretty(&migrated) {
                    let _ = atomic_write_json_file(primary, &json);
                }
                migrated
            } else {
                EasyModeState::default()
            }
        } else {
            EasyModeState::default()
        };
        Self { state, prefs_path }
    }

    /// Returns an owned copy of the current Easy-mode state for UI/backup snapshots.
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
