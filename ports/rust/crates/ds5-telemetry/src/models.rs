#![deny(unsafe_code)]

//! Unified racing telemetry model, DualSense trigger/rumble mapper, and DSU emulator catalog.

use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use serde::{Deserialize, Serialize};

/// Emulators that auto-trigger the local CemuHook/DSU motion server (`127.0.0.1:26760`).
pub const DSU_EMULATOR_EXES: &[&str] = &[
    "cemu.exe",
    "yuzu.exe",
    "ryujinx.exe",
    "citron.exe",
    "eden.exe",
    "dolphin.exe",
    "rpcs3.exe",
    "pcsx2-qt.exe",
    "suyu.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetrySource {
    Forza,
    F1,
    AcAcc,
    AcEvo,
    Beamng,
    Codemasters,
    Scs,
}

impl TelemetrySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forza => "forza",
            Self::F1 => "f1",
            Self::AcAcc => "ac_acc",
            Self::AcEvo => "ac_evo",
            Self::Beamng => "beamng",
            Self::Codemasters => "codemasters",
            Self::Scs => "scs",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "forza" => Some(Self::Forza),
            "f1" => Some(Self::F1),
            "ac_acc" | "ac" | "acc" => Some(Self::AcAcc),
            "ac_evo" => Some(Self::AcEvo),
            "beamng" => Some(Self::Beamng),
            "codemasters" | "dirt" | "wrc" => Some(Self::Codemasters),
            "scs" | "ets2" | "ats" => Some(Self::Scs),
            _ => None,
        }
    }

    pub fn default_udp_port(self) -> Option<u16> {
        match self {
            Self::Forza => Some(5300),
            Self::F1 => Some(20777),
            Self::Codemasters => Some(20778),
            Self::Beamng => Some(4444),
            Self::AcAcc | Self::AcEvo | Self::Scs => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryFrame {
    pub source: TelemetrySource,
    pub is_race_on: bool,
    pub speed_kmh: f64,
    pub rpm: f64,
    pub max_rpm: f64,
    pub gear: i32,
    pub throttle: f64,
    pub brake: f64,
    pub brake_pressure: f64,
    pub abs_active: bool,
    pub tc_active: bool,
    pub handbrake: bool,
    pub shift_light: bool,
    pub wheel_slip_front: f64,
    pub wheel_slip_rear: f64,
    pub kerb_vibration: f64,
    pub abs_vibration: f64,
    pub impact_g: f64,
    pub format_tag: String,
}

impl TelemetryFrame {
    pub fn inactive(source: TelemetrySource, format_tag: impl Into<String>) -> Self {
        Self {
            source,
            is_race_on: false,
            speed_kmh: 0.0,
            rpm: 0.0,
            max_rpm: 8000.0,
            gear: 0,
            throttle: 0.0,
            brake: 0.0,
            brake_pressure: 0.0,
            abs_active: false,
            tc_active: false,
            handbrake: false,
            shift_light: false,
            wheel_slip_front: 0.0,
            wheel_slip_rear: 0.0,
            kerb_vibration: 0.0,
            abs_vibration: 0.0,
            impact_g: 0.0,
            format_tag: format_tag.into(),
        }
    }
}

#[inline]
pub fn finite_float(v: f32, default: f64) -> f64 {
    if v.is_finite() { f64::from(v) } else { default }
}

#[inline]
pub fn clamp_unit(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Convert a live racing `TelemetryFrame` into safe official DualSense triggers + rumble.
pub fn telemetry_to_output_command(frame: &TelemetryFrame) -> OutputCommand {
    let mut cmd = OutputCommand::new();
    cmd.preserve_audio_haptics = Some(true);
    cmd.allow_unofficial_triggers = false;

    if !frame.is_race_on {
        cmd.left_trigger = Some(TriggerEffect::off());
        cmd.right_trigger = Some(TriggerEffect::off());
        cmd.enable_rumble = true;
        return cmd;
    }

    // L2 Brake pedal: ABS pulsing vibration on front lockup, otherwise hydraulic pressure curve.
    let l2 = if frame.abs_active || frame.abs_vibration > 0.15 {
        let strength = ((4.0 + frame.wheel_slip_front * 4.0).round() as u8).clamp(3, 8);
        TriggerEffect {
            mode: TriggerMode::Vibration,
            position: 2,
            strength,
            frequency: 30,
            ..TriggerEffect::off()
        }
    } else {
        let pressure = frame.brake_pressure.max(frame.brake);
        let s = ((2.0 + pressure * 6.0).round() as u8).clamp(1, 8);
        TriggerEffect {
            mode: TriggerMode::Feedback,
            position: 1,
            strength: s,
            ..TriggerEffect::off()
        }
    };

    // R2 Throttle pedal: traction-control / rear slip vibration or progressive engine resistance.
    let r2 = if frame.tc_active || frame.wheel_slip_rear > 0.65 {
        let strength = ((3.0 + frame.wheel_slip_rear * 4.0).round() as u8).clamp(3, 7);
        TriggerEffect {
            mode: TriggerMode::Vibration,
            position: 3,
            strength,
            frequency: 24,
            ..TriggerEffect::off()
        }
    } else {
        let rpm_ratio = if frame.max_rpm > 100.0 {
            (frame.rpm / frame.max_rpm).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let s = ((1.0 + rpm_ratio * 4.0).round() as u8).clamp(1, 6);
        TriggerEffect {
            mode: TriggerMode::Feedback,
            position: 2,
            strength: s,
            ..TriggerEffect::off()
        }
    };

    let kerb = (frame.kerb_vibration * 180.0).clamp(0.0, 220.0) as u8;
    let impact = ((frame.impact_g - 1.5).max(0.0) * 60.0).clamp(0.0, 255.0) as u8;
    let motor_l = kerb.max(impact);
    let motor_r = if frame.shift_light {
        96
    } else {
        (frame.wheel_slip_rear * 120.0).clamp(0.0, 180.0) as u8
    };

    cmd.left_trigger = Some(l2);
    cmd.right_trigger = Some(r2);
    cmd.motor_left = motor_l;
    cmd.motor_right = motor_r;
    cmd.enable_rumble = motor_l > 0 || motor_r > 0;
    cmd.lightbar_rgb = Some(if frame.shift_light {
        [255, 35, 35]
    } else if frame.abs_active {
        [255, 165, 0]
    } else {
        [0, 180, 216]
    });
    cmd
}
