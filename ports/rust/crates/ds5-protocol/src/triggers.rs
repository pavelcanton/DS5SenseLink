//! Adaptive trigger models, Nielk1 byte encoders, preset library, and safety firewall.

use serde::{Deserialize, Serialize};

use crate::constants::{
    DANGEROUS_TRIGGER_OPCODES, DEPRECATED_TRIGGER_OPCODES, TRIGGER_BLOCK_SIZE, TriggerOpcode,
};
use crate::error::ProtocolError;

const OFF_TRIGGER_BLOCK: [u8; TRIGGER_BLOCK_SIZE] =
    [TriggerOpcode::Off as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const PRESET_NAMES: &[&str] = &[
    "off",
    "fps_hair_trigger",
    "heavy_rifle",
    "smg_burst",
    "bow_draw",
    "racing_brake",
    "racing_abs",
    "horse_gallop",
    "returnal_dual_stage",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerMode {
    #[default]
    Off,
    Feedback,
    Weapon,
    Vibration,
    Bow,
    Galloping,
    Machine,
}

impl TriggerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Feedback => "feedback",
            Self::Weapon => "weapon",
            Self::Vibration => "vibration",
            Self::Bow => "bow",
            Self::Galloping => "galloping",
            Self::Machine => "machine",
        }
    }

    pub fn is_unofficial(self) -> bool {
        matches!(self, Self::Bow | Self::Galloping | Self::Machine)
    }

    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw {
            "off" => Ok(Self::Off),
            "feedback" => Ok(Self::Feedback),
            "weapon" => Ok(Self::Weapon),
            "vibration" => Ok(Self::Vibration),
            "bow" => Ok(Self::Bow),
            "galloping" => Ok(Self::Galloping),
            "machine" => Ok(Self::Machine),
            other => Err(ProtocolError::InvalidTriggerMode(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerSide {
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "TriggerEffectWire")]
pub struct TriggerEffect {
    pub mode: TriggerMode,
    pub position: u8,
    pub end_position: u8,
    pub strength: u8,
    pub snap_force: u8,
    pub frequency: u8,
    pub first_foot: u8,
    pub second_foot: u8,
    pub amplitude_a: u8,
    pub amplitude_b: u8,
    pub period: u8,
    pub zones: Option<[u8; 10]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerEffectWire {
    #[serde(default)]
    mode: TriggerMode,
    #[serde(default)]
    position: u8,
    #[serde(default = "default_end_position")]
    end_position: u8,
    #[serde(default)]
    strength: u8,
    #[serde(default = "default_snap_force")]
    snap_force: u8,
    #[serde(default = "default_frequency")]
    frequency: u8,
    #[serde(default = "default_first_foot")]
    first_foot: u8,
    #[serde(default = "default_second_foot")]
    second_foot: u8,
    #[serde(default = "default_amplitude_a")]
    amplitude_a: u8,
    #[serde(default = "default_amplitude_b")]
    amplitude_b: u8,
    #[serde(default = "default_period")]
    period: u8,
    #[serde(default)]
    zones: Option<[u8; 10]>,
}

impl TryFrom<TriggerEffectWire> for TriggerEffect {
    type Error = ProtocolError;

    fn try_from(w: TriggerEffectWire) -> Result<Self, Self::Error> {
        let eff = Self {
            mode: w.mode,
            position: w.position,
            end_position: w.end_position,
            strength: w.strength,
            snap_force: w.snap_force,
            frequency: w.frequency,
            first_foot: w.first_foot,
            second_foot: w.second_foot,
            amplitude_a: w.amplitude_a,
            amplitude_b: w.amplitude_b,
            period: w.period,
            zones: w.zones,
        };
        eff.validate()?;
        Ok(eff)
    }
}

fn default_end_position() -> u8 {
    6
}
fn default_snap_force() -> u8 {
    4
}
fn default_frequency() -> u8 {
    20
}
fn default_first_foot() -> u8 {
    2
}
fn default_second_foot() -> u8 {
    5
}
fn default_amplitude_a() -> u8 {
    4
}
fn default_amplitude_b() -> u8 {
    7
}
fn default_period() -> u8 {
    4
}

impl Default for TriggerEffect {
    fn default() -> Self {
        Self {
            mode: TriggerMode::Off,
            position: 0,
            end_position: 6,
            strength: 0,
            snap_force: 4,
            frequency: 20,
            first_foot: 2,
            second_foot: 5,
            amplitude_a: 4,
            amplitude_b: 7,
            period: 4,
            zones: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerFeedbackState {
    pub raw_byte: u8,
    pub active_mode: TriggerMode,
    pub stop_location: u8,
    pub motor_active: bool,
    pub motor_status: String,
}

fn check_u8_range(field: &'static str, value: u8, min: u8, max: u8) -> Result<(), ProtocolError> {
    if value < min || value > max {
        return Err(ProtocolError::OutOfRange {
            field,
            value: i64::from(value),
            min: i64::from(min),
            max: i64::from(max),
        });
    }
    Ok(())
}

/// Enforce the strict DualSense adaptive trigger opcode firewall.
pub fn validate_trigger_opcode(opcode: u8, allow_unofficial: bool) -> Result<(), ProtocolError> {
    if DANGEROUS_TRIGGER_OPCODES.contains(&opcode) {
        return Err(ProtocolError::UnsafeTriggerOpcode {
            opcode,
            reason: "blocked dangerous factory/debug opcode (0xFC-0xFE)",
        });
    }
    if DEPRECATED_TRIGGER_OPCODES.contains(&opcode) {
        return Err(ProtocolError::UnsafeTriggerOpcode {
            opcode,
            reason: "blocked deprecated legacy opcode; use 10-zone opcodes",
        });
    }
    let is_official = matches!(opcode, 0x05 | 0x21 | 0x25 | 0x26);
    let is_extended = matches!(opcode, 0x22 | 0x23 | 0x27);
    if is_official || (allow_unofficial && is_extended) {
        Ok(())
    } else {
        Err(ProtocolError::UnsafeTriggerOpcode {
            opcode,
            reason: "opcode not permitted by current safety policy",
        })
    }
}

pub fn validate_raw_trigger_block(
    block: &[u8],
    allow_unofficial: bool,
) -> Result<[u8; TRIGGER_BLOCK_SIZE], ProtocolError> {
    let arr: [u8; TRIGGER_BLOCK_SIZE] =
        block.try_into().map_err(|_| ProtocolError::InvalidLength {
            kind: "trigger_block",
            expected: TRIGGER_BLOCK_SIZE,
            actual: block.len(),
        })?;
    validate_trigger_opcode(arr[0], allow_unofficial)?;
    Ok(arr)
}

fn pack_10_zones(zones: &[u8; 10]) -> [u8; 6] {
    let mut active_mask: u16 = 0;
    let mut force_bits: u32 = 0;
    for (idx, &level) in zones.iter().enumerate() {
        if level > 0 {
            active_mask |= 1u16 << idx;
            force_bits |= u32::from((level - 1) & 0x07) << (3 * idx);
        }
    }
    [
        (active_mask & 0xFF) as u8,
        ((active_mask >> 8) & 0x03) as u8,
        (force_bits & 0xFF) as u8,
        ((force_bits >> 8) & 0xFF) as u8,
        ((force_bits >> 16) & 0xFF) as u8,
        ((force_bits >> 24) & 0xFF) as u8,
    ]
}

impl TriggerEffect {
    pub fn off() -> Self {
        Self::default()
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if let Some(zones) = &self.zones {
            for &z in zones {
                check_u8_range("zones", z, 0, 8)?;
            }
        }
        check_u8_range("position", self.position, 0, 9)?;
        check_u8_range("end_position", self.end_position, 0, 9)?;
        check_u8_range("strength", self.strength, 0, 8)?;
        check_u8_range("snap_force", self.snap_force, 0, 8)?;
        check_u8_range("first_foot", self.first_foot, 0, 7)?;
        check_u8_range("second_foot", self.second_foot, 0, 7)?;
        check_u8_range("amplitude_a", self.amplitude_a, 0, 7)?;
        check_u8_range("amplitude_b", self.amplitude_b, 0, 7)?;

        match self.mode {
            TriggerMode::Weapon if self.strength > 0 => {
                check_u8_range("weapon.position", self.position, 2, 7)?;
                check_u8_range(
                    "weapon.end_position",
                    self.end_position,
                    self.position + 1,
                    8,
                )?;
            }
            TriggerMode::Bow if self.strength > 0 && self.snap_force > 0 => {
                check_u8_range("bow.position", self.position, 0, 7)?;
                check_u8_range("bow.end_position", self.end_position, self.position + 1, 8)?;
            }
            TriggerMode::Galloping if self.frequency > 0 => {
                check_u8_range("galloping.position", self.position, 0, 8)?;
                check_u8_range(
                    "galloping.end_position",
                    self.end_position,
                    self.position + 1,
                    9,
                )?;
                check_u8_range("galloping.first_foot", self.first_foot, 0, 6)?;
                check_u8_range(
                    "galloping.second_foot",
                    self.second_foot,
                    self.first_foot + 1,
                    7,
                )?;
            }
            TriggerMode::Machine
                if self.frequency > 0 && (self.amplitude_a > 0 || self.amplitude_b > 0) =>
            {
                check_u8_range("machine.position", self.position, 0, 8)?;
                check_u8_range(
                    "machine.end_position",
                    self.end_position,
                    self.position + 1,
                    9,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn effective_zones(&self) -> [u8; 10] {
        if let Some(zones) = self.zones {
            return zones;
        }
        std::array::from_fn(|idx| {
            if idx as u8 >= self.position {
                self.strength
            } else {
                0
            }
        })
    }

    pub fn encode(
        &self,
        allow_unofficial: bool,
    ) -> Result<[u8; TRIGGER_BLOCK_SIZE], ProtocolError> {
        self.validate()?;
        let block = match self.mode {
            TriggerMode::Off => OFF_TRIGGER_BLOCK,
            TriggerMode::Feedback => self.encode_feedback(),
            TriggerMode::Weapon => self.encode_weapon(),
            TriggerMode::Vibration => self.encode_vibration(),
            TriggerMode::Bow => self.encode_bow(),
            TriggerMode::Galloping => self.encode_galloping(),
            TriggerMode::Machine => self.encode_machine(),
        };
        validate_raw_trigger_block(&block, allow_unofficial)
    }

    fn encode_feedback(&self) -> [u8; TRIGGER_BLOCK_SIZE] {
        let zones = self.effective_zones();
        if zones.iter().copied().max().unwrap_or(0) == 0 {
            return OFF_TRIGGER_BLOCK;
        }
        let p = pack_10_zones(&zones);
        [
            TriggerOpcode::Feedback as u8,
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            0,
            0,
            0,
            0,
        ]
    }

    fn encode_weapon(&self) -> [u8; TRIGGER_BLOCK_SIZE] {
        if self.strength == 0 {
            return OFF_TRIGGER_BLOCK;
        }
        let mask: u16 = (1u16 << self.position) | (1u16 << self.end_position);
        [
            TriggerOpcode::Weapon as u8,
            (mask & 0xFF) as u8,
            ((mask >> 8) & 0xFF) as u8,
            (self.strength - 1) & 0x07,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    fn encode_vibration(&self) -> [u8; TRIGGER_BLOCK_SIZE] {
        let zones = self.effective_zones();
        if self.frequency == 0 || zones.iter().copied().max().unwrap_or(0) == 0 {
            return OFF_TRIGGER_BLOCK;
        }
        let p = pack_10_zones(&zones);
        [
            TriggerOpcode::Vibration as u8,
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            0,
            0,
            self.frequency,
            0,
        ]
    }

    fn encode_bow(&self) -> [u8; TRIGGER_BLOCK_SIZE] {
        if self.strength == 0 || self.snap_force == 0 {
            return OFF_TRIGGER_BLOCK;
        }
        let mask: u16 = (1u16 << self.position) | (1u16 << self.end_position);
        let force_byte = ((self.strength - 1) & 0x07) | (((self.snap_force - 1) & 0x07) << 3);
        [
            TriggerOpcode::Bow as u8,
            (mask & 0xFF) as u8,
            ((mask >> 8) & 0xFF) as u8,
            force_byte,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    fn encode_galloping(&self) -> [u8; TRIGGER_BLOCK_SIZE] {
        if self.frequency == 0 {
            return OFF_TRIGGER_BLOCK;
        }
        let mask: u16 = (1u16 << self.position) | (1u16 << self.end_position);
        let feet_byte = (self.second_foot & 0x07) | ((self.first_foot & 0x07) << 3);
        [
            TriggerOpcode::Galloping as u8,
            (mask & 0xFF) as u8,
            ((mask >> 8) & 0xFF) as u8,
            feet_byte,
            self.frequency,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    fn encode_machine(&self) -> [u8; TRIGGER_BLOCK_SIZE] {
        if self.frequency == 0 || (self.amplitude_a == 0 && self.amplitude_b == 0) {
            return OFF_TRIGGER_BLOCK;
        }
        let mask: u16 = (1u16 << self.position) | (1u16 << self.end_position);
        let amp_byte = (self.amplitude_a & 0x07) | ((self.amplitude_b & 0x07) << 3);
        [
            TriggerOpcode::Machine as u8,
            (mask & 0xFF) as u8,
            ((mask >> 8) & 0xFF) as u8,
            amp_byte,
            self.frequency,
            self.period,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    pub fn sample_force_curve(&self) -> [f32; 10] {
        #[inline]
        fn round_unit_ties_even(val: f64) -> f32 {
            if !val.is_finite() {
                return 0.0;
            }
            let clamped = val.clamp(0.0, 1.0);
            (((clamped * 1000.0).round_ties_even()) / 1000.0).clamp(0.0, 1.0) as f32
        }

        match self.mode {
            TriggerMode::Off => [0.0; 10],
            TriggerMode::Feedback => self
                .effective_zones()
                .map(|v| round_unit_ties_even(f64::from(v) / 8.0)),
            TriggerMode::Vibration => {
                if self.frequency == 0 {
                    [0.0; 10]
                } else {
                    self.effective_zones()
                        .map(|v| round_unit_ties_even(f64::from(v) / 8.0))
                }
            }
            TriggerMode::Weapon => {
                if self.strength == 0 {
                    return [0.0; 10];
                }
                let level = round_unit_ties_even(f64::from(self.strength) / 8.0);
                std::array::from_fn(|i| {
                    let idx = i as u8;
                    if idx >= self.position && idx < self.end_position {
                        level
                    } else {
                        0.0
                    }
                })
            }
            TriggerMode::Bow => {
                if self.strength == 0 || self.snap_force == 0 {
                    return [0.0; 10];
                }
                let steps = f64::from(self.end_position.saturating_sub(self.position)) + 1.0;
                std::array::from_fn(|i| {
                    let idx = i as u8;
                    if idx >= self.position && idx <= self.end_position {
                        let ratio = (f64::from(idx - self.position) + 1.0) / steps;
                        round_unit_ties_even((f64::from(self.strength) / 8.0) * ratio)
                    } else {
                        0.0
                    }
                })
            }
            TriggerMode::Galloping => {
                if self.frequency == 0 {
                    [0.0; 10]
                } else {
                    std::array::from_fn(|i| {
                        let idx = i as u8;
                        if idx >= self.position && idx <= self.end_position {
                            0.75
                        } else {
                            0.0
                        }
                    })
                }
            }
            TriggerMode::Machine => {
                if self.frequency == 0 || (self.amplitude_a == 0 && self.amplitude_b == 0) {
                    return [0.0; 10];
                }
                let peak =
                    round_unit_ties_even(f64::from(self.amplitude_a.max(self.amplitude_b)) / 7.0);
                std::array::from_fn(|i| {
                    let idx = i as u8;
                    if idx >= self.position && idx <= self.end_position {
                        peak
                    } else {
                        0.0
                    }
                })
            }
        }
    }
}

pub fn trigger_preset_names() -> &'static [&'static str] {
    PRESET_NAMES
}

pub fn trigger_preset(name: &str) -> Option<TriggerEffect> {
    match name {
        "off" => Some(TriggerEffect::default()),
        "fps_hair_trigger" => Some(TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 4,
            strength: 6,
            ..Default::default()
        }),
        "heavy_rifle" => Some(TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 3,
            end_position: 6,
            strength: 8,
            ..Default::default()
        }),
        "smg_burst" => Some(TriggerEffect {
            mode: TriggerMode::Machine,
            position: 2,
            end_position: 8,
            amplitude_a: 3,
            amplitude_b: 7,
            frequency: 32,
            period: 3,
            ..Default::default()
        }),
        "bow_draw" => Some(TriggerEffect {
            mode: TriggerMode::Bow,
            position: 1,
            end_position: 7,
            strength: 6,
            snap_force: 7,
            ..Default::default()
        }),
        "racing_brake" => Some(TriggerEffect {
            mode: TriggerMode::Feedback,
            zones: Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 8]),
            ..Default::default()
        }),
        "racing_abs" => Some(TriggerEffect {
            mode: TriggerMode::Vibration,
            position: 4,
            strength: 6,
            frequency: 28,
            ..Default::default()
        }),
        "horse_gallop" => Some(TriggerEffect {
            mode: TriggerMode::Galloping,
            position: 2,
            end_position: 8,
            first_foot: 2,
            second_foot: 5,
            frequency: 6,
            ..Default::default()
        }),
        "returnal_dual_stage" => Some(TriggerEffect {
            mode: TriggerMode::Feedback,
            zones: Some([0, 0, 2, 5, 8, 1, 1, 5, 7, 8]),
            ..Default::default()
        }),
        _ => None,
    }
}

pub fn decode_trigger_feedback(raw_byte: u8, active_mode: TriggerMode) -> TriggerFeedbackState {
    let hi = (raw_byte >> 4) & 0x0F;
    let lo = raw_byte & 0x0F;
    let stop_location = lo.min(9);

    let (motor_active, motor_status) = match active_mode {
        TriggerMode::Feedback => match hi {
            0 => (
                false,
                if raw_byte == 0 {
                    "idle".into()
                } else {
                    "standby".into()
                },
            ),
            1 => (true, "resisting".into()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        TriggerMode::Weapon => match hi {
            0 => (false, "weapon_ready".into()),
            1 => (true, "weapon_wall".into()),
            2 => (false, "weapon_fired".into()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        TriggerMode::Vibration => match hi {
            0 => (false, "standby".into()),
            1 => (true, "vibrating".into()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        TriggerMode::Off => match hi {
            0 => (false, "idle".into()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        TriggerMode::Bow | TriggerMode::Galloping | TriggerMode::Machine => match hi {
            0 => (
                false,
                if raw_byte == 0 {
                    "idle".into()
                } else {
                    "standby".into()
                },
            ),
            1 => (true, "active".into()),
            _ => (false, format!("state_0x{hi:X}")),
        },
    };

    TriggerFeedbackState {
        raw_byte,
        active_mode,
        stop_location,
        motor_active,
        motor_status,
    }
}
