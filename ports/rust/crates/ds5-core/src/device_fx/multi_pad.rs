//! Multi-Pad P1..P4 slot coordination and Sony player LED bitmasks.

use ds5_protocol::reports::{BatteryStatus, InputState};
use ds5_transport::{ConnectionMode, DeviceInfo};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PadSlotId {
    #[default]
    P1 = 0,
    P2 = 1,
    P3 = 2,
    P4 = 3,
}

impl PadSlotId {
    pub const ALL: [Self; 4] = [Self::P1, Self::P2, Self::P3, Self::P4];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn from_index(idx: usize) -> Result<Self, CoreError> {
        match idx {
            0 => Ok(Self::P1),
            1 => Ok(Self::P2),
            2 => Ok(Self::P3),
            3 => Ok(Self::P4),
            _ => Err(CoreError::InvalidInput(format!(
                "pad slot must be 0..=3 (P1..P4), got {idx}"
            ))),
        }
    }

    pub fn player_led_mask(self) -> u8 {
        match self {
            Self::P1 => 0x04,
            Self::P2 => 0x0A,
            Self::P3 => 0x15,
            Self::P4 => 0x1B,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PadSlotStatus {
    pub slot: PadSlotId,
    pub connected: bool,
    pub product_name: String,
    pub connection_mode: ConnectionMode,
    pub is_edge: bool,
    pub battery_percent: u8,
    pub charging: bool,
    pub profile_id: String,
}

impl PadSlotStatus {
    pub fn empty(slot: PadSlotId) -> Self {
        Self {
            slot,
            connected: false,
            product_name: String::new(),
            connection_mode: ConnectionMode::Mock,
            is_edge: false,
            battery_percent: 0,
            charging: false,
            profile_id: "default".to_string(),
        }
    }
}

pub struct MultiPadManager {
    active_slot: PadSlotId,
    slots: [PadSlotStatus; 4],
}

impl Default for MultiPadManager {
    fn default() -> Self {
        Self {
            active_slot: PadSlotId::P1,
            slots: [
                PadSlotStatus::empty(PadSlotId::P1),
                PadSlotStatus::empty(PadSlotId::P2),
                PadSlotStatus::empty(PadSlotId::P3),
                PadSlotStatus::empty(PadSlotId::P4),
            ],
        }
    }
}

impl MultiPadManager {
    pub fn active_slot(&self) -> PadSlotId {
        self.active_slot
    }

    pub fn select_slot(&mut self, slot: PadSlotId) {
        self.active_slot = slot;
    }

    pub fn update_slot(
        &mut self,
        slot: PadSlotId,
        info: &DeviceInfo,
        connected: bool,
        input: &InputState,
        profile_id: &str,
    ) {
        let entry = &mut self.slots[slot.index()];
        entry.connected = connected;
        entry.product_name = info.product_name.clone();
        entry.connection_mode = info.connection_mode;
        entry.is_edge = info.is_edge;
        entry.battery_percent = input.battery_percent;
        entry.charging = input.battery_status == BatteryStatus::Charging;
        entry.profile_id = profile_id.to_string();
    }

    pub fn statuses(&self) -> [PadSlotStatus; 4] {
        self.slots.clone()
    }
}
