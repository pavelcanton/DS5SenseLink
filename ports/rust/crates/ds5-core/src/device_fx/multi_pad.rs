//! Multi-Pad P1..P4 slot coordination, disconnect sanitization (`BUG-019`, `PROTO-022`),
//! and Sony player LED bitmasks (`ARCH-002`).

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

    /// Resets `slot` cleanly back to `PadSlotStatus::empty(slot)` (`BUG-019`, `PROTO-022`).
    pub fn clear_slot(&mut self, slot: PadSlotId) {
        self.slots[slot.index()] = PadSlotStatus::empty(slot);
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
        if connected {
            entry.battery_percent = input.battery_percent.min(100);
            entry.charging = input.battery_status == BatteryStatus::Charging;
        } else {
            // BUG-019: never leave stale battery_percent or charging=true on disconnected controllers.
            entry.battery_percent = 0;
            entry.charging = false;
        }
        entry.profile_id = profile_id.to_string();
    }

    pub fn statuses(&self) -> [PadSlotStatus; 4] {
        self.slots.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds5_transport::MockTransport;

    #[test]
    fn multi_pad_slot_indices_led_masks_and_disconnect_clearing() -> Result<(), CoreError> {
        for (idx, expected_mask) in [(0, 0x04), (1, 0x0A), (2, 0x15), (3, 0x1B)] {
            let slot = PadSlotId::from_index(idx)?;
            assert_eq!(slot.index(), idx);
            assert_eq!(slot.player_led_mask(), expected_mask);
        }
        assert!(PadSlotId::from_index(4).is_err());

        let mut mgr = MultiPadManager::default();
        mgr.select_slot(PadSlotId::P2);
        assert_eq!(mgr.active_slot(), PadSlotId::P2);

        let tr = MockTransport::new(ConnectionMode::Usb);
        let info = ds5_transport::ControllerTransport::device_info(&tr);
        let inp = InputState {
            battery_percent: 85,
            battery_status: BatteryStatus::Charging,
            ..InputState::default()
        };
        mgr.update_slot(PadSlotId::P2, &info, true, &inp, "fps_shooter");
        assert_eq!(mgr.statuses()[1].battery_percent, 85);
        assert!(mgr.statuses()[1].charging);

        // Disconnected update clears battery_percent & charging
        mgr.update_slot(PadSlotId::P2, &info, false, &inp, "fps_shooter");
        assert!(!mgr.statuses()[1].connected);
        assert_eq!(mgr.statuses()[1].battery_percent, 0);
        assert!(!mgr.statuses()[1].charging);

        mgr.clear_slot(PadSlotId::P2);
        assert!(mgr.statuses()[1].product_name.is_empty());
        Ok(())
    }
}
