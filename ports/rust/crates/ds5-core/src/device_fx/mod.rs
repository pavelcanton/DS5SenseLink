//! Dynamic lightbar LED effects and Multi-Pad P1-P4 slot management.

mod led_effects;
mod multi_pad;

pub use led_effects::{DynamicLightbarMode, battery_percent_to_fuel_bar, mirror_player_led_mask};
pub(crate) use led_effects::LedEffectsEngine;
pub(crate) use multi_pad::MultiPadManager;
pub use multi_pad::{PadSlotId, PadSlotStatus};
