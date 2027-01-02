//! Idle battery guardian and Windows OS suspend/lock power state transitions
//! with D-Pad & Touchpad activity tracking, stick-center deadband hysteresis (`BUG-019`),
//! and non-finite timestamp guards (`MATH-019`).

use ds5_protocol::reports::InputState;
use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};

const AXIS_ACTIVITY_DEADBAND: u8 = 8;
const TOUCH_ACTIVITY_DEADBAND: u16 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerEvent {
    Suspending,
    Resumed,
    SessionLocked,
    SessionUnlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    #[default]
    Normal,
    DimLeds,
    IdleDisarm,
    SuspendedPause,
}

#[derive(Debug, Clone)]
pub struct PowerGuardian {
    enabled: bool,
    idle_dim_s: f64,
    idle_disarm_s: f64,
    bt_auto_off_minutes: u16,
    bt_auto_off_triggered: bool,
    last_activity_s: f64,
    suspended: bool,
    locked: bool,
    anchor_axes: [u8; 6],
    last_buttons_dpad: u32,
    last_touch: [(bool, u16, u16); 2],
}

fn pack_buttons_and_dpad(input: &InputState) -> u32 {
    u32::from(input.dpad & 0x0F)
        | (u32::from(input.buttons_0) << 4)
        | (u32::from(input.buttons_1) << 12)
        | (u32::from(input.buttons_2) << 20)
}

fn input_axes(input: &InputState) -> [u8; 6] {
    [input.lx, input.ly, input.rx, input.ry, input.l2, input.r2]
}

fn input_touch(input: &InputState) -> [(bool, u16, u16); 2] {
    [
        (input.touch_0.active, input.touch_0.x, input.touch_0.y),
        (input.touch_1.active, input.touch_1.x, input.touch_1.y),
    ]
}

fn has_axis_activity(axes: &[u8; 6], anchor: &[u8; 6]) -> bool {
    axes.iter()
        .zip(anchor.iter())
        .any(|(&cur, &anc)| cur.abs_diff(anc) >= AXIS_ACTIVITY_DEADBAND)
}

fn has_touch_activity(cur: &[(bool, u16, u16); 2], prev: &[(bool, u16, u16); 2]) -> bool {
    cur.iter()
        .zip(prev.iter())
        .any(|(&(act, x, y), &(p_act, px, py))| {
            act != p_act
                || (act
                    && (x.abs_diff(px) >= TOUCH_ACTIVITY_DEADBAND
                        || y.abs_diff(py) >= TOUCH_ACTIVITY_DEADBAND))
        })
}

impl PowerGuardian {
    pub fn new(enabled: bool, idle_dim_s: u32, idle_disarm_s: u32, now_s: f64) -> Self {
        let dim = idle_dim_s.max(10);
        let safe_now = if now_s.is_finite() { now_s } else { 0.0 };
        let def = InputState::default();
        Self {
            enabled,
            idle_dim_s: f64::from(dim),
            idle_disarm_s: f64::from(idle_disarm_s.max(dim.saturating_add(10))),
            bt_auto_off_minutes: 0,
            bt_auto_off_triggered: false,
            last_activity_s: safe_now,
            suspended: false,
            locked: false,
            anchor_axes: input_axes(&def),
            last_buttons_dpad: pack_buttons_and_dpad(&def),
            last_touch: input_touch(&def),
        }
    }

    pub fn set_config(
        &mut self,
        enabled: bool,
        idle_dim_s: u32,
        idle_disarm_s: u32,
        bt_auto_off_minutes: u16,
    ) {
        let dim = idle_dim_s.max(10);
        let threshold_changed = self.bt_auto_off_minutes != bt_auto_off_minutes;
        self.enabled = enabled;
        self.idle_dim_s = f64::from(dim);
        self.idle_disarm_s = f64::from(idle_disarm_s.max(dim.saturating_add(10)));
        self.bt_auto_off_minutes = bt_auto_off_minutes;
        if !enabled || threshold_changed || bt_auto_off_minutes == 0 {
            self.bt_auto_off_triggered = false;
        }
    }

    pub fn is_paused_by_os(&self) -> bool {
        self.suspended || self.locked
    }

    pub fn on_power_event(&mut self, ev: PowerEvent, now_s: f64) {
        match ev {
            PowerEvent::Suspending => self.suspended = true,
            PowerEvent::Resumed => {
                self.suspended = false;
                self.bt_auto_off_triggered = false;
                if now_s.is_finite() {
                    self.last_activity_s = now_s;
                }
            }
            PowerEvent::SessionLocked => self.locked = true,
            PowerEvent::SessionUnlocked => {
                self.locked = false;
                self.bt_auto_off_triggered = false;
                if now_s.is_finite() {
                    self.last_activity_s = now_s;
                }
            }
        }
    }

    pub fn observe_input(&mut self, input: &InputState, now_s: f64) {
        if !now_s.is_finite() {
            return;
        }
        let axes = input_axes(input);
        let axes_moved = has_axis_activity(&axes, &self.anchor_axes);
        let btn_dpad = pack_buttons_and_dpad(input);
        let buttons_changed = btn_dpad != self.last_buttons_dpad;
        let cur_touch = input_touch(input);
        let touch_changed = has_touch_activity(&cur_touch, &self.last_touch);

        if axes_moved || buttons_changed || touch_changed {
            if axes_moved {
                self.anchor_axes = axes;
            }
            self.last_buttons_dpad = btn_dpad;
            self.last_touch = cur_touch;
            self.last_activity_s = now_s;
            self.bt_auto_off_triggered = false;
        }
    }

    /// Returns `true` exactly once when `enabled`, `connected`, `mode == ConnectionMode::Bluetooth`,
    /// `bt_auto_off_minutes > 0`, not OS-paused, and idle duration reaches
    /// `bt_auto_off_minutes * 60` seconds. Automatically resets the one-shot latch and idle clock
    /// whenever `!connected`, on user input, OS resume/unlock, or disabling (`0`).
    pub fn take_bt_auto_off_trigger(
        &mut self,
        mode: ConnectionMode,
        connected: bool,
        now_s: f64,
    ) -> bool {
        if !connected {
            self.bt_auto_off_triggered = false;
            if now_s.is_finite() {
                self.last_activity_s = now_s;
            }
            return false;
        }
        if !self.enabled
            || self.suspended
            || self.locked
            || mode != ConnectionMode::Bluetooth
            || self.bt_auto_off_minutes == 0
            || self.bt_auto_off_triggered
            || !now_s.is_finite()
        {
            return false;
        }
        let threshold_s = f64::from(self.bt_auto_off_minutes) * 60.0;
        let idle = (now_s - self.last_activity_s).max(0.0);
        if idle >= threshold_s {
            self.bt_auto_off_triggered = true;
            true
        } else {
            false
        }
    }

    pub fn evaluate(&self, now_s: f64) -> PowerAction {
        if self.suspended || self.locked {
            return PowerAction::SuspendedPause;
        }
        if !self.enabled || !now_s.is_finite() {
            return PowerAction::Normal;
        }
        let idle = (now_s - self.last_activity_s).max(0.0);
        if idle >= self.idle_disarm_s {
            PowerAction::IdleDisarm
        } else if idle >= self.idle_dim_s {
            PowerAction::DimLeds
        } else {
            PowerAction::Normal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bt_auto_off_disconnect_reconnect_clears_one_shot_latch() {
        let mut pg = PowerGuardian::new(true, 60, 120, 0.0);
        pg.set_config(true, 60, 120, 1);
        assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 60.0));
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 61.0));
        // Disconnected tick resets latch & idle clock automatically.
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, false, 130.0));
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 189.0));
        assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 190.0));
    }

    #[test]
    fn set_config_resets_bt_auto_off_latch_on_disable_or_threshold_change() {
        let mut pg = PowerGuardian::new(true, 60, 120, 0.0);
        pg.set_config(true, 60, 120, 1);
        assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 60.0));
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 61.0));

        // Unrelated dim/disarm change while enabled with identical threshold preserves latch.
        pg.set_config(true, 90, 180, 1);
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 62.0));

        // Changing bt_auto_off_minutes (1 -> 2) clears latch so new threshold triggers cleanly.
        pg.set_config(true, 90, 180, 2);
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 119.0));
        assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 120.0));
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 121.0));

        // Disabling PowerGuardian clears latch even when bt_auto_off_minutes stays unchanged.
        pg.set_config(false, 90, 180, 2);
        assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 122.0));
        pg.set_config(true, 90, 180, 2);
        assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 123.0));
    }
}
