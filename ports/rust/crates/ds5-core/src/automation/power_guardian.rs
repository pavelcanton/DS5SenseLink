//! Idle battery guardian and Windows OS suspend/lock power state transitions
//! with D-Pad & Touchpad activity tracking, stick-center deadband hysteresis (`BUG-019`),
//! and non-finite timestamp guards (`MATH-019`).

use ds5_protocol::reports::InputState;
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

impl PowerGuardian {
    pub fn new(enabled: bool, idle_dim_s: u32, idle_disarm_s: u32, now_s: f64) -> Self {
        let dim = idle_dim_s.max(10);
        let safe_now = if now_s.is_finite() { now_s } else { 0.0 };
        let def = InputState::default();
        Self {
            enabled,
            idle_dim_s: f64::from(dim),
            idle_disarm_s: f64::from(idle_disarm_s.max(dim.saturating_add(10))),
            last_activity_s: safe_now,
            suspended: false,
            locked: false,
            anchor_axes: [def.lx, def.ly, def.rx, def.ry, def.l2, def.r2],
            last_buttons_dpad: pack_buttons_and_dpad(&def),
            last_touch: [
                (def.touch_0.active, def.touch_0.x, def.touch_0.y),
                (def.touch_1.active, def.touch_1.x, def.touch_1.y),
            ],
        }
    }

    pub fn set_config(&mut self, enabled: bool, idle_dim_s: u32, idle_disarm_s: u32) {
        let dim = idle_dim_s.max(10);
        self.enabled = enabled;
        self.idle_dim_s = f64::from(dim);
        self.idle_disarm_s = f64::from(idle_disarm_s.max(dim.saturating_add(10)));
    }

    pub fn is_paused_by_os(&self) -> bool {
        self.suspended || self.locked
    }

    pub fn on_power_event(&mut self, ev: PowerEvent, now_s: f64) {
        match ev {
            PowerEvent::Suspending => self.suspended = true,
            PowerEvent::Resumed => {
                self.suspended = false;
                if now_s.is_finite() {
                    self.last_activity_s = now_s;
                }
            }
            PowerEvent::SessionLocked => self.locked = true,
            PowerEvent::SessionUnlocked => {
                self.locked = false;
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
        let axes = [input.lx, input.ly, input.rx, input.ry, input.l2, input.r2];
        let axes_moved = axes
            .iter()
            .zip(self.anchor_axes.iter())
            .any(|(&cur, &anc)| cur.abs_diff(anc) >= AXIS_ACTIVITY_DEADBAND);

        let btn_dpad = pack_buttons_and_dpad(input);
        let buttons_changed = btn_dpad != self.last_buttons_dpad;

        let cur_touch = [
            (input.touch_0.active, input.touch_0.x, input.touch_0.y),
            (input.touch_1.active, input.touch_1.x, input.touch_1.y),
        ];
        let touch_changed = cur_touch
            .iter()
            .zip(self.last_touch.iter())
            .any(|(&(act, x, y), &(p_act, px, py))| {
                act != p_act
                    || (act
                        && (x.abs_diff(px) >= TOUCH_ACTIVITY_DEADBAND
                            || y.abs_diff(py) >= TOUCH_ACTIVITY_DEADBAND))
            });

        if axes_moved || buttons_changed || touch_changed {
            if axes_moved {
                self.anchor_axes = axes;
            }
            self.last_buttons_dpad = btn_dpad;
            self.last_touch = cur_touch;
            self.last_activity_s = now_s;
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
