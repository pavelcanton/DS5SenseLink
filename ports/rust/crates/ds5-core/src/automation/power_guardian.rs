//! Idle battery guardian and Windows OS suspend/lock power state transitions.

use ds5_protocol::reports::InputState;
use serde::{Deserialize, Serialize};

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
    last_sig: (u8, u8, u8, u8, u8, u8, u32),
}

impl PowerGuardian {
    pub fn new(enabled: bool, idle_dim_s: u32, idle_disarm_s: u32, now_s: f64) -> Self {
        let dim = idle_dim_s.max(10);
        Self {
            enabled,
            idle_dim_s: f64::from(dim),
            idle_disarm_s: f64::from(idle_disarm_s.max(dim.saturating_add(10))),
            last_activity_s: now_s,
            suspended: false,
            locked: false,
            last_sig: (128, 128, 128, 128, 0, 0, 0),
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
                self.last_activity_s = now_s;
            }
            PowerEvent::SessionLocked => self.locked = true,
            PowerEvent::SessionUnlocked => {
                self.locked = false;
                self.last_activity_s = now_s;
            }
        }
    }

    pub fn observe_input(&mut self, input: &InputState, now_s: f64) {
        let sig = (
            input.lx / 8,
            input.ly / 8,
            input.rx / 8,
            input.ry / 8,
            input.l2 / 8,
            input.r2 / 8,
            u32::from(input.buttons_0)
                | (u32::from(input.buttons_1) << 8)
                | (u32::from(input.buttons_2) << 16),
        );
        if sig != self.last_sig {
            self.last_sig = sig;
            self.last_activity_s = now_s;
        }
    }

    pub fn evaluate(&self, now_s: f64) -> PowerAction {
        if self.suspended || self.locked {
            return PowerAction::SuspendedPause;
        }
        if !self.enabled {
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
