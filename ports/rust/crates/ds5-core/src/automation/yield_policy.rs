//! Automatic yield/pause policy preventing HID/audio conflicts with native DualSense games
//! (`BUG-019`: deterministic priority recomputation, false-signal clearing, `PowerSuspend`
//! precedence over `ManualPause`, zero leaked `game_id`, and `native_dualsense_usb`/`bt` support).

use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};

use crate::automation::game_detector::{DetectedGame, PassthroughMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YieldReason {
    #[default]
    None,
    ManualPause,
    NativeUsbGame,
    DirectHidModGame,
    PowerSuspend,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct YieldState {
    pub paused: bool,
    pub reason: YieldReason,
    pub game_id: Option<String>,
    pub game_title: Option<String>,
    pub disarm_triggers: bool,
    pub pause_live_haptics: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YieldSignal {
    ManualPause(bool),
    AutoYield(bool),
    PowerSuspended(bool),
}

#[derive(Debug, Default)]
pub struct YieldPolicyController {
    manual_pause: bool,
    auto_yield_enabled: bool,
    power_suspended: bool,
    override_no_pause: bool,
    direct_hid_yield_games: Vec<String>,
    last_detected: Option<DetectedGame>,
    last_mode: ConnectionMode,
    state: YieldState,
    last_eval_paused: bool,
}

impl YieldPolicyController {
    pub fn new(auto_yield_enabled: bool, override_no_pause: bool) -> Self {
        Self {
            manual_pause: false,
            auto_yield_enabled,
            power_suspended: false,
            override_no_pause,
            direct_hid_yield_games: Vec::new(),
            last_detected: None,
            last_mode: ConnectionMode::Usb,
            state: YieldState::default(),
            last_eval_paused: false,
        }
    }

    pub fn set_direct_hid_yield_games(&mut self, game_ids: Vec<String>) {
        self.direct_hid_yield_games = game_ids
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self.state = self.compute_state(self.last_detected.as_ref(), self.last_mode);
    }

    fn compute_state(&self, detected: Option<&DetectedGame>, mode: ConnectionMode) -> YieldState {
        if self.power_suspended {
            return YieldState {
                paused: true,
                reason: YieldReason::PowerSuspend,
                game_id: None,
                game_title: None,
                disarm_triggers: true,
                pause_live_haptics: true,
            };
        }
        if self.manual_pause {
            return YieldState {
                paused: true,
                reason: YieldReason::ManualPause,
                game_id: None,
                game_title: None,
                disarm_triggers: true,
                pause_live_haptics: true,
            };
        }
        if !self.override_no_pause
            && self.auto_yield_enabled
            && let Some(game) = detected
        {
            let custom_direct_hid = self
                .direct_hid_yield_games
                .iter()
                .any(|id| id == &game.id.to_ascii_lowercase());
            if game.passthrough_mode == PassthroughMode::DirectHidModYield || custom_direct_hid {
                return YieldState {
                    paused: true,
                    reason: YieldReason::DirectHidModGame,
                    game_id: Some(game.id.clone()),
                    game_title: Some(game.title.clone()),
                    disarm_triggers: true,
                    pause_live_haptics: true,
                };
            }
            // BUG-019: honor native_dualsense_usb and native_dualsense_bt across PassthroughMode variants.
            let native_usb_match = mode == ConnectionMode::Usb
                && (game.native_dualsense_usb
                    || (game.passthrough_mode == PassthroughMode::NativeUsbYield
                        && !game.native_dualsense_bt));
            let native_bt_match = mode == ConnectionMode::Bluetooth && game.native_dualsense_bt;
            if native_usb_match || native_bt_match {
                return YieldState {
                    paused: true,
                    reason: YieldReason::NativeUsbGame,
                    game_id: Some(game.id.clone()),
                    game_title: Some(game.title.clone()),
                    disarm_triggers: true,
                    pause_live_haptics: true,
                };
            }
        }
        YieldState::default()
    }

    /// Apply a policy transition signal and deterministically recompute cached yield state (`BUG-019`).
    pub fn apply_signal(&mut self, signal: YieldSignal) {
        match signal {
            YieldSignal::ManualPause(p) => self.manual_pause = p,
            YieldSignal::AutoYield(en) => self.auto_yield_enabled = en,
            YieldSignal::PowerSuspended(s) => self.power_suspended = s,
        }
        self.state = self.compute_state(self.last_detected.as_ref(), self.last_mode);
    }

    pub fn snapshot(&self) -> YieldState {
        self.state.clone()
    }

    /// Re-evaluates yield state and returns `(new_state, entered_yield_now)`.
    pub fn evaluate(
        &mut self,
        detected: Option<&DetectedGame>,
        mode: ConnectionMode,
    ) -> (YieldState, bool) {
        self.last_detected = detected.cloned();
        self.last_mode = mode;
        let was_paused = self.last_eval_paused;
        let next = self.compute_state(detected, mode);
        let entered = !was_paused && next.paused;
        self.last_eval_paused = next.paused;
        self.state = next.clone();
        (next, entered)
    }
}
