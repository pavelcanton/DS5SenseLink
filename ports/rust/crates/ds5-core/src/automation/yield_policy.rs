//! Automatic yield/pause policy preventing HID/audio conflicts with native DualSense games.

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
    }

    /// Apply a policy transition signal and immediately keep cached yield state consistent.
    pub fn apply_signal(&mut self, signal: YieldSignal) {
        match signal {
            YieldSignal::ManualPause(p) => {
                self.manual_pause = p;
                if p {
                    self.state.paused = true;
                    self.state.reason = YieldReason::ManualPause;
                    self.state.disarm_triggers = true;
                    self.state.pause_live_haptics = true;
                }
            }
            YieldSignal::AutoYield(en) => {
                self.auto_yield_enabled = en;
                if !en
                    && matches!(
                        self.state.reason,
                        YieldReason::NativeUsbGame | YieldReason::DirectHidModGame
                    )
                {
                    self.state = YieldState::default();
                }
            }
            YieldSignal::PowerSuspended(s) => {
                self.power_suspended = s;
                if s {
                    self.state = YieldState {
                        paused: true,
                        reason: YieldReason::PowerSuspend,
                        game_id: None,
                        game_title: None,
                        disarm_triggers: true,
                        pause_live_haptics: true,
                    };
                }
            }
        }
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
        let was_paused = self.last_eval_paused;

        let next = if self.power_suspended {
            YieldState {
                paused: true,
                reason: YieldReason::PowerSuspend,
                game_id: None,
                game_title: None,
                disarm_triggers: true,
                pause_live_haptics: true,
            }
        } else if self.manual_pause {
            YieldState {
                paused: true,
                reason: YieldReason::ManualPause,
                game_id: None,
                game_title: None,
                disarm_triggers: true,
                pause_live_haptics: true,
            }
        } else if !self.override_no_pause
            && self.auto_yield_enabled
            && let Some(game) = detected
        {
            let custom_direct_hid = self
                .direct_hid_yield_games
                .iter()
                .any(|id| id == &game.id.to_ascii_lowercase());
            match game.passthrough_mode {
                PassthroughMode::DirectHidModYield => YieldState {
                    paused: true,
                    reason: YieldReason::DirectHidModGame,
                    game_id: Some(game.id.clone()),
                    game_title: Some(game.title.clone()),
                    disarm_triggers: true,
                    pause_live_haptics: true,
                },
                _ if custom_direct_hid => YieldState {
                    paused: true,
                    reason: YieldReason::DirectHidModGame,
                    game_id: Some(game.id.clone()),
                    game_title: Some(game.title.clone()),
                    disarm_triggers: true,
                    pause_live_haptics: true,
                },
                PassthroughMode::NativeUsbYield
                    if mode == ConnectionMode::Usb
                        || (mode == ConnectionMode::Bluetooth && game.native_dualsense_bt) =>
                {
                    YieldState {
                        paused: true,
                        reason: YieldReason::NativeUsbGame,
                        game_id: Some(game.id.clone()),
                        game_title: Some(game.title.clone()),
                        disarm_triggers: true,
                        pause_live_haptics: true,
                    }
                }
                _ => YieldState::default(),
            }
        } else {
            YieldState::default()
        };

        let entered = !was_paused && next.paused;
        self.last_eval_paused = next.paused;
        self.state = next.clone();
        (next, entered)
    }
}
