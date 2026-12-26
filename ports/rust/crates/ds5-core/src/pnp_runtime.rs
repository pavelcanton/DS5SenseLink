//! Plug-and-Play P1-P3 automation, read-only F8 Wiretap ring buffer, opt-in Couch Control
//! (Mute short/long press & Edge paddles), and Multi-Pad P2-P4 secondary transports.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ds5_protocol::constants::MuteLedMode;
use ds5_protocol::hardware::{BoardRevisionInfo, decode_board_revision, is_mute_button_pressed};
use ds5_protocol::reports::InputState;
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{DSU_EMULATOR_EXES, DsuServer, TelemetrySource};
use ds5_transport::{
    ControllerTransport, DeviceInfo, Win32HidTransport, enumerate_dualsense_devices,
};
use serde::{Deserialize, Serialize};

use crate::automation::{DetectedGame, PassthroughMode, YieldState};
use crate::config::AppSettings;
use crate::device_fx::{MultiPadManager, PadSlotId};

const MAX_WIRETAP_ENTRIES: usize = 128;
const SNAPSHOT_WIRETAP_LIMIT: usize = 48;
const MAX_WIRETAP_CHANNEL_BYTES: usize = 64;
const MAX_WIRETAP_SUMMARY_BYTES: usize = 512;
const MAX_WIRETAP_DETAIL_BYTES: usize = 2048;
const MUTE_LONG_PRESS_S: f64 = 0.8;

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WiretapEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub channel: String,
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Default)]
pub struct WiretapBuffer {
    inner: Arc<Mutex<WiretapInner>>,
}

#[derive(Default)]
struct WiretapInner {
    next_seq: u64,
    entries: VecDeque<WiretapEntry>,
}

impl WiretapBuffer {
    pub fn push(&self, ts_ms: u64, channel: &str, summary: &str, detail: &str) {
        let clean_channel = truncate_utf8_prefix(channel, MAX_WIRETAP_CHANNEL_BYTES).to_string();
        let clean_summary = scrub_pii(truncate_utf8_prefix(summary, MAX_WIRETAP_SUMMARY_BYTES));
        let clean_detail = scrub_pii(truncate_utf8_prefix(detail, MAX_WIRETAP_DETAIL_BYTES));
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.next_seq = g.next_seq.saturating_add(1);
        let seq = g.next_seq;
        if g.entries.len() >= MAX_WIRETAP_ENTRIES {
            g.entries.pop_front();
        }
        g.entries.push_back(WiretapEntry {
            seq,
            ts_ms,
            channel: clean_channel,
            summary: clean_summary,
            detail: clean_detail,
        });
    }

    pub fn snapshot(&self) -> Vec<WiretapEntry> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let skip = g.entries.len().saturating_sub(SNAPSHOT_WIRETAP_LIMIT);
        g.entries.iter().skip(skip).cloned().collect()
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.entries.clear();
    }
}

/// Decoded board revision info from `DeviceInfo` hex metadata strings.
pub fn parse_board_revision_from_device(dev: &DeviceInfo) -> Option<BoardRevisionInfo> {
    let hw_raw = dev.hardware_info.as_deref()?;
    let hw_info = parse_hex_u32(hw_raw)?;
    let upd_ver = dev
        .update_version
        .as_deref()
        .and_then(parse_hex_u32)
        .unwrap_or(0) as u16;
    Some(decode_board_revision(hw_info, dev.pid, upd_ver))
}

fn parse_hex_u32(s: &str) -> Option<u32> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    u32::from_str_radix(clean, 16).ok()
}

/// Deterministic Plug-and-Play actions computed when detected game or settings transition.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PnpActions {
    pub start_haptics: bool,
    pub stop_haptics: bool,
    pub audio_follow_pid: Option<Option<u32>>,
    pub start_dsu: bool,
    pub stop_dsu: bool,
    pub start_dsx: bool,
    pub stop_dsx: bool,
    pub start_telemetry: Option<TelemetrySource>,
    pub stop_telemetry: bool,
}

#[derive(Debug, Default)]
pub struct PnpAutomationState {
    last_game_id: Option<String>,
    last_follow_pid: Option<u32>,
    auto_started_haptics: bool,
    auto_started_dsu: bool,
    auto_started_dsx: bool,
    auto_started_telemetry: Option<TelemetrySource>,
    user_stopped_haptics_for_game: Option<String>,
}

/// Safely coerce raw integer mute LED mode into `MuteLedMode`, returning `None` on out-of-range
/// values instead of panicking/raising (BUG-028).
pub fn coerce_mute_led(raw: i64) -> Option<MuteLedMode> {
    match raw {
        0 => Some(MuteLedMode::Off),
        1 => Some(MuteLedMode::On),
        2 => Some(MuteLedMode::Pulse),
        _ => None,
    }
}

/// Inputs bundled cleanly for Plug-and-Play automation evaluation (zero clippy::too_many_arguments).
pub struct PnpEvalContext<'a> {
    pub detected: Option<&'a DetectedGame>,
    pub yield_state: &'a YieldState,
    pub settings: &'a AppSettings,
    pub easy_auto_adapt: bool,
    pub manual_audio_pid: Option<u32>,
    pub haptics_running: bool,
    pub dsu_running: bool,
    pub dsx_running: bool,
    pub telemetry_active: bool,
}

impl PnpAutomationState {
    pub fn mark_user_stopped_haptics(&mut self, current_game_id: Option<&str>) {
        self.auto_started_haptics = false;
        self.user_stopped_haptics_for_game = current_game_id.map(str::to_string);
    }

    pub fn mark_user_started_haptics(&mut self) {
        self.user_stopped_haptics_for_game = None;
    }

    pub fn mark_user_stopped_dsu(&mut self) {
        self.auto_started_dsu = false;
    }

    pub fn mark_user_stopped_dsx(&mut self) {
        self.auto_started_dsx = false;
    }

    pub fn mark_user_stopped_telemetry(&mut self) {
        self.auto_started_telemetry = None;
    }

    pub fn evaluate(&mut self, ctx: &PnpEvalContext<'_>) -> PnpActions {
        let detected = ctx.detected;
        let yield_state = ctx.yield_state;
        let settings = ctx.settings;
        let easy_auto_adapt = ctx.easy_auto_adapt;
        let manual_audio_pid = ctx.manual_audio_pid;
        let haptics_running = ctx.haptics_running;
        let dsu_running = ctx.dsu_running;
        let dsx_running = ctx.dsx_running;
        let telemetry_active = ctx.telemetry_active;
        let mut act = PnpActions::default();
        let cur_id = detected.map(|g| g.id.clone());

        if cur_id != self.last_game_id {
            self.last_game_id = cur_id.clone();
            if cur_id.is_none() {
                self.user_stopped_haptics_for_game = None;
            }
        }

        // P2: Per-process WASAPI loopback target follow (only when manual override is not active).
        let desired_pid = if manual_audio_pid.is_some() {
            manual_audio_pid
        } else if settings.per_process_audio_follow && !yield_state.paused {
            detected.map(|g| g.pid)
        } else {
            None
        };
        if desired_pid != self.last_follow_pid {
            self.last_follow_pid = desired_pid;
            act.audio_follow_pid = Some(desired_pid);
        }

        let Some(game) = detected else {
            // Game exited: tear down only services that Plug-and-Play itself auto-started.
            if self.auto_started_haptics {
                self.auto_started_haptics = false;
                if haptics_running {
                    act.stop_haptics = true;
                }
            }
            if self.auto_started_dsu {
                self.auto_started_dsu = false;
                if dsu_running {
                    act.stop_dsu = true;
                }
            }
            if self.auto_started_dsx {
                self.auto_started_dsx = false;
                if dsx_running {
                    act.stop_dsx = true;
                }
            }
            if self.auto_started_telemetry.is_some() {
                self.auto_started_telemetry = None;
                if telemetry_active {
                    act.stop_telemetry = true;
                }
            }
            return act;
        };

        // P1: Auto Live Audio-to-Haptics when a non-yield game launches.
        let suppressed_for_game = self
            .user_stopped_haptics_for_game
            .as_deref()
            .is_some_and(|id| id == game.id);
        if easy_auto_adapt
            && settings.auto_haptics_on_game
            && !yield_state.paused
            && !haptics_running
            && !suppressed_for_game
            && !matches!(
                game.passthrough_mode,
                PassthroughMode::NativeUsbYield | PassthroughMode::DirectHidModYield
            )
        {
            self.auto_started_haptics = true;
            act.start_haptics = true;
        }

        // P3a: Auto DSU server for Cemu / Yuzu / Ryujinx / Dolphin / RPCS3 / PCSX2.
        let is_dsu_game = game.passthrough_mode == PassthroughMode::Dsu
            || DSU_EMULATOR_EXES
                .iter()
                .any(|exe| game.exe_name.eq_ignore_ascii_case(exe));
        if is_dsu_game {
            if settings.auto_dsu_emulators && !dsu_running {
                self.auto_started_dsu = true;
                act.start_dsu = true;
            }
        } else if self.auto_started_dsu {
            self.auto_started_dsu = false;
            if dsu_running {
                act.stop_dsu = true;
            }
        }

        // P3b: Auto single-port racing telemetry for Forza / F1 / AC / BeamNG / Codemasters / SCS.
        let telem_src = if game.passthrough_mode == PassthroughMode::Telemetry {
            game.telemetry_source
                .as_deref()
                .and_then(TelemetrySource::parse)
        } else {
            None
        };
        if let Some(src) = telem_src {
            if settings.auto_telemetry_games
                && (!telemetry_active || self.auto_started_telemetry != Some(src))
            {
                self.auto_started_telemetry = Some(src);
                act.start_telemetry = Some(src);
            }
        } else if self.auto_started_telemetry.is_some() {
            self.auto_started_telemetry = None;
            if telemetry_active {
                act.stop_telemetry = true;
            }
        }

        // P3c: Auto DSX Legacy UDP :6969 for DSX mod games.
        if game.passthrough_mode == PassthroughMode::DsxUdp {
            if settings.auto_dsx_games && !dsx_running {
                self.auto_started_dsx = true;
                act.start_dsx = true;
            }
        } else if self.auto_started_dsx {
            self.auto_started_dsx = false;
            if dsx_running {
                act.stop_dsx = true;
            }
        }

        act
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CouchAction {
    CycleEasyPreset,
    TogglePause,
}

#[derive(Debug, Default)]
pub struct CouchControlTracker {
    mute_down_since_s: Option<f64>,
    long_fired: bool,
}

impl CouchControlTracker {
    pub fn reset(&mut self) {
        self.mute_down_since_s = None;
        self.long_fired = false;
    }

    pub fn step(&mut self, enabled: bool, input: &InputState, now_s: f64) -> Option<CouchAction> {
        if !enabled {
            self.reset();
            return None;
        }
        let pressed = is_mute_button_pressed(input);
        match (pressed, self.mute_down_since_s) {
            (true, None) => {
                self.mute_down_since_s = Some(now_s);
                self.long_fired = false;
                None
            }
            (true, Some(t0)) => {
                if !self.long_fired && (now_s - t0) >= MUTE_LONG_PRESS_S {
                    self.long_fired = true;
                    return Some(CouchAction::TogglePause);
                }
                None
            }
            (false, Some(_)) => {
                let was_long = self.long_fired;
                self.mute_down_since_s = None;
                self.long_fired = false;
                if !was_long {
                    Some(CouchAction::CycleEasyPreset)
                } else {
                    None
                }
            }
            (false, None) => None,
        }
    }
}

/// Manages real secondary DualSense/Edge transports for Multi-Pad slots P2..P4.
#[derive(Default)]
pub struct SecondaryPadsManager {
    slots: [Option<Arc<dyn ControllerTransport>>; 3],
    /// Tracks prior DSU connection state per secondary slot so already-disconnected slots
    /// emit zero spurious UDP packets (PERF-002) and yield entry disconnects cleanly (PROTO-001).
    prev_dsu_connected: [bool; 3],
}

impl SecondaryPadsManager {
    pub fn refresh(
        &mut self,
        primary_path: &str,
        multi_pad: &mut MultiPadManager,
        stopping: bool,
    ) -> usize {
        self.close_all(None);
        // BUG-001: never open secondary HID transports while stopping.
        if stopping {
            return 0;
        }
        let Ok(devices) = enumerate_dualsense_devices() else {
            return 0;
        };
        let mut connected_count = 0usize;
        let mut slot_idx = 0usize;
        for dev in devices {
            if dev.path.eq_ignore_ascii_case(primary_path) {
                continue;
            }
            if slot_idx >= 3 {
                break;
            }
            if let Ok(hid) = Win32HidTransport::new(dev)
                && hid.open().is_ok()
            {
                let arc: Arc<dyn ControllerTransport> = Arc::new(hid);
                let pad_slot = match slot_idx {
                    0 => PadSlotId::P2,
                    1 => PadSlotId::P3,
                    _ => PadSlotId::P4,
                };
                multi_pad.update_slot(
                    pad_slot,
                    &arc.device_info(),
                    true,
                    &InputState::default(),
                    "default",
                );
                self.slots[slot_idx] = Some(arc);
                self.prev_dsu_connected[slot_idx] = true;
                connected_count += 1;
                slot_idx += 1;
            }
        }
        connected_count
    }

    pub fn poll_all(&mut self, multi_pad: &mut MultiPadManager, dsu: &DsuServer) {
        let ids = [PadSlotId::P2, PadSlotId::P3, PadSlotId::P4];
        for (idx, slot_opt) in self.slots.iter().enumerate() {
            let Some(tr) = slot_opt else {
                // PERF-002: skip already-disconnected secondary slots 1..3 (zero spurious DSU UDP flood!).
                if self.prev_dsu_connected[idx] {
                    self.prev_dsu_connected[idx] = false;
                    dsu.push_slot_input(
                        idx + 1,
                        &InputState::default(),
                        false,
                        ds5_transport::ConnectionMode::Usb,
                        None,
                    );
                }
                continue;
            };
            let connected = tr.is_connected();
            if let Ok(Some(inp)) = tr.read_input(0) {
                let info = tr.device_info();
                multi_pad.update_slot(ids[idx], &info, connected, &inp, "default");
                if connected || self.prev_dsu_connected[idx] {
                    self.prev_dsu_connected[idx] = connected;
                    dsu.push_slot_input(idx + 1, &inp, connected, tr.wire_mode(), None);
                }
            }
        }
    }

    /// Close all secondary transports and optionally notify DSU that slots 1..3 disconnected (PROTO-001).
    pub fn close_all(&mut self, dsu: Option<&DsuServer>) {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(tr) = slot.take() {
                let _ = tr.close();
            }
            if self.prev_dsu_connected[idx] {
                self.prev_dsu_connected[idx] = false;
                if let Some(server) = dsu {
                    server.push_slot_input(
                        idx + 1,
                        &InputState::default(),
                        false,
                        ds5_transport::ConnectionMode::Usb,
                        None,
                    );
                }
            }
        }
    }
}
