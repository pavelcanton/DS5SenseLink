//! Plug-and-Play P1-P3 automation (with user-stop suppression, failure backoff, yield gating,
//! and in-game teardown, `BUG-020`), Zero-PII F8 Wiretap ring buffer with `SharedList` caching
//! (`PERF-003`), opt-in Couch Control (`MATH-019`), saturating hex board-revision decoding
//! (`MATH-020`), and Multi-Pad P2-P4 secondary transports with Feature 0x05 IMU calibration
//! (`PROTO-021`, `PROTO-022`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ds5_protocol::calibration::{ImuCalibration, parse_feature_calibration};
use ds5_protocol::constants::MuteLedMode;
use ds5_protocol::hardware::{BoardRevisionInfo, decode_board_revision, is_mute_button_pressed};
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{DSU_EMULATOR_EXES, DsuServer, TelemetrySource};
use ds5_transport::{
    ConnectionMode, ControllerTransport, DeviceInfo, Win32HidTransport,
    enumerate_dualsense_devices,
};
use serde::{Deserialize, Serialize};

use crate::automation::{DetectedGame, PassthroughMode, YieldState};
use crate::config::AppSettings;
use crate::device_fx::{MultiPadManager, PadSlotId};
use crate::error::SharedList;

const MAX_WIRETAP_ENTRIES: usize = 128;
const SNAPSHOT_WIRETAP_LIMIT: usize = 48;
const MAX_WIRETAP_CHANNEL_BYTES: usize = 64;
const MAX_WIRETAP_SUMMARY_BYTES: usize = 512;
const MAX_WIRETAP_DETAIL_BYTES: usize = 2048;
const MUTE_LONG_PRESS_S: f64 = 0.8;
const PNP_RETRY_BACKOFF_S: f64 = 5.0;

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

fn scrub_and_cap(raw: &str, max_bytes: usize) -> String {
    let pre = truncate_utf8_prefix(raw, max_bytes.saturating_mul(2));
    let scrubbed = scrub_pii(pre);
    truncate_utf8_prefix(&scrubbed, max_bytes).to_string()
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
    cached: Option<SharedList<WiretapEntry>>,
}

impl WiretapBuffer {
    pub fn push(&self, ts_ms: u64, channel: &str, summary: &str, detail: &str) {
        // BUG-020: scrub and truncate ALL 3 fields (including channel!) outside the Mutex.
        let clean_channel = scrub_and_cap(channel, MAX_WIRETAP_CHANNEL_BYTES);
        let clean_summary = scrub_and_cap(summary, MAX_WIRETAP_SUMMARY_BYTES);
        let clean_detail = scrub_and_cap(detail, MAX_WIRETAP_DETAIL_BYTES);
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
        g.cached = None;
    }

    #[cfg(test)]
    pub fn snapshot(&self) -> Vec<WiretapEntry> {
        self.shared_snapshot().to_vec()
    }

    /// O(1) `Arc`-backed wiretap tail for 125 Hz snapshots (`PERF-003`).
    pub(crate) fn shared_snapshot(&self) -> SharedList<WiretapEntry> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref c) = g.cached {
            return c.clone();
        }
        let skip = g.entries.len().saturating_sub(SNAPSHOT_WIRETAP_LIMIT);
        let built = SharedList::new(g.entries.iter().skip(skip).cloned().collect());
        g.cached = Some(built.clone());
        built
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.entries.clear();
        g.cached = None;
    }
}

/// Decoded board revision info from `DeviceInfo` hex metadata strings (`MATH-020`).
pub fn parse_board_revision_from_device(dev: &DeviceInfo) -> Option<BoardRevisionInfo> {
    let hw_raw = dev.hardware_info.as_deref()?;
    let hw_info = parse_hex_u32(hw_raw)?;
    let upd_ver = match dev.update_version.as_deref().map(str::trim) {
        None | Some("") => 0u16,
        // MATH-020: reject malformed/plus-prefixed hex and saturate values > u16::MAX via u16::try_from
        // instead of wrapping u32 -> u16 into a false low firmware version.
        Some(raw_uv) => {
            let parsed = parse_hex_u32(raw_uv)?;
            u16::try_from(parsed).unwrap_or(u16::MAX)
        }
    };
    Some(decode_board_revision(hw_info, dev.pid, upd_ver))
}

fn parse_hex_u32(s: &str) -> Option<u32> {
    let trimmed = s.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(clean, 16).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PnpServiceKind {
    Haptics,
    Dsu,
    Dsx,
    Telemetry,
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
    user_stopped_dsu_for_game: Option<String>,
    user_stopped_dsx_for_game: Option<String>,
    user_stopped_telemetry_for_game: Option<String>,
    retry_haptics_after_s: Option<f64>,
    retry_dsu_after_s: Option<f64>,
    retry_dsx_after_s: Option<f64>,
    retry_telemetry_after_s: Option<f64>,
}

/// Safely coerce raw integer mute LED mode into `MuteLedMode`, returning `None` on out-of-range
/// values instead of panicking/raising (`BUG-028`).
pub fn coerce_mute_led(raw: i64) -> Option<MuteLedMode> {
    match raw {
        0 => Some(MuteLedMode::Off),
        1 => Some(MuteLedMode::On),
        2 => Some(MuteLedMode::Pulse),
        _ => None,
    }
}

/// Inputs bundled cleanly for Plug-and-Play automation evaluation.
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
    pub now_s: f64,
}

fn backoff_ready(retry_after: Option<f64>, now_s: f64) -> bool {
    match retry_after {
        None => true,
        Some(until) => now_s.is_finite() && now_s >= until,
    }
}

impl PnpAutomationState {
    pub fn mark_user_stopped_haptics(&mut self, current_game_id: Option<&str>) {
        self.auto_started_haptics = false;
        self.user_stopped_haptics_for_game = current_game_id.map(str::to_string);
    }

    pub fn mark_user_started_haptics(&mut self) {
        self.user_stopped_haptics_for_game = None;
        self.retry_haptics_after_s = None;
    }

    pub fn mark_user_stopped_dsu(&mut self, current_game_id: Option<&str>) {
        self.auto_started_dsu = false;
        self.user_stopped_dsu_for_game = current_game_id.map(str::to_string);
    }

    pub fn mark_user_started_dsu(&mut self) {
        self.user_stopped_dsu_for_game = None;
        self.retry_dsu_after_s = None;
    }

    pub fn mark_user_stopped_dsx(&mut self, current_game_id: Option<&str>) {
        self.auto_started_dsx = false;
        self.user_stopped_dsx_for_game = current_game_id.map(str::to_string);
    }

    pub fn mark_user_started_dsx(&mut self) {
        self.user_stopped_dsx_for_game = None;
        self.retry_dsx_after_s = None;
    }

    pub fn mark_user_stopped_telemetry(&mut self, current_game_id: Option<&str>) {
        self.auto_started_telemetry = None;
        self.user_stopped_telemetry_for_game = current_game_id.map(str::to_string);
    }

    pub fn mark_user_started_telemetry(&mut self) {
        self.user_stopped_telemetry_for_game = None;
        self.retry_telemetry_after_s = None;
    }

    /// Records a service start failure so Plug-and-Play backs off instead of retrying at 125 Hz (`BUG-020`).
    pub fn record_start_failure(&mut self, kind: PnpServiceKind, now_s: f64) {
        let next_retry = if now_s.is_finite() {
            Some(now_s + PNP_RETRY_BACKOFF_S)
        } else {
            None
        };
        match kind {
            PnpServiceKind::Haptics => {
                self.auto_started_haptics = false;
                self.retry_haptics_after_s = next_retry;
            }
            PnpServiceKind::Dsu => {
                self.auto_started_dsu = false;
                self.retry_dsu_after_s = next_retry;
            }
            PnpServiceKind::Dsx => {
                self.auto_started_dsx = false;
                self.retry_dsx_after_s = next_retry;
            }
            PnpServiceKind::Telemetry => {
                self.auto_started_telemetry = None;
                self.retry_telemetry_after_s = next_retry;
            }
        }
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
        let now_s = ctx.now_s;
        let mut act = PnpActions::default();
        let cur_id = detected.map(|g| g.id.clone());

        if cur_id != self.last_game_id {
            self.last_game_id = cur_id.clone();
            self.user_stopped_haptics_for_game = None;
            self.user_stopped_dsu_for_game = None;
            self.user_stopped_dsx_for_game = None;
            self.user_stopped_telemetry_for_game = None;
            self.retry_haptics_after_s = None;
            self.retry_dsu_after_s = None;
            self.retry_dsx_after_s = None;
            self.retry_telemetry_after_s = None;
        }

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

        // P1: Auto Live Audio-to-Haptics with in-game teardown (`BUG-020`).
        let haptics_eligible = easy_auto_adapt
            && settings.auto_haptics_on_game
            && !matches!(
                game.passthrough_mode,
                PassthroughMode::NativeUsbYield | PassthroughMode::DirectHidModYield
            );
        let suppressed_haptics = self
            .user_stopped_haptics_for_game
            .as_deref()
            .is_some_and(|id| id == game.id);
        if haptics_eligible {
            if !yield_state.paused
                && !haptics_running
                && !suppressed_haptics
                && backoff_ready(self.retry_haptics_after_s, now_s)
            {
                self.auto_started_haptics = true;
                act.start_haptics = true;
            }
        } else if self.auto_started_haptics {
            self.auto_started_haptics = false;
            if haptics_running {
                act.stop_haptics = true;
            }
        }

        // P3a: Auto DSU server gated on !yield_state.paused, user-stop suppression, and backoff (`BUG-020`).
        let is_dsu_game = game.passthrough_mode == PassthroughMode::Dsu
            || DSU_EMULATOR_EXES
                .iter()
                .any(|exe| game.exe_name.eq_ignore_ascii_case(exe));
        let suppressed_dsu = self
            .user_stopped_dsu_for_game
            .as_deref()
            .is_some_and(|id| id == game.id);
        if is_dsu_game && settings.auto_dsu_emulators {
            if !yield_state.paused
                && !dsu_running
                && !suppressed_dsu
                && backoff_ready(self.retry_dsu_after_s, now_s)
            {
                self.auto_started_dsu = true;
                act.start_dsu = true;
            }
        } else if self.auto_started_dsu {
            self.auto_started_dsu = false;
            if dsu_running {
                act.stop_dsu = true;
            }
        }

        // P3b: Auto single-port racing telemetry gated on !yield_state.paused (`BUG-020`).
        let telem_src = if game.passthrough_mode == PassthroughMode::Telemetry {
            game.telemetry_source
                .as_deref()
                .and_then(TelemetrySource::parse)
        } else {
            None
        };
        let suppressed_telem = self
            .user_stopped_telemetry_for_game
            .as_deref()
            .is_some_and(|id| id == game.id);
        if let Some(src) = telem_src
            && settings.auto_telemetry_games
        {
            if !yield_state.paused
                && !suppressed_telem
                && (!telemetry_active || self.auto_started_telemetry != Some(src))
                && backoff_ready(self.retry_telemetry_after_s, now_s)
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

        // P3c: Auto DSX Legacy UDP :6969 gated on !yield_state.paused (`BUG-020`).
        let suppressed_dsx = self
            .user_stopped_dsx_for_game
            .as_deref()
            .is_some_and(|id| id == game.id);
        if game.passthrough_mode == PassthroughMode::DsxUdp && settings.auto_dsx_games {
            if !yield_state.paused
                && !dsx_running
                && !suppressed_dsx
                && backoff_ready(self.retry_dsx_after_s, now_s)
            {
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

    /// Evaluates Mute button short/long press gestures with non-finite timestamp guard (`MATH-019`)
    /// and active-yield cycling suppression (`BUG-020`).
    pub fn step(
        &mut self,
        enabled: bool,
        yield_active: bool,
        input: &InputState,
        now_s: f64,
    ) -> Option<CouchAction> {
        if !enabled {
            self.reset();
            return None;
        }
        if !now_s.is_finite() {
            return None;
        }
        if let Some(t0) = self.mute_down_since_s
            && now_s < t0
        {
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
                // BUG-020: block Easy preset cycling during active yield.
                if !was_long && !yield_active {
                    Some(CouchAction::CycleEasyPreset)
                } else {
                    None
                }
            }
            (false, None) => None,
        }
    }
}

/// Injectable enumerator/opener for secondary DualSense controllers P2..P4 (`ARCH-001`, `TEST-007`).
pub type SecondaryPadEnumerator =
    dyn Fn() -> Vec<Arc<dyn ControllerTransport>> + Send + Sync;

fn default_enumerate_secondary_transports() -> Vec<Arc<dyn ControllerTransport>> {
    let Ok(devices) = enumerate_dualsense_devices() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dev in devices {
        if let Ok(hid) = Win32HidTransport::new(dev) {
            out.push(Arc::new(hid) as Arc<dyn ControllerTransport>);
        }
    }
    out
}

/// Manages secondary DualSense/Edge transports for Multi-Pad slots P2..P4 (`PROTO-021`, `PROTO-022`, `BUG-020`).
pub struct SecondaryPadsManager {
    slots: [Option<Arc<dyn ControllerTransport>>; 3],
    imu_cals: [Option<ImuCalibration>; 3],
    prev_dsu_connected: [bool; 3],
    enumerator: Arc<SecondaryPadEnumerator>,
}

impl Default for SecondaryPadsManager {
    fn default() -> Self {
        Self::with_enumerator(Arc::new(default_enumerate_secondary_transports))
    }
}

impl SecondaryPadsManager {
    pub fn with_enumerator(enumerator: Arc<SecondaryPadEnumerator>) -> Self {
        Self {
            slots: [None, None, None],
            imu_cals: [None, None, None],
            prev_dsu_connected: [false; 3],
            enumerator,
        }
    }

    fn disconnect_slot(
        &mut self,
        idx: usize,
        multi_pad: Option<&mut MultiPadManager>,
        dsu: Option<&DsuServer>,
    ) {
        const IDS: [PadSlotId; 3] = [PadSlotId::P2, PadSlotId::P3, PadSlotId::P4];
        if let Some(tr) = self.slots[idx].take() {
            let _ = tr.close();
        }
        self.imu_cals[idx] = None;
        if let Some(mp) = multi_pad {
            mp.clear_slot(IDS[idx]);
        }
        if self.prev_dsu_connected[idx]
            && let Some(server) = dsu
        {
            self.prev_dsu_connected[idx] = false;
            server.push_slot_input(
                idx + 1,
                &InputState::default(),
                false,
                ConnectionMode::Usb,
                None,
            );
        }
    }

    pub fn refresh(
        &mut self,
        primary_path: &str,
        multi_pad: &mut MultiPadManager,
        dsu: Option<&DsuServer>,
        stopping: bool,
    ) -> usize {
        // Close existing handles and clear P2..P4 in MultiPadManager first; hold DSU disconnect
        // notifications until we see which slots remain unpopulated (`PROTO-022`).
        for idx in 0..3 {
            if let Some(tr) = self.slots[idx].take() {
                let _ = tr.close();
            }
            self.imu_cals[idx] = None;
        }
        for slot_id in [PadSlotId::P2, PadSlotId::P3, PadSlotId::P4] {
            multi_pad.clear_slot(slot_id);
        }

        if stopping {
            self.flush_unpopulated_dsu_disconnects(0, dsu);
            return 0;
        }

        let candidates = (self.enumerator)();
        let mut slot_idx = 0usize;
        for cand in candidates {
            if slot_idx >= 3 {
                break;
            }
            let dev_path = cand.device_info().path;
            if !primary_path.is_empty() && dev_path.eq_ignore_ascii_case(primary_path) {
                continue;
            }
            if cand.open().is_ok() {
                let pad_slot = match slot_idx {
                    0 => PadSlotId::P2,
                    1 => PadSlotId::P3,
                    _ => PadSlotId::P4,
                };
                // ARCH-002: set official Sony player indicator LEDs (P2=0x0A, P3=0x15, P4=0x1B) on secondary pads.
                let mut led_cmd = OutputCommand::new();
                led_cmd.player_leds = Some(pad_slot.player_led_mask());
                led_cmd.allow_unofficial_triggers = false;
                let _ = cand.send_output(&led_cmd);

                // PROTO-021: parse and cache Feature 0x05 factory IMU calibration per secondary pad.
                let is_bt = cand.wire_mode() == ConnectionMode::Bluetooth;
                self.imu_cals[slot_idx] = cand
                    .raw_imu_calibration()
                    .and_then(|raw| parse_feature_calibration(&raw, is_bt).ok());

                multi_pad.update_slot(
                    pad_slot,
                    &cand.device_info(),
                    true,
                    &InputState::default(),
                    "default",
                );
                self.slots[slot_idx] = Some(cand);
                self.prev_dsu_connected[slot_idx] = true;
                slot_idx += 1;
            }
        }

        self.flush_unpopulated_dsu_disconnects(slot_idx, dsu);
        slot_idx
    }

    fn flush_unpopulated_dsu_disconnects(&mut self, populated: usize, dsu: Option<&DsuServer>) {
        for (idx, prev_conn) in self
            .prev_dsu_connected
            .iter_mut()
            .enumerate()
            .skip(populated)
        {
            if *prev_conn
                && let Some(server) = dsu
            {
                *prev_conn = false;
                server.push_slot_input(
                    idx + 1,
                    &InputState::default(),
                    false,
                    ConnectionMode::Usb,
                    None,
                );
            }
        }
    }

    pub fn poll_all(&mut self, multi_pad: &mut MultiPadManager, dsu: &DsuServer) {
        const IDS: [PadSlotId; 3] = [PadSlotId::P2, PadSlotId::P3, PadSlotId::P4];
        for idx in 0..3 {
            let Some(tr) = self.slots[idx].clone() else {
                if self.prev_dsu_connected[idx] {
                    self.prev_dsu_connected[idx] = false;
                    dsu.push_slot_input(
                        idx + 1,
                        &InputState::default(),
                        false,
                        ConnectionMode::Usb,
                        None,
                    );
                }
                continue;
            };

            if !tr.is_connected() {
                self.disconnect_slot(idx, Some(multi_pad), Some(dsu));
                continue;
            }

            let max_reads = if tr.device_info().connection_mode == ConnectionMode::Mock
                || tr.wire_mode() == ConnectionMode::Mock
            {
                1
            } else {
                64
            };
            let mut latest_inp: Option<InputState> = None;
            let mut read_err = false;
            for _ in 0..max_reads {
                match tr.read_input(0) {
                    Ok(Some(inp)) => {
                        latest_inp = Some(inp);
                    }
                    Ok(None) => break,
                    Err(_) => {
                        read_err = true;
                        break;
                    }
                }
            }

            if read_err || !tr.is_connected() {
                // BUG-020: close dead handle on read_input Err and notify MultiPadManager & DsuServer!
                self.disconnect_slot(idx, Some(multi_pad), Some(dsu));
                continue;
            }
            if let Some(inp) = latest_inp {
                let info = tr.device_info();
                multi_pad.update_slot(IDS[idx], &info, true, &inp, "default");
                self.prev_dsu_connected[idx] = true;
                // PROTO-021: pass cached Feature 0x05 IMU calibration into DSU secondary slots.
                dsu.push_slot_input(
                    idx + 1,
                    &inp,
                    true,
                    tr.wire_mode(),
                    self.imu_cals[idx].as_ref(),
                );
            }
        }
    }

    /// Close all secondary transports and reset MultiPadManager / DsuServer slots (`PROTO-001`, `PROTO-022`).
    pub fn close_all(&mut self, mut multi_pad: Option<&mut MultiPadManager>, dsu: Option<&DsuServer>) {
        for idx in 0..3 {
            self.disconnect_slot(idx, multi_pad.as_deref_mut(), dsu);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds5_transport::{MockTransport, TransportError};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DisconnectableSecondary {
        inner: MockTransport,
        fail_reads: AtomicBool,
    }

    impl DisconnectableSecondary {
        fn new(path: &str) -> Self {
            let tr = MockTransport::new(ConnectionMode::Usb);
            let _ = path;
            Self {
                inner: tr,
                fail_reads: AtomicBool::new(false),
            }
        }
    }

    impl ControllerTransport for DisconnectableSecondary {
        fn device_info(&self) -> DeviceInfo {
            let mut info = self.inner.device_info();
            info.path = "mock://secondary/p2".to_string();
            info
        }
        fn wire_mode(&self) -> ConnectionMode {
            self.inner.wire_mode()
        }
        fn is_connected(&self) -> bool {
            self.inner.is_connected()
        }
        fn open(&self) -> Result<(), TransportError> {
            self.inner.open()
        }
        fn close(&self) -> Result<(), TransportError> {
            self.inner.close()
        }
        fn read_input(&self, timeout_ms: u32) -> Result<Option<InputState>, TransportError> {
            if self.fail_reads.load(Ordering::SeqCst) {
                return Err(TransportError::NotConnected);
            }
            self.inner.read_input(timeout_ms)
        }
        fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
            self.inner.send_output(cmd)
        }
        fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
            self.inner.send_bt_haptics(tlv_64b)
        }
        fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
            self.inner.raw_imu_calibration()
        }
    }

    #[test]
    fn wiretap_channel_pii_scrub_board_revision_saturation_and_couch_yield_guard() {
        let tap = WiretapBuffer::default();
        let synth_win_path = format!("{}{}{}", "C:\\", "Users", "\\SecretUser\\chan");
        tap.push(
            10,
            &synth_win_path,
            "alice@example.com",
            "AA:BB:CC:DD:EE:FF",
        );
        let snap = tap.snapshot();
        assert_eq!(snap.len(), 1);
        assert!(!snap[0].channel.contains("SecretUser"));
        assert!(!snap[0].summary.contains("alice@example.com"));
        assert!(!snap[0].detail.contains("AA:BB:CC:DD:EE:FF"));
        tap.clear();
        assert!(tap.snapshot().is_empty());

        // MATH-020: leading '+' rejected and update_version > 0xFFFF saturated instead of wrapped.
        let tr = MockTransport::new(ConnectionMode::Usb);
        let mut dev = tr.device_info();
        dev.hardware_info = Some("+0x00001100".to_string());
        assert!(parse_board_revision_from_device(&dev).is_none());
        dev.hardware_info = Some("0x00001100".to_string());
        dev.update_version = Some("+0400".to_string());
        assert!(parse_board_revision_from_device(&dev).is_none());
        dev.update_version = Some("0x00010001".to_string());
        let rev = parse_board_revision_from_device(&dev);
        assert!(rev.as_ref().is_some_and(|r| r.firmware_advisory.is_none()));

        // BUG-020 & MATH-019: CouchControlTracker suppresses cycling during yield and guards NaN time.
        let mut couch = CouchControlTracker::default();
        let down = InputState {
            buttons_2: 0x04,
            ..InputState::default()
        };
        let up = InputState::default();
        assert!(couch.step(true, true, &down, 1.0).is_none());
        assert!(couch.step(true, true, &down, f64::NAN).is_none());
        // Short release during active yield must NOT emit CycleEasyPreset!
        assert!(couch.step(true, true, &up, 1.2).is_none());
        // Long press (>= 0.8s) emits TogglePause even during yield.
        assert!(couch.step(true, true, &down, 2.0).is_none());
        assert_eq!(
            couch.step(true, true, &down, 2.85),
            Some(CouchAction::TogglePause)
        );
        assert!(couch.step(true, true, &up, 2.9).is_none());
    }

    #[test]
    fn secondary_pads_manager_calibrates_p2_and_cleans_up_on_read_error_or_unplug() {
        let sec = Arc::new(DisconnectableSecondary::new("p2"));
        let present = Arc::new(AtomicBool::new(true));
        let sec_for_enum = Arc::clone(&sec);
        let present_for_enum = Arc::clone(&present);
        let mut mgr = SecondaryPadsManager::with_enumerator(Arc::new(move || {
            if present_for_enum.load(Ordering::SeqCst) {
                vec![Arc::clone(&sec_for_enum) as Arc<dyn ControllerTransport>]
            } else {
                Vec::new()
            }
        }));
        let mut mp = MultiPadManager::default();
        let dsu = DsuServer::new();

        assert_eq!(mgr.refresh("mock://dualsense/usb", &mut mp, Some(&dsu), false), 1);
        assert!(mp.statuses()[1].connected);
        mgr.poll_all(&mut mp, &dsu);
        assert!(mp.statuses()[1].connected);

        // Simulate read_input disconnect error -> closes dead handle and clears MultiPad slot P2!
        sec.fail_reads.store(true, Ordering::SeqCst);
        mgr.poll_all(&mut mp, &dsu);
        assert!(!mp.statuses()[1].connected);
        assert!(!sec.is_connected());

        // Reconnect, then unplug and refresh -> P2 cleared cleanly!
        sec.fail_reads.store(false, Ordering::SeqCst);
        assert_eq!(mgr.refresh("mock://dualsense/usb", &mut mp, Some(&dsu), false), 1);
        assert!(mp.statuses()[1].connected);
        present.store(false, Ordering::SeqCst);
        assert_eq!(mgr.refresh("mock://dualsense/usb", &mut mp, Some(&dsu), false), 0);
        assert!(!mp.statuses()[1].connected);
    }

    #[test]
    fn pnp_automation_user_stop_suppression_backoff_yield_gating_and_ingame_teardown() {
        let mut pnp = PnpAutomationState::default();
        let mut settings = AppSettings::default();
        let mut ys = YieldState::default();
        let emu = DetectedGame {
            id: "yuzu".into(),
            title: "Yuzu".into(),
            exe_name: "yuzu.exe".into(),
            pid: 900,
            is_foreground: true,
            profile_id: "default".into(),
            passthrough_mode: PassthroughMode::Dsu,
            native_dualsense_usb: false,
            native_dualsense_bt: false,
            telemetry_source: None,
        };

        // While yielding, P1/P3a must NOT start!
        ys.paused = true;
        let act_yield = pnp.evaluate(&PnpEvalContext {
            detected: Some(&emu),
            yield_state: &ys,
            settings: &settings,
            easy_auto_adapt: true,
            manual_audio_pid: None,
            haptics_running: false,
            dsu_running: false,
            dsx_running: false,
            telemetry_active: false,
            now_s: 1.0,
        });
        assert!(!act_yield.start_haptics && !act_yield.start_dsu);

        // Unpaused -> starts haptics & DSU
        ys.paused = false;
        let act_start = pnp.evaluate(&PnpEvalContext {
            detected: Some(&emu),
            yield_state: &ys,
            settings: &settings,
            easy_auto_adapt: true,
            manual_audio_pid: None,
            haptics_running: false,
            dsu_running: false,
            dsx_running: false,
            telemetry_active: false,
            now_s: 2.0,
        });
        assert!(act_start.start_haptics && act_start.start_dsu);

        // Simulate bind failure on DSU -> backs off for 5.0s instead of 125 Hz retry storm!
        pnp.record_start_failure(PnpServiceKind::Dsu, 2.0);
        let act_backoff = pnp.evaluate(&PnpEvalContext {
            detected: Some(&emu),
            yield_state: &ys,
            settings: &settings,
            easy_auto_adapt: true,
            manual_audio_pid: None,
            haptics_running: true,
            dsu_running: false,
            dsx_running: false,
            telemetry_active: false,
            now_s: 2.008,
        });
        assert!(!act_backoff.start_dsu);

        // After 5.1s backoff elapses, retry is permitted.
        let act_retry = pnp.evaluate(&PnpEvalContext {
            detected: Some(&emu),
            yield_state: &ys,
            settings: &settings,
            easy_auto_adapt: true,
            manual_audio_pid: None,
            haptics_running: true,
            dsu_running: false,
            dsx_running: false,
            telemetry_active: false,
            now_s: 7.2,
        });
        assert!(act_retry.start_dsu);

        // User manually stops DSU -> suppressed for current game!
        pnp.mark_user_stopped_dsu(Some("yuzu"));
        let act_supp = pnp.evaluate(&PnpEvalContext {
            detected: Some(&emu),
            yield_state: &ys,
            settings: &settings,
            easy_auto_adapt: true,
            manual_audio_pid: None,
            haptics_running: true,
            dsu_running: false,
            dsx_running: false,
            telemetry_active: false,
            now_s: 8.0,
        });
        assert!(!act_supp.start_dsu);

        // Disabling auto_haptics_on_game while in-game tears down P1 auto-started haptics!
        settings.auto_haptics_on_game = false;
        let act_teardown = pnp.evaluate(&PnpEvalContext {
            detected: Some(&emu),
            yield_state: &ys,
            settings: &settings,
            easy_auto_adapt: true,
            manual_audio_pid: None,
            haptics_running: true,
            dsu_running: false,
            dsx_running: false,
            telemetry_active: false,
            now_s: 9.0,
        });
        assert!(act_teardown.stop_haptics);
    }
}
