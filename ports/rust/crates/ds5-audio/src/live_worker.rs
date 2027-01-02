#![deny(unsafe_code)]

//! Dedicated real-time Audio-to-Haptics worker thread (MMCSS High + EcoQoS bypass + zero-alloc DSP loop).
//! Enforces single-lock per-tick SharedState synchronization (`PERF-006`), RAII panic-safe
//! `running = false` cleanup (`BUG-008`), clean Auto USB vs BT routing, pause/yield USB stream
//! release, silent-loopback Rumble-to-VCM synthesis, and interruptible stop (`CONCURRENCY-004`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
use ds5_safety::pii::sanitize_audio_error;
use serde::{Deserialize, Serialize};

use crate::burst::{RtBurstPlayer, VcmBurstSlot};

use crate::dsp_haptics::{
    AudioToHapticsProcessor, BT_HAPTICS_CHUNK_FRAMES, HapticsConfig, RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv, pack_4ch_usb_pcm16_into,
};
use crate::error::AudioError;
use crate::fft::SpectrumAnalyzer16;
use crate::session_probe::{DeniedPidCache, ProcessLoopbackMode};
pub use crate::wasapi_streams::{
    BtHapticsSink, CaptureSource, LiveStreamFactory, MockCaptureSource, MockUsbSink, UsbRenderSink,
};
use crate::wasapi_streams::{
    WasapiCaptureTarget, WorkerStopSignal, build_default_live_stream_factory,
};
use crate::wasapi_win32::MmcssGuard;

const SILENT_RUMBLE_TICK_FRAMES: usize = 480;
const SILENT_ZERO_TIMEOUT: Duration = Duration::from_millis(24);
const BT_MIN_PACKET_INTERVAL: Duration = Duration::from_millis(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveSinkMode {
    #[default]
    Auto,
    Usb4Ch,
    Bt0x32,
    Mock,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct LiveHapticsStatus {
    pub running: bool,
    pub paused: bool,
    pub pause_reason: String,
    pub sink_mode: LiveSinkMode,
    pub headphones_connected: bool,
    pub target_pid: Option<u32>,
    pub loopback_mode: ProcessLoopbackMode,
    pub frames_processed: u64,
    pub vcm_rms_left: f32,
    pub vcm_rms_right: f32,
    pub vcm_peak: f32,
    pub spectrum_16: [f32; 16],
    pub last_error: Option<String>,
}

impl LiveHapticsStatus {
    #[inline]
    fn clear_vcm_levels(&mut self) {
        self.vcm_rms_left = 0.0;
        self.vcm_rms_right = 0.0;
        self.vcm_peak = 0.0;
        self.spectrum_16 = [0.0; 16];
    }
}

struct SharedState {
    config: HapticsConfig,
    config_dirty: bool,
    target_dirty: bool,
    rumble_motors: (u8, u8),
    status: LiveHapticsStatus,
    denied_pids: DeniedPidCache,
}

/// Panic-safe RAII Drop guard ensuring `status.running = false` and VCM telemetry are always
/// cleared whenever the RT worker thread exits (`BUG-008`).
struct WorkerRunningGuard {
    shared: Arc<Mutex<SharedState>>,
}

impl Drop for WorkerRunningGuard {
    fn drop(&mut self) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.running = false;
        g.status.clear_vcm_levels();
    }
}

/// Coalesced output update from tick `t-1` committed in the same single `Mutex::lock()` that
/// snapshots inputs for tick `t` (`PERF-006`).
#[derive(Default)]
struct PendingTickCommit {
    frames_added: u64,
    levels: Option<(f32, f32, f32, [f32; 16])>,
    zero_levels: bool,
    new_error: Option<String>,
    clear_error: bool,
    denied_pid: Option<u32>,
}

impl PendingTickCommit {
    fn apply_to(self, state: &mut SharedState) {
        if self.frames_added > 0 {
            state.status.frames_processed = state
                .status
                .frames_processed
                .saturating_add(self.frames_added);
        }
        if let Some((rms_l, rms_r, peak, bins)) = self.levels {
            state.status.vcm_rms_left = rms_l;
            state.status.vcm_rms_right = rms_r;
            state.status.vcm_peak = peak;
            state.status.spectrum_16 = bins;
        } else if self.zero_levels {
            state.status.clear_vcm_levels();
        }
        if let Some(pid) = self.denied_pid {
            state.denied_pids.mark_denied(pid);
        }
        if let Some(err) = self.new_error {
            state.status.last_error = Some(err);
        } else if self.clear_error {
            state.status.last_error = None;
        }
    }
}

struct TickSnapshot {
    paused: bool,
    hp_connected: bool,
    spk_gain: f32,
    rumble_on: bool,
    rumble_gain: f64,
    motors: (u8, u8),
    new_config: Option<HapticsConfig>,
    target_dirty: bool,
    target_pid: Option<u32>,
    loopback_mode: ProcessLoopbackMode,
    pid_is_denied: bool,
}

impl TickSnapshot {
    fn sync_one_lock(state: &mut SharedState, pending: Option<PendingTickCommit>) -> Self {
        if let Some(commit) = pending {
            commit.apply_to(state);
        }
        let new_config = if state.config_dirty {
            state.config_dirty = false;
            Some(state.config.clone())
        } else {
            None
        };
        let target_dirty = state.target_dirty;
        state.target_dirty = false;
        let target_pid = state.status.target_pid;
        let pid_is_denied = target_pid.is_some_and(|p| state.denied_pids.is_denied(p));

        Self {
            paused: state.status.paused,
            hp_connected: state.status.headphones_connected,
            spk_gain: state.config.speaker_passthrough_gain as f32,
            rumble_on: state.config.rumble_to_vcm_enabled,
            rumble_gain: state.config.rumble_vcm_gain,
            motors: state.rumble_motors,
            new_config,
            target_dirty,
            target_pid,
            loopback_mode: state.status.loopback_mode,
            pid_is_denied,
        }
    }
}

pub struct LiveHapticsWorker {
    shared: Arc<Mutex<SharedState>>,
    burst_slot: Arc<VcmBurstSlot>,
    paused_flag: Arc<AtomicBool>,
    stop_signal: WorkerStopSignal,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl LiveHapticsWorker {
    pub fn new(config: HapticsConfig) -> Result<Self, AudioError> {
        let _ = AudioToHapticsProcessor::new(config.clone())?;
        let _ = RumbleToVcmSynthesizer::new(config.sample_rate)?;
        Ok(Self {
            shared: Arc::new(Mutex::new(SharedState {
                config,
                config_dirty: false,
                target_dirty: false,
                rumble_motors: (0, 0),
                status: LiveHapticsStatus::default(),
                denied_pids: DeniedPidCache::default(),
            })),
            burst_slot: Arc::new(VcmBurstSlot::new()),
            paused_flag: Arc::new(AtomicBool::new(false)),
            stop_signal: WorkerStopSignal::new(),
            handle: Mutex::new(None),
        })
    }

    /// Enqueue a bounded (`<= 48,000` frames = 1 s) 48 kHz stereo VCM burst into the single-slot
    /// replace-latest mix-in buffer consumed non-blockingly by the active RT haptics thread.
    ///
    /// Suppressed while the worker is paused/yielding. Empty inputs are ignored.
    pub fn push_vcm_burst(&self, stereo_48k: Vec<(f32, f32)>) {
        if self.paused_flag.load(Ordering::Acquire) {
            return;
        }
        self.burst_slot.push(stereo_48k);
    }

    /// Immediately clear any pending or currently playing VCM mix-in burst (for Panic Reset / Yield).
    pub fn clear_vcm_burst(&self) {
        self.burst_slot.clear();
    }

    pub fn update_config(&self, config: HapticsConfig) -> Result<(), AudioError> {
        let _ = AudioToHapticsProcessor::new(config.clone())?;
        let _ = RumbleToVcmSynthesizer::new(config.sample_rate)?;
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.config = config;
        g.config_dirty = true;
        Ok(())
    }

    pub fn set_rumble_motors(&self, left: u8, right: u8) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.rumble_motors = (left, right);
    }

    pub fn set_headphones_connected(&self, connected: bool) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.headphones_connected = connected;
    }

    pub fn set_paused(&self, paused: bool, reason: impl Into<String>) {
        self.paused_flag.store(paused, Ordering::Release);
        if paused {
            self.burst_slot.clear();
        }
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.paused = paused;
        g.status.pause_reason = if paused { reason.into() } else { String::new() };
        if paused {
            g.status.clear_vcm_levels();
        }
    }

    pub fn set_process_loopback_target(&self, pid: Option<u32>, mode: ProcessLoopbackMode) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(p) = pid
            && (p == 0 || p == 4 || p == std::process::id())
        {
            g.status.last_error = Some(format!(
                "Rejected invalid process loopback PID {p} (system/self process prohibited)"
            ));
            return;
        }
        if g.status.target_pid != pid || g.status.loopback_mode != mode {
            g.status.target_pid = pid;
            g.status.loopback_mode = mode;
            g.target_dirty = true;
        }
    }

    pub fn is_pid_denied(&self, pid: u32) -> bool {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .denied_pids
            .is_denied(pid)
    }

    pub fn clear_denied_pids(&self, pid: Option<u32>) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        let matches_active = g
            .status
            .target_pid
            .is_some_and(|active| pid.is_none() || pid == Some(active));
        g.denied_pids.clear(pid);
        if matches_active {
            g.target_dirty = true;
        }
    }

    pub fn status(&self) -> LiveHapticsStatus {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .status
            .clone()
    }

    /// Start the RT worker using live Win32 WASAPI capture (with automatic Win11 PPL fallback
    /// and default-device hot-reopen) and optional USB 4-ch or BT 0x32 sink.
    pub fn start_live(
        &self,
        sink_mode: LiveSinkMode,
        dualsense_audio_id: Option<String>,
        bt_sink: Option<Box<dyn BtHapticsSink>>,
    ) -> Result<(), AudioError> {
        let factory = build_default_live_stream_factory(self.stop_signal.clone());
        self.start_with_factory(sink_mode, dualsense_audio_id, bt_sink, factory)
    }

    /// Start the RT worker with an injectable [`LiveStreamFactory`] (`TEST-009`).
    pub fn start_with_factory(
        &self,
        sink_mode: LiveSinkMode,
        dualsense_audio_id: Option<String>,
        bt_sink: Option<Box<dyn BtHapticsSink>>,
        mut factory: Box<dyn LiveStreamFactory>,
    ) -> Result<(), AudioError> {
        let mut handle_slot = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(prev) = handle_slot.take() {
            self.stop_signal.signal();
            let _ = prev.join();
        }
        self.stop_signal.reset();

        let init_cfg = {
            let g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.config.clone()
        };
        let mut loop_ctx = RtLoopState::new(init_cfg, Arc::clone(&self.burst_slot))?;

        {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.sink_mode = sink_mode;
            g.status.last_error = None;
            g.status.clear_vcm_levels();
            g.target_dirty = false;
        }

        let shared = Arc::clone(&self.shared);
        let stop_signal = self.stop_signal.clone();
        // Skip USB 4-ch WASAPI probing when Auto mode already has an active Bluetooth 0x32 sink (`BUG-008`).
        let use_usb = matches!(sink_mode, LiveSinkMode::Usb4Ch | LiveSinkMode::Mock)
            || (sink_mode == LiveSinkMode::Auto && bt_sink.is_none());
        let mut active_bt_sink = if matches!(sink_mode, LiveSinkMode::Auto | LiveSinkMode::Bt0x32) {
            bt_sink
        } else {
            None
        };

        let spawn_res = thread::Builder::new()
            .name("ds5-wasapi-rt".to_string())
            .spawn(move || {
                let _running_guard = WorkerRunningGuard {
                    shared: Arc::clone(&shared),
                };
                let _mmcss = MmcssGuard::enter_pro_audio();
                let _thread_guard = match factory.enter_worker_thread() {
                    Ok(g) => g,
                    Err(err) => {
                        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                        g.status.last_error = Some(sanitize_audio_error(&err.to_string()));
                        return;
                    }
                };

                let open_target = |factory: &mut dyn LiveStreamFactory,
                                   target_pid: Option<u32>,
                                   mode: ProcessLoopbackMode,
                                   pid_denied: bool,
                                   ds_id: Option<&str>,
                                   commit: &mut PendingTickCommit|
                 -> Option<Box<dyn CaptureSource>> {
                    if stop_signal.is_stopped() {
                        return None;
                    }
                    if let Some(pid) = target_pid
                        && !pid_denied
                    {
                        match factory.open_capture(
                            WasapiCaptureTarget::ProcessLoopback { pid, mode },
                            ds_id,
                        ) {
                            Ok(cap) => {
                                commit.clear_error = true;
                                return Some(cap);
                            }
                            Err(AudioError::AccessDenied(p)) => {
                                commit.denied_pid = Some(p);
                                commit.new_error =
                                    Some(format!("PPL E_ACCESSDENIED pid={p}; system fallback"));
                            }
                            Err(err) => {
                                commit.new_error = Some(sanitize_audio_error(&err.to_string()));
                            }
                        }
                    }
                    if stop_signal.is_stopped() {
                        return None;
                    }
                    match factory.open_capture(WasapiCaptureTarget::SystemLoopback, ds_id) {
                        Ok(cap) => {
                            if commit.new_error.is_none() {
                                commit.clear_error = true;
                            }
                            Some(cap)
                        }
                        Err(err) => {
                            commit.new_error = Some(sanitize_audio_error(&err.to_string()));
                            None
                        }
                    }
                };

                let mut last_gen = factory.device_generation();
                let mut capture: Option<Box<dyn CaptureSource>> = None;
                let mut usb_sink: Option<Box<dyn UsbRenderSink>> = None;
                let mut usb_reopen_cooldown = 0u32;
                let mut was_paused = false;
                let mut pending_commit: Option<PendingTickCommit> = None;

                while !stop_signal.is_stopped() {
                    let mut tick = {
                        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                        TickSnapshot::sync_one_lock(&mut g, pending_commit.take())
                    };

                    if let Some(new_cfg) = tick.new_config.take()
                        && let Err(err) = loop_ctx.reload_config(new_cfg)
                    {
                        pending_commit = Some(PendingTickCommit {
                            new_error: Some(sanitize_audio_error(&err.to_string())),
                            ..Default::default()
                        });
                    }

                    // Release USB render stream immediately during pause/yield (`BUG-008`).
                    if tick.paused {
                        if !was_paused {
                            usb_sink = None;
                            usb_reopen_cooldown = 0;
                            loop_ctx.on_stream_discontinuity();
                            pending_commit = Some(PendingTickCommit {
                                zero_levels: true,
                                ..Default::default()
                            });
                            was_paused = true;
                        }
                        if stop_signal.wait_timeout(Duration::from_millis(10)) {
                            break;
                        }
                        continue;
                    } else if was_paused {
                        was_paused = false;
                        usb_reopen_cooldown = 0;
                    }

                    let cur_gen = factory.device_generation();
                    let need_capture_open =
                        capture.is_none() || tick.target_dirty || cur_gen != last_gen;
                    if need_capture_open {
                        last_gen = cur_gen;
                        loop_ctx.on_stream_discontinuity();
                        let mut open_commit = pending_commit.take().unwrap_or_default();
                        capture = open_target(
                            factory.as_mut(),
                            tick.target_pid,
                            tick.loopback_mode,
                            tick.pid_is_denied,
                            dualsense_audio_id.as_deref(),
                            &mut open_commit,
                        );
                        if capture.is_none() {
                            open_commit.zero_levels = true;
                        }
                        pending_commit = Some(open_commit);
                    }

                    if use_usb && usb_sink.is_none() && !stop_signal.is_stopped() {
                        if usb_reopen_cooldown == 0 {
                            match factory.open_dualsense_render(dualsense_audio_id.as_deref()) {
                                Ok(sink) => {
                                    usb_sink = Some(sink);
                                }
                                Err(err) => {
                                    let mut c = pending_commit.take().unwrap_or_default();
                                    c.new_error = Some(sanitize_audio_error(&err.to_string()));
                                    pending_commit = Some(c);
                                    usb_reopen_cooldown = 150;
                                }
                            }
                        } else {
                            usb_reopen_cooldown = usb_reopen_cooldown.saturating_sub(1);
                        }
                    }

                    let Some(ref mut cap) = capture else {
                        if let Some(c) = pending_commit.take() {
                            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                            c.apply_to(&mut g);
                        }
                        if stop_signal.wait_timeout(Duration::from_millis(100)) {
                            break;
                        }
                        continue;
                    };

                    let mut step_commit = pending_commit.take().unwrap_or_default();
                    let outcome = loop_ctx.step(
                        &tick,
                        cap.as_mut(),
                        &mut usb_sink,
                        &mut active_bt_sink,
                        &stop_signal,
                        &mut step_commit,
                    );
                    pending_commit = Some(step_commit);

                    if outcome.usb_broken {
                        usb_sink = None;
                        usb_reopen_cooldown = 150;
                    }
                    if outcome.capture_broken {
                        capture = None;
                        loop_ctx.on_stream_discontinuity();
                        if let Some(c) = pending_commit.take() {
                            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                            c.apply_to(&mut g);
                        }
                        if stop_signal.wait_timeout(Duration::from_millis(50)) {
                            break;
                        }
                    }
                }

                if let Some(final_commit) = pending_commit.take() {
                    let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                    final_commit.apply_to(&mut g);
                }

                // Explicitly drop streams BEFORE `_thread_guard` uninitializes COM on this thread.
                drop(capture);
                drop(usb_sink);
                drop(active_bt_sink);
                drop(factory);
                drop(_thread_guard);
            });

        match spawn_res {
            Ok(jh) => {
                *handle_slot = Some(jh);
                Ok(())
            }
            Err(e) => {
                let msg = sanitize_audio_error(&format!("failed to spawn RT audio thread: {e}"));
                let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
                g.status.running = false;
                g.status.last_error = Some(msg.clone());
                Err(AudioError::Wasapi(msg))
            }
        }
    }

    pub fn start_with_backends(
        &self,
        sink_mode: LiveSinkMode,
        capture: Box<dyn CaptureSource>,
        usb_sink: Option<Box<dyn UsbRenderSink>>,
    ) -> Result<(), AudioError> {
        let factory = SingleInstanceStreamFactory {
            capture: Arc::new(Mutex::new(Some(capture))),
            usb_sink: usb_sink.map(|s| Arc::new(Mutex::new(s))),
        };
        self.start_with_factory(sink_mode, None, None, Box::new(factory))
    }

    pub fn stop(&self) {
        self.burst_slot.clear();
        let mut handle_slot = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_signal.signal();
        if let Some(h) = handle_slot.take() {
            let _ = h.join();
        }
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.running = false;
        g.status.clear_vcm_levels();
    }
}

impl Drop for LiveHapticsWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

struct SharedCaptureHandle(Arc<Mutex<Option<Box<dyn CaptureSource>>>>);

impl CaptureSource for SharedCaptureHandle {
    fn sample_rate(&self) -> u32 {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|c| c.sample_rate())
            .unwrap_or(48_000)
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        match g.as_mut() {
            Some(c) => c.read_stereo(out_l, out_r),
            None => Err(AudioError::DeviceUnavailable("capture closed".into())),
        }
    }
}

struct SharedUsbSinkHandle(Arc<Mutex<Box<dyn UsbRenderSink>>>);

impl UsbRenderSink for SharedUsbSinkHandle {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .write_4ch_pcm16(interleaved)
    }
}

struct SingleInstanceStreamFactory {
    capture: Arc<Mutex<Option<Box<dyn CaptureSource>>>>,
    usb_sink: Option<Arc<Mutex<Box<dyn UsbRenderSink>>>>,
}

impl LiveStreamFactory for SingleInstanceStreamFactory {
    fn open_capture(
        &mut self,
        _target: WasapiCaptureTarget,
        _dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        Ok(Box::new(SharedCaptureHandle(Arc::clone(&self.capture))))
    }

    fn open_dualsense_render(
        &mut self,
        _device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        match self.usb_sink {
            Some(ref s) => Ok(Box::new(SharedUsbSinkHandle(Arc::clone(s)))),
            None => Err(AudioError::DeviceUnavailable("no mock USB sink".into())),
        }
    }
}

/// Zero-allocation scratch buffers and DSP state owned exclusively by the RT audio thread.
struct RtLoopState {
    proc: AudioToHapticsProcessor,
    rumble_synth: RumbleToVcmSynthesizer,
    fft: SpectrumAnalyzer16,
    burst_slot: Arc<VcmBurstSlot>,
    burst_player: RtBurstPlayer,
    in_l: [f32; 512],
    in_r: [f32; 512],
    vcm_l: [f32; 512],
    vcm_r: [f32; 512],
    pcm4_scratch: [i16; 512 * 4],
    mono: [f32; 512],
    bt_acc_l: [f32; BT_HAPTICS_CHUNK_FRAMES],
    bt_acc_r: [f32; BT_HAPTICS_CHUNK_FRAMES],
    bt_acc_len: usize,
    last_bt_tx: Option<Instant>,
    last_audio_at: Option<Instant>,
    silent_polls: u32,
}

#[derive(Default)]
struct StepOutcome {
    capture_broken: bool,
    usb_broken: bool,
}

impl RtLoopState {
    fn new(cfg: HapticsConfig, burst_slot: Arc<VcmBurstSlot>) -> Result<Self, AudioError> {
        let sr = cfg.sample_rate;
        let proc = AudioToHapticsProcessor::new(cfg)?;
        let rumble_synth = RumbleToVcmSynthesizer::new(sr)?;
        Ok(Self {
            proc,
            rumble_synth,
            fft: SpectrumAnalyzer16::new(),
            burst_slot,
            burst_player: RtBurstPlayer::default(),
            in_l: [0.0; 512],
            in_r: [0.0; 512],
            vcm_l: [0.0; 512],
            vcm_r: [0.0; 512],
            pcm4_scratch: [0; 512 * 4],
            mono: [0.0; 512],
            bt_acc_l: [0.0; BT_HAPTICS_CHUNK_FRAMES],
            bt_acc_r: [0.0; BT_HAPTICS_CHUNK_FRAMES],
            bt_acc_len: 0,
            last_bt_tx: None,
            last_audio_at: None,
            silent_polls: 0,
        })
    }

    fn reload_config(&mut self, cfg: HapticsConfig) -> Result<(), AudioError> {
        let sr = cfg.sample_rate;
        let new_proc = AudioToHapticsProcessor::new(cfg)?;
        let new_synth = RumbleToVcmSynthesizer::new(sr)?;
        self.proc = new_proc;
        self.rumble_synth = new_synth;
        Ok(())
    }

    fn on_stream_discontinuity(&mut self) {
        self.proc.reset();
        self.rumble_synth.reset();
        self.fft.reset();
        self.burst_player.clear_local();
        self.bt_acc_len = 0;
        self.last_audio_at = None;
        self.silent_polls = 0;
    }

    /// Returns `true` if `usb_sink` encountered a write error and must be closed/reopened.
    fn dispatch_vcm_frames(
        &mut self,
        n: usize,
        tick: &TickSnapshot,
        usb_sink: &mut Option<Box<dyn UsbRenderSink>>,
        bt_sink: &mut Option<Box<dyn BtHapticsSink>>,
        stop_signal: &WorkerStopSignal,
        commit: &mut PendingTickCommit,
    ) -> bool {
        let mut sink_ok = false;
        let mut usb_broken = false;

        if let Some(sink) = usb_sink {
            let eff_spk = if tick.hp_connected { tick.spk_gain } else { 0.0 };
            let written = pack_4ch_usb_pcm16_into(
                &self.in_l[..n],
                &self.in_r[..n],
                &self.vcm_l[..n],
                &self.vcm_r[..n],
                eff_spk,
                &mut self.pcm4_scratch,
            );
            match sink.write_4ch_pcm16(&self.pcm4_scratch[..written]) {
                Ok(()) => sink_ok = true,
                Err(err) => {
                    commit.new_error = Some(sanitize_audio_error(&err.to_string()));
                    usb_broken = true;
                }
            }
        }

        if let Some(bt) = bt_sink {
            let mut idx = 0usize;
            while idx < n {
                let space = BT_HAPTICS_CHUNK_FRAMES - self.bt_acc_len;
                let take = (n - idx).min(space);
                self.bt_acc_l[self.bt_acc_len..self.bt_acc_len + take]
                    .copy_from_slice(&self.vcm_l[idx..idx + take]);
                self.bt_acc_r[self.bt_acc_len..self.bt_acc_len + take]
                    .copy_from_slice(&self.vcm_r[idx..idx + take]);
                self.bt_acc_len += take;
                idx += take;
                if self.bt_acc_len == BT_HAPTICS_CHUNK_FRAMES {
                    if let Some(prev_tx) = self.last_bt_tx {
                        let elapsed = prev_tx.elapsed();
                        if elapsed < BT_MIN_PACKET_INTERVAL
                            && stop_signal.wait_timeout(BT_MIN_PACKET_INTERVAL - elapsed)
                        {
                            self.bt_acc_len = 0;
                            break;
                        }
                    }
                    if let Ok(tlv) = encode_bt_haptics_tlv(&self.bt_acc_l, &self.bt_acc_r) {
                        self.last_bt_tx = Some(Instant::now());
                        match bt.send_bt_tlv(&tlv) {
                            Ok(()) => sink_ok = true,
                            Err(err) => {
                                commit.new_error = Some(sanitize_audio_error(&err.to_string()));
                            }
                        }
                    }
                    self.bt_acc_len = 0;
                }
            }
        }

        if sink_ok && commit.new_error.is_none() {
            commit.clear_error = true;
        }

        let mut sum_l = 0.0f32;
        let mut sum_r = 0.0f32;
        let mut peak = 0.0f32;
        for i in 0..n {
            let vl = self.vcm_l[i];
            let vr = self.vcm_r[i];
            sum_l += vl * vl;
            sum_r += vr * vr;
            peak = peak.max(vl.abs()).max(vr.abs());
            self.mono[i] = 0.5 * (vl + vr);
        }
        let bins = if peak == 0.0 {
            self.fft.reset();
            [0.0; 16]
        } else {
            self.fft.analyze(&self.mono[..n])
        };

        commit.frames_added = commit.frames_added.saturating_add(n as u64);
        commit.levels = Some((
            (sum_l / (n as f32)).sqrt(),
            (sum_r / (n as f32)).sqrt(),
            peak,
            bins,
        ));
        usb_broken
    }

    fn flush_bt_tail(
        &mut self,
        bt_sink: &mut Option<Box<dyn BtHapticsSink>>,
        stop_signal: &WorkerStopSignal,
        commit: &mut PendingTickCommit,
    ) {
        if self.bt_acc_len == 0 {
            return;
        }
        let Some(bt) = bt_sink else {
            self.bt_acc_len = 0;
            return;
        };
        self.bt_acc_l[self.bt_acc_len..BT_HAPTICS_CHUNK_FRAMES].fill(0.0);
        self.bt_acc_r[self.bt_acc_len..BT_HAPTICS_CHUNK_FRAMES].fill(0.0);
        if let Some(prev_tx) = self.last_bt_tx {
            let elapsed = prev_tx.elapsed();
            if elapsed < BT_MIN_PACKET_INTERVAL
                && stop_signal.wait_timeout(BT_MIN_PACKET_INTERVAL - elapsed)
            {
                self.bt_acc_len = 0;
                return;
            }
        }
        if let Ok(tlv) = encode_bt_haptics_tlv(&self.bt_acc_l, &self.bt_acc_r) {
            self.last_bt_tx = Some(Instant::now());
            match bt.send_bt_tlv(&tlv) {
                Ok(()) => {
                    if commit.new_error.is_none() {
                        commit.clear_error = true;
                    }
                }
                Err(err) => {
                    commit.new_error = Some(sanitize_audio_error(&err.to_string()));
                }
            }
        }
        self.bt_acc_len = 0;
    }

    fn step(
        &mut self,
        tick: &TickSnapshot,
        capture: &mut dyn CaptureSource,
        usb_sink: &mut Option<Box<dyn UsbRenderSink>>,
        bt_sink: &mut Option<Box<dyn BtHapticsSink>>,
        stop_signal: &WorkerStopSignal,
        commit: &mut PendingTickCommit,
    ) -> StepOutcome {
        let mut outcome = StepOutcome::default();
        self.burst_player.poll(&self.burst_slot);
        let rumble_active = tick.rumble_on
            && tick.rumble_gain > 0.0
            && (tick.motors.0 > 0 || tick.motors.1 > 0);
        let burst_active = self.burst_player.has_remaining();

        match capture.read_stereo(&mut self.in_l, &mut self.in_r) {
            Ok(0) => {
                if rumble_active || burst_active {
                    let tick_start = Instant::now();
                    let n = if rumble_active {
                        SILENT_RUMBLE_TICK_FRAMES
                    } else {
                        self.burst_player
                            .remaining()
                            .min(SILENT_RUMBLE_TICK_FRAMES)
                    };
                    self.silent_polls = 0;
                    self.in_l[..n].fill(0.0);
                    self.in_r[..n].fill(0.0);
                    self.proc.process_block(
                        &self.in_l[..n],
                        &self.in_r[..n],
                        &mut self.vcm_l[..n],
                        &mut self.vcm_r[..n],
                    );
                    if rumble_active {
                        self.rumble_synth.synthesize_add(
                            tick.motors.0,
                            tick.motors.1,
                            tick.rumble_gain,
                            &mut self.vcm_l[..n],
                            &mut self.vcm_r[..n],
                        );
                    }
                    let mixed_burst = self
                        .burst_player
                        .mix_add_into(&mut self.vcm_l[..n], &mut self.vcm_r[..n]);
                    outcome.usb_broken = self.dispatch_vcm_frames(
                        n,
                        tick,
                        usb_sink,
                        bt_sink,
                        stop_signal,
                        commit,
                    );
                    if mixed_burst && !rumble_active && !self.burst_player.has_remaining() {
                        self.flush_bt_tail(bt_sink, stop_signal, commit);
                    }
                    // Pace synthetic tick proportionally when backed by non-blocking mock or BT sinks.
                    let target_cadence = Duration::from_micros(
                        ((n as u64) * 1_000_000) / u64::from(USB_AUDIO_SAMPLE_RATE),
                    );
                    let elapsed = tick_start.elapsed();
                    if elapsed < target_cadence {
                        let _ = stop_signal.wait_timeout(target_cadence - elapsed);
                    }
                } else {
                    self.silent_polls = self.silent_polls.saturating_add(1);
                    let quiet_long_enough = self.silent_polls >= 2
                        && self
                            .last_audio_at
                            .is_none_or(|t| t.elapsed() >= SILENT_ZERO_TIMEOUT);
                    if quiet_long_enough {
                        self.fft.reset();
                        self.bt_acc_len = 0;
                        commit.zero_levels = true;
                    }
                    let _ = stop_signal.wait_timeout(Duration::from_millis(2));
                }
            }
            Ok(n) => {
                let n = n.min(512);
                self.silent_polls = 0;
                self.last_audio_at = Some(Instant::now());
                self.proc.process_block(
                    &self.in_l[..n],
                    &self.in_r[..n],
                    &mut self.vcm_l[..n],
                    &mut self.vcm_r[..n],
                );
                if rumble_active {
                    self.rumble_synth.synthesize_add(
                        tick.motors.0,
                        tick.motors.1,
                        tick.rumble_gain,
                        &mut self.vcm_l[..n],
                        &mut self.vcm_r[..n],
                    );
                }
                let _ = self
                    .burst_player
                    .mix_add_into(&mut self.vcm_l[..n], &mut self.vcm_r[..n]);
                outcome.usb_broken = self.dispatch_vcm_frames(
                    n,
                    tick,
                    usb_sink,
                    bt_sink,
                    stop_signal,
                    commit,
                );
            }
            Err(AudioError::AccessDenied(pid)) => {
                commit.denied_pid = Some(pid);
                commit.new_error = Some(format!("PPL E_ACCESSDENIED pid={pid}; fallback"));
                commit.zero_levels = true;
                outcome.capture_broken = true;
            }
            Err(err) => {
                commit.new_error = Some(sanitize_audio_error(&err.to_string()));
                commit.zero_levels = true;
                outcome.capture_broken = true;
            }
        }
        outcome
    }
}
