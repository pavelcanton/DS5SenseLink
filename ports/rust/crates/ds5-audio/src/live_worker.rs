//! Dedicated real-time Audio-to-Haptics worker thread (MMCSS High + EcoQoS bypass + zero-alloc DSP loop).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_safety::pii::sanitize_audio_error;
use serde::{Deserialize, Serialize};

use crate::dsp_haptics::{
    AudioToHapticsProcessor, BT_HAPTICS_CHUNK_FRAMES, HapticsConfig, RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv, pack_4ch_usb_pcm16_into,
};
use crate::error::AudioError;
use crate::fft::SpectrumAnalyzer16;
use crate::session_probe::{DeniedPidCache, ProcessLoopbackMode};
pub use crate::wasapi_streams::{
    BtHapticsSink, CaptureSource, MockCaptureSource, MockUsbSink, UsbRenderSink,
};
use crate::wasapi_streams::{
    DefaultAudioDeviceWatcher, WasapiCaptureTarget, enter_com_mta_on_thread, open_capture_on_mta,
    open_dualsense_render_on_mta,
};
use crate::wasapi_win32::MmcssGuard;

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

struct SharedState {
    config: HapticsConfig,
    config_dirty: bool,
    target_dirty: bool,
    rumble_motors: (u8, u8),
    status: LiveHapticsStatus,
    denied_pids: DeniedPidCache,
}

pub struct LiveHapticsWorker {
    shared: Arc<Mutex<SharedState>>,
    stop_flag: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl LiveHapticsWorker {
    pub fn new(config: HapticsConfig) -> Result<Self, AudioError> {
        config.validate()?;
        Ok(Self {
            shared: Arc::new(Mutex::new(SharedState {
                config,
                config_dirty: false,
                target_dirty: false,
                rumble_motors: (0, 0),
                status: LiveHapticsStatus::default(),
                denied_pids: DeniedPidCache::default(),
            })),
            stop_flag: Arc::new(AtomicBool::new(false)),
            handle: Mutex::new(None),
        })
    }

    pub fn update_config(&self, config: HapticsConfig) -> Result<(), AudioError> {
        config.validate()?;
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
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.paused = paused;
        g.status.pause_reason = if paused { reason.into() } else { String::new() };
    }

    pub fn set_process_loopback_target(&self, pid: Option<u32>, mode: ProcessLoopbackMode) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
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
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .denied_pids
            .clear(pid);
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
        let mut handle_slot = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(prev) = handle_slot.take() {
            self.stop_flag.store(true, Ordering::SeqCst);
            let _ = prev.join();
        }
        self.stop_flag.store(false, Ordering::SeqCst);

        let init_cfg = {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.sink_mode = sink_mode;
            g.status.last_error = None;
            g.target_dirty = false;
            g.config.clone()
        };

        let shared = Arc::clone(&self.shared);
        let stop_flag = Arc::clone(&self.stop_flag);

        let jh = thread::Builder::new()
            .name("ds5-wasapi-rt".to_string())
            .spawn(move || {
                let _com = enter_com_mta_on_thread();
                let _mmcss = MmcssGuard::enter_pro_audio();
                let watcher = DefaultAudioDeviceWatcher::start().ok();
                let mut last_gen = watcher.as_ref().map(|w| w.generation()).unwrap_or(0);

                let open_target = |s: &Arc<Mutex<SharedState>>| -> Option<Box<dyn CaptureSource>> {
                    let (target_pid, mode, denied) = {
                        let g = s.lock().unwrap_or_else(|p| p.into_inner());
                        let d = g
                            .status
                            .target_pid
                            .is_some_and(|p| g.denied_pids.is_denied(p));
                        (g.status.target_pid, g.status.loopback_mode, d)
                    };
                    if let Some(pid) = target_pid
                        && !denied
                    {
                        match open_capture_on_mta(WasapiCaptureTarget::ProcessLoopback {
                            pid,
                            mode,
                        }) {
                            Ok(cap) => return Some(cap),
                            Err(AudioError::AccessDenied(p)) => {
                                let mut g = s.lock().unwrap_or_else(|p| p.into_inner());
                                g.denied_pids.mark_denied(p);
                                g.status.last_error =
                                    Some(format!("PPL E_ACCESSDENIED pid={p}; system fallback"));
                            }
                            Err(err) => {
                                let mut g = s.lock().unwrap_or_else(|p| p.into_inner());
                                g.status.last_error = Some(sanitize_audio_error(&err.to_string()));
                            }
                        }
                    }
                    match open_capture_on_mta(WasapiCaptureTarget::SystemLoopback) {
                        Ok(cap) => Some(cap),
                        Err(err) => {
                            let mut g = s.lock().unwrap_or_else(|p| p.into_inner());
                            g.status.last_error = Some(sanitize_audio_error(&err.to_string()));
                            None
                        }
                    }
                };

                let mut capture = open_target(&shared);
                let mut usb_sink = if matches!(sink_mode, LiveSinkMode::Auto | LiveSinkMode::Usb4Ch)
                {
                    match open_dualsense_render_on_mta(dualsense_audio_id.as_deref()) {
                        Ok(sink) => Some(sink),
                        Err(err) => {
                            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                            g.status.last_error = Some(sanitize_audio_error(&err.to_string()));
                            None
                        }
                    }
                } else {
                    None
                };

                let mut loop_ctx = RtLoopState::new(init_cfg);
                let mut bt_sink = bt_sink;
                let mut usb_reopen_cooldown = 0u32;

                while !stop_flag.load(Ordering::Relaxed) {
                    let cur_gen = watcher.as_ref().map(|w| w.generation()).unwrap_or(last_gen);
                    let need_reopen = {
                        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                        let dirty = g.target_dirty;
                        g.target_dirty = false;
                        dirty || cur_gen != last_gen
                    };
                    if need_reopen {
                        last_gen = cur_gen;
                        capture = open_target(&shared);
                    }

                    if usb_sink.is_none()
                        && matches!(sink_mode, LiveSinkMode::Auto | LiveSinkMode::Usb4Ch)
                    {
                        if usb_reopen_cooldown == 0 {
                            if let Ok(sink) =
                                open_dualsense_render_on_mta(dualsense_audio_id.as_deref())
                            {
                                usb_sink = Some(sink);
                            } else {
                                usb_reopen_cooldown = 150;
                            }
                        } else {
                            usb_reopen_cooldown = usb_reopen_cooldown.saturating_sub(1);
                        }
                    }

                    let Some(ref mut cap) = capture else {
                        thread::sleep(Duration::from_millis(100));
                        capture = open_target(&shared);
                        continue;
                    };

                    let outcome = loop_ctx.step(&shared, cap.as_mut(), &mut usb_sink, &mut bt_sink);
                    if outcome.capture_broken {
                        capture = None;
                    }
                    if outcome.usb_broken {
                        usb_sink = None;
                        usb_reopen_cooldown = 150;
                    }
                }

                // Explicitly drop COM streams BEFORE `_com` calls CoUninitialize on this thread.
                drop(capture);
                drop(usb_sink);
                drop(watcher);

                let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                g.status.running = false;
            })
            .map_err(|e| AudioError::Wasapi(format!("failed to spawn RT audio thread: {e}")))?;

        *handle_slot = Some(jh);
        Ok(())
    }

    pub fn start_with_backends(
        &self,
        sink_mode: LiveSinkMode,
        mut capture: Box<dyn CaptureSource>,
        mut usb_sink: Option<Box<dyn UsbRenderSink>>,
    ) -> Result<(), AudioError> {
        let mut handle_slot = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(prev) = handle_slot.take() {
            self.stop_flag.store(true, Ordering::SeqCst);
            let _ = prev.join();
        }
        self.stop_flag.store(false, Ordering::SeqCst);

        let init_cfg = {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.sink_mode = sink_mode;
            g.status.last_error = None;
            g.config.clone()
        };

        let shared = Arc::clone(&self.shared);
        let stop_flag = Arc::clone(&self.stop_flag);

        let jh = thread::Builder::new()
            .name("ds5-wasapi-rt".to_string())
            .spawn(move || {
                let _mmcss = MmcssGuard::enter_pro_audio();
                let mut loop_ctx = RtLoopState::new(init_cfg);
                let mut bt_sink = None;
                while !stop_flag.load(Ordering::Relaxed) {
                    let _ = loop_ctx.step(&shared, capture.as_mut(), &mut usb_sink, &mut bt_sink);
                }
                let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                g.status.running = false;
            })
            .map_err(|e| AudioError::Wasapi(format!("failed to spawn RT audio thread: {e}")))?;

        *handle_slot = Some(jh);
        Ok(())
    }

    pub fn stop(&self) {
        let mut handle_slot = self.handle.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = handle_slot.take() {
            let _ = h.join();
        }
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .status
            .running = false;
    }
}

impl Drop for LiveHapticsWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Zero-allocation scratch buffers and DSP state owned exclusively by the RT audio thread.
struct RtLoopState {
    proc: Option<AudioToHapticsProcessor>,
    rumble_synth: Option<RumbleToVcmSynthesizer>,
    fft: SpectrumAnalyzer16,
    in_l: [f32; 512],
    in_r: [f32; 512],
    vcm_l: [f32; 512],
    vcm_r: [f32; 512],
    pcm4_scratch: [i16; 512 * 4],
    mono: [f32; 256],
    bt_acc_l: [f32; BT_HAPTICS_CHUNK_FRAMES],
    bt_acc_r: [f32; BT_HAPTICS_CHUNK_FRAMES],
    bt_acc_len: usize,
}

#[derive(Default)]
struct StepOutcome {
    capture_broken: bool,
    usb_broken: bool,
}

impl RtLoopState {
    fn new(cfg: HapticsConfig) -> Self {
        let sr = cfg.sample_rate;
        Self {
            proc: AudioToHapticsProcessor::new(cfg).ok(),
            rumble_synth: RumbleToVcmSynthesizer::new(sr).ok(),
            fft: SpectrumAnalyzer16::new(),
            in_l: [0.0; 512],
            in_r: [0.0; 512],
            vcm_l: [0.0; 512],
            vcm_r: [0.0; 512],
            pcm4_scratch: [0; 512 * 4],
            mono: [0.0; 256],
            bt_acc_l: [0.0; BT_HAPTICS_CHUNK_FRAMES],
            bt_acc_r: [0.0; BT_HAPTICS_CHUNK_FRAMES],
            bt_acc_len: 0,
        }
    }

    fn step(
        &mut self,
        shared: &Arc<Mutex<SharedState>>,
        capture: &mut dyn CaptureSource,
        usb_sink: &mut Option<Box<dyn UsbRenderSink>>,
        bt_sink: &mut Option<Box<dyn BtHapticsSink>>,
    ) -> StepOutcome {
        let mut outcome = StepOutcome::default();
        let (paused, hp_connected, spk_gain, rumble_on, rumble_gain, motors) = {
            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
            if g.config_dirty {
                if let Ok(new_proc) = AudioToHapticsProcessor::new(g.config.clone()) {
                    self.proc = Some(new_proc);
                }
                if let Ok(new_synth) = RumbleToVcmSynthesizer::new(g.config.sample_rate) {
                    self.rumble_synth = Some(new_synth);
                }
                g.config_dirty = false;
            }
            (
                g.status.paused,
                g.status.headphones_connected,
                g.config.speaker_passthrough_gain as f32,
                g.config.rumble_to_vcm_enabled,
                g.config.rumble_vcm_gain,
                g.rumble_motors,
            )
        };

        if paused {
            thread::sleep(Duration::from_millis(10));
            return outcome;
        }

        let Some(ref mut proc) = self.proc else {
            thread::sleep(Duration::from_millis(10));
            return outcome;
        };

        match capture.read_stereo(&mut self.in_l, &mut self.in_r) {
            Ok(0) => {
                thread::sleep(Duration::from_millis(2));
            }
            Ok(n) => {
                let n = n.min(512);
                proc.process_block(
                    &self.in_l[..n],
                    &self.in_r[..n],
                    &mut self.vcm_l[..n],
                    &mut self.vcm_r[..n],
                );
                if rumble_on && let Some(ref mut synth) = self.rumble_synth {
                    synth.synthesize_add(
                        motors.0,
                        motors.1,
                        rumble_gain,
                        &mut self.vcm_l[..n],
                        &mut self.vcm_r[..n],
                    );
                }

                if let Some(sink) = usb_sink {
                    let eff_spk = if hp_connected { spk_gain } else { 0.0 };
                    let written = pack_4ch_usb_pcm16_into(
                        &self.in_l[..n],
                        &self.in_r[..n],
                        &self.vcm_l[..n],
                        &self.vcm_r[..n],
                        eff_spk,
                        &mut self.pcm4_scratch,
                    );
                    if let Err(err) = sink.write_4ch_pcm16(&self.pcm4_scratch[..written]) {
                        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                        g.status.last_error = Some(sanitize_audio_error(&err.to_string()));
                        outcome.usb_broken = true;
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
                            if let Ok(tlv) = encode_bt_haptics_tlv(&self.bt_acc_l, &self.bt_acc_r) {
                                let _ = bt.send_bt_tlv(&tlv);
                            }
                            self.bt_acc_len = 0;
                        }
                    }
                }

                let mut sum_l = 0.0f32;
                let mut sum_r = 0.0f32;
                let mut peak = 0.0f32;
                for i in 0..n {
                    sum_l += self.vcm_l[i] * self.vcm_l[i];
                    sum_r += self.vcm_r[i] * self.vcm_r[i];
                    peak = peak.max(self.vcm_l[i].abs()).max(self.vcm_r[i].abs());
                    if i < 256 {
                        self.mono[i] = 0.5 * (self.vcm_l[i] + self.vcm_r[i]);
                    }
                }
                let bins = self.fft.analyze(&self.mono[..n.min(256)]);

                let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                g.status.frames_processed = g.status.frames_processed.saturating_add(n as u64);
                g.status.vcm_rms_left = (sum_l / (n as f32)).sqrt();
                g.status.vcm_rms_right = (sum_r / (n as f32)).sqrt();
                g.status.vcm_peak = peak;
                g.status.spectrum_16 = bins;
            }
            Err(AudioError::AccessDenied(pid)) => {
                {
                    let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                    g.denied_pids.mark_denied(pid);
                    g.status.last_error = Some(format!("PPL E_ACCESSDENIED pid={pid}; fallback"));
                }
                outcome.capture_broken = true;
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => {
                {
                    let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                    g.status.last_error = Some(sanitize_audio_error(&err.to_string()));
                }
                outcome.capture_broken = true;
                thread::sleep(Duration::from_millis(50));
            }
        }
        outcome
    }
}
