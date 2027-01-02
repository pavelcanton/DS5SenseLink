//! Runtime background services sub-state (`ARCH-001`): encapsulates `LiveHapticsWorker`
//! (with `MockLiveStreamFactory` isolation so mock USB/BT modes never touch Win32 WASAPI while
//! still streaming BT `0x32` TLV packets, `BUG-022` / `PROTO-005`), `DsxUdpServer` + bounded
//! WAV Type 10 audio sink (`PROTO-017`), `TelemetryManager`, Mic DSP probe telemetry, and
//! distinct VCM vs A2T histories (`BUG-022`).

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Instant;

use ds5_audio::live_worker::{CaptureSource, MockCaptureSource, MockUsbSink, UsbRenderSink};
use ds5_audio::{
    AudioError, BtHapticsSink, HapticsConfig, LiveHapticsStatus, LiveHapticsWorker, LiveSinkMode,
    LiveStreamFactory, MicDspConfig, MicDspTelemetry, ProcessLoopbackMode, WasapiCaptureTarget,
};
use ds5_mods::{DsxUdpServer, DsxUdpStatus};
use ds5_telemetry::{DsuServerStatus, TelemetryFrame, TelemetryManager, TelemetrySource};
use tokio::sync::{mpsc, watch};

use crate::config::AppSettings;
use crate::error::CoreError;
use crate::pnp_runtime::WiretapBuffer;
use crate::snapshot::{EngineCommand, EngineSnapshot};

use super::helpers::{
    DsxWavSinkDeps, HapticsLaunchPrep, build_dsx_callbacks, build_dsx_wav_audio_sink,
    build_telemetry_callback, evaluate_mic_dsp_config, try_send_dsx_loopback,
};
use super::vcm_jobs::InternalBgEvent;

const HISTORY_CAP: usize = 60;
const PAUSED_TELEMETRY_TTL_S: f64 = 1.5;

struct MockLiveStreamFactory;

impl LiveStreamFactory for MockLiveStreamFactory {
    fn open_capture(
        &mut self,
        _target: WasapiCaptureTarget,
        _dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        Ok(Box::new(MockCaptureSource::new(48_000, 70.0)))
    }

    fn open_dualsense_render(
        &mut self,
        _device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        Ok(Box::new(MockUsbSink::default()))
    }
}

pub(super) struct ServicesSnapshotFields {
    pub(super) haptics_status: LiveHapticsStatus,
    pub(super) mic_dsp_telemetry: MicDspTelemetry,
    pub(super) manual_audio_pid: Option<u32>,
    pub(super) vcm_history: Vec<f32>,
    pub(super) a2t_history: Vec<f32>,
    pub(super) dsu_running: bool,
    pub(super) dsu_bound_port: u16,
    pub(super) dsu_clients: usize,
    pub(super) dsx_status: DsxUdpStatus,
    pub(super) dsx_running: bool,
    pub(super) telemetry_source: Option<String>,
    pub(super) telemetry_frame: Option<TelemetryFrame>,
}

pub(super) struct RuntimeServices {
    haptics: Arc<LiveHapticsWorker>,
    last_requested_sink_mode: LiveSinkMode,
    mic_dsp_telemetry: MicDspTelemetry,
    manual_audio_pid: Option<u32>,
    manual_audio_mode: ProcessLoopbackMode,
    vcm_history: VecDeque<f32>,
    a2t_history: VecDeque<f32>,
    dsx_server: DsxUdpServer,
    telemetry_mgr: TelemetryManager,
    ext_dsu_running: Option<bool>,
    ext_dsx_running: Option<bool>,
    ext_telemetry_source: Option<Option<String>>,
    bg_tx: mpsc::Sender<EngineCommand>,
    started: Instant,
}

impl RuntimeServices {
    pub(super) fn new(
        settings: &AppSettings,
        initial_haptics_cfg: HapticsConfig,
        bg_tx: mpsc::Sender<EngineCommand>,
        started: Instant,
    ) -> Result<Self, CoreError> {
        let haptics = Arc::new(LiveHapticsWorker::new(initial_haptics_cfg)?);
        let mic_dsp_telemetry = evaluate_mic_dsp_config(&settings.mic_dsp).unwrap_or_default();
        let dsx_server = DsxUdpServer::new(settings.dsx_ttl_seconds);
        let telemetry_mgr = TelemetryManager::new();

        Ok(Self {
            haptics,
            last_requested_sink_mode: LiveSinkMode::Auto,
            mic_dsp_telemetry,
            manual_audio_pid: None,
            manual_audio_mode: ProcessLoopbackMode::IncludeTree,
            vcm_history: VecDeque::with_capacity(HISTORY_CAP),
            a2t_history: VecDeque::with_capacity(HISTORY_CAP),
            dsx_server,
            telemetry_mgr,
            ext_dsu_running: None,
            ext_dsx_running: None,
            ext_telemetry_source: None,
            bg_tx,
            started,
        })
    }

    /// Wires `DsxUdpServer::set_audio_sink` to decode Type 10 WAV audio via `ds5_audio::wav_guard`
    /// and route into live VCM mix-in or standalone bounded USB/BT VCM bursts off-tick (`PROTO-017`).
    pub(super) fn attach_dsx_audio_sink(
        &self,
        snap_rx: watch::Receiver<Arc<EngineSnapshot>>,
        yield_paused: Arc<AtomicBool>,
        panic_active: Arc<AtomicBool>,
        internal_tx: mpsc::Sender<InternalBgEvent>,
        actor_thread: Arc<OnceLock<thread::Thread>>,
        wiretap: WiretapBuffer,
    ) {
        let sink = build_dsx_wav_audio_sink(DsxWavSinkDeps {
            haptics: Arc::clone(&self.haptics),
            snap_rx,
            yield_paused,
            panic_active,
            internal_tx,
            actor_thread,
            tap: wiretap,
            started: self.started,
        });
        self.dsx_server.set_audio_sink(Some(sink));
    }

    pub(super) fn push_vcm_burst(&self, stereo_48k: Vec<(f32, f32)>) {
        self.haptics.push_vcm_burst(stereo_48k);
    }

    pub(super) fn clear_vcm_burst(&self) {
        self.haptics.clear_vcm_burst();
    }

    pub(super) fn pause_for_channel_test(&self) {
        self.haptics.set_paused(true, "channel_test");
    }

    pub(super) fn haptics_status(&self) -> LiveHapticsStatus {
        self.haptics.status()
    }

    pub(super) fn last_requested_sink_mode(&self) -> LiveSinkMode {
        self.last_requested_sink_mode
    }

    pub(super) fn mic_dsp_telemetry(&self) -> MicDspTelemetry {
        self.mic_dsp_telemetry
    }

    pub(super) fn manual_audio_pid(&self) -> Option<u32> {
        self.manual_audio_pid
    }

    pub(super) fn start_haptics(
        &mut self,
        requested_mode: LiveSinkMode,
        prep: HapticsLaunchPrep,
    ) -> Result<(), CoreError> {
        self.last_requested_sink_mode = requested_mode;
        let HapticsLaunchPrep {
            effective_mode,
            is_mock,
            bt_sink,
            custom_factory,
        } = prep;

        if is_mock {
            // BUG-022 & PROTO-005: never open real Win32 WASAPI in mock mode, while still streaming
            // synthetic 48 kHz frames into TransportBtSink when testing Bluetooth 0x32!
            return self
                .haptics
                .start_with_factory(
                    effective_mode,
                    None,
                    bt_sink as Option<Box<dyn BtHapticsSink>>,
                    Box::new(MockLiveStreamFactory),
                )
                .map_err(CoreError::from);
        }

        if let Some(factory) = custom_factory {
            self.haptics
                .start_with_factory(effective_mode, None, bt_sink, factory)
                .map_err(CoreError::from)
        } else {
            self.haptics
                .start_live(effective_mode, None, bt_sink)
                .map_err(CoreError::from)
        }
    }

    pub(super) fn stop_haptics(&mut self) {
        self.haptics.stop();
    }

    pub(super) fn update_haptics_config(&self, config: HapticsConfig) -> Result<(), CoreError> {
        self.haptics.update_config(config).map_err(CoreError::from)
    }

    pub(super) fn update_mic_dsp(
        &mut self,
        config: &MicDspConfig,
    ) -> Result<MicDspTelemetry, CoreError> {
        let telem = evaluate_mic_dsp_config(config)?;
        self.mic_dsp_telemetry = telem;
        Ok(telem)
    }

    pub(super) fn sync_settings(&mut self, settings: &AppSettings) {
        let _ = self.haptics.update_config(settings.haptics.clone());
        let _ = self.dsx_server.set_ttl_seconds(settings.dsx_ttl_seconds);
        self.mic_dsp_telemetry = evaluate_mic_dsp_config(&settings.mic_dsp).unwrap_or_default();
    }

    pub(super) fn set_headphones_connected(&self, connected: bool) {
        self.haptics.set_headphones_connected(connected);
    }

    pub(super) fn set_manual_audio_pid(&mut self, pid: Option<u32>, mode: ProcessLoopbackMode) {
        self.manual_audio_pid = pid;
        self.manual_audio_mode = mode;
        self.haptics.set_process_loopback_target(pid, mode);
    }

    pub(super) fn apply_pnp_audio_follow(&self, pid_opt: Option<u32>) {
        let eff_mode = if self.manual_audio_pid.is_some() {
            self.manual_audio_mode
        } else {
            ProcessLoopbackMode::IncludeTree
        };
        self.haptics.set_process_loopback_target(pid_opt, eff_mode);
    }

    pub(super) fn clear_denied_audio_pids(&self) {
        self.haptics.clear_denied_pids(None);
    }

    /// CONCURRENCY-013 pre-wire step: pauses Live Haptics BEFORE HID disarm when entering yield,
    /// then reads current `LiveHapticsStatus`.
    pub(super) fn pre_wire_haptics_step(
        &self,
        should_pause: bool,
        reason: &str,
    ) -> LiveHapticsStatus {
        if should_pause {
            self.haptics.set_paused(true, reason.to_string());
        }
        self.haptics.status()
    }

    /// CONCURRENCY-013 post-wire step: updates rumble-to-VCM motor targets, records distinct
    /// VCM vs Audio-to-Trigger histories (`BUG-022`), and unpauses Live Haptics strictly AFTER
    /// HID speaker-mute output flush!
    pub(super) fn post_wire_haptics_step(
        &mut self,
        should_pause: bool,
        reason: &str,
        motors: (u8, u8),
        vcm_peak: f32,
        a2t_sample: f32,
        record_history: bool,
    ) {
        self.haptics.set_rumble_motors(motors.0, motors.1);
        if record_history {
            if self.vcm_history.len() >= HISTORY_CAP {
                self.vcm_history.pop_front();
            }
            self.vcm_history.push_back(vcm_peak);
            if self.a2t_history.len() >= HISTORY_CAP {
                self.a2t_history.pop_front();
            }
            self.a2t_history.push_back(a2t_sample);
        }
        if !should_pause {
            self.haptics.set_paused(false, reason.to_string());
        }
    }

    pub(super) fn start_dsx(
        &mut self,
        port: u16,
        snap_rx: watch::Receiver<Arc<EngineSnapshot>>,
        wiretap: WiretapBuffer,
    ) -> Result<u16, CoreError> {
        let cbs = build_dsx_callbacks(&self.bg_tx, snap_rx, wiretap, self.started);
        let bound = self
            .dsx_server
            .start("127.0.0.1", port, cbs)
            .map_err(CoreError::from)?;
        self.ext_dsx_running = None;
        Ok(bound)
    }

    pub(super) fn stop_dsx(&mut self) {
        self.dsx_server.stop();
        self.ext_dsx_running = None;
    }

    pub(super) fn set_dsx_ttl(&self, ttl_seconds: f64) -> Result<(), CoreError> {
        self.dsx_server
            .set_ttl_seconds(ttl_seconds)
            .map_err(CoreError::from)
    }

    pub(super) fn try_send_dsx_test_loopback(&self, packet_json: &str) -> Result<bool, CoreError> {
        try_send_dsx_loopback(&self.dsx_server, packet_json)
    }

    pub(super) fn dsx_running(&self) -> bool {
        self.dsx_server.status().running || self.ext_dsx_running.unwrap_or(false)
    }

    pub(super) fn start_telemetry(
        &mut self,
        source: TelemetrySource,
        port_override: Option<u16>,
    ) -> Result<(), CoreError> {
        let cb = build_telemetry_callback(self.bg_tx.clone(), PAUSED_TELEMETRY_TTL_S);
        self.telemetry_mgr
            .start(source, port_override, cb)
            .map_err(CoreError::from)?;
        self.ext_telemetry_source = None;
        Ok(())
    }

    pub(super) fn stop_telemetry(&mut self) {
        self.telemetry_mgr.stop();
        self.ext_telemetry_source = None;
    }

    pub(super) fn telemetry_running(&self) -> bool {
        self.telemetry_mgr.status().running
            || self
                .ext_telemetry_source
                .as_ref()
                .is_some_and(Option::is_some)
    }

    pub(super) fn set_external_flags(
        &mut self,
        dsu_running: Option<bool>,
        dsx_running: Option<bool>,
        telemetry_source: Option<Option<String>>,
    ) {
        if let Some(v) = dsu_running {
            self.ext_dsu_running = Some(v);
        }
        if let Some(v) = dsx_running {
            self.ext_dsx_running = Some(v);
        }
        if let Some(v) = telemetry_source {
            self.ext_telemetry_source = Some(v);
        }
    }

    pub(super) fn clear_external_dsu_flag(&mut self) {
        self.ext_dsu_running = None;
    }

    pub(super) fn has_active_service(&self, dsu_local_running: bool) -> bool {
        self.haptics.status().running
            || dsu_local_running
            || self.ext_dsu_running.unwrap_or(false)
            || self.dsx_running()
            || self.telemetry_running()
    }

    pub(super) fn stop_all(&mut self) {
        self.dsx_server.stop();
        self.telemetry_mgr.stop();
        self.haptics.stop();
    }

    pub(super) fn snapshot_fields(&self, local_dsu: &DsuServerStatus) -> ServicesSnapshotFields {
        let dsx_st = self.dsx_server.status();
        let telem_st = self.telemetry_mgr.status();
        let telemetry_source = if telem_st.running {
            telem_st.source.map(|s| s.as_str().to_string())
        } else if let Some(ref ext) = self.ext_telemetry_source {
            ext.clone()
        } else {
            None
        };

        ServicesSnapshotFields {
            haptics_status: self.haptics.status(),
            mic_dsp_telemetry: self.mic_dsp_telemetry,
            manual_audio_pid: self.manual_audio_pid,
            vcm_history: self.vcm_history.iter().copied().collect(),
            a2t_history: self.a2t_history.iter().copied().collect(),
            dsu_running: local_dsu.running || self.ext_dsu_running.unwrap_or(false),
            dsu_bound_port: local_dsu.bound_port,
            dsu_clients: local_dsu.active_clients,
            dsx_running: dsx_st.running || self.ext_dsx_running.unwrap_or(false),
            dsx_status: dsx_st,
            telemetry_source,
            telemetry_frame: telem_st.last_frame,
        }
    }
}
