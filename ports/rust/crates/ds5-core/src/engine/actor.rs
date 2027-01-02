//! Thin single-owner Engine coordinator actor thread (`ARCH-001`) orchestrating the 3 hermetically
//! encapsulated domain sub-states (`DeviceLinkState`, `RuntimeServices`, `CoreAutomationState`),
//! 3-lane priority/user/background bounded channels (`CONCURRENCY-010`), and version/dirty-gated
//! `Arc<EngineSnapshot>` broadcasting (`PERF-003`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use ds5_audio::{AudioEndpointController, ChannelTestTarget, LiveSinkMode};
use ds5_mods::DEFAULT_DSX_UDP_PORT;
use ds5_protocol::triggers::TriggerEffect;
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{DSU_DEFAULT_PORT, TelemetryFrame, TelemetrySource};
use ds5_transport::{ConnectionMode, ControllerTransport};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::arbiter::{PrioritySource, TRIGGER_GEAR_SAFE_THRESHOLD};
use crate::automation::{PowerAction, ProcessWindowProbe};
use crate::device_fx::DynamicLightbarMode;
use crate::engine::EngineConfig;
use crate::engine::bt_disconnect::spawn_bt_disconnect_job;
use crate::engine::core_state::{
    ActiveServiceFlags, AutomationTickInput, CoreAutomationState, CoreInitParams,
};
use crate::engine::device_link::{DeviceLinkState, FlushWireParams, HotplugOutcome};
use crate::engine::gyro_tare::{TareStepOutcome, device_tare_key};
use crate::engine::helpers::{InitSnapshotParts, build_initial_snapshot};
use crate::engine::mod_bundles::{
    ModBundleInstallJob, spawn_install_mod_bundle, spawn_preview_mod_bundle,
};
use crate::engine::platform::EnginePlatform;
use crate::engine::services::RuntimeServices;
use crate::engine::vcm_jobs::{
    ChannelTestLaunch, InternalBgEvent, StandaloneBurstJob, StandaloneVcmBurstRunner,
    channel_test_label, spawn_channel_test_job,
};
use crate::error::CoreError;
use crate::pnp_runtime::{PnpActions, PnpServiceKind, WiretapBuffer};
use crate::snapshot::{EngineCommand, EngineSnapshot};

const TICK_INTERVAL: Duration = Duration::from_millis(4);
const CONNECTED_IDLE_TICK_INTERVAL: Duration = Duration::from_millis(8);
const IDLE_TICK_INTERVAL: Duration = Duration::from_millis(32);
const FAST_HOLD_WINDOW_S: f64 = 0.25;
const EULER_PUBLISH_EPS_DEG: f32 = 0.05;
const IDLE_SNAPSHOT_HEARTBEAT_S: f64 = 1.0;
const TARE_PROGRESS_HEARTBEAT_S: f64 = 0.04;
const MAX_USER_CMDS_PER_TICK: usize = 64;
const MAX_BG_CMDS_PER_TICK: usize = 16;
const MAX_INTERNAL_EVENTS_PER_TICK: usize = 32;
const INTERNAL_EVENT_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone, PartialEq)]
struct SnapshotFingerprint {
    active_source: PrioritySource,
    active_label: String,
    left_trigger: TriggerEffect,
    right_trigger: TriggerEffect,
    motors: (u8, u8),
    deferred: (bool, bool),
    power_action: PowerAction,
    player_leds: u8,
    haptic_lpf: bool,
    battery_player_leds: bool,
    battery_led_indicator: bool,
    eco_battery_threshold_pct: u8,
    bt_auto_off_minutes: u16,
    channel_test_busy: bool,
    bt_disconnect_busy: bool,
    mod_bundle_busy: bool,
    haptics_running: bool,
    haptics_paused: bool,
    haptics_frames: u64,
    dsu_running: bool,
    dsu_clients: usize,
    dsx_running: bool,
    dsx_counter_sum: u64,
}

impl Default for SnapshotFingerprint {
    fn default() -> Self {
        Self {
            active_source: PrioritySource::Default,
            active_label: String::new(),
            left_trigger: TriggerEffect::off(),
            right_trigger: TriggerEffect::off(),
            motors: (0, 0),
            deferred: (false, false),
            power_action: PowerAction::Normal,
            player_leds: 0x04,
            haptic_lpf: false,
            battery_player_leds: false,
            battery_led_indicator: false,
            eco_battery_threshold_pct: 20,
            bt_auto_off_minutes: 0,
            channel_test_busy: false,
            bt_disconnect_busy: false,
            mod_bundle_busy: false,
            haptics_running: false,
            haptics_paused: false,
            haptics_frames: 0,
            dsu_running: false,
            dsu_clients: 0,
            dsx_running: false,
            dsx_counter_sum: 0,
        }
    }
}

pub(super) struct EngineActor {
    link: DeviceLinkState,
    services: RuntimeServices,
    core: CoreAutomationState,
    wiretap: WiretapBuffer,
    shutdown_token: CancellationToken,
    stopping: bool,
    overlay_running: bool,
    overlay_port: u16,
    last_injected_frame: Option<TelemetryFrame>,
    last_error: Option<String>,
    internal_tx: mpsc::Sender<InternalBgEvent>,
    internal_rx: Option<mpsc::Receiver<InternalBgEvent>>,
    actor_thread: Arc<OnceLock<thread::Thread>>,
    vcm_burst_runner: StandaloneVcmBurstRunner,
    yield_paused_atomic: Arc<AtomicBool>,
    panic_active_atomic: Arc<AtomicBool>,
    channel_test_busy: bool,
    channel_test_cancel: Option<Arc<AtomicBool>>,
    last_channel_test_status: Option<String>,
    bt_disconnect_busy: bool,
    last_bt_disconnect_status: Option<String>,
    mod_bundle_busy: bool,
    last_mod_bundle_status: Option<String>,
    started: Instant,
    last_snapshot_s: f64,
    fast_until_s: f64,
    last_published_euler_deg: [f32; 3],
    last_fp: SnapshotFingerprint,
    snap_tx: watch::Sender<Arc<EngineSnapshot>>,
}

impl EngineActor {
    pub(super) fn build(
        platform: Arc<dyn EnginePlatform>,
        transport: Arc<dyn ControllerTransport>,
        cfg: EngineConfig,
        probe: Option<Box<dyn ProcessWindowProbe>>,
        endpoint_ctrl: Option<Arc<dyn AudioEndpointController>>,
        bg_tx: mpsc::Sender<EngineCommand>,
        shutdown_token: CancellationToken,
    ) -> Result<(Self, watch::Receiver<Arc<EngineSnapshot>>), CoreError> {
        let started = Instant::now();
        let (core, seed) = CoreAutomationState::new(
            CoreInitParams {
                data_dir: cfg.data_dir,
                override_no_pause: cfg.override_no_pause,
                release_safe_gate: cfg.release_safe_gate,
                game_catalog: cfg.game_catalog,
            },
            probe,
            endpoint_ctrl,
        )?;

        let init_dev_key = device_tare_key(&transport.device_info());
        let init_tare_bias = seed
            .settings
            .gyro_tare_by_device
            .get(&init_dev_key)
            .copied();

        let link = DeviceLinkState::new(
            platform,
            Arc::clone(&transport),
            seed.dsu_filter_config,
            init_tare_bias,
            bg_tx.clone(),
        );
        let services = RuntimeServices::new(
            &seed.settings,
            seed.live_haptics_config,
            bg_tx,
            started,
        )?;
        let wiretap = WiretapBuffer::default();

        let overlay_port = seed.settings.overlay_port;
        let init_snap = build_initial_snapshot(InitSnapshotParts {
            transport: transport.as_ref(),
            initial_resolved: &seed.initial_resolved,
            selected_profile_id: &seed.selected_profile_id,
            profile_ids: seed.profile_ids,
            profiles: seed.profiles,
            auto_chains: seed.auto_chains,
            led_base_rgb: seed.led_base_rgb,
            yield_state: seed.yield_state,
            easy_mode: seed.easy_mode,
            settings: seed.settings,
            haptics_status: services.haptics_status(),
            mic_dsp_telemetry: services.mic_dsp_telemetry(),
            a2t_config: seed.a2t_config,
            detents_config: seed.detents_config,
            reactive_config: seed.reactive_config,
            hardware_deck: seed.hardware_deck,
            gyro_tare_bias_dps: link.initial_gyro_tare_bias(),
        });
        let (snap_tx, snap_rx) = watch::channel(Arc::new(init_snap));
        let (internal_tx, internal_rx) = mpsc::channel(INTERNAL_EVENT_CHANNEL_CAPACITY);
        let actor_thread = Arc::new(OnceLock::new());
        let yield_paused_atomic = Arc::new(AtomicBool::new(core.is_yielding()));
        let panic_active_atomic = Arc::new(AtomicBool::new(core.is_panic_reset_active()));

        // PROTO-017: wire bounded DSX Type 10 WAV -> real VCM audio sink via ds5_audio::wav_guard.
        services.attach_dsx_audio_sink(
            snap_rx.clone(),
            Arc::clone(&yield_paused_atomic),
            Arc::clone(&panic_active_atomic),
            internal_tx.clone(),
            Arc::clone(&actor_thread),
            wiretap.clone(),
        );

        let actor = Self {
            link,
            services,
            core,
            wiretap,
            shutdown_token,
            stopping: false,
            overlay_running: false,
            overlay_port,
            last_injected_frame: None,
            last_error: None,
            internal_tx,
            internal_rx: Some(internal_rx),
            actor_thread,
            vcm_burst_runner: StandaloneVcmBurstRunner::default(),
            yield_paused_atomic,
            panic_active_atomic,
            channel_test_busy: false,
            channel_test_cancel: None,
            last_channel_test_status: None,
            bt_disconnect_busy: false,
            last_bt_disconnect_status: None,
            mod_bundle_busy: false,
            last_mod_bundle_status: None,
            started,
            last_snapshot_s: -10.0,
            fast_until_s: -10.0,
            last_published_euler_deg: [0.0; 3],
            last_fp: SnapshotFingerprint::default(),
            snap_tx,
        };
        Ok((actor, snap_rx))
    }

    fn now_s(&self) -> f64 {
        let off_ms = self.link.platform_arc().clock_offset_ms();
        self.started.elapsed().as_secs_f64() + (off_ms as f64) * 1.0e-3
    }

    fn now_ms(&self) -> u64 {
        let off_ms = self.link.platform_arc().clock_offset_ms();
        (self.started.elapsed().as_millis() as u64).saturating_add(off_ms)
    }

    fn sync_guard_atomics(&self) {
        self.yield_paused_atomic
            .store(self.core.is_yielding(), Ordering::Release);
        self.panic_active_atomic
            .store(self.core.is_panic_reset_active(), Ordering::Release);
    }

    fn cancel_all_vcm_jobs(&mut self) {
        self.services.clear_vcm_burst();
        self.vcm_burst_runner.cancel_active();
        if let Some(ref c) = self.channel_test_cancel {
            c.store(true, Ordering::Release);
        }
    }

    /// Main actor loop with 3-lane priority scheduling (`CONCURRENCY-010`):
    /// 1. Safety-priority lane (`DisarmTriggers`, `NotifyPowerEvent`, `Shutdown`) is ALWAYS drained first.
    /// 2. User command lane (`cmd_rx`) is bounded to `MAX_USER_CMDS_PER_TICK` so `tick()` is never starved.
    /// 3. Background callback lane (`bg_rx` for Telemetry/DSX/Hotplug) is bounded to `MAX_BG_CMDS_PER_TICK`
    ///    and isolated from `cmd_rx` so UDP floods can NEVER block user commands or Panic Reset.
    pub(super) fn run(
        mut self,
        mut priority_rx: mpsc::Receiver<EngineCommand>,
        mut cmd_rx: mpsc::Receiver<EngineCommand>,
        mut bg_rx: mpsc::Receiver<EngineCommand>,
    ) {
        let _ = self.actor_thread.set(thread::current());
        let mut internal_rx = self.internal_rx.take();

        if !self.link.is_user_explicit_mock() {
            let _ = self.link.refresh_secondary_pads(self.stopping);
        }
        self.tick(true);

        loop {
            let mut dirty = false;
            let mut shutdown_requested = self.shutdown_token.is_cancelled();

            while let Ok(p_cmd) = priority_rx.try_recv() {
                if matches!(p_cmd, EngineCommand::Shutdown) {
                    shutdown_requested = true;
                    break;
                }
                self.handle_command(p_cmd);
                dirty = true;
            }

            if shutdown_requested {
                self.drain_pending_before_teardown(&mut priority_rx, &mut cmd_rx);
                self.teardown();
                return;
            }

            let mut user_processed = 0usize;
            while user_processed < MAX_USER_CMDS_PER_TICK {
                // Interleave priority check so Panic Reset preempts even a full user queue!
                if let Ok(p_cmd) = priority_rx.try_recv() {
                    if matches!(p_cmd, EngineCommand::Shutdown) {
                        self.drain_pending_before_teardown(&mut priority_rx, &mut cmd_rx);
                        self.teardown();
                        return;
                    }
                    self.handle_command(p_cmd);
                    dirty = true;
                    continue;
                }
                let Ok(cmd) = cmd_rx.try_recv() else {
                    break;
                };
                if matches!(cmd, EngineCommand::Shutdown) {
                    self.drain_pending_before_teardown(&mut priority_rx, &mut cmd_rx);
                    self.teardown();
                    return;
                }
                self.handle_command(cmd);
                dirty = true;
                user_processed += 1;
            }

            let mut bg_processed = 0usize;
            while bg_processed < MAX_BG_CMDS_PER_TICK {
                if let Ok(p_cmd) = priority_rx.try_recv() {
                    if matches!(p_cmd, EngineCommand::Shutdown) {
                        self.drain_pending_before_teardown(&mut priority_rx, &mut cmd_rx);
                        self.teardown();
                        return;
                    }
                    self.handle_command(p_cmd);
                    dirty = true;
                    continue;
                }
                let Ok(bg_cmd) = bg_rx.try_recv() else {
                    break;
                };
                if matches!(bg_cmd, EngineCommand::Shutdown) {
                    self.drain_pending_before_teardown(&mut priority_rx, &mut cmd_rx);
                    self.teardown();
                    return;
                }
                self.handle_command(bg_cmd);
                dirty = true;
                bg_processed += 1;
            }

            let mut internal_processed = 0usize;
            if let Some(ref mut irx) = internal_rx {
                while internal_processed < MAX_INTERNAL_EVENTS_PER_TICK {
                    let Ok(ev) = irx.try_recv() else {
                        break;
                    };
                    self.handle_internal_event(ev);
                    dirty = true;
                    internal_processed += 1;
                }
            }

            if self.shutdown_token.is_cancelled() {
                self.drain_pending_before_teardown(&mut priority_rx, &mut cmd_rx);
                self.teardown();
                return;
            }

            let keep_fast = self.tick(dirty);
            let more_queued = user_processed == MAX_USER_CMDS_PER_TICK
                || bg_processed == MAX_BG_CMDS_PER_TICK
                || internal_processed == MAX_INTERNAL_EVENTS_PER_TICK;
            if !more_queued {
                let sleep_dur = if dirty || keep_fast {
                    TICK_INTERVAL
                } else if self.link.is_real_hardware_connected() {
                    CONNECTED_IDLE_TICK_INTERVAL
                } else {
                    IDLE_TICK_INTERVAL
                };
                thread::park_timeout(sleep_dur);
            }
        }
    }

    /// Flushes already-accepted safety & user commands queued prior to `shutdown()` (`CONCURRENCY-010`)
    /// so in-flight profile/settings/chain writes and oneshot replies are never silently dropped.
    fn drain_pending_before_teardown(
        &mut self,
        priority_rx: &mut mpsc::Receiver<EngineCommand>,
        cmd_rx: &mut mpsc::Receiver<EngineCommand>,
    ) {
        let mut drained = 0usize;
        while drained < 64 {
            let Ok(p_cmd) = priority_rx.try_recv() else {
                break;
            };
            if !matches!(p_cmd, EngineCommand::Shutdown) {
                self.handle_command(p_cmd);
            }
            drained += 1;
        }
        let mut user_drained = 0usize;
        while user_drained < 256 {
            let Ok(cmd) = cmd_rx.try_recv() else {
                break;
            };
            if !matches!(cmd, EngineCommand::Shutdown) {
                self.handle_command(cmd);
            }
            user_drained += 1;
        }
    }

    fn teardown(&mut self) {
        self.stopping = true;
        self.shutdown_token.cancel();
        self.cancel_all_vcm_jobs();
        self.vcm_burst_runner.shutdown();
        self.services.stop_all();
        self.link.shutdown_hardware();
        self.publish_stopped_snapshot();
    }

    fn dispatch_dsx_vcm_frames(&mut self, frames: Vec<(f32, f32)>) {
        if frames.is_empty()
            || self.core.is_yielding()
            || self.core.is_panic_reset_active()
            || !self.link.is_connected()
            || self.channel_test_busy
        {
            return;
        }
        let hst = self.services.haptics_status();
        if hst.running && !hst.paused {
            self.services.push_vcm_burst(frames);
            return;
        }
        let gain = (self.core.settings_clone().haptics.haptics_gain as f32).clamp(0.1, 2.0);
        self.vcm_burst_runner.dispatch_replace_latest(StandaloneBurstJob {
            frames,
            gain,
            is_mock: self.link.is_mock(),
            wire_mode: self.link.wire_mode(),
            transport: self.link.transport_arc(),
            platform: self.link.platform_arc(),
            wiretap: self.wiretap.clone(),
            now_ms: self.now_ms(),
        });
    }

    fn handle_internal_event(&mut self, ev: InternalBgEvent) {
        let now_ms = self.now_ms();
        match ev {
            InternalBgEvent::ChannelTestFinished { status, res, reply } => {
                self.channel_test_busy = false;
                self.channel_test_cancel = None;
                let clean_status = scrub_pii(&status);
                self.last_channel_test_status = Some(clean_status.clone());
                self.wiretap.push(now_ms, "audio", "Channel test", &clean_status);
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            InternalBgEvent::BtDisconnectFinished {
                status,
                wiretap_detail,
                res,
                reply,
            } => {
                self.bt_disconnect_busy = false;
                let clean_status = scrub_pii(&status);
                self.last_bt_disconnect_status = Some(clean_status.clone());
                self.wiretap.push(
                    now_ms,
                    "power",
                    if res.is_ok() {
                        "Bluetooth ACL disconnected"
                    } else {
                        "Bluetooth ACL disconnect fallback"
                    },
                    &scrub_pii(&wiretap_detail),
                );
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            InternalBgEvent::ModBundleFinished {
                mod_id,
                status,
                wiretap_detail,
                res,
                reply,
            } => {
                self.mod_bundle_busy = false;
                let clean_status = scrub_pii(&status);
                self.last_mod_bundle_status = Some(clean_status.clone());
                if res.is_err() {
                    self.last_error = Some(clean_status.clone());
                }
                self.wiretap.push(
                    now_ms,
                    "mods",
                    &format!("Mod bundle '{mod_id}'"),
                    &scrub_pii(&wiretap_detail),
                );
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            InternalBgEvent::DispatchStandaloneVcmBurst { frames } => {
                self.dispatch_dsx_vcm_frames(frames);
            }
        }
    }

    fn start_channel_test(
        &mut self,
        target: ChannelTestTarget,
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
    ) {
        let label = channel_test_label(target);
        if self.core.is_yielding() {
            let msg = format!("Channel test ({label}) blocked: controller is paused/yielding");
            self.last_channel_test_status = Some(msg.clone());
            self.wiretap.push(self.now_ms(), "audio", "Channel test blocked", &msg);
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Err(CoreError::InvalidInput(msg)));
            }
            return;
        }
        if !self.link.is_connected() {
            let msg = format!("Channel test ({label}) blocked: no controller connected");
            self.last_channel_test_status = Some(msg.clone());
            self.wiretap.push(self.now_ms(), "audio", "Channel test blocked", &msg);
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Err(CoreError::InvalidInput(msg)));
            }
            return;
        }
        if self.channel_test_busy {
            let msg = "Channel test already in progress".to_string();
            self.last_channel_test_status = Some(msg.clone());
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Err(CoreError::InvalidInput(msg)));
            }
            return;
        }

        // Stop any active standalone VCM burst so channel test owns the render/BT VCM path cleanly.
        self.vcm_burst_runner.cancel_active();
        self.services.clear_vcm_burst();

        let haptics_was_running = self.services.haptics_status().running;
        if haptics_was_running {
            self.services.pause_for_channel_test();
        }

        let cancel = Arc::new(AtomicBool::new(false));
        self.channel_test_busy = true;
        self.channel_test_cancel = Some(Arc::clone(&cancel));
        self.last_channel_test_status = Some(format!("Running channel test ({label})..."));

        let launch = ChannelTestLaunch {
            target,
            is_mock: self.link.is_mock(),
            wire_mode: self.link.wire_mode(),
            haptics_was_running,
            transport: self.link.transport_arc(),
            platform: self.link.platform_arc(),
            cancel,
            internal_tx: self.internal_tx.clone(),
            actor_thread: Arc::clone(&self.actor_thread),
            reply,
        };
        if let Err(err) = spawn_channel_test_job(launch) {
            self.channel_test_busy = false;
            self.channel_test_cancel = None;
            let clean = scrub_pii(&err.to_string());
            self.last_channel_test_status = Some(clean.clone());
            self.last_error = Some(clean);
        }
        self.tick(true);
    }

    fn start_bt_disconnect(
        &mut self,
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
        is_auto_off: bool,
    ) {
        let now = self.now_s();
        let now_ms = self.now_ms();
        if self.bt_disconnect_busy {
            let msg = "Bluetooth disconnect already in progress".to_string();
            self.last_bt_disconnect_status = Some(msg.clone());
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Err(CoreError::InvalidInput(msg)));
            }
            return;
        }
        if self.link.wire_mode() != ConnectionMode::Bluetooth {
            let msg = "Bluetooth disconnect skipped: controller is not in Bluetooth mode".to_string();
            self.last_bt_disconnect_status = Some(msg.clone());
            self.wiretap.push(now_ms, "power", "Bluetooth disconnect skipped", &msg);
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Err(CoreError::InvalidInput(msg)));
            }
            return;
        }

        // Step 1: Read internal BT address & Zero-PII masked MAC BEFORE closing HID handle.
        let bth_addr_opt = self.link.bt_disconnect_addr();
        let masked_mac = self
            .link
            .masked_bt_mac()
            .unwrap_or_else(|| "**:**:**:**:**:**".to_string());

        if !self.link.is_connected() && bth_addr_opt.is_none() {
            let msg = "Bluetooth disconnect unavailable: no Bluetooth controller connected".to_string();
            self.last_bt_disconnect_status = Some(msg.clone());
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Err(CoreError::InvalidInput(msg)));
            }
            return;
        }

        // Step 2: Disarm triggers & rumble (HW-001), clear active VCM bursts, stop live haptics,
        // and close HID handle cleanly BEFORE calling IOCTL_BTH_DISCONNECT_DEVICE!
        self.cancel_all_vcm_jobs();
        self.services.stop_haptics();
        self.core.stop_replay();
        self.core.on_primary_link_reset(now);
        self.link.disarm_and_close_for_bt_disconnect();

        let reason_tag = if is_auto_off {
            "PowerGuardian idle auto-off"
        } else {
            "Manual request"
        };
        let Some(bth_addr) = bth_addr_opt else {
            let msg = "Controller disarmed and HID closed; Bluetooth address unavailable (hold PS button 10s to power off)."
                .to_string();
            self.last_bt_disconnect_status = Some(msg.clone());
            self.wiretap.push(
                now_ms,
                "power",
                &format!("Bluetooth disconnect ({reason_tag})"),
                &msg,
            );
            self.tick(true);
            if let Some(tx) = reply {
                let _ = tx.send(Ok(msg));
            }
            return;
        };

        // Step 3: Call bt_disconnect_backend.disconnect_bt_device(bth_addr) off-tick.
        self.bt_disconnect_busy = true;
        self.last_bt_disconnect_status = Some(format!(
            "Disconnecting Bluetooth ({masked_mac}) [{reason_tag}]..."
        ));
        self.wiretap.push(
            now_ms,
            "power",
            &format!("Bluetooth ACL disconnect started ({reason_tag})"),
            &masked_mac,
        );

        let backend = self.link.platform_arc().bt_disconnect_backend();
        if let Err(err) = spawn_bt_disconnect_job(
            backend,
            bth_addr,
            self.internal_tx.clone(),
            Arc::clone(&self.actor_thread),
            reply,
        ) {
            self.bt_disconnect_busy = false;
            let clean = scrub_pii(&err.to_string());
            self.last_bt_disconnect_status = Some(clean.clone());
            self.last_error = Some(clean);
        }
        self.tick(true);
    }

    fn start_haptics_coordinated(&mut self, mode: LiveSinkMode) -> Result<(), CoreError> {
        let prep = self
            .link
            .prepare_haptics_launch(mode, self.core.is_yielding());
        self.services.start_haptics(mode, prep)
    }

    fn rebind_haptics_after_primary_change(&mut self) {
        let now = self.now_s();
        let key = self.link.device_tare_storage_key();
        let bias = self.core.gyro_tare_bias_for_key(&key);
        self.link.set_gyro_tare_bias(bias);
        self.cancel_all_vcm_jobs();
        self.core.on_primary_link_reset(now);
        if self.services.haptics_status().running {
            let mode = self.services.last_requested_sink_mode();
            let _ = self.start_haptics_coordinated(mode);
        }
    }

    fn apply_tare_outcome(&mut self, outcome: TareStepOutcome) {
        match outcome {
            TareStepOutcome::Idle | TareStepOutcome::Collecting { .. } => {}
            TareStepOutcome::Completed {
                bias_dps,
                stddev_dps,
            } => {
                let dev_key = self.link.apply_completed_gyro_tare(bias_dps);
                let now_ms = self.now_ms();
                if let Some(warn) = self.core.save_completed_gyro_tare(
                    dev_key,
                    bias_dps,
                    stddev_dps,
                    &self.wiretap,
                    now_ms,
                ) {
                    self.last_error = Some(warn);
                } else {
                    self.last_error = None;
                }
            }
            TareStepOutcome::Failed(reason) => {
                let clean = scrub_pii(&reason);
                self.wiretap
                    .push(self.now_ms(), "imu", "Software gyro tare rejected", &clean);
                self.last_error = Some(clean);
            }
        }
    }

    fn handle_command(&mut self, cmd: EngineCommand) {
        let now = self.now_s();
        match cmd {
            EngineCommand::SelectProfile { profile_id, reply } => {
                let res = self.core.select_profile(&profile_id);
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SaveProfile { profile, reply } => {
                let res = self.core.save_profile(*profile);
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::DeleteProfile { profile_id, reply } => {
                let now_ms = self.now_ms();
                let res = self
                    .core
                    .delete_profile(&profile_id, &self.wiretap, now_ms)
                    .map(|warn| {
                        if let Some(w) = warn {
                            self.last_error = Some(w);
                        }
                    });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SaveAutoChains { rules, reply } => {
                let res = self.core.save_auto_chains(rules);
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::ReloadGameCatalog { entries } => {
                self.core.reload_game_catalog(entries);
            }
            EngineCommand::ApplyManualTrigger {
                side,
                effect,
                label,
                ttl_s,
                reply,
            } => {
                let res = self
                    .core
                    .apply_manual_trigger(side, effect, &label, ttl_s, now);
                if res.is_ok() && reply.is_some() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::ApplyManualCommand {
                source,
                command,
                label,
                ttl_s,
                restore_previous,
                reply,
            } => {
                let res = self.core.apply_manual_command(
                    source,
                    *command,
                    &label,
                    ttl_s,
                    restore_previous,
                    now,
                );
                if res.is_ok() && reply.is_some() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::ClearLayer { source } => {
                self.core.clear_layer(source);
            }
            EngineCommand::DisarmTriggers { reply } => {
                let now_ms = self.now_ms();
                self.cancel_all_vcm_jobs();
                self.services.stop_haptics();
                self.core.execute_panic_reset(&self.wiretap, now, now_ms);
                self.sync_guard_atomics();
                self.link.send_panic_disarm();
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(());
                }
            }
            EngineCommand::ApplyRecipeCode { code, reply } => {
                let res = self.core.apply_recipe_code(&code, now).and_then(|hd_opt| {
                    if let Some(hd_cfg) = hd_opt {
                        self.services.update_haptics_config(hd_cfg)?;
                    }
                    Ok(())
                });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SetEasyPreset { preset, reply } => {
                let res = self.core.set_easy_preset(preset, now).and_then(|hd_opt| {
                    if let Some(hd_cfg) = hd_opt {
                        self.services.update_haptics_config(hd_cfg)?;
                    }
                    Ok(())
                });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SetEasyState { state, reply } => {
                let inp = self.link.latest_input();
                let res = self
                    .core
                    .set_easy_state(state, &inp, now)
                    .and_then(|hd_opt| {
                        if let Some(hd_cfg) = hd_opt {
                            self.services.update_haptics_config(hd_cfg)?;
                        }
                        Ok(())
                    });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::CycleEasyPreset { reply } => {
                let res = self.core.cycle_easy_preset(now).and_then(|(preset, hd_opt)| {
                    if let Some(hd_cfg) = hd_opt {
                        self.services.update_haptics_config(hd_cfg)?;
                    }
                    Ok(preset)
                });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::TriggerPlayground { sensation, reply } => {
                let inp = self.link.latest_input();
                let outcome =
                    self.core
                        .trigger_playground(sensation, &inp, self.link.is_connected(), now);
                if outcome.applied {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(outcome);
                }
            }
            EngineCommand::SetManualPause { paused } => {
                self.core.set_manual_pause(paused);
                if paused {
                    self.cancel_all_vcm_jobs();
                }
                self.sync_guard_atomics();
            }
            EngineCommand::SetAutoYield { enabled } => {
                self.core.set_auto_yield(enabled);
            }
            EngineCommand::ReconnectHardware {
                prefer_mock,
                wire_mode,
                reply,
            } => {
                let now_ms = self.now_ms();
                let res = self
                    .link
                    .reconnect(prefer_mock, wire_mode, self.stopping, &self.wiretap, now_ms)
                    .map(|(summary, _is_bt)| {
                        self.rebind_haptics_after_primary_change();
                        summary
                    });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::RefreshMultiPad => {
                let count = self.link.refresh_secondary_pads(self.stopping);
                self.wiretap.push(
                    self.now_ms(),
                    "hotplug",
                    "Multi-Pad scan",
                    &format!("secondary_connected={count}"),
                );
            }
            EngineCommand::SimulateMockInput { patch } => {
                self.link.apply_simulated_input(patch);
            }
            EngineCommand::UpdateHapticsConfig { config, reply } => {
                let prev = self.core.settings_clone().haptics;
                let cfg = *config;
                let res = self
                    .services
                    .update_haptics_config(cfg.clone())
                    .and_then(|()| {
                        self.core.commit_haptics_settings(cfg).inspect_err(|_| {
                            let _ = self.services.update_haptics_config(prev);
                        })
                    });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::UpdateMicDspConfig { config, reply } => {
                let prev = self.core.settings_clone().mic_dsp;
                let res = self.services.update_mic_dsp(&config).and_then(|telem| {
                    self.core.commit_mic_dsp_settings(config).inspect_err(|_| {
                        let _ = self.services.update_mic_dsp(&prev);
                    })?;
                    Ok(telem)
                });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StartHaptics { mode, reply } => {
                self.core.mark_user_started_haptics();
                let res = self.start_haptics_coordinated(mode);
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopHaptics => {
                self.core.mark_user_stopped_haptics();
                self.services.stop_haptics();
            }
            EngineCommand::SetManualAudioPid { pid, mode } => {
                self.services.set_manual_audio_pid(pid, mode);
            }
            EngineCommand::ClearDeniedAudioPids => {
                self.services.clear_denied_audio_pids();
            }
            EngineCommand::UpdateAudioTriggerConfig { config, reply } => {
                let res = self.core.update_a2t_config(config);
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::UpdateDetentsConfig { config } => {
                let inp = self.link.latest_input();
                self.core.update_detents_config(config, &inp);
                self.tick(true);
            }
            EngineCommand::UpdateReactiveConfig { config } => {
                self.core.update_reactive_config(config);
                self.tick(true);
            }
            EngineCommand::SetLedMode { mode, rgb } => {
                self.core.set_led_mode(mode, rgb);
            }
            EngineCommand::StartRecording { name } => {
                self.core.start_recording(name, now);
            }
            EngineCommand::StopRecording { reply } => {
                let rec = self.core.stop_recording();
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(rec);
                }
            }
            EngineCommand::StartReplay { recording } => {
                let now_ms = self.now_ms();
                if let Some(err) = self
                    .core
                    .start_replay(recording, &self.wiretap, now, now_ms)
                {
                    self.last_error = Some(err);
                }
            }
            EngineCommand::StopReplay => {
                self.core.stop_replay();
            }
            EngineCommand::ClearWiretap => {
                self.wiretap.clear();
            }
            EngineCommand::RunActuatorBench { step } => {
                self.core.run_actuator_bench(step, now);
                self.tick(true);
            }
            EngineCommand::ResetHealthBench => {
                self.core.reset_health_bench();
            }
            EngineCommand::ExportHealthPassport { reply } => {
                let hw = self.link.passport_hardware_snapshot();
                let passport = self.core.export_health_passport(&hw);
                let _ = reply.send(passport);
            }
            EngineCommand::ExportConfigBackup { reply } => {
                let _ = reply.send(self.core.export_config_backup());
            }
            EngineCommand::PreviewConfigBackup { json, mode, reply } => {
                let _ = reply.send(self.core.preview_config_backup(&json, mode));
            }
            EngineCommand::ImportConfigBackup { json, mode, reply } => {
                let res = self.core.import_config_backup(&json, mode, now).map(|live_hd| {
                    let current_settings = self.core.settings_clone();
                    self.overlay_port = current_settings.overlay_port;
                    self.services.sync_settings(&current_settings);
                    let _ = self.services.update_haptics_config(live_hd);
                    self.link.set_dsu_filter_config(self.core.dsu_filter_config());
                    let key = self.link.device_tare_storage_key();
                    self.link
                        .set_gyro_tare_bias(self.core.gyro_tare_bias_for_key(&key));
                });
                if res.is_err() {
                    let rollback_settings = self.core.settings_clone();
                    self.overlay_port = rollback_settings.overlay_port;
                    self.services.sync_settings(&rollback_settings);
                    self.link.set_dsu_filter_config(self.core.dsu_filter_config());
                    let key = self.link.device_tare_storage_key();
                    self.link
                        .set_gyro_tare_bias(self.core.gyro_tare_bias_for_key(&key));
                }
                self.tick(true);
                let _ = reply.send(res);
            }
            EngineCommand::SelectPadSlot { slot } => {
                self.link.select_pad_slot(slot);
            }
            EngineCommand::SetSystemVolume { level } => {
                let now_ms = self.now_ms();
                if let Some(err) = self.core.set_system_volume(level, &self.wiretap, now_ms) {
                    self.last_error = Some(err);
                }
            }
            EngineCommand::SetSystemMute { muted } => {
                let now_ms = self.now_ms();
                if let Some(err) = self.core.set_system_mute(muted, &self.wiretap, now_ms) {
                    self.last_error = Some(err);
                }
            }
            EngineCommand::SetControllerAudio {
                speaker,
                headphone,
                mic,
                mic_muted,
                led_brightness,
            } => {
                self.core.set_controller_audio(
                    speaker,
                    headphone,
                    mic,
                    mic_muted,
                    led_brightness,
                );
            }
            EngineCommand::SetOverlayRuntimeState { running, port } => {
                self.overlay_running = running;
                self.overlay_port = port;
            }
            EngineCommand::SetExternalServiceFlags {
                dsu_running,
                dsx_running,
                telemetry_source,
            } => {
                self.services
                    .set_external_flags(dsu_running, dsx_running, telemetry_source);
            }
            EngineCommand::StartDsu { port, reply } => {
                self.core.mark_user_started_dsu();
                let res = self.link.start_dsu(port);
                if res.is_ok() {
                    self.services.clear_external_dsu_flag();
                }
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopDsu => {
                self.core.mark_user_stopped_dsu();
                self.link.stop_dsu();
                self.services.clear_external_dsu_flag();
            }
            EngineCommand::SetDsuFilters {
                drift_calibration,
                one_euro_filter,
            } => {
                let now_ms = self.now_ms();
                let (cfg, warn) = self.core.set_dsu_filters(
                    drift_calibration,
                    one_euro_filter,
                    &self.wiretap,
                    now_ms,
                );
                self.link.set_dsu_filter_config(cfg);
                if let Some(w) = warn {
                    self.last_error = Some(w);
                }
            }
            EngineCommand::SetDsuFilterConfig { config } => {
                let now_ms = self.now_ms();
                let (cfg, warn) =
                    self.core
                        .set_dsu_filter_config(config, &self.wiretap, now_ms);
                self.link.set_dsu_filter_config(cfg);
                if let Some(w) = warn {
                    self.last_error = Some(w);
                }
            }
            EngineCommand::StartGyroTare => {
                self.link.start_gyro_tare(now);
                self.wiretap.push(
                    self.now_ms(),
                    "imu",
                    "Desk-stillness gyro tare started (2.0s, Zero-NVS)",
                    "Keep DualSense flat and still on desk",
                );
            }
            EngineCommand::ClearGyroTare => {
                let dev_key = self.link.clear_gyro_tare();
                let now_ms = self.now_ms();
                if let Some(warn) =
                    self.core
                        .clear_saved_gyro_tare(&dev_key, &self.wiretap, now_ms)
                {
                    self.last_error = Some(warn);
                }
            }
            EngineCommand::StartDsx { port, reply } => {
                self.core.mark_user_started_dsx();
                let res = self.services.start_dsx(
                    port,
                    self.snap_tx.subscribe(),
                    self.wiretap.clone(),
                );
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopDsx => {
                self.core.mark_user_stopped_dsx();
                self.services.stop_dsx();
            }
            EngineCommand::SetDsxTtl { ttl_seconds } => {
                if ttl_seconds.is_finite()
                    && (ttl_seconds == 0.0 || (0.001..=86_400.0).contains(&ttl_seconds))
                    && self.services.set_dsx_ttl(ttl_seconds).is_ok()
                {
                    let now_ms = self.now_ms();
                    if let Some(warn) =
                        self.core
                            .commit_dsx_ttl(ttl_seconds, &self.wiretap, now_ms)
                    {
                        self.last_error = Some(warn);
                    }
                    self.tick(true);
                }
            }
            EngineCommand::SendDsxTestPacket { packet_json, reply } => {
                let now_ms = self.now_ms();
                let res = self
                    .services
                    .try_send_dsx_test_loopback(&packet_json)
                    .and_then(|sent_udp| {
                        if sent_udp {
                            Ok(None)
                        } else {
                            self.core.apply_dsx_test_offline(
                                &packet_json,
                                &self.wiretap,
                                now,
                                now_ms,
                            )
                        }
                    });
                let reply_res = match res {
                    Ok(wav_opt) => {
                        if let Some(frames) = wav_opt {
                            self.dispatch_dsx_vcm_frames(frames);
                        }
                        self.tick(true);
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                if let Some(tx) = reply {
                    let _ = tx.send(reply_res);
                }
            }
            EngineCommand::StartTelemetry {
                source,
                port_override,
                reply,
            } => {
                self.core.mark_user_started_telemetry();
                let res = self.services.start_telemetry(source, port_override);
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopTelemetry => {
                self.core.mark_user_stopped_telemetry();
                self.services.stop_telemetry();
                self.last_injected_frame = None;
            }
            EngineCommand::InjectTelemetryFrame { frame } => {
                let now_ms = self.now_ms();
                self.core
                    .inject_telemetry_frame(&frame, &self.wiretap, now, now_ms);
                self.last_injected_frame = Some(frame);
                self.tick(true);
            }
            EngineCommand::UpdateSettings { settings, reply } => {
                let res = self.core.update_settings(*settings).map(|()| {
                    let cur = self.core.settings_clone();
                    self.overlay_port = cur.overlay_port;
                    self.services.sync_settings(&cur);
                    self.link.set_dsu_filter_config(self.core.dsu_filter_config());
                    let key = self.link.device_tare_storage_key();
                    self.link
                        .set_gyro_tare_bias(self.core.gyro_tare_bias_for_key(&key));
                });
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::NotifyPowerEvent { event, reply } => {
                self.core.notify_power_event(event, now);
                if self.core.is_yielding() {
                    self.cancel_all_vcm_jobs();
                }
                self.sync_guard_atomics();
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(());
                }
            }
            EngineCommand::RunChannelTest { target, reply } => {
                self.start_channel_test(target, reply);
            }
            EngineCommand::DisconnectBluetooth { reply } => {
                self.start_bt_disconnect(reply, false);
            }
            EngineCommand::SetHapticLpf(enabled) => {
                let now_ms = self.now_ms();
                if let Some(warn) = self.core.set_haptic_lpf(enabled, &self.wiretap, now_ms) {
                    self.last_error = Some(warn);
                }
                self.tick(true);
            }
            EngineCommand::SaveCurrentToProfile { profile_id, reply } => {
                let res = self.core.save_current_to_profile(&profile_id, now);
                if let Err(ref err) = res {
                    self.last_error = Some(scrub_pii(&err.to_string()));
                } else {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::PreviewModBundle { mod_id, reply } => {
                spawn_preview_mod_bundle(
                    self.core.data_dir(),
                    self.link.platform_arc(),
                    mod_id,
                    reply,
                );
            }
            EngineCommand::InstallModBundle {
                mod_id,
                game_id,
                game_dir,
                reply,
            } => {
                if self.mod_bundle_busy {
                    let msg = "Mod bundle install already in progress".to_string();
                    self.last_mod_bundle_status = Some(msg.clone());
                    self.tick(true);
                    if let Some(tx) = reply {
                        let _ = tx.send(Err(CoreError::InvalidInput(msg)));
                    }
                } else {
                    self.mod_bundle_busy = true;
                    let clean_id = scrub_pii(mod_id.trim());
                    self.last_mod_bundle_status =
                        Some(format!("Installing mod bundle '{clean_id}'..."));
                    let job = ModBundleInstallJob {
                        data_dir: self.core.data_dir(),
                        platform: self.link.platform_arc(),
                        mod_id,
                        game_id,
                        game_dir,
                        internal_tx: self.internal_tx.clone(),
                        actor_thread: Arc::clone(&self.actor_thread),
                        reply,
                    };
                    if let Err(err) = spawn_install_mod_bundle(job) {
                        self.mod_bundle_busy = false;
                        let clean = scrub_pii(&err.to_string());
                        self.last_mod_bundle_status = Some(clean.clone());
                        self.last_error = Some(clean);
                    }
                    self.tick(true);
                }
            }
            EngineCommand::HotplugTriggered { event } => {
                let now_ms = self.now_ms();
                match self
                    .link
                    .handle_hotplug(event, self.stopping, &self.wiretap, now_ms)
                {
                    HotplugOutcome::Ignored | HotplugOutcome::SecondaryRefreshed => {}
                    HotplugOutcome::PrimaryDisconnected => {
                        self.cancel_all_vcm_jobs();
                        self.core.on_primary_link_reset(now);
                    }
                    HotplugOutcome::PrimaryReconnected => {
                        self.rebind_haptics_after_primary_change();
                    }
                }
            }
            EngineCommand::Shutdown => {}
        }
        self.sync_guard_atomics();
    }

    fn execute_pnp_actions(&mut self, act: &PnpActions, game_label: Option<(&str, &str)>, now_s: f64) -> bool {
        let mut mutated = false;
        let (title, exe) = game_label.unwrap_or(("", ""));

        if let Some(pid_opt) = act.audio_follow_pid {
            self.services.apply_pnp_audio_follow(pid_opt);
            mutated = true;
        }
        if act.start_haptics {
            mutated = true;
            if let Err(err) = self.start_haptics_coordinated(LiveSinkMode::Auto) {
                self.core.record_pnp_start_failure(PnpServiceKind::Haptics, now_s);
                self.last_error = Some(scrub_pii(&err.to_string()));
            } else {
                self.wiretap
                    .push(self.now_ms(), "pnp", "P1 Auto Live Haptics started", title);
            }
        } else if act.stop_haptics {
            self.services.stop_haptics();
            mutated = true;
        }

        if act.start_dsu {
            mutated = true;
            match self.link.start_dsu(DSU_DEFAULT_PORT) {
                Ok(_) => {
                    self.services.clear_external_dsu_flag();
                    self.wiretap
                        .push(self.now_ms(), "pnp", "P3 Auto DSU :26760 started", exe);
                }
                Err(err) => {
                    self.core.record_pnp_start_failure(PnpServiceKind::Dsu, now_s);
                    self.last_error = Some(scrub_pii(&err.to_string()));
                }
            }
        } else if act.stop_dsu {
            self.link.stop_dsu();
            self.services.clear_external_dsu_flag();
            mutated = true;
        }

        if act.start_dsx {
            mutated = true;
            match self.services.start_dsx(
                DEFAULT_DSX_UDP_PORT,
                self.snap_tx.subscribe(),
                self.wiretap.clone(),
            ) {
                Ok(_) => {
                    self.wiretap
                        .push(self.now_ms(), "pnp", "P3 Auto DSX UDP :6969 started", title);
                }
                Err(err) => {
                    self.core.record_pnp_start_failure(PnpServiceKind::Dsx, now_s);
                    self.last_error = Some(scrub_pii(&err.to_string()));
                }
            }
        } else if act.stop_dsx {
            self.services.stop_dsx();
            mutated = true;
        }

        if let Some(src) = act.start_telemetry {
            mutated = true;
            self.start_pnp_telemetry(src, now_s);
        } else if act.stop_telemetry {
            self.services.stop_telemetry();
            mutated = true;
        }

        mutated
    }

    fn start_pnp_telemetry(&mut self, src: TelemetrySource, now_s: f64) {
        match self.services.start_telemetry(src, None) {
            Ok(()) => {
                self.wiretap
                    .push(self.now_ms(), "pnp", "P3 Auto Telemetry started", src.as_str());
            }
            Err(err) => {
                self.core
                    .record_pnp_start_failure(PnpServiceKind::Telemetry, now_s);
                self.last_error = Some(scrub_pii(&err.to_string()));
            }
        }
    }

    fn tick(&mut self, force_flush: bool) -> bool {
        let now_s = self.now_s();
        let selected_id = self.core.selected_profile_id();
        let poll = self.link.poll_tick(
            force_flush,
            self.core.is_yielding(),
            &selected_id,
            now_s,
        );

        let latest_input = self.link.latest_input();
        if poll.received_packet && (poll.input_changed || force_flush) {
            self.services
                .set_headphones_connected(latest_input.headphones_connected);
        }
        if poll.just_disconnected {
            self.cancel_all_vcm_jobs();
            self.core.on_primary_link_reset(now_s);
        }
        if let Some(err) = poll.transport_error.clone() {
            self.last_error = Some(err);
        }
        let has_tare_outcome = poll.tare_outcome.is_some();
        if let Some(tare_out) = poll.tare_outcome {
            self.apply_tare_outcome(tare_out);
        }

        let dsu_st_pre = self.link.dsu_status();
        let svc_flags = ActiveServiceFlags {
            manual_audio_pid: self.services.manual_audio_pid(),
            haptics_running: self.services.haptics_status().running,
            dsu_running: dsu_st_pre.running,
            dsx_running: self.services.dsx_running(),
            telemetry_active: self.services.telemetry_running(),
        };

        let wire_mode = self.link.wire_mode();
        let connected = self.link.is_connected();
        let mut plan = self.core.step_input_and_automation(AutomationTickInput {
            latest_input: &latest_input,
            connected,
            received_packet: poll.received_packet,
            input_changed: poll.input_changed,
            force_flush,
            wire_mode,
            svc: &svc_flags,
            now_s: poll.rx_now_s,
        });
        if let Some(hd_cfg) = plan.updated_haptics_cfg.take() {
            let _ = self.services.update_haptics_config(hd_cfg);
        }

        self.sync_guard_atomics();
        if plan.entered_yield || plan.yield_state.paused {
            self.cancel_all_vcm_jobs();
        }

        if plan.bt_auto_off_triggered && !self.bt_disconnect_busy {
            self.start_bt_disconnect(None, true);
            return true;
        }

        self.link
            .on_yield_transition(plan.entered_yield, plan.yield_state.paused);

        let game_label = plan
            .detected_game
            .as_ref()
            .map(|g| (g.title.as_str(), g.exe_name.as_str()));
        let pnp_mutated = self.execute_pnp_actions(&plan.pnp_actions, game_label, now_s);

        let effective_pause_haptics = plan.should_pause_haptics || self.channel_test_busy;
        let pause_reason = if self.channel_test_busy && !plan.should_pause_haptics {
            "channel_test".to_string()
        } else {
            format!("{:?}", plan.yield_state.reason)
        };
        let haptics_status = self
            .services
            .pre_wire_haptics_step(effective_pause_haptics, &pause_reason);

        let player_led_layout = self.link.player_led_layout();
        let mut tick_out = self.core.resolve_tick_output(
            &latest_input,
            connected,
            wire_mode,
            player_led_layout,
            &plan.yield_state,
            plan.power_action,
            haptics_status.vcm_peak,
            now_s,
        );
        if let Some(hd_cfg) = tick_out.updated_haptics_cfg.take() {
            let _ = self.services.update_haptics_config(hd_cfg);
        }

        let live_vcm_active = haptics_status.running && !effective_pause_haptics;
        let now_ms = self.now_ms();
        let flush = self.link.flush_wire_output(
            FlushWireParams {
                resolved: &mut tick_out.resolved,
                yield_paused: plan.yield_state.paused,
                entered_yield: plan.entered_yield,
                exited_yield: plan.exited_yield,
                entered_idle_disarm: plan.entered_idle_disarm,
                haptics_running: haptics_status.running,
                live_vcm_active,
                force_flush,
            },
            &self.wiretap,
            now_ms,
        );

        if flush.sent_wire {
            self.core
                .on_wire_output_sent(flush.recorded_cmd.as_ref(), now_s);
            self.last_error = None;
        } else if let Some(ref err) = flush.wire_error {
            self.last_error = Some(err.clone());
        }

        let record_audio_history = haptics_status.running || force_flush;
        self.services.post_wire_haptics_step(
            effective_pause_haptics,
            &pause_reason,
            (
                tick_out.resolved.command.motor_left,
                tick_out.resolved.command.motor_right,
            ),
            haptics_status.vcm_peak,
            tick_out.a2t_sample,
            record_audio_history,
        );

        if poll.input_changed || flush.sent_wire {
            self.fast_until_s = now_s + FAST_HOLD_WINDOW_S;
        }
        let cur_euler = self.link.current_euler_deg();
        let imu_euler_changed = cur_euler
            .iter()
            .zip(self.last_published_euler_deg.iter())
            .any(|(a, b)| (a - b).abs() >= EULER_PUBLISH_EPS_DEG);

        let dsu_local = self.link.dsu_status();
        let any_live_service = self.services.has_active_service(dsu_local.running)
            || self.link.is_gyro_tare_active()
            || self.core.has_active_automation()
            || tick_out.detents_pulsing;

        let keep_fast = poll.input_changed
            || imu_euler_changed
            || now_s < self.fast_until_s
            || flush.sent_wire
            || any_live_service
            || plan.entered_yield
            || plan.exited_yield
            || plan.detected_game.is_some();

        let left_trig = tick_out
            .resolved
            .command
            .left_trigger
            .clone()
            .unwrap_or_default();
        let right_trig = tick_out
            .resolved
            .command
            .right_trigger
            .clone()
            .unwrap_or_default();

        let svc_snap_probe = self.services.snapshot_fields(&dsu_local);
        let cur_settings_probe = self.core.settings_clone();
        let resolved_player_leds = tick_out.resolved.command.player_leds.unwrap_or(0x04);
        let resolved_haptic_lpf = tick_out
            .resolved
            .command
            .haptic_lpf
            .unwrap_or(cur_settings_probe.haptic_lpf);
        let r2_def = tick_out.resolved.r2_deferred
            || (self.core.has_active_automation()
                && latest_input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD
                && self.last_fp.deferred.1);
        let next_fp = SnapshotFingerprint {
            active_source: tick_out.resolved.active_source,
            active_label: tick_out.resolved.label.clone(),
            left_trigger: left_trig.clone(),
            right_trigger: right_trig.clone(),
            motors: (
                tick_out.resolved.command.motor_left,
                tick_out.resolved.command.motor_right,
            ),
            deferred: (tick_out.resolved.l2_deferred, r2_def),
            power_action: plan.power_action,
            player_leds: resolved_player_leds,
            haptic_lpf: resolved_haptic_lpf,
            battery_player_leds: cur_settings_probe.battery_player_leds,
            battery_led_indicator: cur_settings_probe.battery_led_indicator,
            eco_battery_threshold_pct: cur_settings_probe.eco_battery_threshold_pct,
            bt_auto_off_minutes: cur_settings_probe.bt_auto_off_minutes,
            channel_test_busy: self.channel_test_busy,
            bt_disconnect_busy: self.bt_disconnect_busy,
            mod_bundle_busy: self.mod_bundle_busy,
            haptics_running: svc_snap_probe.haptics_status.running,
            haptics_paused: svc_snap_probe.haptics_status.paused,
            haptics_frames: svc_snap_probe.haptics_status.frames_processed,
            dsu_running: svc_snap_probe.dsu_running,
            dsu_clients: svc_snap_probe.dsu_clients,
            dsx_running: svc_snap_probe.dsx_running,
            dsx_counter_sum: svc_snap_probe
                .dsx_status
                .packets_received
                .wrapping_add(svc_snap_probe.dsx_status.packets_rejected)
                .wrapping_add(svc_snap_probe.dsx_status.blocked_opcodes)
                .wrapping_add(svc_snap_probe.dsx_status.rate_limited),
        };

        let tare_heartbeat_due = self.link.is_gyro_tare_active()
            && (now_s - self.last_snapshot_s >= TARE_PROGRESS_HEARTBEAT_S);
        let idle_heartbeat_due = now_s - self.last_snapshot_s >= IDLE_SNAPSHOT_HEARTBEAT_S;

        // PERF-003: only rebuild EngineSnapshot when state actually mutated or heartbeat elapsed!
        let snapshot_dirty = force_flush
            || poll.input_changed
            || imu_euler_changed
            || poll.just_disconnected
            || has_tare_outcome
            || poll.transport_error.is_some()
            || flush.sent_wire
            || flush.wire_error.is_some()
            || pnp_mutated
            || plan.game_polled
            || plan.entered_yield
            || plan.exited_yield
            || next_fp != self.last_fp
            || tare_heartbeat_due
            || idle_heartbeat_due;

        if !snapshot_dirty {
            return keep_fast;
        }
        self.last_snapshot_s = now_s;
        self.last_fp = next_fp;

        let core_fields = self.core.snapshot_fields();
        let link_fields = self
            .link
            .snapshot_fields(&core_fields.selected_profile_id, now_s);
        self.last_published_euler_deg = link_fields.imu_euler_deg;
        let r2_deferred = tick_out.resolved.r2_deferred
            || (core_fields.pending_auto_adapt_disable
                && link_fields.input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD);
        let l2_deferred = tick_out.resolved.l2_deferred
            || (core_fields.pending_auto_adapt_disable
                && link_fields.input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD);
        let lightbar_rgb = tick_out
            .resolved
            .command
            .lightbar_rgb
            .unwrap_or(core_fields.led_base_rgb);
        let mic_dsp_config = core_fields.settings.mic_dsp.clone();
        let battery_player_leds = core_fields.settings.battery_player_leds;
        let battery_led_indicator = core_fields.settings.battery_led_indicator;
        let eco_battery_threshold_pct = core_fields.settings.eco_battery_threshold_pct;
        let bt_auto_off_minutes = core_fields.settings.bt_auto_off_minutes;

        let _ = self.snap_tx.send(Arc::new(EngineSnapshot {
            running: true,
            connected: link_fields.connected,
            hid_open_blocked: link_fields.hid_open_blocked,
            board_revision: link_fields.board_revision,
            ds5_dongle: link_fields.ds5_dongle,
            edge_telemetry: link_fields.edge_telemetry,
            device: link_fields.device,
            input: link_fields.input,
            jitter: link_fields.jitter,
            active_source: tick_out.resolved.active_source,
            active_label: tick_out.resolved.label,
            active_layers: tick_out.resolved.active_layers,
            left_trigger: left_trig,
            right_trigger: right_trig,
            motor_left: tick_out.resolved.command.motor_left,
            motor_right: tick_out.resolved.command.motor_right,
            r2_deferred,
            l2_deferred,
            selected_profile_id: core_fields.selected_profile_id,
            profile_ids: core_fields.profile_ids,
            profiles: core_fields.profiles,
            auto_chains: core_fields.auto_chains,
            lightbar_rgb,
            led_mode: core_fields.led_mode,
            led_base_rgb: core_fields.led_base_rgb,
            tx_count: link_fields.tx_count,
            last_tx_hex: link_fields.last_tx_hex,
            detected_game: plan.detected_game,
            running_exes: core_fields.running_exes,
            yield_state: plan.yield_state,
            power_action: plan.power_action,
            easy_mode: core_fields.easy_mode,
            settings: core_fields.settings,
            haptics_status: svc_snap_probe.haptics_status,
            mic_dsp_config,
            mic_dsp_telemetry: svc_snap_probe.mic_dsp_telemetry,
            manual_audio_pid: svc_snap_probe.manual_audio_pid,
            vcm_history: svc_snap_probe.vcm_history,
            a2t_history: svc_snap_probe.a2t_history,
            a2t_config: core_fields.a2t_config,
            a2t_ema_floor: core_fields.a2t_ema_floor,
            a2t_fire_count: core_fields.a2t_fire_count,
            detents_config: core_fields.detents_config,
            reactive_config: core_fields.reactive_config,
            reactive_ads_active: core_fields.reactive_ads_active,
            deck_shift_active: core_fields.deck_shift_active,
            health: core_fields.health,
            hardware_deck: core_fields.hardware_deck,
            active_slot: link_fields.active_slot,
            pad_slots: link_fields.pad_slots,
            overlay_running: self.overlay_running,
            overlay_port: self.overlay_port,
            dsu_running: svc_snap_probe.dsu_running,
            dsu_bound_port: svc_snap_probe.dsu_bound_port,
            dsu_clients: svc_snap_probe.dsu_clients,
            gyro_tare_active: link_fields.gyro_tare_active,
            gyro_tare_progress: link_fields.gyro_tare_progress,
            gyro_tare_bias_dps: link_fields.gyro_tare_bias_dps,
            dsx_running: svc_snap_probe.dsx_running,
            dsx_bound_port: svc_snap_probe.dsx_status.bound_port,
            dsx_packets_rx: svc_snap_probe.dsx_status.packets_received,
            dsx_packets_rejected: svc_snap_probe.dsx_status.packets_rejected,
            dsx_blocked_opcodes: svc_snap_probe.dsx_status.blocked_opcodes,
            dsx_rate_limited: svc_snap_probe.dsx_status.rate_limited,
            wiretap: self.wiretap.shared_snapshot(),
            telemetry_source: svc_snap_probe.telemetry_source,
            telemetry_speed_kmh: svc_snap_probe
                .telemetry_frame
                .as_ref()
                .or(self.last_injected_frame.as_ref())
                .map(|f| f.speed_kmh as f32)
                .unwrap_or(0.0),
            telemetry_rpm: svc_snap_probe
                .telemetry_frame
                .as_ref()
                .or(self.last_injected_frame.as_ref())
                .map(|f| f.rpm as f32)
                .unwrap_or(0.0),
            telemetry_frame: svc_snap_probe
                .telemetry_frame
                .or_else(|| self.last_injected_frame.clone()),
            imu_euler_deg: link_fields.imu_euler_deg,
            recording_active: core_fields.recording_active,
            recording_events: core_fields.recording_events,
            replaying_active: core_fields.replaying_active,
            has_last_recording: core_fields.has_last_recording,
            channel_test_busy: self.channel_test_busy,
            last_channel_test_status: self.last_channel_test_status.clone(),
            bt_disconnect_busy: self.bt_disconnect_busy,
            last_bt_disconnect_status: self.last_bt_disconnect_status.clone(),
            battery_player_leds,
            battery_led_indicator,
            eco_battery_threshold_pct,
            bt_auto_off_minutes,
            haptic_lpf: resolved_haptic_lpf,
            player_leds: resolved_player_leds,
            mod_bundle_busy: self.mod_bundle_busy,
            last_mod_bundle_status: self.last_mod_bundle_status.clone(),
            last_error: self.last_error.clone(),
        }));

        if self.core.led_mode_requires_fast_tick(&core_fields.led_mode) {
            return true;
        }
        keep_fast
    }

    fn publish_stopped_snapshot(&self) {
        let mut snap = (*self.snap_tx.borrow()).as_ref().clone();
        snap.running = false;
        let _ = self.snap_tx.send(Arc::new(snap));
    }
}

impl CoreAutomationState {
    pub(super) fn led_mode_requires_fast_tick(&self, mode: &DynamicLightbarMode) -> bool {
        *mode != DynamicLightbarMode::Static
    }
}
