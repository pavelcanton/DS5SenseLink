//! Dedicated single-owner Engine coordinator actor thread uniting HID transport, 6-level arbiter,
//! Plug-and-Play P1-P3 automation, Multi-Pad P1-P4, Wiretap, Recorder/Replayer, Edge/Touchpad
//! deck overrides (QW-FEAT-02), software gyro tare (QW-FEAT-03), and crash-safe backup tx.

use std::collections::VecDeque;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ds5_audio::live_worker::{MockCaptureSource, MockUsbSink};
use ds5_audio::{
    AudioEndpointController, BtHapticsSink, LiveHapticsWorker, LiveSinkMode,
    MockAudioEndpointController, ProcessLoopbackMode,
};
use ds5_mods::{DsxUdpServer, decode_dsx_packet};
use ds5_protocol::calibration::{ImuCalibration, calibrate_input_state, parse_feature_calibration};
use ds5_protocol::constants::AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS;
use ds5_protocol::hardware::decode_edge_telemetry;
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{
    DSU_DEFAULT_PORT, DsuServer, ImuFilterConfig, MahonyAhrs, TelemetryFrame, TelemetryManager,
    TelemetrySource, telemetry_to_output_command,
};
use ds5_transport::{
    ConnectionMode, ControllerTransport, HotplugEvent, HotplugWatcher, open_transport,
};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::arbiter::{CommandArbiter, PrioritySource, TRIGGER_GEAR_SAFE_THRESHOLD};
use crate::automation::{
    AutoChainStore, GameDetector, MockProcessWindowProbe, PowerAction, PowerGuardian,
    ProcessWindowProbe, YieldPolicyController, YieldSignal,
};
use crate::config::{
    AppSettings, BackupImportMode, ConfigBackup, EasyPresetId, atomic_write_json_file,
};
use crate::device_fx::{DynamicLightbarMode, LedEffectsEngine, MultiPadManager, PadSlotId};
use crate::easy_preset::{
    EasyPresetController, EasyPresetOutput, PlaygroundSensation, evaluate_playground_safety,
    playground_command,
};
use crate::engine::EngineConfig;
use crate::engine::backup_tx::{
    apply_backup_profiles, clear_backup_journal, parse_backup_profiles,
    recover_backup_journal_on_startup, restore_profiles_verbatim, write_backup_journal,
};
use crate::engine::gyro_tare::{GyroTareCollector, TareStepOutcome, device_tare_key};
use crate::engine::helpers::{
    InitSnapshotParts, PowerLedContext, TransportBtSink, apply_power_and_led_overrides,
    build_disarm_output_command, build_dsx_callbacks, build_initial_snapshot,
    build_telemetry_callback, decode_recipe_to_output, format_tx_hex, input_meaningfully_changed,
    load_or_quarantine_settings, sweep_startup_tmp_files,
};
use crate::error::CoreError;
use crate::hardware_deck::{DeckOverrideEvaluator, DeckOverrideOutcome, HardwareDeck};
use crate::health_bench::{
    ActuatorBenchStep, HealthBench, PassportDeviceMeta, actuator_bench_command,
};
use crate::pnp_runtime::{
    CouchAction, CouchControlTracker, PnpAutomationState, PnpEvalContext, SecondaryPadsManager,
    WiretapBuffer, parse_board_revision_from_device,
};
use crate::profiles::ProfileStore;
use crate::snapshot::{EngineCommand, EngineSnapshot};
use crate::trigger_fx::{
    AudioTriggerConfig, AudioTriggerEngine, ReactiveTriggerConfig, ReactiveTriggerEngine,
    RecordingReplayer, SessionRecorder, TriggerDetentsConfig, TriggerDetentsEngine,
    TriggerRecording,
};

const TICK_INTERVAL: Duration = Duration::from_millis(8);
const IDLE_TICK_INTERVAL: Duration = Duration::from_millis(32);
const GAME_POLL_INTERVAL_S: f64 = 2.0;
const IDLE_SNAPSHOT_HEARTBEAT_S: f64 = 1.0;
const HISTORY_CAP: usize = 60;
const PAUSED_TELEMETRY_TTL_S: f64 = 1.5;

pub(super) struct EngineActor {
    transport: Arc<dyn ControllerTransport>,
    user_explicit_mock: bool,
    _hotplug_watcher: Option<HotplugWatcher>,
    secondary_pads: SecondaryPadsManager,
    imu_cal: Option<ImuCalibration>,
    profiles: ProfileStore,
    arbiter: CommandArbiter,
    easy: EasyPresetController,
    pending_easy_output: Option<EasyPresetOutput>,
    pending_auto_adapt_disable: bool,
    was_yielding: bool,
    auto_chains: AutoChainStore,
    detector: GameDetector,
    yield_ctrl: YieldPolicyController,
    power: PowerGuardian,
    pnp: PnpAutomationState,
    couch: CouchControlTracker,
    wiretap: WiretapBuffer,
    haptics: LiveHapticsWorker,
    manual_audio_pid: Option<u32>,
    manual_audio_mode: ProcessLoopbackMode,
    vcm_history: VecDeque<f32>,
    a2t_history: VecDeque<f32>,
    dsu_server: DsuServer,
    gyro_tare: GyroTareCollector,
    dsx_server: DsxUdpServer,
    telemetry_mgr: TelemetryManager,
    last_injected_frame: Option<TelemetryFrame>,
    ahrs: MahonyAhrs,
    self_cmd_tx: mpsc::Sender<EngineCommand>,
    shutdown_token: CancellationToken,
    a2t: AudioTriggerEngine,
    detents: TriggerDetentsEngine,
    led_fx: LedEffectsEngine,
    reactive: ReactiveTriggerEngine,
    deck_override_eval: DeckOverrideEvaluator,
    recorder: SessionRecorder,
    replayer: RecordingReplayer,
    last_recording: Option<TriggerRecording>,
    multi_pad: MultiPadManager,
    hardware_deck: HardwareDeck,
    health: HealthBench,
    settings: AppSettings,
    data_dir: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    selected_profile_id: String,
    release_safe_gate: bool,
    stopping: bool,
    latest_input: InputState,
    cached_running_exes: Vec<(u32, String)>,
    last_sent_cmd: Option<OutputCommand>,
    last_tx_hex: String,
    tx_count: u64,
    overlay_running: bool,
    overlay_port: u16,
    dsu_running: bool,
    dsx_running: bool,
    telemetry_source: Option<String>,
    last_error: Option<String>,
    started: Instant,
    last_game_poll_s: f64,
    last_snapshot_s: f64,
    snap_tx: watch::Sender<Arc<EngineSnapshot>>,
}

impl EngineActor {
    pub(super) fn build(
        transport: Arc<dyn ControllerTransport>,
        cfg: EngineConfig,
        probe: Option<Box<dyn ProcessWindowProbe>>,
        endpoint_ctrl: Option<Arc<dyn AudioEndpointController>>,
        cmd_tx: mpsc::Sender<EngineCommand>,
        shutdown_token: CancellationToken,
    ) -> Result<(Self, watch::Receiver<Arc<EngineSnapshot>>), CoreError> {
        let data_dir = cfg.data_dir.clone();
        let profiles_dir = data_dir
            .as_ref()
            .map(|d| d.join("profiles"))
            .unwrap_or_else(|| PathBuf::from("profiles"));
        let settings_path = data_dir.as_ref().map(|d| d.join("settings.json"));
        let easy_path = data_dir
            .as_ref()
            .map(|d| d.join("catalogs").join("easy_prefs.json"));
        let legacy_easy_path = data_dir.as_ref().map(|d| d.join("easy_prefs.json"));
        let chains_path = data_dir.as_ref().map(|d| d.join("auto_chains.json"));

        let mut profiles = if data_dir.is_some() {
            ProfileStore::open(&profiles_dir)?
        } else {
            ProfileStore::in_memory_builtins()
        };

        // Sweep orphan .tmp.<pid> files from prior hard crashes before loading stores (W5-2-F03).
        sweep_startup_tmp_files(data_dir.as_deref());

        // BUG-007/030: recover any incomplete crash-interrupted replace backup journal BEFORE loading stores.
        if let (Some(dir), Some(sp), Some(ep), Some(cp)) =
            (&data_dir, &settings_path, &easy_path, &chains_path)
        {
            let _ = recover_backup_journal_on_startup(dir, sp, ep, cp, &mut profiles);
        }

        // BUG-009/027 & W5-2-F02: tolerant settings hydration preserving forward-compat schema_version &
        // unknown sections; quarantine corrupt/truncated/incompatible settings.json before defaulting!
        let settings = load_or_quarantine_settings(settings_path.as_deref());

        // BUG-014/029: load Easy prefs gracefully with legacy root migration (never abort startup on locked file).
        let easy = EasyPresetController::load_with_legacy_migration(
            easy_path,
            legacy_easy_path.as_deref(),
        );
        let auto_chains = AutoChainStore::load_or_empty(chains_path);

        let selected_profile_id = if profiles.get(&settings.selected_profile_id).is_ok() {
            settings.selected_profile_id.clone()
        } else {
            "default".to_string()
        };
        let default_cmd = profiles.get(&selected_profile_id)?.to_output_command()?;
        let mut arbiter = CommandArbiter::new(default_cmd, &selected_profile_id)?;

        // BUG-010: Cold-start hydration ordering — hydrate Pro settings first (with ZERO premature HID writes),
        // then apply persisted Easy Mode preset overlay so Pro defaults never clobber saved Easy Mode state.
        let mut haptics_cfg = settings.haptics.clone();
        let mut led_base_rgb = profiles
            .get(&selected_profile_id)
            .map(|p| p.lightbar_rgb)
            .unwrap_or([0, 112, 243]);
        if easy.snapshot().preset != EasyPresetId::Auto
            && let Ok(easy_out) = easy.compute_output()
        {
            haptics_cfg = easy_out.haptics_config.clone();
            if let Some(rgb) = easy_out.command.lightbar_rgb {
                led_base_rgb = rgb;
            }
            let _ = arbiter.set_layer(
                PrioritySource::GameProfile,
                easy_out.command,
                &easy_out.label,
                None,
                false,
                0.0,
            );
        }

        let detector = GameDetector::new(
            cfg.game_catalog,
            probe.unwrap_or_else(|| Box::new(MockProcessWindowProbe::default())),
        );
        let mut yield_ctrl = YieldPolicyController::new(true, cfg.override_no_pause);
        yield_ctrl.set_direct_hid_yield_games(settings.direct_hid_yield_games.clone());
        let haptics = LiveHapticsWorker::new(haptics_cfg)?;
        let ep = endpoint_ctrl.unwrap_or_else(|| Arc::new(MockAudioEndpointController::default()));
        let hardware_deck = HardwareDeck::new(ep);
        let a2t = AudioTriggerEngine::new(AudioTriggerConfig::default())?;
        let detents = TriggerDetentsEngine::new(TriggerDetentsConfig::default());
        let led_fx = LedEffectsEngine::new(DynamicLightbarMode::Static, led_base_rgb);
        let reactive = ReactiveTriggerEngine::new(ReactiveTriggerConfig::default());
        let power = PowerGuardian::new(
            settings.power_guardian_enabled,
            settings.power_idle_dim_s,
            settings.power_idle_disarm_s,
            0.0,
        );

        let dev_info = transport.device_info();
        let user_explicit_mock = dev_info.connection_mode == ConnectionMode::Mock;
        let dsu_server = DsuServer::new();
        dsu_server.set_filter_config(ImuFilterConfig {
            drift_calibration: settings.dsu_drift_calibration,
            one_euro_filter: settings.dsu_one_euro_filter,
            activation_gate: settings.dsu_gyro_activation_gate,
            gyro_deadzone_dps: settings.dsu_gyro_deadzone_dps,
            gyro_tare_bias_dps: [0.0; 3],
        });
        let mut gyro_tare = GyroTareCollector::default();
        let dev_key = device_tare_key(&dev_info);
        if let Some(&saved_bias) = settings.gyro_tare_by_device.get(&dev_key) {
            gyro_tare.set_active_bias(saved_bias);
            dsu_server.set_slot_gyro_tare(0, saved_bias);
        }

        let dsx_server = DsxUdpServer::new(settings.dsx_ttl_seconds);
        let telemetry_mgr = TelemetryManager::new();
        let imu_cal = transport.raw_imu_calibration().and_then(|raw| {
            let is_bt = transport.wire_mode() == ConnectionMode::Bluetooth;
            parse_feature_calibration(&raw, is_bt).ok()
        });

        let hp_tx = cmd_tx.clone();
        let hotplug_watcher = HotplugWatcher::start(Arc::new(move |ev| {
            let _ = hp_tx.try_send(EngineCommand::HotplugTriggered { event: ev });
        }))
        .ok();

        let initial_resolved = arbiter.resolve(0.0);
        let init_snap = build_initial_snapshot(InitSnapshotParts {
            transport: transport.as_ref(),
            initial_resolved: &initial_resolved,
            selected_profile_id: &selected_profile_id,
            profiles: profiles.list().into_iter().cloned().collect(),
            auto_chains: auto_chains.export_rules(),
            led_base_rgb,
            yield_state: yield_ctrl.snapshot(),
            easy_mode: easy.snapshot(),
            settings: settings.clone(),
            haptics_status: haptics.status(),
            a2t_config: a2t.config().clone(),
            detents_config: detents.config(),
            reactive_config: reactive.config(),
            hardware_deck: hardware_deck.state().clone(),
            gyro_tare_bias_dps: gyro_tare.active_bias(),
        });
        let (snap_tx, snap_rx) = watch::channel(Arc::new(init_snap));
        let overlay_port = settings.overlay_port;

        let actor = Self {
            transport,
            user_explicit_mock,
            _hotplug_watcher: hotplug_watcher,
            secondary_pads: SecondaryPadsManager::default(),
            imu_cal,
            profiles,
            arbiter,
            easy,
            pending_easy_output: None,
            pending_auto_adapt_disable: false,
            was_yielding: false,
            auto_chains,
            detector,
            yield_ctrl,
            power,
            pnp: PnpAutomationState::default(),
            couch: CouchControlTracker::default(),
            wiretap: WiretapBuffer::default(),
            haptics,
            manual_audio_pid: None,
            manual_audio_mode: ProcessLoopbackMode::IncludeTree,
            vcm_history: VecDeque::with_capacity(HISTORY_CAP),
            a2t_history: VecDeque::with_capacity(HISTORY_CAP),
            dsu_server,
            gyro_tare,
            dsx_server,
            telemetry_mgr,
            last_injected_frame: None,
            ahrs: MahonyAhrs::default(),
            self_cmd_tx: cmd_tx,
            shutdown_token,
            a2t,
            detents,
            led_fx,
            reactive,
            deck_override_eval: DeckOverrideEvaluator::default(),
            recorder: SessionRecorder::default(),
            replayer: RecordingReplayer::default(),
            last_recording: None,
            multi_pad: MultiPadManager::default(),
            hardware_deck,
            health: HealthBench::default(),
            settings,
            data_dir,
            settings_path,
            selected_profile_id,
            release_safe_gate: cfg.release_safe_gate,
            stopping: false,
            latest_input: InputState::default(),
            cached_running_exes: Vec::new(),
            last_sent_cmd: None,
            last_tx_hex: String::new(),
            tx_count: 0,
            overlay_running: false,
            overlay_port,
            dsu_running: false,
            dsx_running: false,
            telemetry_source: None,
            last_error: None,
            started: Instant::now(),
            last_game_poll_s: -10.0,
            last_snapshot_s: -10.0,
            snap_tx,
        };

        Ok((actor, snap_rx))
    }

    fn now_s(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub(super) fn run(mut self, mut cmd_rx: mpsc::Receiver<EngineCommand>) {
        if !self.user_explicit_mock {
            let p1_path = self.transport.device_info().path;
            let _ = self
                .secondary_pads
                .refresh(&p1_path, &mut self.multi_pad, self.stopping);
        }
        self.tick(true);

        loop {
            if self.shutdown_token.is_cancelled() {
                self.teardown();
                return;
            }
            let mut dirty = false;
            while let Ok(cmd) = cmd_rx.try_recv() {
                if matches!(cmd, EngineCommand::Shutdown) {
                    self.teardown();
                    return;
                }
                self.handle_command(cmd);
                dirty = true;
            }
            let active = self.tick(dirty);
            thread::sleep(if dirty || active {
                TICK_INTERVAL
            } else {
                IDLE_TICK_INTERVAL
            });
        }
    }

    fn teardown(&mut self) {
        self.stopping = true;
        self.shutdown_token.cancel();
        self.secondary_pads.close_all(Some(&self.dsu_server));
        self.dsu_server.stop();
        self.dsx_server.stop();
        self.telemetry_mgr.stop();
        self.haptics.stop();
        let _ = self.send_disarm_now();
        let _ = self.transport.close();
        self.publish_snapshot(false);
    }

    fn start_haptics_internal(&mut self, mode: LiveSinkMode) -> Result<(), CoreError> {
        if mode == LiveSinkMode::Mock || self.transport.wire_mode() == ConnectionMode::Mock {
            self.haptics
                .start_with_backends(
                    LiveSinkMode::Mock,
                    Box::new(MockCaptureSource::new(48_000, 70.0)),
                    Some(Box::new(MockUsbSink::default())),
                )
                .map_err(CoreError::from)
        } else {
            let wire = self.transport.wire_mode();
            let bt_sink: Option<Box<dyn BtHapticsSink>> = if mode == LiveSinkMode::Bt0x32
                || (mode == LiveSinkMode::Auto && wire == ConnectionMode::Bluetooth)
            {
                Some(Box::new(TransportBtSink {
                    transport: Arc::clone(&self.transport),
                }))
            } else {
                None
            };
            self.haptics
                .start_live(mode, None, bt_sink)
                .map_err(CoreError::from)
        }
    }

    fn start_dsx_internal(&mut self, port: u16) -> Result<u16, CoreError> {
        let cbs = build_dsx_callbacks(
            &self.self_cmd_tx,
            self.snap_tx.subscribe(),
            self.wiretap.clone(),
            self.started,
        );
        let res = self
            .dsx_server
            .start("127.0.0.1", port, cbs)
            .map_err(CoreError::from);
        self.dsx_running = res.is_ok();
        res
    }

    fn start_telemetry_internal(
        &mut self,
        source: TelemetrySource,
        port_override: Option<u16>,
    ) -> Result<(), CoreError> {
        let cb = build_telemetry_callback(self.self_cmd_tx.clone(), PAUSED_TELEMETRY_TTL_S);
        let res = self
            .telemetry_mgr
            .start(source, port_override, cb)
            .map_err(CoreError::from);
        if res.is_ok() {
            self.telemetry_source = Some(source.as_str().to_string());
        }
        res
    }

    fn reconnect_transport(
        &mut self,
        prefer_mock: bool,
        wire_mode: ConnectionMode,
    ) -> Result<String, CoreError> {
        let _ = self.send_disarm_now();
        let _ = self.transport.close();
        self.secondary_pads.close_all(Some(&self.dsu_server));

        let next_tr: Arc<dyn ControllerTransport> =
            Arc::from(open_transport(prefer_mock, wire_mode));
        next_tr.open()?;
        let info = next_tr.device_info();
        self.user_explicit_mock = prefer_mock;
        self.imu_cal = next_tr.raw_imu_calibration().and_then(|raw| {
            let is_bt = next_tr.wire_mode() == ConnectionMode::Bluetooth;
            parse_feature_calibration(&raw, is_bt).ok()
        });
        self.transport = next_tr;
        self.last_sent_cmd = None;
        self.gyro_tare.cancel();
        let key = device_tare_key(&info);
        let bias = self
            .settings
            .gyro_tare_by_device
            .get(&key)
            .copied()
            .unwrap_or([0.0; 3]);
        self.gyro_tare.set_active_bias(bias);
        self.dsu_server.set_slot_gyro_tare(0, bias);

        if !prefer_mock && info.connection_mode != ConnectionMode::Mock {
            let _ = self
                .secondary_pads
                .refresh(&info.path, &mut self.multi_pad, self.stopping);
        }
        self.wiretap.push(
            self.now_ms(),
            "hotplug",
            "Transport switched",
            &format!("{} ({})", info.product_name, info.connection_mode.as_str()),
        );
        Ok(format!(
            "{} ({})",
            info.product_name,
            info.connection_mode.as_str()
        ))
    }

    /// Atomic Panic Reset (BUG-018): disarms ALL layers, suppresses P1 auto-haptics for current game,
    /// stops live haptics & replay, and installs a persistent disarmed ManualLab layer (`ttl: None`).
    fn execute_panic_reset(&mut self, now: f64) {
        self.replayer.stop();
        let cur_id = self.detector.current_game_id();
        self.pnp.mark_user_stopped_haptics(cur_id.as_deref());
        self.haptics.stop();
        self.pending_easy_output = None;
        self.pending_auto_adapt_disable = false;
        self.deck_override_eval.reset();
        for src in [
            PrioritySource::ModUdp,
            PrioritySource::Telemetry,
            PrioritySource::AudioTrigger,
            PrioritySource::ManualLab,
            PrioritySource::GameProfile,
        ] {
            self.arbiter.clear_layer(src);
        }
        let mut off = OutputCommand::new();
        off.left_trigger = Some(TriggerEffect::off());
        off.right_trigger = Some(TriggerEffect::off());
        off.motor_left = 0;
        off.motor_right = 0;
        off.enable_rumble = false;
        let _ = self.arbiter.set_layer(
            PrioritySource::ManualLab,
            off,
            "panic_reset",
            None,
            false,
            now,
        );
        self.arbiter.force_commit_disarmed();
        if self.transport.is_connected() {
            let _ = self.send_disarm_now();
        }
        self.wiretap.push(
            self.now_ms(),
            "arbiter",
            "Atomic Panic Reset",
            "All layers cleared, live haptics stopped, L2/R2=0x05 Off, motors=(0,0)",
        );
    }

    fn apply_easy_output(&mut self, out: EasyPresetOutput, now_s: f64) -> Result<(), CoreError> {
        // BUG-008: While yield_active is true, defer arbiter/wire mutation cleanly and reconcile on yield exit.
        if self.yield_ctrl.snapshot().paused {
            self.pending_easy_output = Some(out);
            return Ok(());
        }
        self.pending_easy_output = None;
        self.arbiter
            .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
        self.haptics.update_config(out.haptics_config.clone())?;
        self.settings.haptics = out.haptics_config;
        if let Some(rgb) = out.command.lightbar_rgb {
            self.led_fx.set_base_rgb(rgb);
        }
        if out.preset == EasyPresetId::Auto {
            self.arbiter
                .clear_layer_if_prefix(PrioritySource::GameProfile, "easy_");
            Ok(())
        } else {
            self.arbiter.set_layer(
                PrioritySource::GameProfile,
                out.command,
                &out.label,
                None,
                false,
                now_s,
            )
        }
    }

    fn apply_config_backup_tx(
        &mut self,
        json: &str,
        mode: BackupImportMode,
        now: f64,
    ) -> Result<(), CoreError> {
        let backup = ConfigBackup::from_json_str(json)?;
        let parsed_profiles = parse_backup_profiles(&backup)?;

        // Snapshot prior live & verbatim raw disk state for atomic rollback (BUG-007/030).
        let prev_settings = self.settings.clone();
        let prev_easy = self.easy.snapshot();
        let prev_chains = self.auto_chains.export_rules();
        let prev_raw_profiles = self.profiles.snapshot_raw_disk_profiles();

        // Always persist pre-overwrite backup journal on both Merge and Replace imports (W5-2-F02).
        if let Some(ref dir) = self.data_dir {
            write_backup_journal(
                dir,
                &prev_settings,
                &prev_easy,
                prev_chains.clone(),
                &self.profiles,
            )?;
        }

        let apply_res = (|| -> Result<(), CoreError> {
            self.haptics
                .update_config(backup.settings.haptics.clone())?;
            self.yield_ctrl
                .set_direct_hid_yield_games(backup.settings.direct_hid_yield_games.clone());
            self.dsx_server
                .set_ttl_seconds(backup.settings.dsx_ttl_seconds)?;
            self.dsu_server.set_filter_config(ImuFilterConfig {
                drift_calibration: backup.settings.dsu_drift_calibration,
                one_euro_filter: backup.settings.dsu_one_euro_filter,
                activation_gate: backup.settings.dsu_gyro_activation_gate,
                gyro_deadzone_dps: backup.settings.dsu_gyro_deadzone_dps,
                gyro_tare_bias_dps: [0.0; 3],
            });
            self.settings = backup.settings;
            self.persist_settings_strict()?;

            let easy_out = self.easy.set_state(backup.easy_mode)?;
            if easy_out.preset == EasyPresetId::Auto {
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::GameProfile, "easy_");
            } else {
                self.apply_easy_output(easy_out, now)?;
            }
            self.auto_chains.replace_all(backup.auto_chains)?;
            apply_backup_profiles(&mut self.profiles, parsed_profiles, mode)?;

            // Resync live selected_profile_id, default arbiter profile, and base lightbar RGB (W5-1-F01).
            let target_profile_id = if self.profiles.get(&self.settings.selected_profile_id).is_ok()
            {
                self.settings.selected_profile_id.clone()
            } else {
                "default".to_string()
            };
            if let Ok(prof) = self.profiles.get(&target_profile_id).cloned()
                && let Ok(out_cmd) = prof.to_output_command()
            {
                let _ = self.arbiter.select_default_profile(out_cmd, &prof.id);
                self.selected_profile_id = prof.id.clone();
                self.settings.selected_profile_id = prof.id;
                self.led_fx.set_base_rgb(prof.lightbar_rgb);
            }
            Ok(())
        })();

        if let Err(err) = apply_res {
            let _ = self.haptics.update_config(prev_settings.haptics.clone());
            self.yield_ctrl
                .set_direct_hid_yield_games(prev_settings.direct_hid_yield_games.clone());
            let _ = self
                .dsx_server
                .set_ttl_seconds(prev_settings.dsx_ttl_seconds);
            self.dsu_server.set_filter_config(ImuFilterConfig {
                drift_calibration: prev_settings.dsu_drift_calibration,
                one_euro_filter: prev_settings.dsu_one_euro_filter,
                activation_gate: prev_settings.dsu_gyro_activation_gate,
                gyro_deadzone_dps: prev_settings.dsu_gyro_deadzone_dps,
                // Per-slot tare bias is already stored inside DsuServer slot 0 (never double-subtract!).
                gyro_tare_bias_dps: [0.0; 3],
            });
            self.settings = prev_settings;
            let settings_ok = self.persist_settings_strict().is_ok();
            let easy_ok = match self.easy.set_state(prev_easy) {
                Ok(prev_out) if prev_out.preset == EasyPresetId::Auto => {
                    self.arbiter
                        .clear_layer_if_prefix(PrioritySource::GameProfile, "easy_");
                    true
                }
                Ok(prev_out) => self.apply_easy_output(prev_out, now).is_ok(),
                Err(_) => false,
            };
            let chains_ok = self.auto_chains.replace_all(prev_chains).is_ok();
            restore_profiles_verbatim(&mut self.profiles, &prev_raw_profiles);
            if settings_ok
                && easy_ok
                && chains_ok
                && let Some(ref dir) = self.data_dir
            {
                clear_backup_journal(dir);
            }
            return Err(err);
        }

        if let Some(ref dir) = self.data_dir {
            clear_backup_journal(dir);
        }
        Ok(())
    }

    fn handle_command(&mut self, cmd: EngineCommand) {
        let now = self.now_s();
        match cmd {
            EngineCommand::SelectProfile { profile_id, reply } => {
                let res = (|| -> Result<(), CoreError> {
                    let profile = self.profiles.get(&profile_id)?.clone();
                    let out_cmd = profile.to_output_command()?;
                    let prev_id = self.settings.selected_profile_id.clone();
                    self.settings.selected_profile_id = profile.id.clone();
                    if let Err(err) = self.persist_settings_strict() {
                        self.settings.selected_profile_id = prev_id;
                        return Err(err);
                    }
                    self.arbiter
                        .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
                    self.arbiter.select_default_profile(out_cmd, &profile.id)?;
                    self.selected_profile_id = profile.id;
                    self.led_fx.set_base_rgb(profile.lightbar_rgb);
                    Ok(())
                })();
                if res.is_ok() {
                    self.tick(true);
                }
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SaveProfile { profile, reply } => {
                let res = self.profiles.save(*profile);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::DeleteProfile { profile_id, reply } => {
                let res = self.profiles.delete(&profile_id);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SaveAutoChains { rules, reply } => {
                let res = self.auto_chains.replace_all(rules);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::ReloadGameCatalog { entries } => {
                self.detector.set_catalog(entries);
                self.last_game_poll_s = -10.0;
            }
            EngineCommand::ApplyManualTrigger {
                side,
                effect,
                label,
                ttl_s,
                reply,
            } => {
                let res = self
                    .arbiter
                    .set_manual_trigger_side(side, effect, &label, ttl_s, now);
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
                if source == PrioritySource::Telemetry {
                    self.arbiter
                        .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
                }
                let res =
                    self.arbiter
                        .set_layer(source, *command, &label, ttl_s, restore_previous, now);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::ClearLayer { source } => {
                self.arbiter.clear_layer(source);
            }
            EngineCommand::DisarmTriggers { reply } => {
                self.execute_panic_reset(now);
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(());
                }
            }
            EngineCommand::ApplyRecipeCode { code, reply } => {
                let res = decode_recipe_to_output(&code).and_then(|(name, out)| {
                    self.arbiter
                        .set_layer(PrioritySource::ManualLab, out, &name, None, false, now)
                });
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SetEasyPreset { preset, reply } => {
                let res = self
                    .easy
                    .set_preset(preset)
                    .and_then(|out| self.apply_easy_output(out, now));
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::SetEasyState { state, reply } => {
                let disabling_auto_adapt = self.easy.snapshot().auto_adapt && !state.auto_adapt;
                let res = self.easy.set_state(state).and_then(|out| {
                    if disabling_auto_adapt {
                        // HW-001: defer clearing game profile when either L2 or R2 is pulled >= 16.
                        if self.latest_input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD
                            || self.latest_input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD
                        {
                            self.pending_auto_adapt_disable = true;
                        } else {
                            self.pending_auto_adapt_disable = false;
                            self.arbiter
                                .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
                        }
                    } else {
                        self.pending_auto_adapt_disable = false;
                    }
                    self.apply_easy_output(out, now)
                });
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::CycleEasyPreset { reply } => {
                let res = self.easy.cycle_preset().and_then(|out| {
                    let preset = out.preset;
                    self.apply_easy_output(out, now)?;
                    Ok(preset)
                });
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::TriggerPlayground { sensation, reply } => {
                let outcome = evaluate_playground_safety(
                    sensation,
                    &self.latest_input,
                    self.yield_ctrl.snapshot().paused,
                    self.transport.is_connected(),
                );
                if outcome.applied {
                    if sensation == PlaygroundSensation::Stop {
                        self.arbiter
                            .clear_layer_if_label(PrioritySource::ManualLab, "playground");
                    } else {
                        let cmd = playground_command(sensation);
                        let _ = self.arbiter.set_layer(
                            PrioritySource::ManualLab,
                            cmd,
                            "playground",
                            Some(6.0),
                            true,
                            now,
                        );
                    }
                }
                if let Some(tx) = reply {
                    let _ = tx.send(outcome);
                }
            }
            EngineCommand::SetManualPause { paused } => {
                self.yield_ctrl
                    .apply_signal(YieldSignal::ManualPause(paused));
            }
            EngineCommand::SetAutoYield { enabled } => {
                self.yield_ctrl
                    .apply_signal(YieldSignal::AutoYield(enabled));
            }
            EngineCommand::ReconnectHardware {
                prefer_mock,
                wire_mode,
                reply,
            } => {
                let res = if prefer_mock
                    && self.transport.device_info().connection_mode == ConnectionMode::Mock
                {
                    let _ = self.transport.set_mock_wire_mode(wire_mode);
                    self.user_explicit_mock = true;
                    let info = self.transport.device_info();
                    Ok(format!(
                        "{} ({})",
                        info.product_name,
                        self.transport.wire_mode().as_str()
                    ))
                } else {
                    self.reconnect_transport(prefer_mock, wire_mode)
                };
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::RefreshMultiPad => {
                let p1_path = self.transport.device_info().path;
                let count =
                    self.secondary_pads
                        .refresh(&p1_path, &mut self.multi_pad, self.stopping);
                self.wiretap.push(
                    self.now_ms(),
                    "hotplug",
                    "Multi-Pad scan",
                    &format!("secondary_connected={count}"),
                );
            }
            EngineCommand::SimulateMockInput { patch } => {
                let _ = self.transport.apply_simulated_input(patch);
            }
            EngineCommand::UpdateHapticsConfig { config, reply } => {
                let prev = self.settings.haptics.clone();
                let res = self
                    .haptics
                    .update_config(*config.clone())
                    .map_err(CoreError::from)
                    .and_then(|()| {
                        self.settings.haptics = *config;
                        self.persist_settings_strict().inspect_err(|_| {
                            self.settings.haptics = prev.clone();
                            let _ = self.haptics.update_config(prev);
                        })
                    });
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StartHaptics { mode, reply } => {
                self.pnp.mark_user_started_haptics();
                let res = self.start_haptics_internal(mode);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopHaptics => {
                let cur_id = self.detector.current_game_id();
                self.pnp.mark_user_stopped_haptics(cur_id.as_deref());
                self.haptics.stop();
            }
            EngineCommand::SetManualAudioPid { pid, mode } => {
                self.manual_audio_pid = pid;
                self.manual_audio_mode = mode;
                self.haptics.set_process_loopback_target(pid, mode);
            }
            EngineCommand::ClearDeniedAudioPids => {
                self.haptics.clear_denied_pids(None);
            }
            EngineCommand::UpdateAudioTriggerConfig { config, reply } => {
                let res = self.a2t.set_config(config);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::UpdateDetentsConfig { config } => {
                self.detents.reconfigure(config);
            }
            EngineCommand::UpdateReactiveConfig { config } => {
                self.reactive.reconfigure(config);
            }
            EngineCommand::SetLedMode { mode, rgb } => {
                self.led_fx.set_mode(mode, rgb);
            }
            EngineCommand::StartRecording { name } => {
                self.replayer.stop();
                self.recorder.start(name, now);
            }
            EngineCommand::StopRecording { reply } => {
                let rec = self.recorder.stop();
                if !rec.events.is_empty() {
                    self.last_recording = Some(rec.clone());
                }
                if let Some(tx) = reply {
                    let _ = tx.send(rec);
                }
            }
            EngineCommand::StartReplay { recording } => {
                if let Some(rec) = recording.or_else(|| self.last_recording.clone()) {
                    self.replayer.start(rec, now);
                }
            }
            EngineCommand::StopReplay => {
                self.replayer.stop();
                self.arbiter
                    .clear_layer_if_label(PrioritySource::ManualLab, "replay");
            }
            EngineCommand::ClearWiretap => {
                self.wiretap.clear();
            }
            EngineCommand::RunActuatorBench { step } => {
                let cmd = actuator_bench_command(step);
                let ttl = if step == ActuatorBenchStep::Off {
                    Some(0.3)
                } else {
                    Some(2.0)
                };
                let _ = self.arbiter.set_layer(
                    PrioritySource::ManualLab,
                    cmd,
                    "actuator_bench",
                    ttl,
                    true,
                    now,
                );
            }
            EngineCommand::ResetHealthBench => {
                self.health.reset();
            }
            EngineCommand::ExportHealthPassport { reply } => {
                let dev = self.transport.device_info();
                let jitter = self.transport.jitter_snapshot();
                let dongle = self.transport.ds5_dongle_snapshot();
                let passport = self.health.build_passport_with_meta(
                    PassportDeviceMeta {
                        model: &dev.product_name,
                        connection_mode: dev.connection_mode.as_str(),
                        is_edge: dev.is_edge,
                        is_ds5_dongle: dev.is_ds5_dongle || dongle.detected,
                        firmware_version: dev.firmware_version.as_deref(),
                        battery_percent: self.latest_input.battery_percent,
                    },
                    &jitter,
                );
                let _ = reply.send(passport);
            }
            EngineCommand::ExportConfigBackup { reply } => {
                let backup = ConfigBackup::new(
                    self.settings.clone(),
                    self.easy.snapshot(),
                    self.auto_chains.export_rules(),
                    self.profiles.export_disk_profiles_json(),
                );
                let _ = reply.send(backup.to_scrubbed_json());
            }
            EngineCommand::PreviewConfigBackup { json, mode, reply } => {
                let res = ConfigBackup::from_json_str(&json).map(|backup| {
                    backup.compute_diff(
                        &self.settings,
                        &self.easy.snapshot(),
                        &self.profiles.disk_profile_ids(),
                        mode,
                    )
                });
                let _ = reply.send(res);
            }
            EngineCommand::ImportConfigBackup { json, mode, reply } => {
                let res = self.apply_config_backup_tx(&json, mode, now);
                if res.is_ok() {
                    self.tick(true);
                }
                let _ = reply.send(res);
            }
            EngineCommand::SelectPadSlot { slot } => {
                self.multi_pad.select_slot(slot);
            }
            EngineCommand::SetSystemVolume { level } => {
                let _ = self.hardware_deck.set_system_volume(level);
            }
            EngineCommand::SetSystemMute { muted } => {
                let _ = self.hardware_deck.set_system_mute(muted);
            }
            EngineCommand::SetControllerAudio {
                speaker,
                headphone,
                mic,
                mic_muted,
                led_brightness,
            } => {
                let cmd = self.hardware_deck.set_controller_audio(
                    speaker,
                    headphone,
                    mic,
                    mic_muted,
                    led_brightness,
                );
                let _ = self.arbiter.set_layer(
                    PrioritySource::ManualLab,
                    cmd,
                    "hardware_deck",
                    Some(1.0),
                    true,
                    now,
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
                if let Some(v) = dsu_running {
                    self.dsu_running = v;
                }
                if let Some(v) = dsx_running {
                    self.dsx_running = v;
                }
                if let Some(v) = telemetry_source {
                    self.telemetry_source = v;
                }
            }
            EngineCommand::StartDsu { port, reply } => {
                let res = self
                    .dsu_server
                    .start("127.0.0.1", port)
                    .map_err(CoreError::from);
                self.dsu_running = res.is_ok();
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopDsu => {
                self.pnp.mark_user_stopped_dsu();
                self.dsu_server.stop();
                self.dsu_running = false;
            }
            EngineCommand::SetDsuFilters {
                drift_calibration,
                one_euro_filter,
            } => {
                self.dsu_server.set_filter_config(ImuFilterConfig {
                    drift_calibration,
                    one_euro_filter,
                    activation_gate: self.settings.dsu_gyro_activation_gate,
                    gyro_deadzone_dps: self.settings.dsu_gyro_deadzone_dps,
                    gyro_tare_bias_dps: [0.0; 3],
                });
                self.settings.dsu_drift_calibration = drift_calibration;
                self.settings.dsu_one_euro_filter = one_euro_filter;
                self.persist_settings();
            }
            EngineCommand::SetDsuFilterConfig { mut config } => {
                if !config.gyro_deadzone_dps.is_finite() {
                    config.gyro_deadzone_dps = 0.0;
                }
                config.gyro_deadzone_dps = config.gyro_deadzone_dps.clamp(0.0, 25.0);
                config.gyro_tare_bias_dps = [0.0; 3];
                self.dsu_server.set_filter_config(config);
                self.settings.dsu_drift_calibration = config.drift_calibration;
                self.settings.dsu_one_euro_filter = config.one_euro_filter;
                self.settings.dsu_gyro_activation_gate = config.activation_gate;
                self.settings.dsu_gyro_deadzone_dps = config.gyro_deadzone_dps;
                self.persist_settings();
            }
            EngineCommand::StartGyroTare => {
                self.gyro_tare.start(now);
                self.wiretap.push(
                    self.now_ms(),
                    "imu",
                    "Desk-stillness gyro tare started (2.0s, Zero-NVS)",
                    "Keep DualSense flat and still on desk",
                );
            }
            EngineCommand::ClearGyroTare => {
                self.gyro_tare.clear_bias();
                self.dsu_server.set_slot_gyro_tare(0, [0.0; 3]);
                let key = device_tare_key(&self.transport.device_info());
                self.settings.gyro_tare_by_device.remove(&key);
                self.persist_settings();
                self.wiretap.push(
                    self.now_ms(),
                    "imu",
                    "Software gyro tare cleared",
                    "Factory calibration restored",
                );
            }
            EngineCommand::StartDsx { port, reply } => {
                let res = self.start_dsx_internal(port);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopDsx => {
                self.pnp.mark_user_stopped_dsx();
                self.dsx_server.stop();
                self.dsx_running = false;
                self.arbiter.clear_layer(PrioritySource::ModUdp);
            }
            EngineCommand::SetDsxTtl { ttl_seconds } => {
                // BUG-026: finite 0.0 or [0.001, 86400.0] propagated to dsx_server + settings.
                if ttl_seconds.is_finite()
                    && (ttl_seconds == 0.0 || (0.001..=86_400.0).contains(&ttl_seconds))
                    && self.dsx_server.set_ttl_seconds(ttl_seconds).is_ok()
                {
                    self.settings.dsx_ttl_seconds = ttl_seconds;
                    self.persist_settings();
                }
            }
            EngineCommand::SendDsxTestPacket { packet_json, reply } => {
                let dsx_st = self.dsx_server.status();
                let res = if dsx_st.running && dsx_st.bound_port > 0 {
                    UdpSocket::bind("127.0.0.1:0")
                        .and_then(|sock| {
                            sock.send_to(
                                packet_json.as_bytes(),
                                format!("127.0.0.1:{}", dsx_st.bound_port),
                            )
                        })
                        .map(|_| ())
                        .map_err(|e| CoreError::Storage(format!("DSX loopback test send: {e}")))
                } else {
                    match decode_dsx_packet(packet_json.as_bytes()) {
                        Ok(decoded) => {
                            if decoded.reset_to_user {
                                self.arbiter.clear_layer(PrioritySource::ModUdp);
                            }
                            if let Some(cmd) = decoded.command {
                                let ttl = if self.settings.dsx_ttl_seconds > 0.0 {
                                    Some(self.settings.dsx_ttl_seconds)
                                } else {
                                    None
                                };
                                let _ = self.arbiter.set_layer(
                                    PrioritySource::ModUdp,
                                    cmd,
                                    "dsx_test",
                                    ttl,
                                    false,
                                    now,
                                );
                            }
                            self.wiretap.push(
                                self.now_ms(),
                                "dsx",
                                "DSX direct test packet",
                                &format!(
                                    "instr={} blocked={}",
                                    decoded.instruction_count, decoded.blocked_opcodes
                                ),
                            );
                            Ok(())
                        }
                        Err(e) => Err(CoreError::InvalidInput(e.to_string())),
                    }
                };
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StartTelemetry {
                source,
                port_override,
                reply,
            } => {
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
                let res = self.start_telemetry_internal(source, port_override);
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::StopTelemetry => {
                self.pnp.mark_user_stopped_telemetry();
                self.telemetry_mgr.stop();
                self.telemetry_source = None;
                self.last_injected_frame = None;
                self.arbiter.clear_layer(PrioritySource::Telemetry);
            }
            EngineCommand::InjectTelemetryFrame { frame } => {
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
                let cmd = telemetry_to_output_command(&frame);
                let label = if frame.is_race_on {
                    format!("telemetry_sim:{}", frame.source.as_str())
                } else {
                    format!("telemetry_sim:{}:paused", frame.source.as_str())
                };
                let detail = format!(
                    "{:.0} km/h | {:.0} rpm | G{} | ABS={} TC={}",
                    frame.speed_kmh, frame.rpm, frame.gear, frame.abs_active, frame.tc_active
                );
                let _ = self.arbiter.set_layer(
                    PrioritySource::Telemetry,
                    cmd,
                    &label,
                    Some(2.5),
                    false,
                    now,
                );
                self.wiretap
                    .push(self.now_ms(), "telemetry", &label, &detail);
                self.last_injected_frame = Some(frame);
                self.tick(true);
            }
            EngineCommand::UpdateSettings { settings, reply } => {
                let prev = self.settings.clone();
                let res = settings.validate().and_then(|()| {
                    self.settings = *settings;
                    if let Err(err) = self.persist_settings_strict() {
                        self.settings = prev;
                        return Err(err);
                    }
                    self.power.set_config(
                        self.settings.power_guardian_enabled,
                        self.settings.power_idle_dim_s,
                        self.settings.power_idle_disarm_s,
                    );
                    self.yield_ctrl
                        .set_direct_hid_yield_games(self.settings.direct_hid_yield_games.clone());
                    let _ = self.haptics.update_config(self.settings.haptics.clone());
                    let _ = self
                        .dsx_server
                        .set_ttl_seconds(self.settings.dsx_ttl_seconds);
                    self.dsu_server.set_filter_config(ImuFilterConfig {
                        drift_calibration: self.settings.dsu_drift_calibration,
                        one_euro_filter: self.settings.dsu_one_euro_filter,
                        activation_gate: self.settings.dsu_gyro_activation_gate,
                        gyro_deadzone_dps: self.settings.dsu_gyro_deadzone_dps,
                        gyro_tare_bias_dps: [0.0; 3],
                    });
                    self.overlay_port = self.settings.overlay_port;
                    Ok(())
                });
                if let Some(tx) = reply {
                    let _ = tx.send(res);
                }
            }
            EngineCommand::NotifyPowerEvent { event, reply } => {
                self.power.on_power_event(event, now);
                self.yield_ctrl
                    .apply_signal(YieldSignal::PowerSuspended(self.power.is_paused_by_os()));
                // Flush immediately so deterministic callers observe updated snapshot on ack.
                self.tick(true);
                if let Some(tx) = reply {
                    let _ = tx.send(());
                }
            }
            EngineCommand::HotplugTriggered { event } => {
                self.wiretap.push(
                    self.now_ms(),
                    "hotplug",
                    &format!("OS device event: {event:?}"),
                    if self.user_explicit_mock {
                        "ignored (explicit mock)"
                    } else {
                        "checking DualSense HID"
                    },
                );
                if !self.user_explicit_mock && matches!(event, HotplugEvent::HidArrival) {
                    if !self.transport.is_connected()
                        || self.transport.device_info().connection_mode == ConnectionMode::Mock
                    {
                        let _ = self.reconnect_transport(false, ConnectionMode::Usb);
                    } else {
                        let p1_path = self.transport.device_info().path;
                        let _ = self.secondary_pads.refresh(
                            &p1_path,
                            &mut self.multi_pad,
                            self.stopping,
                        );
                    }
                }
            }
            EngineCommand::Shutdown => {}
        }
    }

    fn tick(&mut self, force_flush: bool) -> bool {
        let mut input_changed = false;
        let mut detent_motors = (0u8, 0u8);
        // Read latest HID input BEFORE sampling monotonic clock (CONCURRENCY-001: never negative idle_s).
        if let Ok(Some(inp)) = self.transport.read_input(0) {
            input_changed = input_meaningfully_changed(&self.latest_input, &inp);
            let rx_now = self.now_s();
            if input_changed || force_flush {
                self.haptics
                    .set_headphones_connected(inp.headphones_connected);
                self.power.observe_input(&inp, rx_now);
            }
            self.health.record(&inp, rx_now);
            if let Some(action) = self
                .couch
                .step(self.settings.couch_control_enabled, &inp, rx_now)
            {
                match action {
                    CouchAction::CycleEasyPreset => {
                        if let Ok(out) = self.easy.cycle_preset() {
                            let _ = self.apply_easy_output(out, rx_now);
                        }
                    }
                    CouchAction::TogglePause => {
                        let paused = self.yield_ctrl.snapshot().paused;
                        self.yield_ctrl
                            .apply_signal(YieldSignal::ManualPause(!paused));
                    }
                }
            }
            let (det_l, det_r) = self.detents.step(&inp);
            if det_l > 0.0 || det_r > 0.0 {
                detent_motors = (
                    (det_l.clamp(0.0, 1.0) * 180.0).round() as u8,
                    (det_r.clamp(0.0, 1.0) * 180.0).round() as u8,
                );
            }
            if input_changed || force_flush || self.gyro_tare.is_active() || self.dsu_running {
                let cal = calibrate_input_state(&inp, self.imu_cal.as_ref());
                if self.gyro_tare.is_active() {
                    match self.gyro_tare.feed_sample(cal.gyro_dps, rx_now) {
                        TareStepOutcome::Completed {
                            bias_dps,
                            stddev_dps,
                        } => {
                            self.dsu_server.set_slot_gyro_tare(0, bias_dps);
                            let key = device_tare_key(&self.transport.device_info());
                            self.settings.gyro_tare_by_device.insert(key, bias_dps);
                            self.persist_settings();
                            self.wiretap.push(
                                self.now_ms(),
                                "imu",
                                "Desk-stillness gyro tare complete",
                                &format!(
                                    "bias=({:.3},{:.3},{:.3}) deg/s sd={:.3}",
                                    bias_dps[0], bias_dps[1], bias_dps[2], stddev_dps
                                ),
                            );
                        }
                        TareStepOutcome::Failed(reason) => {
                            self.last_error = Some(scrub_pii(&reason));
                            self.wiretap
                                .push(self.now_ms(), "imu", "Gyro tare rejected", &reason);
                        }
                        TareStepOutcome::Idle | TareStepOutcome::Collecting { .. } => {}
                    }
                }
                let bias = self.gyro_tare.active_bias();
                let tared_gyro = [
                    cal.gyro_dps[0] - bias[0],
                    cal.gyro_dps[1] - bias[1],
                    cal.gyro_dps[2] - bias[2],
                ];
                self.ahrs
                    .update(cal.accel_g, tared_gyro, TICK_INTERVAL.as_secs_f64());
                if self.dsu_running && !self.yield_ctrl.snapshot().paused {
                    self.dsu_server.push_slot_input(
                        0,
                        &inp,
                        self.transport.is_connected(),
                        self.transport.wire_mode(),
                        self.imu_cal.as_ref(),
                    );
                }
            }
            self.latest_input = inp;
        }
        let now = self.now_s();

        // HW-001: flush deferred auto_adapt=False only once BOTH L2 and R2 are released (< 16).
        if self.pending_auto_adapt_disable
            && self.latest_input.l2 < TRIGGER_GEAR_SAFE_THRESHOLD
            && self.latest_input.r2 < TRIGGER_GEAR_SAFE_THRESHOLD
        {
            self.pending_auto_adapt_disable = false;
            self.arbiter
                .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
        }

        if let Some(replay_cmd) = self.replayer.poll(now) {
            let _ = self.arbiter.set_layer(
                PrioritySource::ManualLab,
                replay_cmd,
                "replay",
                Some(0.5),
                false,
                now,
            );
        }

        // Poll active games at 0.5 Hz using a single Toolhelp32 snapshot (zero OpenProcess).
        let mut game_polled = false;
        if now - self.last_game_poll_s >= GAME_POLL_INTERVAL_S {
            self.last_game_poll_s = now;
            game_polled = true;
            self.cached_running_exes = self.detector.list_running_exes();
            if let Some(game) = self.detector.poll_with_running(&self.cached_running_exes) {
                if let Some(rule) = self.auto_chains.match_exe(&game.exe_name).cloned() {
                    if let Ok(prof) = self.profiles.get(&rule.profile_id)
                        && let Ok(cmd) = prof.to_output_command()
                    {
                        let _ = self.arbiter.set_layer(
                            PrioritySource::GameProfile,
                            cmd,
                            &format!("chain:{}", rule.id),
                            None,
                            false,
                            now,
                        );
                    }
                    if rule.start_haptics == Some(true) && !self.haptics.status().running {
                        let _ = self.start_haptics_internal(LiveSinkMode::Auto);
                    }
                    if rule.start_dsu == Some(true) && !self.dsu_server.status().running {
                        let _ = self.dsu_server.start("127.0.0.1", DSU_DEFAULT_PORT);
                        self.dsu_running = self.dsu_server.status().running;
                    }
                    if rule.start_dsx == Some(true) && !self.dsx_server.status().running {
                        let _ = self.start_dsx_internal(ds5_mods::DEFAULT_DSX_UDP_PORT);
                    }
                } else if self.easy.snapshot().auto_adapt
                    && let Ok(prof) = self.profiles.get(&game.profile_id)
                    && let Ok(cmd) = prof.to_output_command()
                {
                    let _ = self.arbiter.set_layer(
                        PrioritySource::GameProfile,
                        cmd,
                        &format!("game:{}", game.id),
                        None,
                        false,
                        now,
                    );
                }
            } else {
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::GameProfile, "chain:");
            }
        }

        let detected = self.detector.current_snapshot();
        let mode = self.transport.wire_mode();
        let (yield_state, entered_yield) = self.yield_ctrl.evaluate(detected.as_ref(), mode);
        let exited_yield = self.was_yielding && !yield_state.paused;
        self.was_yielding = yield_state.paused;
        let power_action = self.power.evaluate(now);

        // PROTO-001: on yield entry, cleanly mark DSU slots 0..3 disconnected and close secondary pads.
        if entered_yield {
            self.dsu_server
                .push_slot_input(0, &InputState::default(), false, mode, None);
            self.secondary_pads.close_all(Some(&self.dsu_server));
        } else if !yield_state.paused {
            self.secondary_pads
                .poll_all(&mut self.multi_pad, &self.dsu_server);
        }

        // BUG-008: on yield exit, immediately reconcile any Easy Mode changes made while yielding.
        if exited_yield && let Some(pending) = self.pending_easy_output.take() {
            let _ = self.apply_easy_output(pending, now);
        }

        // Plug-and-Play P1-P3 automation evaluation.
        let pnp_ctx = PnpEvalContext {
            detected: detected.as_ref(),
            yield_state: &yield_state,
            settings: &self.settings,
            easy_auto_adapt: self.easy.snapshot().auto_adapt,
            manual_audio_pid: self.manual_audio_pid,
            haptics_running: self.haptics.status().running,
            dsu_running: self.dsu_server.status().running,
            dsx_running: self.dsx_server.status().running,
            telemetry_active: self.telemetry_mgr.status().running,
        };
        let pnp_act = self.pnp.evaluate(&pnp_ctx);
        if let Some(pid_opt) = pnp_act.audio_follow_pid {
            let eff_mode = if self.manual_audio_pid.is_some() {
                self.manual_audio_mode
            } else {
                ProcessLoopbackMode::IncludeTree
            };
            self.haptics.set_process_loopback_target(pid_opt, eff_mode);
        }
        if pnp_act.start_haptics {
            let _ = self.start_haptics_internal(LiveSinkMode::Auto);
            self.wiretap.push(
                self.now_ms(),
                "pnp",
                "P1 Auto Live Haptics started",
                detected.as_ref().map(|g| g.title.as_str()).unwrap_or(""),
            );
        } else if pnp_act.stop_haptics {
            self.haptics.stop();
        }
        if pnp_act.start_dsu {
            if self.dsu_server.start("127.0.0.1", DSU_DEFAULT_PORT).is_ok() {
                self.dsu_running = true;
                self.wiretap.push(
                    self.now_ms(),
                    "pnp",
                    "P3 Auto DSU :26760 started",
                    detected.as_ref().map(|g| g.exe_name.as_str()).unwrap_or(""),
                );
            }
        } else if pnp_act.stop_dsu {
            self.dsu_server.stop();
            self.dsu_running = false;
        }
        if pnp_act.start_dsx {
            if self
                .start_dsx_internal(ds5_mods::DEFAULT_DSX_UDP_PORT)
                .is_ok()
            {
                self.wiretap.push(
                    self.now_ms(),
                    "pnp",
                    "P3 Auto DSX UDP :6969 started",
                    detected.as_ref().map(|g| g.title.as_str()).unwrap_or(""),
                );
            }
        } else if pnp_act.stop_dsx {
            self.dsx_server.stop();
            self.dsx_running = false;
        }
        if let Some(src) = pnp_act.start_telemetry {
            if self.start_telemetry_internal(src, None).is_ok() {
                self.wiretap.push(
                    self.now_ms(),
                    "pnp",
                    "P3 Auto Telemetry started",
                    src.as_str(),
                );
            }
        } else if pnp_act.stop_telemetry {
            self.telemetry_mgr.stop();
            self.telemetry_source = None;
        }

        // CONCURRENCY-013: pause Live Haptics BEFORE HID disarm on yield entry,
        // and unpause Live Haptics AFTER HID speaker-mute output flush on yield exit!
        let should_pause_haptics =
            yield_state.pause_live_haptics || power_action == PowerAction::SuspendedPause;
        if should_pause_haptics {
            self.haptics
                .set_paused(true, format!("{:?}", yield_state.reason));
        }

        let haptics_status = self.haptics.status();
        if self.vcm_history.len() >= HISTORY_CAP {
            self.vcm_history.pop_front();
        }
        self.vcm_history.push_back(haptics_status.vcm_peak);
        if self.a2t_history.len() >= HISTORY_CAP {
            self.a2t_history.pop_front();
        }
        self.a2t_history.push_back(haptics_status.vcm_peak);

        if !yield_state.paused {
            // QW-FEAT-02: evaluate per-profile Edge paddles & touchpad-zone trigger overrides (release-gated).
            let active_deck_ov = self
                .profiles
                .get(&self.selected_profile_id)
                .ok()
                .and_then(|p| p.deck_overrides.clone());
            if let Some(deck_out) =
                self.deck_override_eval
                    .step(active_deck_ov.as_ref(), &self.latest_input, false)
            {
                match deck_out {
                    DeckOverrideOutcome::ApplyTriggerShift { command, label } => {
                        let _ = self.arbiter.set_layer(
                            PrioritySource::ManualLab,
                            command,
                            &label,
                            None,
                            false,
                            now,
                        );
                    }
                    DeckOverrideOutcome::CyclePreset(preset_id) => {
                        if let Ok(ep) = EasyPresetId::parse(&preset_id)
                            && let Ok(out) = self.easy.set_preset(ep)
                        {
                            let _ = self.apply_easy_output(out, now);
                        } else if let Ok(prof) = self.profiles.get(&preset_id).cloned()
                            && let Ok(cmd) = prof.to_output_command()
                        {
                            let _ = self.arbiter.set_layer(
                                PrioritySource::ManualLab,
                                cmd,
                                &format!("deck:{preset_id}"),
                                None,
                                false,
                                now,
                            );
                        }
                    }
                }
            }

            // HW-002: timed Reactive ADS obeying Bluetooth min_bt_interval_s.
            let (reactive_opt, _) = self.reactive.evaluate_timed(&self.latest_input, mode, now);
            if let Some(reactive_cmd) = reactive_opt {
                let _ = self.arbiter.set_layer(
                    PrioritySource::GameProfile,
                    reactive_cmd,
                    "reactive_ads",
                    Some(0.25),
                    true,
                    now,
                );
            }
            if let Some((a2t_cmd, ttl)) =
                self.a2t
                    .evaluate(haptics_status.vcm_peak, &self.latest_input, mode, now)
            {
                let _ = self.arbiter.set_layer(
                    PrioritySource::AudioTrigger,
                    a2t_cmd,
                    "audio_trigger",
                    Some(ttl),
                    false,
                    now,
                );
            }
        }

        let mut resolved =
            self.arbiter
                .resolve_gear_safe(now, &self.latest_input, self.release_safe_gate);

        apply_power_and_led_overrides(
            &mut resolved.command,
            &PowerLedContext {
                yield_disarm: yield_state.disarm_triggers,
                power_action,
                settings: &self.settings,
                mode,
                input: &self.latest_input,
                led_fx: &self.led_fx,
                vcm_peak: haptics_status.vcm_peak,
                now_s: now,
            },
        );

        // CONCURRENCY-013: On yield exit, explicitly assert HID AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS (0x08)
        // in the HID output report BEFORE unpausing USB 4ch Live Haptics so speaker routing is muted cleanly.
        if exited_yield && haptics_status.running {
            resolved.command.audio_control = Some(AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS);
        }

        self.haptics.set_rumble_motors(
            resolved.command.motor_left.max(detent_motors.0),
            resolved.command.motor_right.max(detent_motors.1),
        );

        // BUG-008: While yield_state.paused is true, emit ONLY the single entered_yield disarm write;
        // never emit unsolicited HID writes during ongoing yield!
        let should_send = if yield_state.paused {
            entered_yield
        } else {
            force_flush || exited_yield || self.last_sent_cmd.as_ref() != Some(&resolved.command)
        };

        if should_send && self.transport.is_connected() {
            match self.transport.send_output(&resolved.command) {
                Ok(raw) => {
                    self.tx_count = self.tx_count.saturating_add(1);
                    self.last_tx_hex = format_tx_hex(&raw);
                    self.recorder.capture(&resolved.command, now);
                    if self.last_sent_cmd.as_ref() != Some(&resolved.command) {
                        self.wiretap.push(
                            self.now_ms(),
                            "hid_tx",
                            &format!(
                                "TX #{} [{} / {}]",
                                self.tx_count,
                                resolved.active_source.as_str(),
                                resolved.label
                            ),
                            &format!(
                                "L2={:?} R2={:?} Rumble=({},{}) Len={}B",
                                resolved
                                    .command
                                    .left_trigger
                                    .as_ref()
                                    .map(|t| t.mode)
                                    .unwrap_or(TriggerMode::Off),
                                resolved
                                    .command
                                    .right_trigger
                                    .as_ref()
                                    .map(|t| t.mode)
                                    .unwrap_or(TriggerMode::Off),
                                resolved.command.motor_left,
                                resolved.command.motor_right,
                                raw.len()
                            ),
                        );
                    }
                    self.last_sent_cmd = Some(resolved.command.clone());
                    self.last_error = None;
                }
                Err(e) => {
                    self.last_error = Some(scrub_pii(&e.to_string()));
                }
            }
        }

        // CONCURRENCY-013: Unpause Live Haptics strictly AFTER HID output flush completes!
        if !should_pause_haptics {
            self.haptics
                .set_paused(false, format!("{:?}", yield_state.reason));
        }

        let any_live_service = haptics_status.running
            || self.dsu_running
            || self.dsx_running
            || self.telemetry_source.is_some()
            || self.gyro_tare.is_active()
            || self.recorder.is_recording()
            || self.replayer.is_playing()
            || self.led_fx.mode() != DynamicLightbarMode::Static;
        let active = input_changed
            || should_send
            || any_live_service
            || entered_yield
            || exited_yield
            || detected.is_some()
            || self.pending_auto_adapt_disable;

        if !(force_flush
            || active
            || game_polled
            || (now - self.last_snapshot_s >= IDLE_SNAPSHOT_HEARTBEAT_S))
        {
            return false;
        }
        self.last_snapshot_s = now;

        let dev_info = self.transport.device_info();
        self.multi_pad.update_slot(
            PadSlotId::P1,
            &dev_info,
            self.transport.is_connected(),
            &self.latest_input,
            &self.selected_profile_id,
        );

        let dsu_st = self.dsu_server.status();
        let dsx_st = self.dsx_server.status();
        let telem_st = self.telemetry_mgr.status();
        let eff_telem_frame = telem_st
            .last_frame
            .or_else(|| self.last_injected_frame.clone());
        let euler = self.ahrs.euler_deg();
        let left_trig = resolved.command.left_trigger.clone().unwrap_or_default();
        let right_trig = resolved.command.right_trigger.clone().unwrap_or_default();

        let _ = self.snap_tx.send(Arc::new(EngineSnapshot {
            running: true,
            connected: self.transport.is_connected(),
            hid_open_blocked: self.transport.is_hid_open_blocked(),
            board_revision: parse_board_revision_from_device(&dev_info),
            ds5_dongle: self.transport.ds5_dongle_snapshot(),
            edge_telemetry: decode_edge_telemetry(&self.latest_input, dev_info.pid),
            device: dev_info,
            input: self.latest_input.clone(),
            jitter: self.transport.jitter_snapshot(),
            active_source: resolved.active_source,
            active_label: resolved.label,
            active_layers: resolved.active_layers,
            left_trigger: left_trig,
            right_trigger: right_trig,
            motor_left: resolved.command.motor_left,
            motor_right: resolved.command.motor_right,
            r2_deferred: resolved.r2_deferred
                || (self.pending_auto_adapt_disable
                    && self.latest_input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD),
            l2_deferred: resolved.l2_deferred
                || (self.pending_auto_adapt_disable
                    && self.latest_input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD),
            selected_profile_id: self.selected_profile_id.clone(),
            profile_ids: self.profiles.list().iter().map(|p| p.id.clone()).collect(),
            profiles: self.profiles.list().into_iter().cloned().collect(),
            auto_chains: self.auto_chains.export_rules(),
            lightbar_rgb: resolved
                .command
                .lightbar_rgb
                .unwrap_or_else(|| self.led_fx.base_rgb()),
            led_mode: self.led_fx.mode(),
            led_base_rgb: self.led_fx.base_rgb(),
            tx_count: self.tx_count,
            last_tx_hex: self.last_tx_hex.clone(),
            detected_game: detected,
            running_exes: self.cached_running_exes.clone(),
            yield_state,
            power_action,
            easy_mode: self.easy.snapshot(),
            settings: self.settings.clone(),
            haptics_status,
            manual_audio_pid: self.manual_audio_pid,
            vcm_history: self.vcm_history.iter().copied().collect(),
            a2t_history: self.a2t_history.iter().copied().collect(),
            a2t_config: self.a2t.config().clone(),
            a2t_ema_floor: self.a2t.ema_floor(),
            a2t_fire_count: self.a2t.fire_count(),
            detents_config: self.detents.config(),
            reactive_config: self.reactive.config(),
            reactive_ads_active: self.reactive.is_ads_active(),
            deck_shift_active: self.deck_override_eval.is_shift_active(),
            health: self.health.summary(),
            hardware_deck: self.hardware_deck.state().clone(),
            active_slot: self.multi_pad.active_slot(),
            pad_slots: self.multi_pad.statuses(),
            overlay_running: self.overlay_running,
            overlay_port: self.overlay_port,
            dsu_running: dsu_st.running,
            dsu_bound_port: dsu_st.bound_port,
            dsu_clients: dsu_st.active_clients,
            gyro_tare_active: self.gyro_tare.is_active(),
            gyro_tare_progress: self.gyro_tare.progress(now),
            gyro_tare_bias_dps: self.gyro_tare.active_bias(),
            dsx_running: dsx_st.running,
            dsx_bound_port: dsx_st.bound_port,
            dsx_packets_rx: dsx_st.packets_received,
            dsx_packets_rejected: dsx_st.packets_rejected,
            dsx_blocked_opcodes: dsx_st.blocked_opcodes,
            dsx_rate_limited: dsx_st.rate_limited,
            wiretap: self.wiretap.snapshot(),
            telemetry_source: if telem_st.running {
                telem_st
                    .source
                    .map(|s| s.as_str().to_string())
                    .or_else(|| self.telemetry_source.clone())
            } else {
                None
            },
            telemetry_speed_kmh: eff_telem_frame
                .as_ref()
                .map(|f| f.speed_kmh as f32)
                .unwrap_or(0.0),
            telemetry_rpm: eff_telem_frame
                .as_ref()
                .map(|f| f.rpm as f32)
                .unwrap_or(0.0),
            telemetry_frame: eff_telem_frame,
            imu_euler_deg: [
                euler.roll_deg as f32,
                euler.pitch_deg as f32,
                euler.yaw_deg as f32,
            ],
            recording_active: self.recorder.is_recording(),
            recording_events: self.recorder.event_count(),
            replaying_active: self.replayer.is_playing(),
            has_last_recording: self.last_recording.is_some(),
            last_error: self.last_error.clone(),
        }));
        active
    }

    fn send_disarm_now(&self) -> Result<(), CoreError> {
        let off = build_disarm_output_command();
        let _ = self.transport.send_output(&off)?;
        Ok(())
    }

    fn publish_snapshot(&self, running: bool) {
        let mut snap = (*self.snap_tx.borrow()).as_ref().clone();
        snap.running = running;
        let _ = self.snap_tx.send(Arc::new(snap));
    }

    fn persist_settings(&self) {
        let _ = self.persist_settings_strict();
    }

    fn persist_settings_strict(&self) -> Result<(), CoreError> {
        let Some(ref path) = self.settings_path else {
            return Ok(());
        };
        let json = serde_json::to_string_pretty(&self.settings)
            .map_err(|e| CoreError::Storage(format!("serialize settings: {e}")))?;
        atomic_write_json_file(path, &json)
    }
}
