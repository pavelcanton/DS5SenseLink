//! Domain Automation, Arbitration, Profiles, Trigger FX & Crash-Safe Backup sub-state (`ARCH-001`):
//! encapsulates 6-level `CommandArbiter` (`HW-001` release gate on every disarmed/sleep/disconnect
//! transition), `ProfileStore` (`BUG-015`, `BUG-017`, active-delete fallback `BUG-022`),
//! `EasyPresetController` (non-destructive Pro haptics preservation `BUG-022` + Eco `BUG-020`),
//! Arbitrary-EXE Per-Game Auto-Chains (`QW-FEAT-01`), `ReactiveTriggerEngine` (`HW-002`),
//! `AudioTriggerEngine` (`PROTO-023`), timed 20 ms `TriggerDetentsEngine` (`BUG-021`/`BUG-022`),
//! full DSB1/DSB2 recipes (`PROTO-010`), `HardwareDeck` persistent mixer overlay (`HW-007`/`BUG-022`),
//! and 2-phase commit `ConfigBackup` transactions (`CONCURRENCY-009`, `BUG-016`).

use std::path::PathBuf;
use std::sync::Arc;

use ds5_audio::{
    AudioEndpointController, HapticsConfig, MicDspConfig, MockAudioEndpointController,
};
use ds5_protocol::hardware::PlayerLedLayout;
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerSide, trigger_preset};
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{ImuFilterConfig, TelemetryFrame};
use ds5_transport::ConnectionMode;

use crate::arbiter::{
    CommandArbiter, PrioritySource, ResolvedArbitration, TRIGGER_GEAR_SAFE_THRESHOLD,
};
use crate::automation::{
    AutoChainStore, DetectedGame, GameCatalogEntry, GameDetector, MockProcessWindowProbe,
    PassthroughMode, PowerAction, PowerEvent, PowerGuardian, ProcessWindowProbe,
    YieldPolicyController, YieldSignal, YieldState,
};
use crate::config::{
    AppSettings, AutoChainRule, BackupImportDiff, BackupImportMode, ConfigBackup, EasyModeState,
    EasyPresetId, atomic_write_json_file, merge_auto_chain_rules,
};
use crate::device_fx::{DynamicLightbarMode, LedEffectsEngine};
use crate::easy_preset::{
    EasyPresetController, EasyPresetOutput, PlaygroundOutcome, PlaygroundSensation,
    evaluate_playground_safety, playground_command,
};
use crate::error::CoreError;
use crate::hardware_deck::{
    DeckOverrideEvaluator, DeckOverrideOutcome, HardwareDeck, HardwareDeckState,
};
use crate::health_bench::{
    ActuatorBenchStep, HealthPassport, HealthSummary, actuator_bench_command, HealthBench,
};
use crate::pnp_runtime::{
    CouchAction, CouchControlTracker, PnpActions, PnpAutomationState, PnpEvalContext,
    PnpServiceKind, WiretapBuffer,
};
use crate::profiles::{ProfileConfig, ProfileOrigin, ProfileStore, TriggerConfig};
use crate::snapshot::SharedList;
use crate::trigger_fx::{
    AudioTriggerConfig, AudioTriggerEngine, ReactiveTriggerConfig, ReactiveTriggerEngine,
    RecordingReplayer, SessionRecorder, TriggerDetentsConfig, TriggerDetentsEngine,
    TriggerRecording,
};

use super::backup_tx::{
    apply_backup_profiles, clear_backup_journal, commit_and_clear_backup_journal,
    parse_backup_profiles, recover_backup_journal_on_startup, restore_profiles_verbatim,
    write_backup_journal,
};
pub(super) use super::helpers::ActiveServiceFlags;
use super::helpers::{
    ChainReconcileParams, ChainServiceState, PassportHardwareSnapshot, PowerLedContext,
    PowerLedState, apply_hd_v2_override, apply_injected_telemetry_frame,
    apply_offline_dsx_test_packet, apply_power_and_led_overrides, apply_rt_v2_override,
    apply_td_v2_override, build_health_passport, decode_recipe_application,
    led_mode_to_profile_str, load_or_quarantine_settings, map_profile_led_mode,
    reconcile_chain_service_actions, sweep_startup_tmp_files,
};

const GAME_POLL_INTERVAL_S: f64 = 2.0;

pub(super) struct CoreInitParams {
    pub(super) data_dir: Option<PathBuf>,
    pub(super) override_no_pause: bool,
    pub(super) release_safe_gate: bool,
    pub(super) game_catalog: Vec<GameCatalogEntry>,
}

pub(super) struct CoreInitSnapshotSeed {
    pub(super) initial_resolved: ResolvedArbitration,
    pub(super) selected_profile_id: String,
    pub(super) profile_ids: SharedList<String>,
    pub(super) profiles: SharedList<ProfileConfig>,
    pub(super) auto_chains: SharedList<AutoChainRule>,
    pub(super) led_base_rgb: [u8; 3],
    pub(super) yield_state: YieldState,
    pub(super) easy_mode: EasyModeState,
    pub(super) settings: AppSettings,
    pub(super) live_haptics_config: HapticsConfig,
    pub(super) dsu_filter_config: ImuFilterConfig,
    pub(super) a2t_config: AudioTriggerConfig,
    pub(super) detents_config: TriggerDetentsConfig,
    pub(super) reactive_config: ReactiveTriggerConfig,
    pub(super) hardware_deck: HardwareDeckState,
}

pub(super) struct AutomationTickInput<'a> {
    pub(super) latest_input: &'a InputState,
    pub(super) connected: bool,
    pub(super) received_packet: bool,
    pub(super) input_changed: bool,
    pub(super) force_flush: bool,
    pub(super) wire_mode: ConnectionMode,
    pub(super) svc: &'a ActiveServiceFlags,
    pub(super) now_s: f64,
}

pub(super) struct AutomationStepPlan {
    pub(super) game_polled: bool,
    pub(super) detected_game: Option<DetectedGame>,
    pub(super) yield_state: YieldState,
    pub(super) entered_yield: bool,
    pub(super) exited_yield: bool,
    pub(super) power_action: PowerAction,
    pub(super) entered_idle_disarm: bool,
    pub(super) bt_auto_off_triggered: bool,
    pub(super) should_pause_haptics: bool,
    pub(super) pnp_actions: PnpActions,
    pub(super) updated_haptics_cfg: Option<HapticsConfig>,
}

pub(super) struct ResolvedTickOutput {
    pub(super) resolved: ResolvedArbitration,
    pub(super) a2t_sample: f32,
    pub(super) detents_pulsing: bool,
    pub(super) updated_haptics_cfg: Option<HapticsConfig>,
}

pub(super) struct CoreSnapshotFields {
    pub(super) selected_profile_id: String,
    pub(super) profile_ids: SharedList<String>,
    pub(super) profiles: SharedList<ProfileConfig>,
    pub(super) auto_chains: SharedList<AutoChainRule>,
    pub(super) led_mode: DynamicLightbarMode,
    pub(super) led_base_rgb: [u8; 3],
    pub(super) running_exes: SharedList<(u32, String)>,
    pub(super) easy_mode: EasyModeState,
    pub(super) settings: AppSettings,
    pub(super) a2t_config: AudioTriggerConfig,
    pub(super) a2t_ema_floor: f32,
    pub(super) a2t_fire_count: u64,
    pub(super) detents_config: TriggerDetentsConfig,
    pub(super) reactive_config: ReactiveTriggerConfig,
    pub(super) reactive_ads_active: bool,
    pub(super) deck_shift_active: bool,
    pub(super) health: HealthSummary,
    pub(super) hardware_deck: HardwareDeckState,
    pub(super) recording_active: bool,
    pub(super) recording_events: usize,
    pub(super) replaying_active: bool,
    pub(super) has_last_recording: bool,
    pub(super) pending_auto_adapt_disable: bool,
}

pub(super) struct CoreAutomationState {
    profiles: ProfileStore,
    arbiter: CommandArbiter,
    easy: EasyPresetController,
    pending_easy_output: Option<EasyPresetOutput>,
    pending_auto_adapt_disable: bool,
    was_yielding: bool,
    prev_idle_disarm: bool,
    power_led_state: PowerLedState,
    auto_chains: AutoChainStore,
    chain_svc: ChainServiceState,
    active_chain_game: Option<DetectedGame>,
    detector: GameDetector,
    yield_ctrl: YieldPolicyController,
    power: PowerGuardian,
    pnp: PnpAutomationState,
    couch: CouchControlTracker,
    a2t: AudioTriggerEngine,
    detents: TriggerDetentsEngine,
    led_fx: LedEffectsEngine,
    reactive: ReactiveTriggerEngine,
    deck_override_eval: DeckOverrideEvaluator,
    recorder: SessionRecorder,
    replayer: RecordingReplayer,
    last_recording: Option<TriggerRecording>,
    hardware_deck: HardwareDeck,
    health: HealthBench,
    settings: AppSettings,
    settings_locked_on_load: bool,
    data_dir: Option<PathBuf>,
    settings_path: Option<PathBuf>,
    selected_profile_id: String,
    release_safe_gate: bool,
    cached_running_exes: SharedList<(u32, String)>,
    last_game_poll_s: f64,
}

impl CoreAutomationState {
    pub(super) fn new(
        params: CoreInitParams,
        probe: Option<Box<dyn ProcessWindowProbe>>,
        endpoint_ctrl: Option<Arc<dyn AudioEndpointController>>,
    ) -> Result<(Self, CoreInitSnapshotSeed), CoreError> {
        let data_dir = params.data_dir;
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

        sweep_startup_tmp_files(data_dir.as_deref());

        if let (Some(dir), Some(sp), Some(ep), Some(cp)) =
            (&data_dir, &settings_path, &easy_path, &chains_path)
        {
            let _ = recover_backup_journal_on_startup(dir, sp, ep, cp, &mut profiles);
        }

        let (settings, settings_locked_on_load) =
            load_or_quarantine_settings(settings_path.as_deref());

        let easy =
            EasyPresetController::load_with_legacy_migration(easy_path, legacy_easy_path.as_deref());
        let auto_chains = AutoChainStore::load_or_empty(chains_path);

        let selected_profile_id = if profiles.get(&settings.selected_profile_id).is_ok() {
            settings.selected_profile_id.clone()
        } else {
            "default".to_string()
        };
        let default_cmd = profiles.get(&selected_profile_id)?.to_output_command()?;
        let mut arbiter = CommandArbiter::new(default_cmd, &selected_profile_id)?;
        if settings.haptic_lpf {
            arbiter.set_haptic_lpf_override(Some(true));
        }

        // BUG-010 & BUG-022: hydrate Pro settings first, then apply Easy Mode live haptics/layer
        // overlay WITHOUT clobbering saved Pro settings.haptics!
        let mut live_haptics_config = settings.haptics.clone();
        let mut led_base_rgb = profiles
            .get(&selected_profile_id)
            .map(|p| p.lightbar_rgb)
            .unwrap_or([0, 112, 243]);
        if easy.snapshot().preset != EasyPresetId::Auto
            && let Ok(easy_out) = easy.compute_output()
        {
            live_haptics_config = easy_out.haptics_config;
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
            params.game_catalog,
            probe.unwrap_or_else(|| Box::new(MockProcessWindowProbe::default())),
        );
        let mut yield_ctrl = YieldPolicyController::new(true, params.override_no_pause);
        yield_ctrl.set_direct_hid_yield_games(settings.direct_hid_yield_games.clone());

        let ep = endpoint_ctrl.unwrap_or_else(|| Arc::new(MockAudioEndpointController::default()));
        let hardware_deck = HardwareDeck::new(ep);
        let a2t = AudioTriggerEngine::new(AudioTriggerConfig::default())?;
        let detents = TriggerDetentsEngine::new(TriggerDetentsConfig::default());
        let led_fx = LedEffectsEngine::new(DynamicLightbarMode::Static, led_base_rgb);
        let reactive = ReactiveTriggerEngine::new(ReactiveTriggerConfig::default());
        let mut power = PowerGuardian::new(
            settings.power_guardian_enabled,
            settings.power_idle_dim_s,
            settings.power_idle_disarm_s,
            0.0,
        );
        power.set_config(
            settings.power_guardian_enabled,
            settings.power_idle_dim_s,
            settings.power_idle_disarm_s,
            settings.bt_auto_off_minutes,
        );

        let dsu_filter_config = ImuFilterConfig {
            drift_calibration: settings.dsu_drift_calibration,
            one_euro_filter: settings.dsu_one_euro_filter,
            activation_gate: settings.dsu_gyro_activation_gate,
            gyro_deadzone_dps: settings.dsu_gyro_deadzone_dps,
            gyro_tare_bias_dps: [0.0; 3],
        };

        let seed = CoreInitSnapshotSeed {
            initial_resolved: arbiter.resolve(0.0),
            selected_profile_id: selected_profile_id.clone(),
            profile_ids: profiles.shared_profile_ids(),
            profiles: profiles.shared_profiles(),
            auto_chains: auto_chains.shared_rules(),
            led_base_rgb,
            yield_state: yield_ctrl.snapshot(),
            easy_mode: easy.snapshot(),
            settings: settings.clone(),
            live_haptics_config,
            dsu_filter_config,
            a2t_config: a2t.config().clone(),
            detents_config: detents.config(),
            reactive_config: reactive.config(),
            hardware_deck: hardware_deck.state().clone(),
        };

        let state = Self {
            profiles,
            arbiter,
            easy,
            pending_easy_output: None,
            pending_auto_adapt_disable: false,
            was_yielding: false,
            prev_idle_disarm: false,
            power_led_state: PowerLedState::default(),
            auto_chains,
            chain_svc: ChainServiceState::default(),
            active_chain_game: None,
            detector,
            yield_ctrl,
            power,
            pnp: PnpAutomationState::default(),
            couch: CouchControlTracker::default(),
            a2t,
            detents,
            led_fx,
            reactive,
            deck_override_eval: DeckOverrideEvaluator::default(),
            recorder: SessionRecorder::default(),
            replayer: RecordingReplayer::default(),
            last_recording: None,
            hardware_deck,
            health: HealthBench::default(),
            settings,
            settings_locked_on_load,
            data_dir,
            settings_path,
            selected_profile_id,
            release_safe_gate: params.release_safe_gate,
            cached_running_exes: SharedList::default(),
            last_game_poll_s: -10.0,
        };
        Ok((state, seed))
    }

    pub(super) fn selected_profile_id(&self) -> String {
        self.selected_profile_id.clone()
    }

    pub(super) fn settings_clone(&self) -> AppSettings {
        self.settings.clone()
    }

    pub(super) fn dsu_filter_config(&self) -> ImuFilterConfig {
        ImuFilterConfig {
            drift_calibration: self.settings.dsu_drift_calibration,
            one_euro_filter: self.settings.dsu_one_euro_filter,
            activation_gate: self.settings.dsu_gyro_activation_gate,
            gyro_deadzone_dps: self.settings.dsu_gyro_deadzone_dps,
            gyro_tare_bias_dps: [0.0; 3],
        }
    }

    pub(super) fn gyro_tare_bias_for_key(&self, dev_key: &str) -> [f64; 3] {
        self.settings
            .gyro_tare_by_device
            .get(dev_key)
            .copied()
            .unwrap_or([0.0; 3])
    }

    pub(super) fn is_yielding(&self) -> bool {
        self.yield_ctrl.snapshot().paused
    }

    pub(super) fn is_panic_reset_active(&self) -> bool {
        self.arbiter
            .has_slot_label(PrioritySource::ManualLab, "panic_reset")
    }

    pub(super) fn data_dir(&self) -> Option<PathBuf> {
        self.data_dir.clone()
    }

    /// Resets transient trigger/Eco/shift latches & BT auto-off timer across primary disconnect or reconnect (`HW-001`, `PROTO-024`).
    pub(super) fn on_primary_link_reset(&mut self, now_s: f64) {
        self.arbiter.force_commit_disarmed();
        let _ = self
            .power
            .take_bt_auto_off_trigger(ConnectionMode::Bluetooth, false, now_s);
        self.power_led_state.reset();
        self.detents.reset();
        self.deck_override_eval.reset();
    }

    pub(super) fn on_wire_output_sent(&mut self, recorded_cmd: Option<&OutputCommand>, now_s: f64) {
        self.power_led_state.on_wire_sent();
        if let Some(cmd) = recorded_cmd {
            self.recorder.capture(cmd, now_s);
        }
    }

    pub(super) fn record_pnp_start_failure(&mut self, kind: PnpServiceKind, now_s: f64) {
        self.pnp.record_start_failure(kind, now_s);
    }

    pub(super) fn mark_user_started_haptics(&mut self) {
        self.pnp.mark_user_started_haptics();
        self.chain_svc.user_stopped_haptics = None;
    }

    pub(super) fn mark_user_stopped_haptics(&mut self) {
        let cur_id = self.detector.current_game_id();
        self.pnp.mark_user_stopped_haptics(cur_id.as_deref());
        self.chain_svc.started_haptics = false;
        self.chain_svc.user_stopped_haptics = self.chain_svc.active_rule_id.clone();
    }

    pub(super) fn mark_user_started_dsu(&mut self) {
        self.pnp.mark_user_started_dsu();
        self.chain_svc.user_stopped_dsu = None;
    }

    pub(super) fn mark_user_stopped_dsu(&mut self) {
        let cur_id = self.detector.current_game_id();
        self.pnp.mark_user_stopped_dsu(cur_id.as_deref());
        self.chain_svc.started_dsu = false;
        self.chain_svc.user_stopped_dsu = self.chain_svc.active_rule_id.clone();
    }

    pub(super) fn mark_user_started_dsx(&mut self) {
        self.pnp.mark_user_started_dsx();
        self.chain_svc.user_stopped_dsx = None;
    }

    pub(super) fn mark_user_stopped_dsx(&mut self) {
        let cur_id = self.detector.current_game_id();
        self.pnp.mark_user_stopped_dsx(cur_id.as_deref());
        self.chain_svc.started_dsx = false;
        self.chain_svc.user_stopped_dsx = self.chain_svc.active_rule_id.clone();
        self.arbiter.clear_layer(PrioritySource::ModUdp);
    }

    pub(super) fn mark_user_started_telemetry(&mut self) {
        self.arbiter
            .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
        self.pnp.mark_user_started_telemetry();
    }

    pub(super) fn mark_user_stopped_telemetry(&mut self) {
        let cur_id = self.detector.current_game_id();
        self.pnp.mark_user_stopped_telemetry(cur_id.as_deref());
        self.arbiter.clear_layer(PrioritySource::Telemetry);
    }

    /// Persists `self.settings` while refusing background partial overwrites if `settings.json`
    /// was locked at startup (`BUG-016`).
    fn persist_settings_checked(&mut self, allow_unlock_full_replace: bool) -> Result<(), CoreError> {
        let Some(ref path) = self.settings_path else {
            return Ok(());
        };
        if self.settings_locked_on_load && !allow_unlock_full_replace {
            return Err(CoreError::Storage(
                "refusing partial overwrite of startup-locked settings.json".into(),
            ));
        }
        let json = serde_json::to_string_pretty(&self.settings)
            .map_err(|e| CoreError::Storage(format!("serialize settings: {e}")))?;
        atomic_write_json_file(path, &json)?;
        if allow_unlock_full_replace {
            self.settings_locked_on_load = false;
        }
        Ok(())
    }

    fn persist_settings_warn(&mut self, wiretap: &WiretapBuffer, now_ms: u64) -> Option<String> {
        if let Err(err) = self.persist_settings_checked(false) {
            let msg = scrub_pii(&err.to_string());
            wiretap.push(now_ms, "config", "Settings persistence failed", &msg);
            Some(msg)
        } else {
            None
        }
    }

    fn sync_runtime_subsystems(&mut self) {
        self.power.set_config(
            self.settings.power_guardian_enabled,
            self.settings.power_idle_dim_s,
            self.settings.power_idle_disarm_s,
            self.settings.bt_auto_off_minutes,
        );
        self.yield_ctrl
            .set_direct_hid_yield_games(self.settings.direct_hid_yield_games.clone());
    }

    pub(super) fn select_profile(&mut self, profile_id: &str) -> Result<(), CoreError> {
        let profile = self.profiles.get(profile_id)?.clone();
        let out_cmd = profile.to_output_command()?;
        let prev_id = self.settings.selected_profile_id.clone();
        self.settings.selected_profile_id = profile.id.clone();
        if let Err(err) = self.persist_settings_checked(false) {
            self.settings.selected_profile_id = prev_id;
            return Err(err);
        }
        self.arbiter
            .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
        self.arbiter
            .set_haptic_lpf_override(if self.settings.haptic_lpf {
                Some(true)
            } else {
                None
            });
        self.arbiter.select_default_profile(out_cmd, &profile.id)?;
        self.selected_profile_id = profile.id;
        if let Some(ref lm) = profile.led_mode
            && let Some(mode) = map_profile_led_mode(lm)
        {
            self.led_fx.set_mode(mode, Some(profile.lightbar_rgb));
        } else {
            self.led_fx.set_base_rgb(profile.lightbar_rgb);
        }
        Ok(())
    }

    pub(super) fn set_haptic_lpf(
        &mut self,
        enabled: bool,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Option<String> {
        self.settings.haptic_lpf = enabled;
        self.arbiter.set_haptic_lpf_override(Some(enabled));
        wiretap.push(
            now_ms,
            "haptics",
            "Hardware haptic LPF updated",
            if enabled { "enabled" } else { "disabled" },
        );
        self.persist_settings_warn(wiretap, now_ms)
    }

    /// Snapshots current manual L2/R2 trigger configs, LED settings, and `haptic_lpf` into an
    /// existing user-editable profile and saves atomically. Rejects built-in immutable profiles.
    pub(super) fn save_current_to_profile(
        &mut self,
        profile_id: &str,
        now_s: f64,
    ) -> Result<(), CoreError> {
        let origin = self.profiles.origin(profile_id)?;
        if origin == ProfileOrigin::Builtin {
            return Err(CoreError::InvalidInput(format!(
                "cannot overwrite built-in immutable profile '{profile_id}'; save as a custom profile instead"
            )));
        }
        let mut updated = self.profiles.get(profile_id)?.clone();
        let resolved = self.arbiter.resolve(now_s);
        if let Some(ref lt) = resolved.command.left_trigger {
            updated.left_trigger = TriggerConfig::from_effect(lt);
        }
        if let Some(ref rt) = resolved.command.right_trigger {
            updated.right_trigger = TriggerConfig::from_effect(rt);
        }
        updated.lightbar_rgb = self
            .arbiter
            .active_manual_lightbar_rgb(now_s)
            .unwrap_or_else(|| self.led_fx.base_rgb());
        updated.led_mode = Some(led_mode_to_profile_str(self.led_fx.mode()).to_string());
        if let Some(pl) = resolved.command.player_leds {
            updated.player_leds = pl;
        }
        if let Some(ml) = resolved.command.mute_led {
            updated.mute_led = ml as u8;
        }
        if resolved.command.explicit_led_brightness {
            updated.led_brightness = Some(resolved.command.led_brightness as u8);
        }
        updated.haptic_lpf = resolved
            .command
            .haptic_lpf
            .unwrap_or(self.settings.haptic_lpf);
        self.save_profile(updated)
    }

    pub(super) fn save_profile(&mut self, profile: ProfileConfig) -> Result<(), CoreError> {
        let saved_id = profile.id.clone();
        self.profiles.save(profile)?;
        if self.selected_profile_id == saved_id
            && let Ok(updated) = self.profiles.get(&saved_id).cloned()
            && let Ok(out_cmd) = updated.to_output_command()
        {
            let _ = self.arbiter.select_default_profile(out_cmd, &updated.id);
            self.led_fx.set_base_rgb(updated.lightbar_rgb);
        }
        Ok(())
    }

    /// Deletes a custom or builtin-override profile and falls back cleanly if it was active (`BUG-022`).
    pub(super) fn delete_profile(
        &mut self,
        profile_id: &str,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Result<Option<String>, CoreError> {
        self.profiles.delete(profile_id)?;
        let mut persist_warn = None;
        if self.selected_profile_id.eq_ignore_ascii_case(profile_id) {
            let fallback_id = if self.profiles.get(&self.selected_profile_id).is_ok() {
                self.selected_profile_id.clone()
            } else {
                "default".to_string()
            };
            if let Ok(prof) = self.profiles.get(&fallback_id).cloned()
                && let Ok(out_cmd) = prof.to_output_command()
            {
                let _ = self.arbiter.select_default_profile(out_cmd, &prof.id);
                let changed_id = self.selected_profile_id != prof.id;
                self.selected_profile_id = prof.id.clone();
                self.led_fx.set_base_rgb(prof.lightbar_rgb);
                if changed_id {
                    self.settings.selected_profile_id = prof.id;
                    persist_warn = self.persist_settings_warn(wiretap, now_ms);
                }
            }
        }
        Ok(persist_warn)
    }

    pub(super) fn save_auto_chains(&mut self, rules: Vec<AutoChainRule>) -> Result<(), CoreError> {
        self.auto_chains.replace_all(rules)?;
        self.last_game_poll_s = -10.0;
        Ok(())
    }

    pub(super) fn reload_game_catalog(&mut self, entries: Vec<GameCatalogEntry>) {
        self.detector.set_catalog(entries);
        self.last_game_poll_s = -10.0;
    }

    pub(super) fn apply_manual_trigger(
        &mut self,
        side: TriggerSide,
        effect: TriggerEffect,
        label: &str,
        ttl_s: Option<f64>,
        now_s: f64,
    ) -> Result<(), CoreError> {
        self.arbiter
            .set_manual_trigger_side(side, effect, label, ttl_s, now_s)
    }

    pub(super) fn apply_manual_command(
        &mut self,
        source: PrioritySource,
        command: OutputCommand,
        label: &str,
        ttl_s: Option<f64>,
        restore_previous: bool,
        now_s: f64,
    ) -> Result<(), CoreError> {
        if source == PrioritySource::Telemetry {
            self.arbiter
                .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
            self.arbiter
                .clear_layer_if_label(PrioritySource::ManualLab, "actuator_bench");
        }
        if source == PrioritySource::ModUdp && label == "dsx_udp" {
            // PROTO-014: incremental DSX UDP instructions merge onto active non-expired MOD_UDP!
            return self.arbiter.merge_layer(source, command, label, ttl_s, now_s);
        }
        self.arbiter
            .set_layer(source, command, label, ttl_s, restore_previous, now_s)
    }

    pub(super) fn clear_layer(&mut self, source: PrioritySource) {
        self.arbiter.clear_layer(source);
    }

    /// Atomic Panic Reset (`BUG-018` / `CONCURRENCY-010`).
    pub(super) fn execute_panic_reset(&mut self, wiretap: &WiretapBuffer, now_s: f64, now_ms: u64) {
        self.replayer.stop();
        let cur_id = self.detector.current_game_id();
        self.pnp.mark_user_stopped_haptics(cur_id.as_deref());
        self.chain_svc.started_haptics = false;
        self.chain_svc.user_stopped_haptics = self.chain_svc.active_rule_id.clone();
        self.pending_easy_output = None;
        self.pending_auto_adapt_disable = false;
        self.deck_override_eval.reset();
        self.detents.reset();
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
            now_s,
        );
        self.arbiter.force_commit_disarmed();
        wiretap.push(
            now_ms,
            "arbiter",
            "Atomic Panic Reset",
            "All layers cleared, live haptics stopped, L2/R2=0x05 Off, motors=(0,0)",
        );
    }

    /// Applies full DSB1/DSB2 recipe including mixer extras and `v2_overrides` (`PROTO-010`, `BUG-022`).
    pub(super) fn apply_recipe_code(
        &mut self,
        code: &str,
        now_s: f64,
    ) -> Result<Option<HapticsConfig>, CoreError> {
        let decoded = decode_recipe_application(code)?;
        let next_hd = match decoded.haptics_override {
            Some(ref hv) => Some(apply_hd_v2_override(&self.settings.haptics, hv)?),
            None => None,
        };
        self.arbiter
            .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
        self.arbiter.set_layer(
            PrioritySource::ManualLab,
            decoded.command,
            &decoded.name,
            None,
            false,
            now_s,
        )?;
        if let Some(ref hd_cfg) = next_hd {
            self.settings.haptics = hd_cfg.clone();
        }
        if let Some(ref rv) = decoded.reactive_override {
            let next_rt = apply_rt_v2_override(&self.reactive.config(), rv);
            if !next_rt.enabled {
                let _ = self.arbiter.set_reactive_r2(None);
            }
            self.reactive.reconfigure(next_rt);
        }
        if let Some(ref tv) = decoded.detents_override {
            let next_td = apply_td_v2_override(&self.detents.config(), tv);
            self.detents.reconfigure(next_td);
        }
        if let Some(lm) = decoded.led_mode_override {
            self.led_fx.set_mode(lm, Some(decoded.lightbar_rgb));
        }
        Ok(next_hd)
    }

    fn apply_easy_output_inner(
        &mut self,
        out: EasyPresetOutput,
        now_s: f64,
    ) -> Result<Option<HapticsConfig>, CoreError> {
        if self.yield_ctrl.snapshot().paused {
            self.pending_easy_output = Some(out);
            return Ok(None);
        }
        self.pending_easy_output = None;
        self.arbiter
            .clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");

        if out.preset == EasyPresetId::Auto {
            // BUG-022: restore user's saved Pro haptics & selected profile base RGB without
            // overwriting self.settings.haptics with Auto defaults!
            self.arbiter
                .clear_layer_if_prefix(PrioritySource::GameProfile, "easy_");
            if let Ok(prof) = self.profiles.get(&self.selected_profile_id) {
                self.led_fx.set_base_rgb(prof.lightbar_rgb);
            }
            self.last_game_poll_s = -10.0;
            Ok(Some(self.settings.haptics.clone()))
        } else {
            if let Some(rgb) = out.command.lightbar_rgb {
                self.led_fx.set_base_rgb(rgb);
            }
            let live_hd = out.haptics_config;
            self.arbiter.set_layer(
                PrioritySource::GameProfile,
                out.command,
                &out.label,
                None,
                false,
                now_s,
            )?;
            Ok(Some(live_hd))
        }
    }

    pub(super) fn set_easy_preset(
        &mut self,
        preset: EasyPresetId,
        now_s: f64,
    ) -> Result<Option<HapticsConfig>, CoreError> {
        let out = self.easy.set_preset(preset)?;
        self.apply_easy_output_inner(out, now_s)
    }

    pub(super) fn set_easy_state(
        &mut self,
        state: EasyModeState,
        latest_input: &InputState,
        now_s: f64,
    ) -> Result<Option<HapticsConfig>, CoreError> {
        let disabling_auto_adapt = self.easy.snapshot().auto_adapt && !state.auto_adapt;
        let out = self.easy.set_state(state)?;
        if disabling_auto_adapt {
            if latest_input.l2 >= TRIGGER_GEAR_SAFE_THRESHOLD
                || latest_input.r2 >= TRIGGER_GEAR_SAFE_THRESHOLD
            {
                self.pending_auto_adapt_disable = true;
            } else {
                self.pending_auto_adapt_disable = false;
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::GameProfile, "chain:");
            }
        } else {
            self.pending_auto_adapt_disable = false;
        }
        self.apply_easy_output_inner(out, now_s)
    }

    pub(super) fn cycle_easy_preset(
        &mut self,
        now_s: f64,
    ) -> Result<(EasyPresetId, Option<HapticsConfig>), CoreError> {
        let out = self.easy.cycle_preset()?;
        let preset = out.preset;
        let hd = self.apply_easy_output_inner(out, now_s)?;
        Ok((preset, hd))
    }

    pub(super) fn trigger_playground(
        &mut self,
        sensation: PlaygroundSensation,
        latest_input: &InputState,
        connected: bool,
        now_s: f64,
    ) -> PlaygroundOutcome {
        let outcome = evaluate_playground_safety(
            sensation,
            latest_input,
            self.yield_ctrl.snapshot().paused,
            connected,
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
                    now_s,
                );
            }
        }
        outcome
    }

    pub(super) fn set_manual_pause(&mut self, paused: bool) {
        self.yield_ctrl.apply_signal(YieldSignal::ManualPause(paused));
    }

    pub(super) fn set_auto_yield(&mut self, enabled: bool) {
        self.yield_ctrl.apply_signal(YieldSignal::AutoYield(enabled));
    }

    pub(super) fn commit_haptics_settings(&mut self, config: HapticsConfig) -> Result<(), CoreError> {
        let prev = self.settings.haptics.clone();
        self.settings.haptics = config;
        if let Err(err) = self.persist_settings_checked(false) {
            self.settings.haptics = prev;
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn commit_mic_dsp_settings(&mut self, config: MicDspConfig) -> Result<(), CoreError> {
        let prev = self.settings.mic_dsp.clone();
        self.settings.mic_dsp = config;
        if let Err(err) = self.persist_settings_checked(false) {
            self.settings.mic_dsp = prev;
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn update_a2t_config(&mut self, config: AudioTriggerConfig) -> Result<(), CoreError> {
        let disabled = !config.enabled;
        self.a2t.set_config(config)?;
        if disabled {
            self.arbiter.clear_layer(PrioritySource::AudioTrigger);
        }
        Ok(())
    }

    pub(super) fn update_detents_config(
        &mut self,
        config: TriggerDetentsConfig,
        latest_input: &InputState,
    ) {
        self.detents.reconfigure(config);
        if self.detents.config().enabled {
            let _ = self.detents.step(latest_input);
        }
    }

    pub(super) fn update_reactive_config(&mut self, config: ReactiveTriggerConfig) {
        let enabled = config.enabled;
        self.reactive.reconfigure(config);
        if !enabled {
            // BUG-022: immediately clear reactive R2 overlay when disabled!
            let _ = self.arbiter.set_reactive_r2(None);
        }
    }

    pub(super) fn set_led_mode(&mut self, mode: DynamicLightbarMode, rgb: Option<[u8; 3]>) {
        self.led_fx.set_mode(mode, rgb);
    }

    pub(super) fn start_recording(&mut self, name: String, now_s: f64) {
        self.replayer.stop();
        self.recorder.start(name, now_s);
    }

    pub(super) fn stop_recording(&mut self) -> TriggerRecording {
        let rec = self.recorder.stop();
        if !rec.events.is_empty() {
            self.last_recording = Some(rec.clone());
        }
        rec
    }

    pub(super) fn start_replay(
        &mut self,
        recording: Option<TriggerRecording>,
        wiretap: &WiretapBuffer,
        now_s: f64,
        now_ms: u64,
    ) -> Option<String> {
        if let Some(rec) = recording.or_else(|| self.last_recording.clone())
            && let Err(err) = self.replayer.try_start(rec, now_s)
        {
            let msg = scrub_pii(&err.to_string());
            wiretap.push(now_ms, "recorder", "Rejected invalid replay recording", &msg);
            return Some(msg);
        }
        None
    }

    pub(super) fn stop_replay(&mut self) {
        self.replayer.stop();
        self.arbiter
            .clear_layer_if_label(PrioritySource::ManualLab, "replay");
    }

    pub(super) fn run_actuator_bench(&mut self, step: ActuatorBenchStep, now_s: f64) {
        let cmd = actuator_bench_command(step);
        let ttl = if step == ActuatorBenchStep::Off {
            Some(0.02)
        } else {
            Some(2.0)
        };
        let _ = self.arbiter.set_layer(
            PrioritySource::ManualLab,
            cmd,
            "actuator_bench",
            ttl,
            false,
            now_s,
        );
    }

    pub(super) fn reset_health_bench(&mut self) {
        self.health.reset();
    }

    pub(super) fn export_health_passport(&self, hw: &PassportHardwareSnapshot) -> HealthPassport {
        build_health_passport(&self.health, hw)
    }

    pub(super) fn export_config_backup(&self) -> Result<String, CoreError> {
        let backup = ConfigBackup::new(
            self.settings.clone(),
            self.easy.snapshot(),
            self.auto_chains.export_rules(),
            self.profiles.export_disk_profiles_json(),
        );
        backup.to_scrubbed_json()
    }

    pub(super) fn preview_config_backup(
        &self,
        json: &str,
        mode: BackupImportMode,
    ) -> Result<BackupImportDiff, CoreError> {
        let backup = ConfigBackup::from_json_str(json)?;
        Ok(backup.compute_diff_with_chains(
            &self.settings,
            &self.easy.snapshot(),
            &self.auto_chains.export_rules(),
            &self.profiles.disk_profile_ids(),
            mode,
        ))
    }

    /// Crash-recoverable 2-phase commit `ConfigBackup` import (`CONCURRENCY-009`, `BUG-015`, `BUG-016`, `BUG-022`).
    pub(super) fn import_config_backup(
        &mut self,
        json: &str,
        mode: BackupImportMode,
        now_s: f64,
    ) -> Result<HapticsConfig, CoreError> {
        let backup = ConfigBackup::from_json_str(json)?;
        let parsed_profiles = parse_backup_profiles(&backup)?;

        let prev_settings = self.settings.clone();
        let prev_easy = self.easy.snapshot();
        let prev_chains = self.auto_chains.export_rules();
        let prev_raw_profiles = self.profiles.snapshot_raw_disk_profiles();
        let prev_locked = self.settings_locked_on_load;

        let tx_id = if let Some(ref dir) = self.data_dir {
            write_backup_journal(
                dir,
                &prev_settings,
                &prev_easy,
                prev_chains.clone(),
                &self.profiles,
            )?
        } else {
            String::new()
        };

        let merged_chains = if mode == BackupImportMode::Merge {
            merge_auto_chain_rules(&prev_chains, backup.auto_chains)?
        } else {
            backup.auto_chains
        };

        let mut live_haptics = backup.settings.haptics.clone();
        let lpf_changed = prev_settings.haptic_lpf != backup.settings.haptic_lpf;
        let apply_res = (|| -> Result<(), CoreError> {
            self.pending_easy_output = None;
            self.settings = backup.settings;
            self.sync_runtime_subsystems();
            if lpf_changed {
                self.arbiter
                    .set_haptic_lpf_override(Some(self.settings.haptic_lpf));
            }
            self.persist_settings_checked(true)?;

            self.auto_chains.replace_all(merged_chains)?;
            apply_backup_profiles(&mut self.profiles, parsed_profiles, mode)?;

            self.resync_selected_profile_and_rgb();

            let easy_out = self.easy.set_state(backup.easy_mode)?;
            if let Some(hd) = self.apply_easy_output_inner(easy_out, now_s)? {
                live_haptics = hd;
            }
            self.last_game_poll_s = -10.0;
            Ok(())
        })();

        if let Err(err) = apply_res {
            self.pending_easy_output = None;
            self.settings_locked_on_load = prev_locked;
            self.settings = prev_settings;
            self.sync_runtime_subsystems();
            if lpf_changed {
                self.arbiter
                    .set_haptic_lpf_override(Some(self.settings.haptic_lpf));
            }
            let settings_ok = self.persist_settings_checked(true).is_ok();
            let chains_ok = self.auto_chains.replace_all(prev_chains).is_ok();
            let profiles_ok = restore_profiles_verbatim(&mut self.profiles, &prev_raw_profiles);
            self.resync_selected_profile_and_rgb();
            let easy_ok = match self.easy.set_state(prev_easy) {
                Ok(prev_out) => self.apply_easy_output_inner(prev_out, now_s).is_ok(),
                Err(_) => false,
            };
            if settings_ok
                && easy_ok
                && chains_ok
                && profiles_ok
                && let Some(ref dir) = self.data_dir
            {
                let _ = clear_backup_journal(dir);
            }
            return Err(err);
        }

        if let Some(ref dir) = self.data_dir {
            // CONCURRENCY-009: write commit marker BEFORE unlinking journal and propagate any unlink error!
            commit_and_clear_backup_journal(dir, &tx_id)?;
        }
        Ok(live_haptics)
    }

    fn resync_selected_profile_and_rgb(&mut self) {
        let target_profile_id = if self.profiles.get(&self.settings.selected_profile_id).is_ok() {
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
    }

    pub(super) fn set_system_volume(
        &mut self,
        level: f32,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Option<String> {
        if let Err(err) = self.hardware_deck.set_system_volume(level) {
            let msg = scrub_pii(&err.to_string());
            wiretap.push(now_ms, "audio", "Rejected system volume update", &msg);
            Some(msg)
        } else {
            None
        }
    }

    pub(super) fn set_system_mute(
        &mut self,
        muted: bool,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Option<String> {
        if let Err(err) = self.hardware_deck.set_system_mute(muted) {
            let msg = scrub_pii(&err.to_string());
            wiretap.push(now_ms, "audio", "System mute update failed", &msg);
            Some(msg)
        } else {
            None
        }
    }

    /// Persistent mixer/LED-brightness HardwareDeck overlay (`BUG-022`, `HW-007`).
    pub(super) fn set_controller_audio(
        &mut self,
        speaker: Option<u8>,
        headphone: Option<u8>,
        mic: Option<u8>,
        mic_muted: Option<bool>,
        led_brightness: Option<u8>,
    ) {
        let cmd = self.hardware_deck.set_controller_audio(
            speaker,
            headphone,
            mic,
            mic_muted,
            led_brightness,
        );
        let _ = self.arbiter.set_audio_deck_overlay(Some(cmd));
    }

    pub(super) fn set_dsu_filters(
        &mut self,
        drift_calibration: bool,
        one_euro_filter: bool,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> (ImuFilterConfig, Option<String>) {
        self.settings.dsu_drift_calibration = drift_calibration;
        self.settings.dsu_one_euro_filter = one_euro_filter;
        let warn = self.persist_settings_warn(wiretap, now_ms);
        (self.dsu_filter_config(), warn)
    }

    pub(super) fn set_dsu_filter_config(
        &mut self,
        mut config: ImuFilterConfig,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> (ImuFilterConfig, Option<String>) {
        if !config.gyro_deadzone_dps.is_finite() {
            config.gyro_deadzone_dps = 0.0;
        }
        config.gyro_deadzone_dps = config.gyro_deadzone_dps.clamp(0.0, 25.0);
        config.gyro_tare_bias_dps = [0.0; 3];
        self.settings.dsu_drift_calibration = config.drift_calibration;
        self.settings.dsu_one_euro_filter = config.one_euro_filter;
        self.settings.dsu_gyro_activation_gate = config.activation_gate;
        self.settings.dsu_gyro_deadzone_dps = config.gyro_deadzone_dps;
        let warn = self.persist_settings_warn(wiretap, now_ms);
        (config, warn)
    }

    pub(super) fn save_completed_gyro_tare(
        &mut self,
        dev_key: String,
        bias_dps: [f64; 3],
        stddev_dps: f64,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Option<String> {
        self.settings.gyro_tare_by_device.insert(dev_key, bias_dps);
        wiretap.push(
            now_ms,
            "imu",
            "Software gyro tare completed (Zero-NVS)",
            &format!(
                "bias=({:+.3}, {:+.3}, {:+.3}) dps, max_std={:.3} dps",
                bias_dps[0], bias_dps[1], bias_dps[2], stddev_dps
            ),
        );
        self.persist_settings_warn(wiretap, now_ms)
    }

    pub(super) fn clear_saved_gyro_tare(
        &mut self,
        dev_key: &str,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Option<String> {
        self.settings.gyro_tare_by_device.remove(dev_key);
        wiretap.push(
            now_ms,
            "imu",
            "Software gyro tare cleared",
            "Factory calibration restored",
        );
        self.persist_settings_warn(wiretap, now_ms)
    }

    pub(super) fn commit_dsx_ttl(
        &mut self,
        ttl_seconds: f64,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Option<String> {
        self.settings.dsx_ttl_seconds = ttl_seconds;
        self.persist_settings_warn(wiretap, now_ms)
    }

    pub(super) fn apply_dsx_test_offline(
        &mut self,
        packet_json: &str,
        wiretap: &WiretapBuffer,
        now_s: f64,
        now_ms: u64,
    ) -> Result<Option<Vec<(f32, f32)>>, CoreError> {
        apply_offline_dsx_test_packet(
            &mut self.arbiter,
            wiretap,
            self.settings.dsx_ttl_seconds,
            packet_json,
            now_s,
            now_ms,
        )
    }

    pub(super) fn inject_telemetry_frame(
        &mut self,
        frame: &TelemetryFrame,
        wiretap: &WiretapBuffer,
        now_s: f64,
        now_ms: u64,
    ) {
        apply_injected_telemetry_frame(&mut self.arbiter, frame, wiretap, now_s, now_ms);
    }

    pub(super) fn update_settings(&mut self, settings: AppSettings) -> Result<(), CoreError> {
        settings.validate()?;
        let prev = self.settings.clone();
        let prev_locked = self.settings_locked_on_load;
        let lpf_changed = prev.haptic_lpf != settings.haptic_lpf;
        self.settings = settings;
        if let Err(err) = self.persist_settings_checked(true) {
            self.settings = prev;
            self.settings_locked_on_load = prev_locked;
            return Err(err);
        }
        self.sync_runtime_subsystems();
        if lpf_changed {
            self.arbiter
                .set_haptic_lpf_override(Some(self.settings.haptic_lpf));
        }
        self.resync_selected_profile_and_rgb();
        Ok(())
    }

    pub(super) fn notify_power_event(&mut self, event: PowerEvent, now_s: f64) {
        self.power.on_power_event(event, now_s);
        let suspended = self.power.is_paused_by_os();
        self.yield_ctrl
            .apply_signal(YieldSignal::PowerSuspended(suspended));
        if suspended {
            // HW-001: immediately mark arbiter triggers disarmed on OS suspend / session lock!
            self.arbiter.force_commit_disarmed();
        }
    }

    /// Phase 1 of tick: processes new HID input observations, 0.5 Hz game + Arbitrary-EXE Auto-Chain
    /// polling (`QW-FEAT-01`), yield & power evaluation (`HW-001`), and PnP service orchestration.
    pub(super) fn step_input_and_automation(
        &mut self,
        inp: AutomationTickInput<'_>,
    ) -> AutomationStepPlan {
        let latest_input = inp.latest_input;
        let received_packet = inp.received_packet;
        let input_changed = inp.input_changed;
        let force_flush = inp.force_flush;
        let wire_mode = inp.wire_mode;
        let svc = inp.svc;
        let now_s = inp.now_s;
        let mut updated_haptics_cfg = None;

        if received_packet {
            if input_changed || force_flush {
                self.power.observe_input(latest_input, now_s);
            }
            self.health.record(latest_input, now_s);
            if let Some(action) = self.couch.step(
                self.settings.couch_control_enabled,
                self.was_yielding,
                latest_input,
                now_s,
            ) {
                match action {
                    CouchAction::CycleEasyPreset => {
                        if let Ok(out) = self.easy.cycle_preset()
                            && let Ok(hd) = self.apply_easy_output_inner(out, now_s)
                        {
                            updated_haptics_cfg = hd;
                        }
                    }
                    CouchAction::TogglePause => {
                        let paused = self.yield_ctrl.snapshot().paused;
                        self.yield_ctrl
                            .apply_signal(YieldSignal::ManualPause(!paused));
                    }
                }
            }
            let _ = self.detents.step_timed(latest_input, now_s);
        }

        // HW-001: flush deferred auto_adapt=false clear only once BOTH L2 and R2 are released (< 16).
        if self.pending_auto_adapt_disable
            && latest_input.l2 < TRIGGER_GEAR_SAFE_THRESHOLD
            && latest_input.r2 < TRIGGER_GEAR_SAFE_THRESHOLD
        {
            self.pending_auto_adapt_disable = false;
            self.arbiter
                .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
            self.arbiter
                .clear_layer_if_prefix(PrioritySource::GameProfile, "chain:");
        }

        if let Some(replay_cmd) = self.replayer.poll(now_s) {
            let _ = self.arbiter.set_layer(
                PrioritySource::ManualLab,
                replay_cmd,
                "replay",
                Some(0.5),
                false,
                now_s,
            );
        }

        let mut game_polled = false;
        let mut chain_override: Option<AutoChainRule> = None;
        if now_s - self.last_game_poll_s >= GAME_POLL_INTERVAL_S {
            self.last_game_poll_s = now_s;
            game_polled = true;
            let procs = self.detector.list_running_exes();
            self.cached_running_exes = SharedList::new(procs);
            let catalog_game = self.detector.poll_with_running(&self.cached_running_exes);
            let (poll_yield, _) = self.yield_ctrl.evaluate(catalog_game.as_ref(), wire_mode);

            // QW-FEAT-01 & BUG-022: evaluate AutoChainStore across ALL running EXEs (catalog + arbitrary)!
            let matched_chain = self
                .detector
                .match_best_auto_chain(&self.cached_running_exes, &self.auto_chains)
                .map(|(pid, exe, rule)| (pid, exe, rule.clone()));

            if let Some((pid, exe_name, rule)) = matched_chain {
                if self.chain_svc.active_rule_id.as_deref() != Some(rule.id.as_str()) {
                    self.chain_svc.active_rule_id = Some(rule.id.clone());
                    self.chain_svc.user_stopped_haptics = None;
                    self.chain_svc.user_stopped_dsu = None;
                    self.chain_svc.user_stopped_dsx = None;
                }
                self.active_chain_game = Some(DetectedGame {
                    id: format!("chain:{}", rule.id),
                    title: exe_name.clone(),
                    exe_name,
                    pid,
                    is_foreground: true,
                    profile_id: rule.profile_id.clone(),
                    passthrough_mode: PassthroughMode::Profile,
                    native_dualsense_usb: false,
                    native_dualsense_bt: false,
                    telemetry_source: None,
                });

                if !poll_yield.paused && self.easy.snapshot().preset == EasyPresetId::Auto {
                    self.arbiter
                        .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
                    if let Ok(prof) = self.profiles.get(&rule.profile_id)
                        && let Ok(cmd) = prof.to_output_command()
                    {
                        let _ = self.arbiter.set_layer(
                            PrioritySource::GameProfile,
                            cmd,
                            &format!("chain:{}", rule.id),
                            None,
                            false,
                            now_s,
                        );
                    }
                }
                chain_override = Some(rule);
            } else {
                self.chain_svc.active_rule_id = None;
                self.active_chain_game = None;
                self.chain_svc.user_stopped_haptics = None;
                self.chain_svc.user_stopped_dsu = None;
                self.chain_svc.user_stopped_dsx = None;
                self.arbiter
                    .clear_layer_if_prefix(PrioritySource::GameProfile, "chain:");

                if let Some(ref game) = catalog_game {
                    if !poll_yield.paused
                        && self.easy.snapshot().auto_adapt
                        && self.easy.snapshot().preset == EasyPresetId::Auto
                        && let Ok(prof) = self.profiles.get(&game.profile_id)
                        && let Ok(cmd) = prof.to_output_command()
                    {
                        let _ = self.arbiter.set_layer(
                            PrioritySource::GameProfile,
                            cmd,
                            &format!("game:{}", game.id),
                            None,
                            false,
                            now_s,
                        );
                    }
                } else {
                    self.arbiter
                        .clear_layer_if_prefix(PrioritySource::GameProfile, "game:");
                }
            }
        } else if let Some(ref active_id) = self.chain_svc.active_rule_id {
            chain_override = self
                .auto_chains
                .export_rules()
                .into_iter()
                .find(|r| r.enabled && &r.id == active_id);
        }

        let catalog_detected = self.detector.current_snapshot();
        let (yield_state, entered_yield) =
            self.yield_ctrl.evaluate(catalog_detected.as_ref(), wire_mode);
        let exited_yield = self.was_yielding && !yield_state.paused;
        self.was_yielding = yield_state.paused;
        let power_action = self.power.evaluate(now_s);

        // HW-001: keep arbiter committed triggers marked Off on EVERY disarmed/idle/suspended tick
        // so waking while L2/R2 >= 16 ALWAYS waits for physical trigger release!
        if yield_state.disarm_triggers
            || matches!(
                power_action,
                PowerAction::IdleDisarm | PowerAction::SuspendedPause
            )
        {
            self.arbiter.force_commit_disarmed();
        }

        if exited_yield
            && let Some(pending) = self.pending_easy_output.take()
            && let Ok(hd) = self.apply_easy_output_inner(pending, now_s)
        {
            updated_haptics_cfg = hd;
        }

        let effective_detected = catalog_detected
            .clone()
            .or_else(|| self.active_chain_game.clone());

        let pnp_ctx = PnpEvalContext {
            detected: catalog_detected.as_ref(),
            yield_state: &yield_state,
            settings: &self.settings,
            easy_auto_adapt: self.easy.snapshot().auto_adapt,
            manual_audio_pid: svc.manual_audio_pid,
            haptics_running: svc.haptics_running,
            dsu_running: svc.dsu_running,
            dsx_running: svc.dsx_running,
            telemetry_active: svc.telemetry_active,
            now_s,
        };
        let mut pnp_actions = self.pnp.evaluate(&pnp_ctx);
        let panic_active = self
            .arbiter
            .has_slot_label(PrioritySource::ManualLab, "panic_reset");
        reconcile_chain_service_actions(
            &mut self.chain_svc,
            &ChainReconcileParams {
                chain_rule: chain_override.as_ref(),
                chain_pid: self.active_chain_game.as_ref().map(|g| g.pid),
                per_process_audio_follow: self.settings.per_process_audio_follow,
                panic_active,
                yield_paused: yield_state.paused,
                svc,
            },
            &mut pnp_actions,
        );

        let should_pause_haptics =
            yield_state.pause_live_haptics || power_action == PowerAction::SuspendedPause;
        let entered_idle_disarm = power_action == PowerAction::IdleDisarm && !self.prev_idle_disarm;
        self.prev_idle_disarm = power_action == PowerAction::IdleDisarm;
        let bt_auto_off_triggered =
            self.power
                .take_bt_auto_off_trigger(wire_mode, inp.connected, now_s);

        AutomationStepPlan {
            game_polled,
            detected_game: effective_detected,
            yield_state,
            entered_yield,
            exited_yield,
            power_action,
            entered_idle_disarm,
            bt_auto_off_triggered,
            should_pause_haptics,
            pnp_actions,
            updated_haptics_cfg,
        }
    }

    /// Phase 2 of tick: evaluates Deck overrides (`QW-FEAT-02`, `BUG-021`), `ReactiveTriggerEngine`
    /// (`HW-002`, `BUG-022`), `AudioTriggerEngine` (`PROTO-023`), `resolve_gear_safe` (`HW-001`),
    /// Eco/Dim LED overrides (`PROTO-024`), 5-LED fuel bar, and timed 20 ms micro-detent pulses (`BUG-022`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_tick_output(
        &mut self,
        latest_input: &InputState,
        connected: bool,
        wire_mode: ConnectionMode,
        player_led_layout: Option<PlayerLedLayout>,
        yield_state: &YieldState,
        power_action: PowerAction,
        vcm_peak: f32,
        now_s: f64,
    ) -> ResolvedTickOutput {
        let mut updated_haptics_cfg = None;

        if !yield_state.paused {
            let active_deck_ov = self
                .profiles
                .get(&self.selected_profile_id)
                .ok()
                .and_then(|p| p.deck_overrides.clone());
            if let Some(deck_out) =
                self.deck_override_eval
                    .step(active_deck_ov.as_ref(), latest_input, false)
            {
                match deck_out {
                    DeckOverrideOutcome::ApplyTriggerShift { command, label } => {
                        let _ = self.arbiter.set_layer(
                            PrioritySource::ManualLab,
                            command,
                            &label,
                            None,
                            false,
                            now_s,
                        );
                    }
                    DeckOverrideOutcome::ClearTriggerShift { label } => {
                        self.arbiter
                            .clear_layer_if_label(PrioritySource::ManualLab, &label);
                    }
                    DeckOverrideOutcome::CyclePreset(preset_id) => {
                        if let Ok(ep) = EasyPresetId::parse(&preset_id)
                            && let Ok(out) = self.easy.set_preset(ep)
                            && let Ok(hd) = self.apply_easy_output_inner(out, now_s)
                        {
                            updated_haptics_cfg = hd;
                        } else if let Ok(prof) = self.profiles.get(&preset_id).cloned()
                            && let Ok(cmd) = prof.to_output_command()
                        {
                            let _ = self.arbiter.set_layer(
                                PrioritySource::ManualLab,
                                cmd,
                                &format!("deck:{preset_id}"),
                                None,
                                false,
                                now_s,
                            );
                        } else if let Some(eff) = trigger_preset(&preset_id) {
                            let mut cmd = OutputCommand::new();
                            cmd.allow_unofficial_triggers = eff.mode.is_unofficial();
                            cmd.preserve_audio_haptics = Some(true);
                            cmd.left_trigger = Some(eff.clone());
                            cmd.right_trigger = Some(eff);
                            let _ = self.arbiter.set_layer(
                                PrioritySource::ManualLab,
                                cmd,
                                &format!("deck:{preset_id}"),
                                None,
                                false,
                                now_s,
                            );
                        }
                    }
                }
            }

            if self.reactive.config().enabled {
                let (reactive_opt, _) =
                    self.reactive.evaluate_timed(latest_input, wire_mode, now_s);
                if let Some(reactive_cmd) = reactive_opt {
                    let _ = self.arbiter.set_reactive_r2(reactive_cmd.right_trigger);
                }
            }

            if let Some((a2t_cmd, ttl)) =
                self.a2t.evaluate(vcm_peak, latest_input, wire_mode, now_s)
            {
                let _ = self.arbiter.set_layer(
                    PrioritySource::AudioTrigger,
                    a2t_cmd,
                    "audio_trigger",
                    Some(ttl),
                    false,
                    now_s,
                );
            }
        }

        let mut resolved =
            self.arbiter
                .resolve_gear_safe(now_s, latest_input, self.release_safe_gate);

        let easy_eco_active = self.easy.snapshot().preset == EasyPresetId::Eco;
        apply_power_and_led_overrides(
            &mut resolved.command,
            &mut PowerLedContext {
                connected,
                yield_paused: yield_state.paused,
                yield_disarm: yield_state.disarm_triggers,
                power_action,
                settings: &self.settings,
                easy_eco_active,
                mode: wire_mode,
                player_led_layout,
                input: latest_input,
                led_fx: &mut self.led_fx,
                vcm_peak,
                now_s,
            },
            &mut self.power_led_state,
        );

        let detent_motors = self.detents.active_motors(now_s);
        let detents_pulsing = detent_motors != (0, 0);
        if !yield_state.disarm_triggers && power_action != PowerAction::IdleDisarm {
            resolved.command.motor_left = resolved.command.motor_left.max(detent_motors.0);
            resolved.command.motor_right = resolved.command.motor_right.max(detent_motors.1);
        }

        let a2t_sample = if self.a2t.config().enabled {
            (vcm_peak - self.a2t.ema_floor()).max(0.0)
        } else {
            0.0
        };

        ResolvedTickOutput {
            resolved,
            a2t_sample,
            detents_pulsing,
            updated_haptics_cfg,
        }
    }

    pub(super) fn has_active_automation(&self) -> bool {
        self.recorder.is_recording()
            || self.replayer.is_playing()
            || self.led_fx.mode() != DynamicLightbarMode::Static
            || self.pending_auto_adapt_disable
    }

    pub(super) fn snapshot_fields(&self) -> CoreSnapshotFields {
        CoreSnapshotFields {
            selected_profile_id: self.selected_profile_id.clone(),
            profile_ids: self.profiles.shared_profile_ids(),
            profiles: self.profiles.shared_profiles(),
            auto_chains: self.auto_chains.shared_rules(),
            led_mode: self.led_fx.mode(),
            led_base_rgb: self.led_fx.base_rgb(),
            running_exes: self.cached_running_exes.clone(),
            easy_mode: self.easy.snapshot(),
            settings: self.settings.clone(),
            a2t_config: self.a2t.config().clone(),
            a2t_ema_floor: self.a2t.ema_floor(),
            a2t_fire_count: self.a2t.fire_count(),
            detents_config: self.detents.config(),
            reactive_config: self.reactive.config(),
            reactive_ads_active: self.reactive.is_ads_active(),
            deck_shift_active: self.deck_override_eval.is_shift_active(),
            health: self.health.summary(),
            hardware_deck: self.hardware_deck.state().clone(),
            recording_active: self.recorder.is_recording(),
            recording_events: self.recorder.event_count(),
            replaying_active: self.replayer.is_playing(),
            has_last_recording: self.last_recording.is_some(),
            pending_auto_adapt_disable: self.pending_auto_adapt_disable,
        }
    }
}
