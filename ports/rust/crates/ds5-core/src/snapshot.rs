//! Immutable EngineSnapshot, O(1) Arc-backed SharedList, and EngineCommand types exchanged
//! with UI, OBS overlay, tray, and Named Pipe IPC.

use std::path::PathBuf;

use ds5_audio::{
    ChannelTestTarget, HapticsConfig, LiveHapticsStatus, LiveSinkMode, MicDspConfig,
    MicDspTelemetry, ProcessLoopbackMode,
};
use ds5_mods::{BundleInstallReport, ModInstallPlan};
use ds5_protocol::hardware::{BoardRevisionInfo, Ds5DongleSnapshot, EdgeTelemetryState};
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerSide};
use ds5_telemetry::{ImuFilterConfig, TelemetryFrame, TelemetrySource};
use ds5_transport::{
    ConnectionMode, DeviceInfo, HotplugEvent, JitterSnapshot, SimulatedInputPatch,
};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::arbiter::PrioritySource;
use crate::automation::{DetectedGame, GameCatalogEntry, PowerAction, PowerEvent, YieldState};
use crate::config::{
    AppSettings, AutoChainRule, BackupImportDiff, BackupImportMode, EasyModeState, EasyPresetId,
};
use crate::device_fx::{DynamicLightbarMode, PadSlotId, PadSlotStatus};
use crate::easy_preset::{PlaygroundOutcome, PlaygroundSensation};
use crate::error::CoreError;
pub use crate::error::SharedList;
use crate::hardware_deck::HardwareDeckState;
use crate::health_bench::{ActuatorBenchStep, HealthPassport, HealthSummary};
use crate::pnp_runtime::WiretapEntry;
use crate::profiles::ProfileConfig;
use crate::trigger_fx::{
    AudioTriggerConfig, ReactiveTriggerConfig, TriggerDetentsConfig, TriggerRecording,
};

/// Immutable point-in-time state broadcast to GUI, OBS overlay, tray, and Named Pipe IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineSnapshot {
    pub running: bool,
    pub connected: bool,
    pub hid_open_blocked: bool,
    pub device: DeviceInfo,
    pub board_revision: Option<BoardRevisionInfo>,
    pub ds5_dongle: Ds5DongleSnapshot,
    pub edge_telemetry: EdgeTelemetryState,
    pub input: InputState,
    pub jitter: JitterSnapshot,
    pub active_source: PrioritySource,
    pub active_label: String,
    pub active_layers: Vec<PrioritySource>,
    pub left_trigger: TriggerEffect,
    pub right_trigger: TriggerEffect,
    pub motor_left: u8,
    pub motor_right: u8,
    pub r2_deferred: bool,
    pub l2_deferred: bool,
    pub selected_profile_id: String,
    pub profile_ids: SharedList<String>,
    pub profiles: SharedList<ProfileConfig>,
    pub auto_chains: SharedList<AutoChainRule>,
    pub lightbar_rgb: [u8; 3],
    pub led_mode: DynamicLightbarMode,
    pub led_base_rgb: [u8; 3],
    pub tx_count: u64,
    pub last_tx_hex: String,
    pub detected_game: Option<DetectedGame>,
    pub running_exes: SharedList<(u32, String)>,
    pub yield_state: YieldState,
    pub power_action: PowerAction,
    pub easy_mode: EasyModeState,
    pub settings: AppSettings,
    pub haptics_status: LiveHapticsStatus,
    pub mic_dsp_config: MicDspConfig,
    pub mic_dsp_telemetry: MicDspTelemetry,
    pub manual_audio_pid: Option<u32>,
    pub vcm_history: Vec<f32>,
    pub a2t_history: Vec<f32>,
    pub a2t_config: AudioTriggerConfig,
    pub a2t_ema_floor: f32,
    pub a2t_fire_count: u64,
    pub detents_config: TriggerDetentsConfig,
    pub reactive_config: ReactiveTriggerConfig,
    pub reactive_ads_active: bool,
    pub deck_shift_active: bool,
    pub health: HealthSummary,
    pub hardware_deck: HardwareDeckState,
    pub active_slot: PadSlotId,
    pub pad_slots: [PadSlotStatus; 4],
    pub overlay_running: bool,
    pub overlay_port: u16,
    pub dsu_running: bool,
    pub dsu_bound_port: u16,
    pub dsu_clients: usize,
    pub gyro_tare_active: bool,
    pub gyro_tare_progress: f32,
    pub gyro_tare_bias_dps: [f64; 3],
    pub dsx_running: bool,
    pub dsx_bound_port: u16,
    pub dsx_packets_rx: u64,
    pub dsx_packets_rejected: u64,
    pub dsx_blocked_opcodes: u64,
    pub dsx_rate_limited: u64,
    pub wiretap: SharedList<WiretapEntry>,
    pub telemetry_source: Option<String>,
    pub telemetry_frame: Option<TelemetryFrame>,
    pub telemetry_speed_kmh: f32,
    pub telemetry_rpm: f32,
    pub imu_euler_deg: [f32; 3],
    pub recording_active: bool,
    pub recording_events: usize,
    pub replaying_active: bool,
    pub has_last_recording: bool,
    #[serde(default)]
    pub channel_test_busy: bool,
    #[serde(default)]
    pub last_channel_test_status: Option<String>,
    #[serde(default)]
    pub bt_disconnect_busy: bool,
    #[serde(default)]
    pub last_bt_disconnect_status: Option<String>,
    #[serde(default)]
    pub battery_player_leds: bool,
    #[serde(default)]
    pub battery_led_indicator: bool,
    #[serde(default)]
    pub eco_battery_threshold_pct: u8,
    #[serde(default)]
    pub bt_auto_off_minutes: u16,
    #[serde(default)]
    pub haptic_lpf: bool,
    #[serde(default)]
    pub player_leds: u8,
    #[serde(default)]
    pub mod_bundle_busy: bool,
    #[serde(default)]
    pub last_mod_bundle_status: Option<String>,
    pub last_error: Option<String>,
}

/// Commands accepted by the Engine coordinator via `EngineHandle`.
pub enum EngineCommand {
    SelectProfile {
        profile_id: String,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    SaveProfile {
        profile: Box<ProfileConfig>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    DeleteProfile {
        profile_id: String,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    SaveAutoChains {
        rules: Vec<AutoChainRule>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    ReloadGameCatalog {
        entries: Vec<GameCatalogEntry>,
    },
    ApplyManualTrigger {
        side: TriggerSide,
        effect: TriggerEffect,
        label: String,
        ttl_s: Option<f64>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    ApplyManualCommand {
        source: PrioritySource,
        command: Box<OutputCommand>,
        label: String,
        ttl_s: Option<f64>,
        restore_previous: bool,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    ClearLayer {
        source: PrioritySource,
    },
    /// Atomic Panic Reset (BUG-018 / CONCURRENCY-010): clears MOD_UDP/TELEMETRY/AUDIO_TRIGGER/MANUAL_LAB,
    /// stops live haptics & replay, cancels pending Easy re-arms, forces L2/R2=Off & motors=(0,0).
    DisarmTriggers {
        reply: Option<oneshot::Sender<()>>,
    },
    ApplyRecipeCode {
        code: String,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    SetEasyPreset {
        preset: EasyPresetId,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    SetEasyState {
        state: EasyModeState,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    CycleEasyPreset {
        reply: Option<oneshot::Sender<Result<EasyPresetId, CoreError>>>,
    },
    TriggerPlayground {
        sensation: PlaygroundSensation,
        reply: Option<oneshot::Sender<PlaygroundOutcome>>,
    },
    SetManualPause {
        paused: bool,
    },
    SetAutoYield {
        enabled: bool,
    },
    ReconnectHardware {
        prefer_mock: bool,
        wire_mode: ConnectionMode,
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
    },
    RefreshMultiPad,
    SimulateMockInput {
        patch: SimulatedInputPatch,
    },
    UpdateHapticsConfig {
        config: Box<HapticsConfig>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    UpdateMicDspConfig {
        config: MicDspConfig,
        reply: Option<oneshot::Sender<Result<MicDspTelemetry, CoreError>>>,
    },
    StartHaptics {
        mode: LiveSinkMode,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    StopHaptics,
    SetManualAudioPid {
        pid: Option<u32>,
        mode: ProcessLoopbackMode,
    },
    ClearDeniedAudioPids,
    UpdateAudioTriggerConfig {
        config: AudioTriggerConfig,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    UpdateDetentsConfig {
        config: TriggerDetentsConfig,
    },
    UpdateReactiveConfig {
        config: ReactiveTriggerConfig,
    },
    SetLedMode {
        mode: DynamicLightbarMode,
        rgb: Option<[u8; 3]>,
    },
    StartRecording {
        name: String,
    },
    StopRecording {
        reply: Option<oneshot::Sender<TriggerRecording>>,
    },
    StartReplay {
        recording: Option<TriggerRecording>,
    },
    StopReplay,
    ClearWiretap,
    RunActuatorBench {
        step: ActuatorBenchStep,
    },
    ResetHealthBench,
    ExportHealthPassport {
        reply: oneshot::Sender<HealthPassport>,
    },
    ExportConfigBackup {
        reply: oneshot::Sender<Result<String, CoreError>>,
    },
    PreviewConfigBackup {
        json: String,
        mode: BackupImportMode,
        reply: oneshot::Sender<Result<BackupImportDiff, CoreError>>,
    },
    ImportConfigBackup {
        json: String,
        mode: BackupImportMode,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    SelectPadSlot {
        slot: PadSlotId,
    },
    SetSystemVolume {
        level: f32,
    },
    SetSystemMute {
        muted: bool,
    },
    SetControllerAudio {
        speaker: Option<u8>,
        headphone: Option<u8>,
        mic: Option<u8>,
        mic_muted: Option<bool>,
        led_brightness: Option<u8>,
    },
    SetOverlayRuntimeState {
        running: bool,
        port: u16,
    },
    SetExternalServiceFlags {
        dsu_running: Option<bool>,
        dsx_running: Option<bool>,
        telemetry_source: Option<Option<String>>,
    },
    StartDsu {
        port: u16,
        reply: Option<oneshot::Sender<Result<u16, CoreError>>>,
    },
    StopDsu,
    SetDsuFilters {
        drift_calibration: bool,
        one_euro_filter: bool,
    },
    SetDsuFilterConfig {
        config: ImuFilterConfig,
    },
    StartGyroTare,
    ClearGyroTare,
    StartDsx {
        port: u16,
        reply: Option<oneshot::Sender<Result<u16, CoreError>>>,
    },
    StopDsx,
    SetDsxTtl {
        ttl_seconds: f64,
    },
    SendDsxTestPacket {
        packet_json: String,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    StartTelemetry {
        source: TelemetrySource,
        port_override: Option<u16>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    StopTelemetry,
    InjectTelemetryFrame {
        frame: TelemetryFrame,
    },
    UpdateSettings {
        settings: Box<AppSettings>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    NotifyPowerEvent {
        event: PowerEvent,
        reply: Option<oneshot::Sender<()>>,
    },
    RunChannelTest {
        target: ChannelTestTarget,
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
    },
    DisconnectBluetooth {
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
    },
    SetHapticLpf(bool),
    SaveCurrentToProfile {
        profile_id: String,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    PreviewModBundle {
        mod_id: String,
        reply: oneshot::Sender<Result<ModInstallPlan, CoreError>>,
    },
    InstallModBundle {
        mod_id: String,
        game_id: String,
        game_dir: PathBuf,
        reply: Option<oneshot::Sender<Result<BundleInstallReport, CoreError>>>,
    },
    HotplugTriggered {
        event: HotplugEvent,
    },
    Shutdown,
}

impl EngineCommand {
    /// Returns `true` for safety-critical control commands routed over the high-priority
    /// channel so UDP telemetry/DSX floods can never drop Panic Reset, OS power suspend, or Shutdown.
    pub(crate) fn is_safety_priority(&self) -> bool {
        matches!(
            self,
            Self::DisarmTriggers { .. } | Self::NotifyPowerEvent { .. } | Self::Shutdown
        )
    }
}
