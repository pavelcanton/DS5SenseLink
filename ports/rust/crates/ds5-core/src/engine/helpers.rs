//! Pure stateless Engine helpers (recipe decoding, BT haptics sink adapter, initial snapshot).

use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use ds5_audio::{
    AudioError, BtHapticsSink, LiveHapticsStatus, MicDspConfig, MicDspProcessor, MicDspTelemetry,
};
use ds5_mods::{DsxServerCallbacks, DsxUdpServer, decode_dsx_packet};
use ds5_protocol::constants::{LedBrightness, MuteLedMode};
use ds5_protocol::hardware::decode_edge_telemetry;
use ds5_protocol::recipes::decode_recipe;
use ds5_protocol::reports::{InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_telemetry::{TelemetryFrame, telemetry_to_output_command};
use ds5_transport::{ConnectionMode, ControllerTransport};
use tokio::sync::{mpsc, watch};

use crate::arbiter::{CommandArbiter, PrioritySource, ResolvedArbitration};
use crate::automation::{PowerAction, YieldState};
use crate::config::{
    AppSettings, AutoChainRule, EasyModeState, MAX_CONFIG_BYTES, quarantine_corrupt_file,
    read_bounded_json_file, sweep_stale_tmp_files,
};
use crate::device_fx::{DynamicLightbarMode, LedEffectsEngine, MultiPadManager, PadSlotId};
use crate::engine::gyro_tare::{TareStepOutcome, device_tare_key};
use crate::error::CoreError;
use crate::hardware_deck::HardwareDeckState;
use crate::health_bench::{HealthBench, HealthPassport, PassportDeviceMeta};
use crate::pnp_runtime::{WiretapBuffer, parse_board_revision_from_device};
use crate::profiles::ProfileConfig;
use crate::snapshot::{EngineCommand, EngineSnapshot};
use crate::trigger_fx::{AudioTriggerConfig, ReactiveTriggerConfig, TriggerDetentsConfig};

pub(super) struct TransportBtSink {
    pub(super) transport: Arc<dyn ControllerTransport>,
}

impl BtHapticsSink for TransportBtSink {
    fn send_bt_tlv(&mut self, payload: &[u8; 64]) -> Result<(), AudioError> {
        self.transport
            .send_bt_haptics(payload)
            .map(|_| ())
            .map_err(|e| AudioError::Wasapi(e.to_string()))
    }
}

pub(super) fn input_meaningfully_changed(prev: &InputState, next: &InputState) -> bool {
    let mut normalized = next.clone();
    normalized.seq = prev.seq;
    normalized.sensor_timestamp = prev.sensor_timestamp;
    &normalized != prev
}

pub(super) struct PowerLedContext<'a> {
    pub(super) yield_disarm: bool,
    pub(super) power_action: PowerAction,
    pub(super) settings: &'a AppSettings,
    pub(super) mode: ConnectionMode,
    pub(super) input: &'a InputState,
    pub(super) led_fx: &'a LedEffectsEngine,
    pub(super) vcm_peak: f32,
    pub(super) now_s: f64,
}

pub(super) fn apply_power_and_led_overrides(cmd: &mut OutputCommand, ctx: &PowerLedContext<'_>) {
    if ctx.yield_disarm || ctx.power_action == PowerAction::IdleDisarm {
        cmd.left_trigger = Some(TriggerEffect::off());
        cmd.right_trigger = Some(TriggerEffect::off());
        cmd.motor_left = 0;
        cmd.motor_right = 0;
        cmd.enable_rumble = false;
    }
    let eco_active = ctx.settings.eco_battery_enabled
        && ctx.mode == ConnectionMode::Bluetooth
        && ctx.input.battery_percent <= ctx.settings.eco_battery_threshold_pct;
    if ctx.power_action == PowerAction::DimLeds
        || ctx.power_action == PowerAction::IdleDisarm
        || eco_active
    {
        cmd.led_brightness = LedBrightness::Low;
        cmd.explicit_led_brightness = true;
        if eco_active {
            cmd.motor_power_reduction = Some(0x33);
        }
    } else if ctx.led_fx.mode() != DynamicLightbarMode::Static {
        cmd.lightbar_rgb = Some(ctx.led_fx.compute_rgb(ctx.input, ctx.vcm_peak, ctx.now_s));
    } else if ctx.settings.battery_led_indicator {
        let pct = ctx.input.battery_percent;
        cmd.lightbar_rgb = Some(if pct >= 60 {
            [16, 185, 129]
        } else if pct >= 25 {
            [245, 158, 11]
        } else {
            [239, 68, 68]
        });
    }
}

pub(super) fn build_disarm_output_command() -> OutputCommand {
    let mut off = OutputCommand::new();
    off.left_trigger = Some(TriggerEffect::off());
    off.right_trigger = Some(TriggerEffect::off());
    off.motor_left = 0;
    off.motor_right = 0;
    off.enable_rumble = true;
    off
}

pub(super) fn sweep_startup_tmp_files(data_dir: Option<&Path>) {
    if let Some(dir) = data_dir {
        sweep_stale_tmp_files(dir);
        sweep_stale_tmp_files(&dir.join("catalogs"));
        sweep_stale_tmp_files(&dir.join("profiles"));
    }
}

pub(super) fn load_or_quarantine_settings(settings_path: Option<&Path>) -> AppSettings {
    match settings_path {
        Some(p)
            if ds5_safety::reparse::refuse_symlink_or_reparse(p).is_ok()
                && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) =>
        {
            match read_bounded_json_file(p, MAX_CONFIG_BYTES) {
            Ok(txt) => match AppSettings::parse_tolerant(&txt) {
                Ok(parsed) => parsed,
                Err(_) => {
                    quarantine_corrupt_file(p);
                    AppSettings::default()
                }
            },
            Err(CoreError::InvalidInput(_)) => {
                quarantine_corrupt_file(p);
                AppSettings::default()
            }
            Err(_) => AppSettings::default(),
        }
        },
        _ => AppSettings::default(),
    }
}

pub(super) fn export_transport_health_passport(
    health: &HealthBench,
    transport: &dyn ControllerTransport,
    battery_percent: u8,
) -> HealthPassport {
    let dev = transport.device_info();
    let jitter = transport.jitter_snapshot();
    let dongle = transport.ds5_dongle_snapshot();
    health.build_passport_with_meta(
        PassportDeviceMeta {
            model: &dev.product_name,
            connection_mode: dev.connection_mode.as_str(),
            is_edge: dev.is_edge,
            is_ds5_dongle: dev.is_ds5_dongle || dongle.detected,
            firmware_version: dev.firmware_version.as_deref(),
            battery_percent,
        },
        &jitter,
    )
}

pub(super) fn send_or_apply_dsx_test_packet(
    dsx_server: &DsxUdpServer,
    arbiter: &mut CommandArbiter,
    wiretap: &WiretapBuffer,
    dsx_ttl_seconds: f64,
    packet_json: &str,
    now_s: f64,
    now_ms: u64,
) -> Result<(), CoreError> {
    let dsx_st = dsx_server.status();
    if dsx_st.running && dsx_st.bound_port > 0 {
        return UdpSocket::bind("127.0.0.1:0")
            .and_then(|sock| {
                sock.send_to(
                    packet_json.as_bytes(),
                    format!("127.0.0.1:{}", dsx_st.bound_port),
                )
            })
            .map(|_| ())
            .map_err(|e| CoreError::Storage(format!("DSX loopback test send: {e}")));
    }
    let decoded = decode_dsx_packet(packet_json.as_bytes())
        .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
    if decoded.reset_to_user {
        arbiter.clear_layer(PrioritySource::ModUdp);
    }
    if let Some(cmd) = decoded.command {
        let ttl = if dsx_ttl_seconds > 0.0 {
            Some(dsx_ttl_seconds)
        } else {
            None
        };
        let _ = arbiter.set_layer(PrioritySource::ModUdp, cmd, "dsx_test", ttl, false, now_s);
    }
    wiretap.push(
        now_ms,
        "dsx",
        "DSX direct test packet",
        &format!(
            "instr={} blocked={}",
            decoded.instruction_count, decoded.blocked_opcodes
        ),
    );
    Ok(())
}

pub(super) fn record_tare_outcome(
    outcome: TareStepOutcome,
    dsu_server: &ds5_telemetry::DsuServer,
    transport: &dyn ControllerTransport,
    settings: &mut AppSettings,
    wiretap: &WiretapBuffer,
    last_error: &mut Option<String>,
    now_ms: u64,
) -> bool {
    match outcome {
        TareStepOutcome::Completed {
            bias_dps,
            stddev_dps,
        } => {
            dsu_server.set_slot_gyro_tare(0, bias_dps);
            let key = device_tare_key(&transport.device_info());
            settings.gyro_tare_by_device.insert(key, bias_dps);
            wiretap.push(
                now_ms,
                "imu",
                "Desk-stillness gyro tare complete",
                &format!(
                    "bias=({:.3},{:.3},{:.3}) deg/s sd={:.3}",
                    bias_dps[0], bias_dps[1], bias_dps[2], stddev_dps
                ),
            );
            true
        }
        TareStepOutcome::Failed(reason) => {
            *last_error = Some(ds5_safety::pii::scrub_pii(&reason));
            wiretap.push(now_ms, "imu", "Gyro tare rejected", &reason);
            false
        }
        TareStepOutcome::Idle | TareStepOutcome::Collecting { .. } => false,
    }
}

pub(super) fn format_tx_hex(raw: &[u8]) -> String {
    raw.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Validates `config`, constructs `MicDspProcessor`, and executes `process_in_place` on a
/// deterministic 50 ms 440 Hz reference speech frame so `EngineSnapshot::mic_dsp_telemetry`
/// always reflects live DSP gate/HPF/boost metrics (W5-1-F01).
pub(super) fn evaluate_mic_dsp_config(config: &MicDspConfig) -> Result<MicDspTelemetry, CoreError> {
    let mut proc = MicDspProcessor::new(config.clone())?;
    let sr = f64::from(config.sample_rate.max(8_000));
    let n = ((sr * 0.05).round() as usize).clamp(128, 4_800);
    let mut samples = Vec::with_capacity(n);
    for i in 0..n {
        let t = (i as f64) / sr;
        // 440 Hz speech-band probe @ -24 dBFS (~0.063 linear)
        samples.push((0.063 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()) as f32);
    }
    Ok(proc.process_in_place(&mut samples))
}

pub(super) fn push_tx_wiretap(
    tap: &WiretapBuffer,
    now_ms: u64,
    tx_count: u64,
    resolved: &ResolvedArbitration,
    raw_len: usize,
) {
    tap.push(
        now_ms,
        "hid_tx",
        &format!(
            "TX #{tx_count} [{} / {}]",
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
            raw_len
        ),
    );
}

pub(super) fn build_dsx_callbacks(
    cmd_tx: &mpsc::Sender<EngineCommand>,
    snap_rx: watch::Receiver<Arc<EngineSnapshot>>,
    tap: WiretapBuffer,
    started: Instant,
) -> DsxServerCallbacks {
    let tx_cmd = cmd_tx.clone();
    let tx_reset = cmd_tx.clone();
    DsxServerCallbacks {
        on_command: Arc::new(move |out_cmd, ttl| {
            let _ = tx_cmd.try_send(EngineCommand::ApplyManualCommand {
                source: PrioritySource::ModUdp,
                command: Box::new(out_cmd),
                label: "dsx_udp".to_string(),
                ttl_s: ttl,
                restore_previous: false,
                reply: None,
            });
        }),
        on_reset: Arc::new(move || {
            let _ = tx_reset.try_send(EngineCommand::ClearLayer {
                source: PrioritySource::ModUdp,
            });
        }),
        status_provider: Arc::new(move || {
            let s = snap_rx.borrow();
            (
                s.connected,
                s.input.battery_percent,
                s.device.connection_mode == ConnectionMode::Bluetooth,
            )
        }),
        wiretap: Some(Arc::new(move |ev| {
            let detail = if !ev.errors.is_empty() {
                format!("err={}", ev.errors.join("; "))
            } else {
                format!(
                    "instr={} blocked={} reset={} status={} wav={}",
                    ev.instruction_count,
                    ev.blocked_opcodes,
                    ev.reset_to_user,
                    ev.status_requested,
                    ev.has_wav_audio
                )
            };
            tap.push(
                started.elapsed().as_millis() as u64,
                "dsx",
                if ev.blocked_opcodes > 0 {
                    "DSX UDP packet (firewall blocked)"
                } else {
                    "DSX UDP packet"
                },
                &detail,
            );
        })),
    }
}

pub(super) fn build_telemetry_callback(
    tx_frame: mpsc::Sender<EngineCommand>,
    paused_ttl_s: f64,
) -> Arc<dyn Fn(TelemetryFrame) + Send + Sync> {
    Arc::new(move |frame| {
        let cmd = telemetry_to_output_command(&frame);
        // BUG-015: ALWAYS attach a finite TTL (even when paused / !is_race_on)
        // so stopping or exiting a racing game cleanly expires the TELEMETRY layer.
        let label = if frame.is_race_on {
            format!("telemetry:{}", frame.source.as_str())
        } else {
            format!("telemetry:{}:paused", frame.source.as_str())
        };
        let _ = tx_frame.try_send(EngineCommand::ApplyManualCommand {
            source: PrioritySource::Telemetry,
            command: Box::new(cmd),
            label,
            ttl_s: Some(paused_ttl_s),
            restore_previous: false,
            reply: None,
        });
    })
}

pub(super) fn decode_recipe_to_output(code: &str) -> Result<(String, OutputCommand), CoreError> {
    let recipe = decode_recipe(code)?;
    let mut out = OutputCommand::new();
    out.left_trigger = Some(recipe.left_trigger);
    out.right_trigger = Some(recipe.right_trigger);
    out.lightbar_rgb = Some(recipe.lightbar_rgb);
    out.player_leds = Some(recipe.player_leds);
    out.mute_led = Some(match recipe.mute_led {
        1 => MuteLedMode::On,
        2 => MuteLedMode::Pulse,
        _ => MuteLedMode::Off,
    });
    out.preserve_audio_haptics = Some(recipe.preserve_audio_haptics);
    if let Some(&v) = recipe.extras.get("speaker_volume") {
        out.speaker_volume = u8::try_from(v).ok();
    }
    if let Some(&v) = recipe.extras.get("headphone_volume") {
        out.headphone_volume = u8::try_from(v).ok();
    }
    if let Some(&v) = recipe.extras.get("mic_volume") {
        out.mic_volume = u8::try_from(v).ok();
    }
    if let Some(&v) = recipe.extras.get("led_brightness") {
        out.led_brightness = match v {
            1 => LedBrightness::Medium,
            2 => LedBrightness::Low,
            _ => LedBrightness::High,
        };
        out.explicit_led_brightness = true;
    }
    out.allow_unofficial_triggers = out
        .left_trigger
        .as_ref()
        .is_some_and(|t| t.mode.is_unofficial())
        || out
            .right_trigger
            .as_ref()
            .is_some_and(|t| t.mode.is_unofficial());
    Ok((recipe.name, out))
}

pub(super) struct InitSnapshotParts<'a> {
    pub(super) transport: &'a dyn ControllerTransport,
    pub(super) initial_resolved: &'a ResolvedArbitration,
    pub(super) selected_profile_id: &'a str,
    pub(super) profiles: Vec<ProfileConfig>,
    pub(super) auto_chains: Vec<AutoChainRule>,
    pub(super) led_base_rgb: [u8; 3],
    pub(super) yield_state: YieldState,
    pub(super) easy_mode: EasyModeState,
    pub(super) settings: AppSettings,
    pub(super) haptics_status: LiveHapticsStatus,
    pub(super) a2t_config: AudioTriggerConfig,
    pub(super) detents_config: TriggerDetentsConfig,
    pub(super) reactive_config: ReactiveTriggerConfig,
    pub(super) hardware_deck: HardwareDeckState,
    pub(super) gyro_tare_bias_dps: [f64; 3],
}

pub(super) fn build_initial_snapshot(p: InitSnapshotParts<'_>) -> EngineSnapshot {
    let dev_info = p.transport.device_info();
    let profile_ids = p.profiles.iter().map(|pr| pr.id.clone()).collect();
    let overlay_port = p.settings.overlay_port;
    let mic_dsp_config = p.settings.mic_dsp.clone();
    let mic_dsp_telemetry = evaluate_mic_dsp_config(&mic_dsp_config).unwrap_or_default();
    EngineSnapshot {
        running: true,
        connected: p.transport.is_connected(),
        hid_open_blocked: p.transport.is_hid_open_blocked(),
        board_revision: parse_board_revision_from_device(&dev_info),
        ds5_dongle: p.transport.ds5_dongle_snapshot(),
        edge_telemetry: decode_edge_telemetry(&InputState::default(), dev_info.pid),
        device: dev_info,
        input: InputState::default(),
        jitter: p.transport.jitter_snapshot(),
        active_source: p.initial_resolved.active_source,
        active_label: p.initial_resolved.label.clone(),
        active_layers: p.initial_resolved.active_layers.clone(),
        left_trigger: p
            .initial_resolved
            .command
            .left_trigger
            .clone()
            .unwrap_or_else(TriggerEffect::off),
        right_trigger: p
            .initial_resolved
            .command
            .right_trigger
            .clone()
            .unwrap_or_else(TriggerEffect::off),
        motor_left: 0,
        motor_right: 0,
        r2_deferred: false,
        l2_deferred: false,
        selected_profile_id: p.selected_profile_id.to_string(),
        profile_ids,
        profiles: p.profiles,
        auto_chains: p.auto_chains,
        lightbar_rgb: p.led_base_rgb,
        led_mode: DynamicLightbarMode::Static,
        led_base_rgb: p.led_base_rgb,
        tx_count: 0,
        last_tx_hex: String::new(),
        detected_game: None,
        running_exes: Vec::new(),
        yield_state: p.yield_state,
        power_action: PowerAction::Normal,
        easy_mode: p.easy_mode,
        settings: p.settings,
        haptics_status: p.haptics_status,
        mic_dsp_config,
        mic_dsp_telemetry,
        manual_audio_pid: None,
        vcm_history: Vec::new(),
        a2t_history: Vec::new(),
        a2t_config: p.a2t_config,
        a2t_ema_floor: 0.0,
        a2t_fire_count: 0,
        detents_config: p.detents_config,
        reactive_config: p.reactive_config,
        reactive_ads_active: false,
        deck_shift_active: false,
        health: HealthBench::default().summary(),
        hardware_deck: p.hardware_deck,
        active_slot: PadSlotId::P1,
        pad_slots: MultiPadManager::default().statuses(),
        overlay_running: false,
        overlay_port,
        dsu_running: false,
        dsu_bound_port: 0,
        dsu_clients: 0,
        gyro_tare_active: false,
        gyro_tare_progress: 0.0,
        gyro_tare_bias_dps: p.gyro_tare_bias_dps,
        dsx_running: false,
        dsx_bound_port: 0,
        dsx_packets_rx: 0,
        dsx_packets_rejected: 0,
        dsx_blocked_opcodes: 0,
        dsx_rate_limited: 0,
        wiretap: Vec::new(),
        telemetry_source: None,
        telemetry_frame: None,
        telemetry_speed_kmh: 0.0,
        telemetry_rpm: 0.0,
        imu_euler_deg: [0.0; 3],
        recording_active: false,
        recording_events: 0,
        replaying_active: false,
        has_last_recording: false,
        last_error: None,
    }
}
