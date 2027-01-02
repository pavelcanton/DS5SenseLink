//! Pure Engine leaf helpers: Eco/Dim transition unlatching (`PROTO-024`), zero-alloc hex formatting
//! (`PERF-003`), 192 kHz lookahead-aware Mic DSP probe (`MATH-021`), full DSB1/DSB2 recipe decoder
//! (`PROTO-010`), incremental DSX merge (`PROTO-014`), and bounded DSX WAV audio sink (`PROTO-017`).

use std::net::UdpSocket;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Instant;

use ds5_audio::wav_guard::{MAX_WAV_RESAMPLED_FRAMES, decode_wav_to_48k_stereo};
use ds5_audio::{
    AudioError, BtHapticsSink, HapticsConfig, HapticsMode, LiveHapticsStatus, LiveHapticsWorker,
    LiveSinkMode, LiveStreamFactory, MAX_VCM_BURST_FRAMES, MicDspConfig, MicDspProcessor,
    MicDspTelemetry,
};
use ds5_mods::{DsxAudioSink, DsxServerCallbacks, DsxUdpServer, decode_dsx_packet};
use ds5_protocol::constants::{LedBrightness, MuteLedMode};
use ds5_protocol::hardware::{PlayerLedLayout, decode_edge_telemetry};
use ds5_protocol::recipes::decode_recipe;
use ds5_protocol::reports::{BatteryStatus, InputState, OutputCommand};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, trigger_preset};
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{TelemetryFrame, telemetry_to_output_command};
use ds5_transport::{ConnectionMode, ControllerTransport, DeviceInfo, JitterSnapshot};
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use crate::arbiter::{CommandArbiter, PrioritySource, ResolvedArbitration};
use crate::automation::{PowerAction, YieldState};
use crate::config::{
    AppSettings, AutoChainRule, BoundedReadOutcome, EasyModeState, MAX_CONFIG_BYTES,
    import_legacy_user_scan_dirs, read_bounded_json_classified, sweep_stale_tmp_files,
    try_quarantine_corrupt_file,
};
use crate::device_fx::{
    DynamicLightbarMode, LedEffectsEngine, MultiPadManager, PadSlotId,
    battery_percent_to_fuel_bar,
};
use crate::error::CoreError;
use crate::hardware_deck::HardwareDeckState;
use crate::health_bench::{HealthBench, HealthPassport, PassportDeviceMeta};
use crate::pnp_runtime::{PnpActions, WiretapBuffer, parse_board_revision_from_device};
use crate::profiles::ProfileConfig;
use crate::snapshot::{EngineCommand, EngineSnapshot, SharedList};
use crate::trigger_fx::{AudioTriggerConfig, ReactiveTriggerConfig, TriggerDetentsConfig};

use super::vcm_jobs::{InternalBgEvent, unpark_actor};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub(super) struct HapticsLaunchPrep {
    pub(super) effective_mode: LiveSinkMode,
    pub(super) is_mock: bool,
    pub(super) bt_sink: Option<Box<dyn BtHapticsSink>>,
    pub(super) custom_factory: Option<Box<dyn LiveStreamFactory>>,
}

pub(super) struct PassportHardwareSnapshot {
    pub(super) device: DeviceInfo,
    pub(super) jitter: JitterSnapshot,
    pub(super) dongle_detected: bool,
    pub(super) battery_percent: u8,
}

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

/// Returns `true` when any user-visible controller input or device status field changed
/// (sticks, L2/R2 triggers, trigger feedback, buttons, D-pad, touchpad, battery, audio/USB flags),
/// ignoring high-frequency raw IMU/temperature thermal noise and packet sequence counters.
pub(super) fn input_controls_changed(prev: &InputState, next: &InputState) -> bool {
    let mut normalized = next.clone();
    normalized.seq = prev.seq;
    normalized.sensor_timestamp = prev.sensor_timestamp;
    normalized.gyro = prev.gyro;
    normalized.accel = prev.accel;
    normalized.temperature = prev.temperature;
    &normalized != prev
}

/// Tracks prior Eco/Dim hardware state across ticks so exiting Eco/Dim explicitly sends
/// `motor_power_reduction = Some(0x00)` and `LedBrightness::High` (`PROTO-024`).
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct PowerLedState {
    was_eco_active: bool,
    was_dim_active: bool,
    pending_eco_exit: bool,
    pending_dim_exit: bool,
}

impl PowerLedState {
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(super) fn on_wire_sent(&mut self) {
        self.pending_eco_exit = false;
        self.pending_dim_exit = false;
    }
}

pub(super) struct PowerLedContext<'a> {
    pub(super) connected: bool,
    pub(super) yield_paused: bool,
    pub(super) yield_disarm: bool,
    pub(super) power_action: PowerAction,
    pub(super) settings: &'a AppSettings,
    pub(super) easy_eco_active: bool,
    pub(super) mode: ConnectionMode,
    pub(super) player_led_layout: Option<PlayerLedLayout>,
    pub(super) input: &'a InputState,
    pub(super) led_fx: &'a mut LedEffectsEngine,
    pub(super) vcm_peak: f32,
    pub(super) now_s: f64,
}

pub(super) fn apply_power_and_led_overrides(
    cmd: &mut OutputCommand,
    ctx: &mut PowerLedContext<'_>,
    state: &mut PowerLedState,
) {
    if ctx.yield_disarm || ctx.power_action == PowerAction::IdleDisarm {
        cmd.left_trigger = Some(TriggerEffect::off());
        cmd.right_trigger = Some(TriggerEffect::off());
        cmd.motor_left = 0;
        cmd.motor_right = 0;
        cmd.enable_rumble = false;
    }

    // PROTO-024: Decouple lightbar RGB updates (DynamicLightbarMode & battery_led_indicator)
    // from Dim/Eco brightness & motor-reduction overrides so low-battery red RGB still renders during Eco!
    if ctx.led_fx.mode() != DynamicLightbarMode::Static {
        cmd.lightbar_rgb = Some(ctx.led_fx.evaluate_transport(
            ctx.input,
            ctx.vcm_peak,
            ctx.mode,
            ctx.now_s,
        ));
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

    // BUG-019: Restrict BT battery eco throttling strictly to Discharging battery states.
    let battery_eco = ctx.settings.eco_battery_enabled
        && ctx.mode == ConnectionMode::Bluetooth
        && ctx.input.battery_status == BatteryStatus::Discharging
        && ctx.input.battery_percent <= ctx.settings.eco_battery_threshold_pct;
    let eco_active = battery_eco || ctx.easy_eco_active;
    let dim_active = matches!(
        ctx.power_action,
        PowerAction::DimLeds | PowerAction::IdleDisarm
    ) || eco_active;

    if state.was_eco_active && !eco_active {
        state.pending_eco_exit = true;
    } else if eco_active {
        state.pending_eco_exit = false;
    }
    state.was_eco_active = eco_active;

    if state.was_dim_active && !dim_active {
        state.pending_dim_exit = true;
    } else if dim_active {
        state.pending_dim_exit = false;
    }
    state.was_dim_active = dim_active;

    if eco_active {
        cmd.motor_power_reduction = Some(0x33);
    } else if state.pending_eco_exit && cmd.motor_power_reduction.is_none() {
        cmd.motor_power_reduction = Some(0x00);
    }

    if dim_active {
        cmd.led_brightness = LedBrightness::Low;
        cmd.explicit_led_brightness = true;
    } else if state.pending_dim_exit && !cmd.explicit_led_brightness {
        cmd.led_brightness = LedBrightness::High;
        cmd.explicit_led_brightness = true;
    }

    // 5-LED Battery Fuel Bar (player_leds): active only when enabled, connected, not yielded,
    // and not in PowerGuardian dim/sleep states.
    if ctx.settings.battery_player_leds
        && ctx.connected
        && !ctx.yield_paused
        && !ctx.yield_disarm
        && ctx.power_action == PowerAction::Normal
    {
        cmd.player_leds = Some(battery_percent_to_fuel_bar(
            ctx.input.battery_percent,
            ctx.player_led_layout,
        ));
    }
}

pub(super) fn build_disarm_output_command() -> OutputCommand {
    let mut off = OutputCommand::new();
    off.left_trigger = Some(TriggerEffect::off());
    off.right_trigger = Some(TriggerEffect::off());
    off.motor_left = 0;
    off.motor_right = 0;
    off.enable_rumble = true;
    off.allow_unofficial_triggers = false;
    off
}

pub(super) fn sweep_startup_tmp_files(data_dir: Option<&Path>) {
    if let Some(dir) = data_dir {
        sweep_stale_tmp_files(dir);
        sweep_stale_tmp_files(&dir.join("catalogs"));
        sweep_stale_tmp_files(&dir.join("profiles"));
    }
}

/// Loads `settings.json`, quarantining corrupt/invalid files while returning `locked_on_load = true`
/// when `settings.json` exists on disk and could not be read due to a transient `WinError 32` lock
/// (`BUG-016` / `SEC-013`).
pub(super) fn load_or_quarantine_settings(settings_path: Option<&Path>) -> (AppSettings, bool) {
    let Some(p) = settings_path else {
        return (AppSettings::default(), false);
    };
    let (mut settings, locked) = match read_bounded_json_classified(p, MAX_CONFIG_BYTES) {
        BoundedReadOutcome::NotFound => (AppSettings::default(), false),
        BoundedReadOutcome::LockedOrIo(_) | BoundedReadOutcome::RefusedSafety => {
            (AppSettings::default(), true)
        }
        BoundedReadOutcome::Corrupt(_) => {
            let _ = try_quarantine_corrupt_file(p);
            (AppSettings::default(), false)
        }
        BoundedReadOutcome::Text(txt) => match AppSettings::parse_tolerant(&txt) {
            Ok(parsed) => (parsed, false),
            Err(_) => {
                let _ = try_quarantine_corrupt_file(p);
                (AppSettings::default(), false)
            }
        },
    };
    if !locked && let Some(data_dir) = p.parent() {
        import_legacy_user_scan_dirs(data_dir, &mut settings);
    }
    (settings, locked)
}

pub(super) fn build_health_passport(
    health: &HealthBench,
    hw: &PassportHardwareSnapshot,
) -> HealthPassport {
    health.build_passport_with_meta(
        PassportDeviceMeta {
            model: &hw.device.product_name,
            connection_mode: hw.device.connection_mode.as_str(),
            is_edge: hw.device.is_edge,
            is_ds5_dongle: hw.device.is_ds5_dongle || hw.dongle_detected,
            firmware_version: hw.device.firmware_version.as_deref(),
            battery_percent: hw.battery_percent,
        },
        &hw.jitter,
    )
}

pub(super) fn try_send_dsx_loopback(
    dsx_server: &DsxUdpServer,
    packet_json: &str,
) -> Result<bool, CoreError> {
    let dsx_st = dsx_server.status();
    if dsx_st.running && dsx_st.bound_port > 0 {
        UdpSocket::bind("127.0.0.1:0")
            .and_then(|sock| {
                sock.send_to(
                    packet_json.as_bytes(),
                    format!("127.0.0.1:{}", dsx_st.bound_port),
                )
            })
            .map(|_| true)
            .map_err(|e| CoreError::Storage(format!("DSX loopback test send: {e}")))
    } else {
        Ok(false)
    }
}

pub(super) fn apply_offline_dsx_test_packet(
    arbiter: &mut CommandArbiter,
    wiretap: &WiretapBuffer,
    dsx_ttl_seconds: f64,
    packet_json: &str,
    now_s: f64,
    now_ms: u64,
) -> Result<Option<Vec<(f32, f32)>>, CoreError> {
    let decoded = decode_dsx_packet(packet_json.as_bytes())
        .map_err(|e| CoreError::InvalidInput(e.to_string()))?;
    if !decoded.errors.is_empty() && decoded.applied_count == 0 {
        return Err(CoreError::InvalidInput(decoded.errors.join("; ")));
    }
    let wav_frames = if let Some(ref wav_bytes) = decoded.wav_audio {
        // PROTO-017: prevalidate & decode Type 10 WAV audio via wav_guard even on offline test packets.
        let (left_48k, right_48k) = decode_wav_to_48k_stereo(wav_bytes, MAX_WAV_RESAMPLED_FRAMES)?;
        let frames: Vec<(f32, f32)> = left_48k
            .into_iter()
            .zip(right_48k)
            .take(MAX_VCM_BURST_FRAMES)
            .collect();
        if frames.is_empty() { None } else { Some(frames) }
    } else {
        None
    };
    if decoded.reset_to_user {
        arbiter.clear_layer(PrioritySource::ModUdp);
    }
    if let Some(cmd) = decoded.command {
        let ttl = if dsx_ttl_seconds > 0.0 {
            Some(dsx_ttl_seconds)
        } else {
            None
        };
        // PROTO-014: merge incremental DSX test packets onto active non-expired MOD_UDP layer.
        arbiter.merge_layer(PrioritySource::ModUdp, cmd, "dsx_test", ttl, now_s)?;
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
    Ok(wav_frames)
}

/// Zero-allocation hex formatter reusing a pre-sized `String` scratch buffer (`PERF-003`).
pub(super) fn format_tx_hex_into(raw: &[u8], out: &mut String) {
    out.clear();
    if raw.is_empty() {
        return;
    }
    let needed = raw.len() * 3 - 1;
    if out.capacity() < needed {
        out.reserve(needed - out.capacity());
    }
    for (i, &b) in raw.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push(char::from(HEX_UPPER[(b >> 4) as usize]));
        out.push(char::from(HEX_UPPER[(b & 0x0F) as usize]));
    }
}

/// Validates `config`, warms up the lookahead delay line (`MATH-021`: supports up to 192 kHz &
/// 200 ms lookahead), and measures a 50 ms 440 Hz reference speech frame.
pub(super) fn evaluate_mic_dsp_config(config: &MicDspConfig) -> Result<MicDspTelemetry, CoreError> {
    config.validate()?;
    let mut proc = MicDspProcessor::new(config.clone())?;
    let sr = f64::from(config.sample_rate.max(8_000));
    let lookahead_s = (config.lookahead_ms.clamp(0.0, 200.0)) / 1000.0;
    let warmup_n = ((sr * lookahead_s).ceil() as usize).min(38_400);
    let window_n = ((sr * 0.050).round() as usize).clamp(256, 9_600);
    let omega = 2.0 * std::f64::consts::PI * 440.0 / sr;

    if warmup_n > 0 {
        let mut warmup = Vec::with_capacity(warmup_n);
        for i in 0..warmup_n {
            warmup.push((0.063 * (omega * (i as f64)).sin()) as f32);
        }
        let _ = proc.process_in_place(&mut warmup);
    }

    let mut samples = Vec::with_capacity(window_n);
    for i in 0..window_n {
        let idx = warmup_n + i;
        samples.push((0.063 * (omega * (idx as f64)).sin()) as f32);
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

pub(super) struct DsxWavSinkDeps {
    pub(super) haptics: Arc<LiveHapticsWorker>,
    pub(super) snap_rx: watch::Receiver<Arc<EngineSnapshot>>,
    pub(super) yield_paused: Arc<AtomicBool>,
    pub(super) panic_active: Arc<AtomicBool>,
    pub(super) internal_tx: mpsc::Sender<InternalBgEvent>,
    pub(super) actor_thread: Arc<OnceLock<thread::Thread>>,
    pub(super) tap: WiretapBuffer,
    pub(super) started: Instant,
}

/// Bounded off-tick-thread DSX Type 10 (`AudioPlayBase64`) WAV -> real VCM audio sink (`PROTO-017`):
/// - Decodes 8/16/24/32 PCM & 32f WAV via `ds5_audio::wav_guard` (capped <= 48,000 stereo 48 kHz frames)
/// - Drops immediately when `yield_state.paused`, Panic Reset active, or disconnected
/// - Mixes directly into `LiveHapticsWorker::push_vcm_burst` when Live Haptics is running
/// - Otherwise dispatches a bounded replace-latest standalone USB 4-ch or BT `0x32` VCM burst off-tick.
pub(super) fn build_dsx_wav_audio_sink(deps: DsxWavSinkDeps) -> DsxAudioSink {
    Arc::new(move |wav_bytes: Vec<u8>| {
        let (left_48k, right_48k) =
            decode_wav_to_48k_stereo(&wav_bytes, MAX_WAV_RESAMPLED_FRAMES)
                .map_err(|e| scrub_pii(&e.to_string()))?;

        let (snap_paused, snap_connected, snap_panic) = {
            let s = deps.snap_rx.borrow();
            (
                s.yield_state.paused,
                s.connected,
                s.active_label == "panic_reset",
            )
        };
        if deps.yield_paused.load(Ordering::Acquire)
            || deps.panic_active.load(Ordering::Acquire)
            || snap_paused
            || snap_panic
            || !snap_connected
        {
            return Err(
                "DSX WAV audio suppressed while yielding, panic-disarmed, or disconnected".into(),
            );
        }

        let frames: Vec<(f32, f32)> = left_48k
            .into_iter()
            .zip(right_48k)
            .take(MAX_VCM_BURST_FRAMES)
            .collect();
        if frames.is_empty() {
            return Ok(());
        }

        let mut peak_l = 0.0_f32;
        let mut peak_r = 0.0_f32;
        for &(l, r) in &frames {
            peak_l = peak_l.max(l.abs());
            peak_r = peak_r.max(r.abs());
        }
        let frame_count = frames.len();

        let hst = deps.haptics.status();
        let route = if hst.running && !hst.paused {
            deps.haptics.push_vcm_burst(frames);
            "live_vcm_mixin"
        } else {
            let _ = deps
                .internal_tx
                .try_send(InternalBgEvent::DispatchStandaloneVcmBurst { frames });
            "standalone_vcm_burst"
        };

        deps.tap.push(
            deps.started.elapsed().as_millis() as u64,
            "dsx_audio",
            "DSX AudioPlayBase64 WAV decoded",
            &format!(
                "route={route} frames_48k={frame_count} peak=({peak_l:.3},{peak_r:.3})"
            ),
        );
        unpark_actor(&deps.actor_thread);
        Ok(())
    })
}

pub(super) fn build_dsx_callbacks(
    bg_tx: &mpsc::Sender<EngineCommand>,
    snap_rx: watch::Receiver<Arc<EngineSnapshot>>,
    tap: WiretapBuffer,
    started: Instant,
) -> DsxServerCallbacks {
    let tx_cmd = bg_tx.clone();
    let tx_reset = bg_tx.clone();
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

pub(super) fn apply_injected_telemetry_frame(
    arbiter: &mut CommandArbiter,
    frame: &TelemetryFrame,
    wiretap: &WiretapBuffer,
    now_s: f64,
    now_ms: u64,
) {
    arbiter.clear_layer_if_prefix(PrioritySource::ManualLab, "panic_reset");
    arbiter.clear_layer_if_label(PrioritySource::ManualLab, "actuator_bench");
    let cmd = telemetry_to_output_command(frame);
    let label = if frame.is_race_on {
        format!("telemetry_sim:{}", frame.source.as_str())
    } else {
        format!("telemetry_sim:{}:paused", frame.source.as_str())
    };
    let detail = format!(
        "{:.0} km/h | {:.0} rpm | G{} | ABS={} TC={}",
        frame.speed_kmh, frame.rpm, frame.gear, frame.abs_active, frame.tc_active
    );
    let _ = arbiter.set_layer(PrioritySource::Telemetry, cmd, &label, Some(2.5), false, now_s);
    wiretap.push(now_ms, "telemetry", &label, &detail);
}

pub(super) fn build_telemetry_callback(
    bg_tx: mpsc::Sender<EngineCommand>,
    paused_ttl_s: f64,
) -> Arc<dyn Fn(TelemetryFrame) + Send + Sync> {
    Arc::new(move |frame| {
        let cmd = telemetry_to_output_command(&frame);
        let label = if frame.is_race_on {
            format!("telemetry:{}", frame.source.as_str())
        } else {
            format!("telemetry:{}:paused", frame.source.as_str())
        };
        let _ = bg_tx.try_send(EngineCommand::ApplyManualCommand {
            source: PrioritySource::Telemetry,
            command: Box::new(cmd),
            label,
            ttl_s: Some(paused_ttl_s),
            restore_previous: false,
            reply: None,
        });
    })
}

pub(super) struct ActiveServiceFlags {
    pub(super) manual_audio_pid: Option<u32>,
    pub(super) haptics_running: bool,
    pub(super) dsu_running: bool,
    pub(super) dsx_running: bool,
    pub(super) telemetry_active: bool,
}

#[derive(Default)]
pub(super) struct ChainServiceState {
    pub(super) active_rule_id: Option<String>,
    pub(super) started_haptics: bool,
    pub(super) started_dsu: bool,
    pub(super) started_dsx: bool,
    pub(super) user_stopped_haptics: Option<String>,
    pub(super) user_stopped_dsu: Option<String>,
    pub(super) user_stopped_dsx: Option<String>,
}

pub(super) struct ChainReconcileParams<'a> {
    pub(super) chain_rule: Option<&'a AutoChainRule>,
    pub(super) chain_pid: Option<u32>,
    pub(super) per_process_audio_follow: bool,
    pub(super) panic_active: bool,
    pub(super) yield_paused: bool,
    pub(super) svc: &'a ActiveServiceFlags,
}

pub(super) fn reconcile_chain_service_actions(
    st: &mut ChainServiceState,
    params: &ChainReconcileParams<'_>,
    pnp_actions: &mut PnpActions,
) {
    if let Some(rule) = params.chain_rule {
        if params.per_process_audio_follow
            && params.svc.manual_audio_pid.is_none()
            && !params.yield_paused
            && pnp_actions.audio_follow_pid.is_none()
            && let Some(pid) = params.chain_pid
        {
            pnp_actions.audio_follow_pid = Some(Some(pid));
        }

        apply_chain_toggle(
            rule.start_haptics,
            &rule.id,
            !params.yield_paused && !params.panic_active,
            params.svc.haptics_running,
            st.user_stopped_haptics.as_deref(),
            &mut st.started_haptics,
            &mut pnp_actions.start_haptics,
            &mut pnp_actions.stop_haptics,
        );
        apply_chain_toggle(
            rule.start_dsu,
            &rule.id,
            !params.yield_paused,
            params.svc.dsu_running,
            st.user_stopped_dsu.as_deref(),
            &mut st.started_dsu,
            &mut pnp_actions.start_dsu,
            &mut pnp_actions.stop_dsu,
        );
        apply_chain_toggle(
            rule.start_dsx,
            &rule.id,
            !params.yield_paused,
            params.svc.dsx_running,
            st.user_stopped_dsx.as_deref(),
            &mut st.started_dsx,
            &mut pnp_actions.start_dsx,
            &mut pnp_actions.stop_dsx,
        );
    } else {
        if st.started_haptics {
            st.started_haptics = false;
            if params.svc.haptics_running {
                pnp_actions.stop_haptics = true;
            }
        }
        if st.started_dsu {
            st.started_dsu = false;
            if params.svc.dsu_running {
                pnp_actions.stop_dsu = true;
            }
        }
        if st.started_dsx {
            st.started_dsx = false;
            if params.svc.dsx_running {
                pnp_actions.stop_dsx = true;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_chain_toggle(
    setting: Option<bool>,
    rule_id: &str,
    can_start: bool,
    currently_running: bool,
    user_stopped_for_rule: Option<&str>,
    started_flag: &mut bool,
    start_out: &mut bool,
    stop_out: &mut bool,
) {
    match setting {
        Some(true) => {
            *stop_out = false;
            let suppressed = user_stopped_for_rule == Some(rule_id);
            if can_start && !currently_running && !suppressed {
                *started_flag = true;
                *start_out = true;
            }
        }
        Some(false) => {
            *start_out = false;
            if *started_flag {
                *started_flag = false;
                if currently_running {
                    *stop_out = true;
                }
            }
        }
        None => {}
    }
}

/// Complete decoded DSB1/DSB2 recipe application payload (`PROTO-010`).
pub(super) struct DecodedRecipeApplication {
    pub(super) name: String,
    pub(super) command: OutputCommand,
    pub(super) lightbar_rgb: [u8; 3],
    pub(super) haptics_override: Option<Value>,
    pub(super) reactive_override: Option<Value>,
    pub(super) detents_override: Option<Value>,
    pub(super) led_mode_override: Option<DynamicLightbarMode>,
}

pub(super) fn map_profile_led_mode(raw: &str) -> Option<DynamicLightbarMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "static" => Some(DynamicLightbarMode::Static),
        "battery" | "charging_pulse" => Some(DynamicLightbarMode::Battery),
        "audio_pulse" | "audio_reactive" => Some(DynamicLightbarMode::AudioPulse),
        "trigger_heat" => Some(DynamicLightbarMode::TriggerHeat),
        "rainbow" => Some(DynamicLightbarMode::Rainbow),
        _ => None,
    }
}

pub(super) fn led_mode_to_profile_str(mode: DynamicLightbarMode) -> &'static str {
    match mode {
        DynamicLightbarMode::Static => "static",
        DynamicLightbarMode::Battery => "battery",
        DynamicLightbarMode::AudioPulse => "audio_pulse",
        DynamicLightbarMode::TriggerHeat => "trigger_heat",
        DynamicLightbarMode::Rainbow => "rainbow",
    }
}

pub(super) fn apply_hd_v2_override(base: &HapticsConfig, ov: &Value) -> Result<HapticsConfig, CoreError> {
    let Some(obj) = ov.as_object() else {
        return Ok(base.clone());
    };
    let mut cfg = base.clone();
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            "ch" | "crossover_hz" => {
                if let Some(f) = v.as_f64() {
                    cfg.crossover_hz = f;
                }
            }
            "hg" | "haptics_gain" => {
                if let Some(f) = v.as_f64() {
                    cfg.haptics_gain = f;
                }
            }
            "sp" | "speaker_passthrough_gain" => {
                if let Some(f) = v.as_f64() {
                    cfg.speaker_passthrough_gain = f;
                }
            }
            "rv" | "rumble_vcm_gain" => {
                if let Some(f) = v.as_f64() {
                    cfg.rumble_vcm_gain = f;
                }
            }
            "ae" | "audio_to_haptics_enabled" => {
                if let Some(b) = v.as_bool() {
                    cfg.audio_to_haptics_enabled = b;
                }
            }
            "re" | "rumble_to_vcm_enabled" => {
                if let Some(b) = v.as_bool() {
                    cfg.rumble_to_vcm_enabled = b;
                }
            }
            "hm" | "haptics_mode" => {
                if let Some(s) = v.as_str() {
                    cfg.haptics_mode = if s == "transient_center_duck" {
                        HapticsMode::TransientCenterDuck
                    } else {
                        HapticsMode::Standard
                    };
                }
            }
            "cd" | "center_duck_strength" => {
                if let Some(f) = v.as_f64() {
                    cfg.center_duck_strength = f;
                }
            }
            "tb" | "transient_boost" => {
                if let Some(f) = v.as_f64() {
                    cfg.transient_boost = f;
                }
            }
            _ => {}
        }
    }
    cfg.validate()?;
    Ok(cfg)
}

pub(super) fn apply_rt_v2_override(base: &ReactiveTriggerConfig, ov: &Value) -> ReactiveTriggerConfig {
    let Some(obj) = ov.as_object() else {
        return base.clone();
    };
    let mut cfg = base.clone();
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            "en" | "enabled" => {
                if let Some(b) = v.as_bool() {
                    cfg.enabled = b;
                }
            }
            "lt" | "ads_l2_threshold" => {
                if let Some(n) = v.as_u64() {
                    cfg.ads_l2_threshold = (n as u8).clamp(20, 250);
                }
            }
            "pr" | "armed_r2_preset" => {
                if let Some(s) = v.as_str()
                    && let Some(eff) = trigger_preset(s.trim())
                {
                    cfg.r2_ads_strength = eff.strength.clamp(1, 8);
                }
            }
            "dm" | "disarmed_r2_mode" => {
                if v.as_str() == Some("off") {
                    cfg.r2_hip_strength = 0;
                }
            }
            "iv" | "min_bt_interval_s" => {
                if let Some(f) = v.as_f64() {
                    cfg.min_bt_interval_s = f;
                }
            }
            _ => {}
        }
    }
    cfg
}

pub(super) fn apply_td_v2_override(base: &TriggerDetentsConfig, ov: &Value) -> TriggerDetentsConfig {
    let Some(obj) = ov.as_object() else {
        return base.clone();
    };
    let mut cfg = base.clone();
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        match k.as_str() {
            "en" | "enabled" => {
                if let Some(b) = v.as_bool() {
                    cfg.enabled = b;
                }
            }
            "dp" | "detent_positions" => {
                if let Some(arr) = v.as_array() {
                    cfg.stops = arr
                        .iter()
                        .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                }
            }
            "st" | "strength" => {
                if let Some(f) = v.as_f64() {
                    cfg.intensity = f as f32;
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Decodes a DSB1/DSB2 recipe code, mapping ALL 7 validated `OPTIONAL_MIXER_BOUNDS` keys AND
/// extracting validated DSB2 `v2_overrides` (`hd`, `rt`, `td`, `lm`, `PROTO-010`).
pub(super) fn decode_recipe_application(code: &str) -> Result<DecodedRecipeApplication, CoreError> {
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
    if let Some(&v) = recipe.extras.get("audio_control") {
        out.audio_control = u8::try_from(v).ok();
    }
    if let Some(&v) = recipe.extras.get("audio_control2") {
        out.audio_control2 = u8::try_from(v).ok();
    }
    if let Some(&v) = recipe.extras.get("motor_power_reduction") {
        out.motor_power_reduction = u8::try_from(v).ok();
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
    out.validate()?;

    let led_mode_override = recipe
        .v2_overrides
        .get("lm")
        .and_then(Value::as_str)
        .and_then(map_profile_led_mode);

    Ok(DecodedRecipeApplication {
        name: recipe.name,
        command: out,
        lightbar_rgb: recipe.lightbar_rgb,
        haptics_override: recipe.v2_overrides.get("hd").cloned(),
        reactive_override: recipe.v2_overrides.get("rt").cloned(),
        detents_override: recipe.v2_overrides.get("td").cloned(),
        led_mode_override,
    })
}

pub(super) struct InitSnapshotParts<'a> {
    pub(super) transport: &'a dyn ControllerTransport,
    pub(super) initial_resolved: &'a ResolvedArbitration,
    pub(super) selected_profile_id: &'a str,
    pub(super) profile_ids: SharedList<String>,
    pub(super) profiles: SharedList<ProfileConfig>,
    pub(super) auto_chains: SharedList<AutoChainRule>,
    pub(super) led_base_rgb: [u8; 3],
    pub(super) yield_state: YieldState,
    pub(super) easy_mode: EasyModeState,
    pub(super) settings: AppSettings,
    pub(super) haptics_status: LiveHapticsStatus,
    pub(super) mic_dsp_telemetry: MicDspTelemetry,
    pub(super) a2t_config: AudioTriggerConfig,
    pub(super) detents_config: TriggerDetentsConfig,
    pub(super) reactive_config: ReactiveTriggerConfig,
    pub(super) hardware_deck: HardwareDeckState,
    pub(super) gyro_tare_bias_dps: [f64; 3],
}

pub(super) fn build_initial_snapshot(p: InitSnapshotParts<'_>) -> EngineSnapshot {
    let dev_info = p.transport.device_info();
    let overlay_port = p.settings.overlay_port;
    let mic_dsp_config = p.settings.mic_dsp.clone();
    let battery_player_leds = p.settings.battery_player_leds;
    let battery_led_indicator = p.settings.battery_led_indicator;
    let eco_battery_threshold_pct = p.settings.eco_battery_threshold_pct;
    let bt_auto_off_minutes = p.settings.bt_auto_off_minutes;
    let haptic_lpf = p
        .initial_resolved
        .command
        .haptic_lpf
        .unwrap_or(p.settings.haptic_lpf);
    let player_leds = p.initial_resolved.command.player_leds.unwrap_or(0x04);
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
        profile_ids: p.profile_ids,
        profiles: p.profiles,
        auto_chains: p.auto_chains,
        lightbar_rgb: p.led_base_rgb,
        led_mode: DynamicLightbarMode::Static,
        led_base_rgb: p.led_base_rgb,
        tx_count: 0,
        last_tx_hex: String::new(),
        detected_game: None,
        running_exes: SharedList::default(),
        yield_state: p.yield_state,
        power_action: PowerAction::Normal,
        easy_mode: p.easy_mode,
        settings: p.settings,
        haptics_status: p.haptics_status,
        mic_dsp_config,
        mic_dsp_telemetry: p.mic_dsp_telemetry,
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
        wiretap: SharedList::default(),
        telemetry_source: None,
        telemetry_frame: None,
        telemetry_speed_kmh: 0.0,
        telemetry_rpm: 0.0,
        imu_euler_deg: [0.0; 3],
        recording_active: false,
        recording_events: 0,
        replaying_active: false,
        has_last_recording: false,
        channel_test_busy: false,
        last_channel_test_status: None,
        bt_disconnect_busy: false,
        last_bt_disconnect_status: None,
        battery_player_leds,
        battery_led_indicator,
        eco_battery_threshold_pct,
        bt_auto_off_minutes,
        haptic_lpf,
        player_leds,
        mod_bundle_busy: false,
        last_mod_bundle_status: None,
        last_error: None,
    }
}
