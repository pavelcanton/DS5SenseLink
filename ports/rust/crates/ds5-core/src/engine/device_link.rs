//! Hardware & Motion Device Link sub-state (`ARCH-001`): encapsulates primary DualSense HID
//! transport, OS hotplug arrival/removal (`HW-003`), secondary pads P2..P4, Feature `0x05` IMU
//! calibration, 3 MHz unwrapped / monotonic `MahonyAhrs` integration (`MATH-010`), 4-slot DSU
//! motion server, Zero-NVS desk gyro tare, BT `0x32` audio priming (`PROTO-005`), Eco/Dim exit
//! unlatching (`PROTO-024`), and zero-alloc TX hex formatting (`PERF-003`).

use std::sync::Arc;

use ds5_audio::{BtHapticsSink, LiveSinkMode};
use ds5_protocol::calibration::{ImuCalibration, calibrate_input_state, parse_feature_calibration};
use ds5_protocol::constants::AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS;
use ds5_protocol::hardware::{
    BoardRevisionInfo, Ds5DongleSnapshot, EdgeTelemetryState, PlayerLedLayout,
    decode_edge_telemetry,
};
use ds5_protocol::reports::{HidRumbleArbiter, InputState, OutputCommand};
use ds5_safety::pii::scrub_pii;
use ds5_telemetry::{
    DsuServer, DsuServerStatus, ImuFilterConfig, MahonyAhrs, SensorTimestampUnwrapper,
};
use ds5_transport::{
    ConnectionMode, ControllerTransport, DeviceInfo, HotplugEvent, HotplugWatcher, JitterSnapshot,
    SimulatedInputPatch,
};
use tokio::sync::mpsc;

use crate::arbiter::ResolvedArbitration;
use crate::device_fx::{MultiPadManager, PadSlotId, PadSlotStatus};
use crate::error::CoreError;
use crate::pnp_runtime::{SecondaryPadsManager, WiretapBuffer, parse_board_revision_from_device};
use crate::snapshot::EngineCommand;

use super::gyro_tare::{GyroTareCollector, TareStepOutcome, device_tare_key};
use super::helpers::{
    HapticsLaunchPrep, PassportHardwareSnapshot, TransportBtSink, build_disarm_output_command,
    format_tx_hex_into, input_controls_changed, input_meaningfully_changed, push_tx_wiretap,
};
use super::platform::{EnginePlatform, transport_is_mock};

const NOMINAL_FIRST_IMU_DT_S: f64 = 0.004;
const MAX_HID_DRAIN_PER_TICK: usize = 64;

pub(super) struct PollTickOutcome {
    pub(super) received_packet: bool,
    pub(super) input_changed: bool,
    pub(super) rx_now_s: f64,
    pub(super) just_disconnected: bool,
    pub(super) tare_outcome: Option<TareStepOutcome>,
    pub(super) transport_error: Option<String>,
}

pub(super) enum HotplugOutcome {
    Ignored,
    SecondaryRefreshed,
    PrimaryDisconnected,
    PrimaryReconnected,
}

pub(super) struct FlushWireParams<'a> {
    pub(super) resolved: &'a mut ResolvedArbitration,
    pub(super) yield_paused: bool,
    pub(super) entered_yield: bool,
    pub(super) exited_yield: bool,
    pub(super) entered_idle_disarm: bool,
    pub(super) haptics_running: bool,
    pub(super) live_vcm_active: bool,
    pub(super) force_flush: bool,
}

pub(super) struct FlushWireOutcome {
    pub(super) sent_wire: bool,
    pub(super) recorded_cmd: Option<OutputCommand>,
    pub(super) wire_error: Option<String>,
}

pub(super) struct LinkSnapshotFields {
    pub(super) connected: bool,
    pub(super) hid_open_blocked: bool,
    pub(super) device: DeviceInfo,
    pub(super) board_revision: Option<BoardRevisionInfo>,
    pub(super) ds5_dongle: Ds5DongleSnapshot,
    pub(super) edge_telemetry: EdgeTelemetryState,
    pub(super) input: InputState,
    pub(super) jitter: JitterSnapshot,
    pub(super) tx_count: u64,
    pub(super) last_tx_hex: String,
    pub(super) active_slot: PadSlotId,
    pub(super) pad_slots: [PadSlotStatus; 4],
    pub(super) gyro_tare_active: bool,
    pub(super) gyro_tare_progress: f32,
    pub(super) gyro_tare_bias_dps: [f64; 3],
    pub(super) imu_euler_deg: [f32; 3],
}

pub(super) struct DeviceLinkState {
    platform: Arc<dyn EnginePlatform>,
    transport: Arc<dyn ControllerTransport>,
    user_explicit_mock: bool,
    _hotplug_watcher: Option<HotplugWatcher>,
    secondary_pads: SecondaryPadsManager,
    multi_pad: MultiPadManager,
    dsu_server: DsuServer,
    gyro_tare: GyroTareCollector,
    imu_cal: Option<ImuCalibration>,
    sensor_ts_unwrapper: SensorTimestampUnwrapper,
    last_raw_sensor_ts: Option<u32>,
    last_sensor_ts_us: Option<u64>,
    last_imu_rx_s: Option<f64>,
    ahrs: MahonyAhrs,
    rumble_arbiter: HidRumbleArbiter,
    latest_input: InputState,
    was_connected: bool,
    last_sent_cmd: Option<OutputCommand>,
    tx_hex_buf: String,
    tx_count: u64,
}

impl DeviceLinkState {
    pub(super) fn new(
        platform: Arc<dyn EnginePlatform>,
        transport: Arc<dyn ControllerTransport>,
        initial_dsu_filter: ImuFilterConfig,
        initial_tare_bias: Option<[f64; 3]>,
        bg_tx: mpsc::Sender<EngineCommand>,
    ) -> Self {
        let dev_info = transport.device_info();
        let user_explicit_mock = dev_info.connection_mode == ConnectionMode::Mock;
        let dsu_server = DsuServer::new();
        dsu_server.set_filter_config(initial_dsu_filter);

        let mut gyro_tare = GyroTareCollector::default();
        if let Some(saved_bias) = initial_tare_bias {
            gyro_tare.set_active_bias(saved_bias);
            dsu_server.set_slot_gyro_tare(0, saved_bias);
        }

        let imu_cal = transport.raw_imu_calibration().and_then(|raw| {
            let is_bt = transport.wire_mode() == ConnectionMode::Bluetooth;
            parse_feature_calibration(&raw, is_bt).ok()
        });

        let sec_platform = Arc::clone(&platform);
        let secondary_pads = SecondaryPadsManager::with_enumerator(Arc::new(move || {
            sec_platform.enumerate_secondary_transports()
        }));

        let hotplug_watcher = platform.start_hotplug_watcher(Arc::new(move |ev| {
            let _ = bg_tx.try_send(EngineCommand::HotplugTriggered { event: ev });
        }));
        let was_connected = transport.is_connected();

        Self {
            platform,
            transport,
            user_explicit_mock,
            _hotplug_watcher: hotplug_watcher,
            secondary_pads,
            multi_pad: MultiPadManager::default(),
            dsu_server,
            gyro_tare,
            imu_cal,
            sensor_ts_unwrapper: SensorTimestampUnwrapper::default(),
            last_raw_sensor_ts: None,
            last_sensor_ts_us: None,
            last_imu_rx_s: None,
            ahrs: MahonyAhrs::default(),
            rumble_arbiter: HidRumbleArbiter::default(),
            latest_input: InputState::default(),
            was_connected,
            last_sent_cmd: None,
            tx_hex_buf: String::with_capacity(240),
            tx_count: 0,
        }
    }

    pub(super) fn initial_gyro_tare_bias(&self) -> [f64; 3] {
        self.gyro_tare.active_bias()
    }

    pub(super) fn is_user_explicit_mock(&self) -> bool {
        self.user_explicit_mock
    }

    pub(super) fn is_connected(&self) -> bool {
        self.transport.is_connected()
    }

    pub(super) fn is_real_hardware_connected(&self) -> bool {
        self.transport.is_connected() && !transport_is_mock(self.transport.as_ref())
    }

    pub(super) fn is_mock(&self) -> bool {
        transport_is_mock(self.transport.as_ref())
    }

    pub(super) fn transport_arc(&self) -> Arc<dyn ControllerTransport> {
        Arc::clone(&self.transport)
    }

    pub(super) fn platform_arc(&self) -> Arc<dyn EnginePlatform> {
        Arc::clone(&self.platform)
    }

    pub(super) fn bt_disconnect_addr(&self) -> Option<u64> {
        self.transport.bt_disconnect_addr()
    }

    pub(super) fn masked_bt_mac(&self) -> Option<String> {
        self.transport.masked_bt_mac()
    }

    pub(super) fn player_led_layout(&self) -> Option<PlayerLedLayout> {
        parse_board_revision_from_device(&self.transport.device_info())
            .map(|rev| rev.player_led_layout)
    }

    /// Disarms triggers & rumble (`HW-001`), closes the primary HID handle cleanly, and marks
    /// DSU/Multi-Pad slot 0 disconnected prior to off-tick `IOCTL_BTH_DISCONNECT_DEVICE`.
    pub(super) fn disarm_and_close_for_bt_disconnect(&mut self) {
        let mode = self.transport.wire_mode();
        if self.transport.is_connected() {
            let _ = self.send_disarm_now();
        }
        let _ = self.transport.close();
        self.was_connected = false;
        self.latest_input = InputState::default();
        self.reset_primary_session_tracking(false);
        self.gyro_tare.cancel();
        self.multi_pad.clear_slot(PadSlotId::P1);
        self.dsu_server
            .push_slot_input(0, &InputState::default(), false, mode, None);
    }

    pub(super) fn current_euler_deg(&self) -> [f32; 3] {
        let euler = self.ahrs.euler_deg();
        [
            euler.roll_deg as f32,
            euler.pitch_deg as f32,
            euler.yaw_deg as f32,
        ]
    }

    pub(super) fn wire_mode(&self) -> ConnectionMode {
        self.transport.wire_mode()
    }

    pub(super) fn latest_input(&self) -> InputState {
        self.latest_input.clone()
    }

    pub(super) fn device_tare_storage_key(&self) -> String {
        device_tare_key(&self.transport.device_info())
    }

    pub(super) fn apply_simulated_input(&self, patch: SimulatedInputPatch) {
        let _ = self.transport.apply_simulated_input(patch);
    }

    pub(super) fn select_pad_slot(&mut self, slot: PadSlotId) {
        self.multi_pad.select_slot(slot);
    }

    pub(super) fn refresh_secondary_pads(&mut self, stopping: bool) -> usize {
        let p1_path = if self.transport.is_connected() {
            self.transport.device_info().path
        } else {
            String::new()
        };
        self.secondary_pads.refresh(
            &p1_path,
            &mut self.multi_pad,
            Some(&self.dsu_server),
            stopping,
        )
    }

    fn reset_primary_session_tracking(&mut self, full_ahrs_reset: bool) {
        self.last_sent_cmd = None;
        self.rumble_arbiter.reset();
        self.last_raw_sensor_ts = None;
        self.last_sensor_ts_us = None;
        self.last_imu_rx_s = None;
        if full_ahrs_reset {
            self.sensor_ts_unwrapper.reset();
            self.ahrs = MahonyAhrs::default();
        } else {
            self.sensor_ts_unwrapper.on_disconnect();
        }
    }

    /// Prepares a Live Haptics launch (`PROTO-006` pre-VCM rumble zeroing, `BUG-022` mock detection,
    /// and `PROTO-005` Bluetooth `0x32` audio routing prime).
    pub(super) fn prepare_haptics_launch(
        &mut self,
        requested_mode: LiveSinkMode,
        yield_paused: bool,
    ) -> HapticsLaunchPrep {
        if !yield_paused
            && self.transport.is_connected()
            && let Some(stop_cmd) = self.rumble_arbiter.take_pre_vcm_stop_command()
        {
            let _ = self.transport.send_output(&stop_cmd);
        }

        let is_mock = requested_mode == LiveSinkMode::Mock
            || transport_is_mock(self.transport.as_ref());
        let wire = self.transport.wire_mode();
        let target_bt = requested_mode == LiveSinkMode::Bt0x32
            || (requested_mode == LiveSinkMode::Auto && wire == ConnectionMode::Bluetooth);

        let bt_sink: Option<Box<dyn BtHapticsSink>> = if target_bt {
            if !yield_paused && self.transport.is_connected() {
                // PROTO-005: explicitly re-prime BT 0x32 audio speaker/haptics routing on start/re-arm!
                let _ = self.transport.prime_bt_audio();
            }
            Some(Box::new(TransportBtSink {
                transport: Arc::clone(&self.transport),
            }))
        } else {
            None
        };

        let effective_mode = if requested_mode == LiveSinkMode::Mock {
            LiveSinkMode::Mock
        } else if target_bt {
            LiveSinkMode::Bt0x32
        } else if is_mock {
            LiveSinkMode::Mock
        } else {
            requested_mode
        };

        let custom_factory = if is_mock {
            None
        } else {
            self.platform.make_live_stream_factory()
        };

        HapticsLaunchPrep {
            effective_mode,
            is_mock,
            bt_sink,
            custom_factory,
        }
    }

    fn install_opened_primary(
        &mut self,
        next_tr: Arc<dyn ControllerTransport>,
        prefer_mock: bool,
        stopping: bool,
    ) -> DeviceInfo {
        if self.transport.is_connected() {
            let _ = self.send_disarm_now();
        }
        let _ = self.transport.close();
        self.secondary_pads
            .close_all(Some(&mut self.multi_pad), Some(&self.dsu_server));

        let info = next_tr.device_info();
        self.user_explicit_mock = prefer_mock;
        self.imu_cal = next_tr.raw_imu_calibration().and_then(|raw| {
            let is_bt = next_tr.wire_mode() == ConnectionMode::Bluetooth;
            parse_feature_calibration(&raw, is_bt).ok()
        });
        self.transport = next_tr;
        self.was_connected = self.transport.is_connected();
        self.latest_input = InputState::default();
        self.reset_primary_session_tracking(true);
        self.gyro_tare.cancel();

        if !prefer_mock && !transport_is_mock(self.transport.as_ref()) {
            let _ = self.secondary_pads.refresh(
                &info.path,
                &mut self.multi_pad,
                Some(&self.dsu_server),
                stopping,
            );
        }
        info
    }

    /// Switches or reconnects primary transport (`BUG-022`: opens new candidate BEFORE closing old
    /// transport so a failed open never leaves an active transport permanently dead).
    pub(super) fn reconnect(
        &mut self,
        prefer_mock: bool,
        wire_mode: ConnectionMode,
        stopping: bool,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> Result<(String, bool), CoreError> {
        if prefer_mock
            && transport_is_mock(self.transport.as_ref())
            && self.transport.is_connected()
        {
            let _ = self.transport.set_mock_wire_mode(wire_mode);
            self.user_explicit_mock = true;
            self.reset_primary_session_tracking(false);
            let info = self.transport.device_info();
            let actual_wire = self.transport.wire_mode();
            let summary = format!("{} ({})", info.product_name, actual_wire.as_str());
            wiretap.push(now_ms, "hotplug", "Mock wire mode switched", &summary);
            return Ok((summary, actual_wire == ConnectionMode::Bluetooth));
        }

        let next_tr = self.platform.open_primary_transport(prefer_mock, wire_mode);
        next_tr.open()?;

        let info = self.install_opened_primary(next_tr, prefer_mock, stopping);
        let actual_wire = self.transport.wire_mode();
        let summary = format!("{} ({})", info.product_name, actual_wire.as_str());
        wiretap.push(now_ms, "hotplug", "Transport switched", &summary);
        Ok((summary, actual_wire == ConnectionMode::Bluetooth))
    }

    /// Handles OS `HidRemoval` and `HidArrival` notifications (`HW-003`).
    pub(super) fn handle_hotplug(
        &mut self,
        event: HotplugEvent,
        stopping: bool,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> HotplugOutcome {
        wiretap.push(
            now_ms,
            "hotplug",
            &format!("OS device event: {event:?}"),
            if self.user_explicit_mock {
                "ignored (explicit mock)"
            } else {
                "checking DualSense HID"
            },
        );
        if self.user_explicit_mock {
            return HotplugOutcome::Ignored;
        }

        match event {
            HotplugEvent::HidRemoval => {
                let cur_info = self.transport.device_info();
                let missing_from_bus = if !transport_is_mock(self.transport.as_ref())
                    && !cur_info.path.is_empty()
                    && let Some(attached) = self.platform.enumerate_attached_devices()
                {
                    !attached
                        .iter()
                        .any(|d| d.path.eq_ignore_ascii_case(&cur_info.path))
                } else {
                    false
                };

                if !self.transport.is_connected() || missing_from_bus {
                    let _ = self.transport.close();
                    self.was_connected = false;
                    self.latest_input = InputState::default();
                    self.reset_primary_session_tracking(false);
                    self.gyro_tare.cancel();
                    self.multi_pad.clear_slot(PadSlotId::P1);
                    self.dsu_server.push_slot_input(
                        0,
                        &InputState::default(),
                        false,
                        cur_info.connection_mode,
                        None,
                    );
                    let _ = self.secondary_pads.refresh(
                        "",
                        &mut self.multi_pad,
                        Some(&self.dsu_server),
                        stopping,
                    );
                    wiretap.push(
                        now_ms,
                        "hotplug",
                        "Primary DualSense disconnected",
                        &cur_info.product_name,
                    );
                    HotplugOutcome::PrimaryDisconnected
                } else {
                    let _ = self.secondary_pads.refresh(
                        &cur_info.path,
                        &mut self.multi_pad,
                        Some(&self.dsu_server),
                        stopping,
                    );
                    HotplugOutcome::SecondaryRefreshed
                }
            }
            HotplugEvent::HidArrival => {
                if !self.transport.is_connected() || transport_is_mock(self.transport.as_ref()) {
                    let candidate = self
                        .platform
                        .open_primary_transport(false, ConnectionMode::Usb);
                    // Only promote on automatic HidArrival if real (non-mock) hardware arrived
                    // and opened cleanly (never mask an unplugged controller with a mouse arrival!).
                    if !transport_is_mock(candidate.as_ref()) && candidate.open().is_ok() {
                        let info = self.install_opened_primary(candidate, false, stopping);
                        wiretap.push(
                            now_ms,
                            "hotplug",
                            "Primary DualSense reconnected",
                            &format!("{} ({})", info.product_name, self.transport.wire_mode().as_str()),
                        );
                        return HotplugOutcome::PrimaryReconnected;
                    }
                    HotplugOutcome::Ignored
                } else {
                    let p1_path = self.transport.device_info().path;
                    let _ = self.secondary_pads.refresh(
                        &p1_path,
                        &mut self.multi_pad,
                        Some(&self.dsu_server),
                        stopping,
                    );
                    HotplugOutcome::SecondaryRefreshed
                }
            }
            HotplugEvent::AudioRenderArrival | HotplugEvent::AudioRenderRemoval => {
                HotplugOutcome::Ignored
            }
        }
    }

    /// Drains queued primary HID input reports (up to `MAX_HID_DRAIN_PER_TICK` on real hardware so
    /// 250–1000 Hz USB/BT kernel ring buffers never accumulate stale trigger lag), integrates
    /// `MahonyAhrs` using unwrapped 3 MHz crystal `dt` or measured monotonic `dt` (`MATH-010`),
    /// feeds DSU slot 0 & desk gyro tare, and detects mid-tick primary disconnects (`HW-003`).
    pub(super) fn poll_tick(
        &mut self,
        force_flush: bool,
        yield_paused: bool,
        selected_profile_id: &str,
        now_s: f64,
    ) -> PollTickOutcome {
        let mut out = PollTickOutcome {
            received_packet: false,
            input_changed: false,
            rx_now_s: now_s,
            just_disconnected: false,
            tare_outcome: None,
            transport_error: None,
        };

        let max_reads = if transport_is_mock(self.transport.as_ref()) {
            1
        } else {
            MAX_HID_DRAIN_PER_TICK
        };
        let dsu_running = self.dsu_server.status().running;
        let mut ahrs_updated_this_tick = false;
        let mut needs_wall_clock_ahrs = false;

        for _ in 0..max_reads {
            match self.transport.read_input(0) {
                Ok(Some(inp)) => {
                    out.received_packet = true;
                    let pkt_controls_changed = input_controls_changed(&self.latest_input, &inp);
                    let pkt_any_changed = pkt_controls_changed
                        || input_meaningfully_changed(&self.latest_input, &inp);
                    out.input_changed |= pkt_controls_changed;

                    let sensor_advanced = self.last_raw_sensor_ts != Some(inp.sensor_timestamp);
                    let has_angular_motion = inp.gyro != [0, 0, 0];

                    // MATH-010: integrate AHRS whenever sensor_timestamp advances OR gyro != 0 so
                    // constant-velocity rotation never freezes yaw!
                    if pkt_any_changed
                        || force_flush
                        || sensor_advanced
                        || has_angular_motion
                        || self.gyro_tare.is_active()
                        || dsu_running
                    {
                        let cal = calibrate_input_state(&inp, self.imu_cal.as_ref());
                        if self.gyro_tare.is_active() {
                            let step = self.gyro_tare.feed_sample(cal.gyro_dps, now_s);
                            if !matches!(step, TareStepOutcome::Idle) {
                                out.tare_outcome = Some(step);
                            }
                        }
                        let bias = self.gyro_tare.active_bias();
                        let tared_gyro = [
                            cal.gyro_dps[0] - bias[0],
                            cal.gyro_dps[1] - bias[1],
                            cal.gyro_dps[2] - bias[2],
                        ];

                        let hw_dt_s =
                            if inp.sensor_timestamp != 0 || self.last_raw_sensor_ts.is_some() {
                                let unwrapped_us =
                                    self.sensor_ts_unwrapper.unwrap_us(inp.sensor_timestamp);
                                let dt_opt = self.last_sensor_ts_us.and_then(|prev_us| {
                                    let delta_us = unwrapped_us.saturating_sub(prev_us);
                                    (250..=250_000)
                                        .contains(&delta_us)
                                        .then_some((delta_us as f64) * 1.0e-6)
                                });
                                self.last_raw_sensor_ts = Some(inp.sensor_timestamp);
                                self.last_sensor_ts_us = Some(unwrapped_us);
                                dt_opt
                            } else {
                                None
                            };

                        if let Some(dt_s) = hw_dt_s {
                            self.last_imu_rx_s = Some(now_s);
                            self.ahrs.update(cal.accel_g, tared_gyro, dt_s);
                            ahrs_updated_this_tick = true;
                        } else {
                            needs_wall_clock_ahrs = true;
                        }
                    }

                    self.latest_input = inp;
                }
                Ok(None) => break,
                Err(err) => {
                    out.transport_error = Some(scrub_pii(&err.to_string()));
                    break;
                }
            }
        }

        if out.received_packet {
            if !ahrs_updated_this_tick && needs_wall_clock_ahrs {
                let cal = calibrate_input_state(&self.latest_input, self.imu_cal.as_ref());
                let bias = self.gyro_tare.active_bias();
                let tared_gyro = [
                    cal.gyro_dps[0] - bias[0],
                    cal.gyro_dps[1] - bias[1],
                    cal.gyro_dps[2] - bias[2],
                ];
                let ahrs_dt_s = self
                    .last_imu_rx_s
                    .map(|prev| (now_s - prev).clamp(0.000_5, 0.250))
                    .unwrap_or(NOMINAL_FIRST_IMU_DT_S);
                self.last_imu_rx_s = Some(now_s);
                self.ahrs.update(cal.accel_g, tared_gyro, ahrs_dt_s);
            }

            if dsu_running && !yield_paused {
                self.dsu_server.push_slot_input(
                    0,
                    &self.latest_input,
                    self.transport.is_connected(),
                    self.transport.wire_mode(),
                    self.imu_cal.as_ref(),
                );
            }
        }

        let now_connected = self.transport.is_connected();
        if self.was_connected && !now_connected {
            out.just_disconnected = true;
            self.latest_input = InputState::default();
            self.reset_primary_session_tracking(false);
            if self.gyro_tare.is_active() {
                self.gyro_tare.cancel();
                out.tare_outcome = Some(TareStepOutcome::Failed(
                    "gyro tare cancelled: controller disconnected".to_string(),
                ));
            }
            self.dsu_server.push_slot_input(
                0,
                &InputState::default(),
                false,
                self.transport.wire_mode(),
                None,
            );
            let dev_info = self.transport.device_info();
            self.multi_pad.update_slot(
                PadSlotId::P1,
                &dev_info,
                false,
                &self.latest_input,
                selected_profile_id,
            );
        } else if !now_connected {
            if self.gyro_tare.is_active() {
                self.gyro_tare.cancel();
                out.tare_outcome = Some(TareStepOutcome::Failed(
                    "gyro tare cancelled: controller disconnected".to_string(),
                ));
            }
            self.last_imu_rx_s = None;
        } else if out.tare_outcome.is_none()
            && let Some(timeout_out) = self.gyro_tare.poll_timeout(now_s)
        {
            out.tare_outcome = Some(timeout_out);
        }
        self.was_connected = now_connected;
        out
    }

    pub(super) fn on_yield_transition(&mut self, entered_yield: bool, yield_paused: bool) {
        if entered_yield {
            let mode = self.transport.wire_mode();
            self.dsu_server
                .push_slot_input(0, &InputState::default(), false, mode, None);
            self.secondary_pads
                .close_all(Some(&mut self.multi_pad), Some(&self.dsu_server));
        } else if !yield_paused {
            self.secondary_pads
                .poll_all(&mut self.multi_pad, &self.dsu_server);
        }
    }

    pub(super) fn flush_wire_output(
        &mut self,
        params: FlushWireParams<'_>,
        wiretap: &WiretapBuffer,
        now_ms: u64,
    ) -> FlushWireOutcome {
        let orig_audio_control = params.resolved.command.audio_control;
        if params.exited_yield && params.haptics_running {
            // CONCURRENCY-013 & PROTO-005: re-assert speaker mute / BT 0x32 audio prime on yield exit!
            params.resolved.command.audio_control = Some(AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS);
            if self.transport.wire_mode() == ConnectionMode::Bluetooth
                && self.transport.is_connected()
            {
                let _ = self.transport.prime_bt_audio();
            }
        }

        let mut wire_cmd = params.resolved.command.clone();
        let one_shot_rumble_stop = self.rumble_arbiter.arbitrate(
            &mut wire_cmd,
            params.live_vcm_active,
            params.entered_yield || params.entered_idle_disarm,
        );

        let should_send = if params.yield_paused {
            params.entered_yield
        } else {
            params.force_flush
                || params.exited_yield
                || one_shot_rumble_stop
                || self.last_sent_cmd.as_ref() != Some(&wire_cmd)
        };

        if !should_send || !self.transport.is_connected() {
            return FlushWireOutcome {
                sent_wire: false,
                recorded_cmd: None,
                wire_error: None,
            };
        }

        match self.transport.send_output(&wire_cmd) {
            Ok(raw) => {
                self.tx_count = self.tx_count.saturating_add(1);
                format_tx_hex_into(&raw, &mut self.tx_hex_buf);
                if self.last_sent_cmd.as_ref() != Some(&wire_cmd) {
                    push_tx_wiretap(wiretap, now_ms, self.tx_count, params.resolved, raw.len());
                }
                let mut stored = wire_cmd;
                if one_shot_rumble_stop {
                    stored.enable_rumble = false;
                }
                if params.exited_yield && params.haptics_running {
                    stored.audio_control = orig_audio_control;
                }
                self.last_sent_cmd = Some(stored);
                FlushWireOutcome {
                    sent_wire: true,
                    recorded_cmd: Some(params.resolved.command.clone()),
                    wire_error: None,
                }
            }
            Err(err) => FlushWireOutcome {
                sent_wire: false,
                recorded_cmd: None,
                wire_error: Some(scrub_pii(&err.to_string())),
            },
        }
    }

    pub(super) fn send_disarm_now(&self) -> Result<(), CoreError> {
        let off = build_disarm_output_command();
        let _ = self.transport.send_output(&off)?;
        Ok(())
    }

    pub(super) fn send_panic_disarm(&mut self) {
        if self.transport.is_connected() {
            let _ = self.send_disarm_now();
        }
        self.rumble_arbiter.reset();
        self.last_sent_cmd = None;
    }

    pub(super) fn start_dsu(&mut self, port: u16) -> Result<u16, CoreError> {
        self.dsu_server
            .start("127.0.0.1", port)
            .map_err(CoreError::from)
    }

    pub(super) fn stop_dsu(&mut self) {
        self.dsu_server.stop();
    }

    pub(super) fn set_dsu_filter_config(&self, config: ImuFilterConfig) {
        self.dsu_server.set_filter_config(config);
    }

    pub(super) fn start_gyro_tare(&mut self, now_s: f64) {
        self.gyro_tare.start(now_s);
    }

    pub(super) fn clear_gyro_tare(&mut self) -> String {
        self.gyro_tare.clear_bias();
        self.dsu_server.set_slot_gyro_tare(0, [0.0; 3]);
        self.device_tare_storage_key()
    }

    pub(super) fn set_gyro_tare_bias(&mut self, bias: [f64; 3]) {
        if bias == [0.0; 3] {
            self.gyro_tare.clear_bias();
        } else {
            self.gyro_tare.set_active_bias(bias);
        }
        self.dsu_server.set_slot_gyro_tare(0, bias);
    }

    pub(super) fn apply_completed_gyro_tare(&self, bias_dps: [f64; 3]) -> String {
        self.dsu_server.set_slot_gyro_tare(0, bias_dps);
        self.device_tare_storage_key()
    }

    pub(super) fn is_gyro_tare_active(&self) -> bool {
        self.gyro_tare.is_active()
    }

    pub(super) fn dsu_status(&self) -> DsuServerStatus {
        self.dsu_server.status()
    }

    pub(super) fn passport_hardware_snapshot(&self) -> PassportHardwareSnapshot {
        PassportHardwareSnapshot {
            device: self.transport.device_info(),
            jitter: self.transport.jitter_snapshot(),
            dongle_detected: self.transport.ds5_dongle_snapshot().detected,
            battery_percent: self.latest_input.battery_percent,
        }
    }

    pub(super) fn shutdown_hardware(&mut self) {
        self.secondary_pads
            .close_all(Some(&mut self.multi_pad), Some(&self.dsu_server));
        self.dsu_server.stop();
        if self.transport.is_connected() {
            let _ = self.send_disarm_now();
        }
        let _ = self.transport.close();
        self.was_connected = false;
    }

    pub(super) fn snapshot_fields(
        &mut self,
        selected_profile_id: &str,
        now_s: f64,
    ) -> LinkSnapshotFields {
        let dev_info = self.transport.device_info();
        let connected = self.transport.is_connected();
        self.multi_pad.update_slot(
            PadSlotId::P1,
            &dev_info,
            connected,
            &self.latest_input,
            selected_profile_id,
        );
        let euler = self.ahrs.euler_deg();
        LinkSnapshotFields {
            connected,
            hid_open_blocked: self.transport.is_hid_open_blocked(),
            board_revision: parse_board_revision_from_device(&dev_info),
            ds5_dongle: self.transport.ds5_dongle_snapshot(),
            edge_telemetry: decode_edge_telemetry(&self.latest_input, dev_info.pid),
            device: dev_info,
            input: self.latest_input.clone(),
            jitter: self.transport.jitter_snapshot(),
            tx_count: self.tx_count,
            last_tx_hex: self.tx_hex_buf.clone(),
            active_slot: self.multi_pad.active_slot(),
            pad_slots: self.multi_pad.statuses(),
            gyro_tare_active: self.gyro_tare.is_active(),
            gyro_tare_progress: self.gyro_tare.progress(now_s),
            gyro_tare_bias_dps: self.gyro_tare.active_bias(),
            imu_euler_deg: [
                euler.roll_deg as f32,
                euler.pitch_deg as f32,
                euler.yaw_deg as f32,
            ],
        }
    }
}
