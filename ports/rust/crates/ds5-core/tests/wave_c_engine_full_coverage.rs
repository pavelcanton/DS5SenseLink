//! Comprehensive Wave C (`L6_core`) integration & coverage tests (`TEST-007`):
//! - `CONCURRENCY-009`: Locked `backup_tx_journal.json` WinError 32 two-phase commit marker prevents
//!   data-loss rollback of post-import user config on next restart!
//! - `CONCURRENCY-010`: Telemetry / background flood NEVER starves Panic Reset (`DisarmTriggers`)
//!   and queued user writes are flushed cleanly before `shutdown()` teardown!
//! - `HW-003` & `PROTO-021`/`PROTO-022`: Injectable `EnginePlatform` deterministic `HidRemoval` ->
//!   `HidArrival` reconnect + P2 secondary pad enumeration, calibration, and disconnect!
//! - `MATH-010`: Constant angular-velocity rotation advances `imu_euler_deg` yaw via unwrapped
//!   3 MHz `sensor_timestamp` `dt` (no freeze when `gyro` stays constant across packets)!
//! - `PROTO-017`: Live `DsxUdpServer` Type 10 `AudioPlayBase64` decodes valid RIFF WAV via `wav_guard`
//!   and rejects forged RIFF AVI payloads!
//! - `PROTO-024`: Eco/Dim battery discharge entry (`0x33` / `Low`) and charging exit (`0x00` / `High`)
//!   while preserving low-battery red lightbar RGB!
//! - `PERF-003`: `SharedList` O(1) `Arc::ptr_eq` invariance across ticks with custom profiles!
//! - Full 63-command surface exercise (`ActuatorBenchStep`, `SessionRecorder`/`RecordingReplayer`,
//!   `GyroTare`, `HardwareDeck` persistent mixer overlay, `TriggerDetentsEngine` 20 ms pulse,
//!   `ReactiveTriggerEngine` non-destructive R2 overlay, `ProfileStore::origin`, DSB2 `hd`/`rt`/`td`).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::net::UdpSocket;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ds5_audio::{
    HapticsConfig, HapticsMode, MockAudioEndpointController, ProcessLoopbackMode,
};
use ds5_core::automation::{GameCatalogEntry, MockProcessWindowProbe, PassthroughMode};
use ds5_core::config::{
    AppSettings, AutoChainRule, BackupImportMode, ConfigBackup, DesktopPrefs, EasyModeState,
    EasyPresetId, MAX_CUSTOM_SCAN_DIRS, atomic_write_json_file, import_legacy_user_scan_dirs,
    read_bounded_json_file,
};
use ds5_core::device_fx::{DynamicLightbarMode, PadSlotId};
use ds5_core::easy_preset::PlaygroundSensation;
use ds5_core::health_bench::ActuatorBenchStep;
use ds5_core::profiles::{
    DeckAction, DeckOverrides, ProfileConfig, ProfileOrigin, ProfileStore, TriggerConfig,
    derive_unique_profile_slug, sanitize_profile_id,
};
use ds5_core::trigger_fx::{
    AudioTriggerConfig, AudioTriggerStyle, AudioTriggerTarget, ReactiveTriggerConfig,
    TriggerDetentsConfig,
};
use ds5_core::{
    EngineCommand, EngineConfig, EngineHandle, EnginePlatform, EngineRuntime, SharedList,
    coerce_mute_led,
};
use ds5_protocol::constants::LedBrightness;
use ds5_protocol::recipes::{DecodedRecipe, encode_recipe};
use ds5_protocol::reports::{BatteryStatus, InputState, OutputCommand, TouchPoint};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, TriggerSide};
use ds5_telemetry::{ImuFilterConfig, TelemetryFrame, TelemetrySource};
use ds5_transport::{
    ConnectionMode, ControllerTransport, DeviceInfo, HotplugEvent, MockTransport,
    SimulatedInputPatch, TransportError,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn wait_for_snapshot(
    handle: &EngineHandle,
    pred: impl Fn(&ds5_core::EngineSnapshot) -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if pred(&handle.snapshot()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(8));
    }
    pred(&handle.snapshot())
}

fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 0x3F) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 0x3F) as usize])
        } else {
            '='
        });
    }
    out
}

fn build_mini_pcm16_wav(frames: usize, amplitude: i16) -> Vec<u8> {
    let data_bytes = (frames * 2) as u32;
    let riff_size = 36 + data_bytes;
    let mut wav = Vec::with_capacity((44 + data_bytes) as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&48_000u32.to_le_bytes()); // 48 kHz
    wav.extend_from_slice(&96_000u32.to_le_bytes()); // byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits/sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..frames {
        let s = if (i / 40) % 2 == 0 {
            amplitude
        } else {
            -amplitude
        };
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}

#[test]
fn concurrency_009_locked_backup_journal_commit_marker_prevents_post_import_rollback() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let tr1 = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt1 = EngineRuntime::start(
        tr1,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let h1 = rt1.handle();

    // Save initial user setting overlay_port = 17890
    let mut initial_settings = h1.snapshot().settings.clone();
    initial_settings.overlay_port = 17890;
    h1.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(initial_settings),
        reply: Some(reply),
    })?;

    // Build a valid backup importing overlay_port = 18888 and a custom profile "imported_p"
    let mut imp_settings = h1.snapshot().settings.clone();
    imp_settings.overlay_port = 18888;
    let imp_prof = ProfileConfig {
        id: "imported_p".into(),
        name: "Imported Profile".into(),
        description: "Post-import".into(),
        left_trigger: TriggerConfig::default(),
        right_trigger: TriggerConfig::default(),
        lightbar_rgb: [50, 120, 220],
        player_leds: 0x04,
        mute_led: 0,
        preserve_audio_haptics: true,
        speaker_volume: None,
        headphone_volume: None,
        mic_volume: None,
        audio_control: None,
        audio_control2: None,
        led_brightness: None,
        motor_power_reduction: None,
        haptic_lpf: false,
        led_mode: None,
        deck_overrides: None,
        extra: Default::default(),
    };
    let backup = ConfigBackup::new(
        imp_settings,
        EasyModeState::default(),
        vec![],
        vec![serde_json::to_value(&imp_prof)?],
    );
    let backup_json = backup.to_scrubbed_json()?;

    // Perform normal clean import first (verifies commit + clean journal unlink)
    h1.request(|reply| EngineCommand::ImportConfigBackup {
        json: backup_json,
        mode: BackupImportMode::Replace,
        reply,
    })?;
    assert_eq!(h1.snapshot().settings.overlay_port, 18888);
    assert!(!tmp.path().join("backup_tx_journal.json").exists());

    // Now simulate a follow-up user change (overlay_port = 19999) + a leftover committed journal
    // from a prior WinError 32 unlink failure!
    let mut post_import = h1.snapshot().settings.clone();
    post_import.overlay_port = 19999;
    h1.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(post_import),
        reply: Some(reply),
    })?;
    rt1.stop();

    let stale_journal = serde_json::json!({
        "tx_id": "9999-1",
        "committed": false,
        "settings_json": serde_json::to_string_pretty(&AppSettings { overlay_port: 17890, ..AppSettings::default() })?,
        "easy_mode_json": serde_json::to_string_pretty(&EasyModeState::default())?,
        "auto_chains": [],
        "raw_profiles": {}
    });
    fs::write(
        tmp.path().join("backup_tx_journal.json"),
        serde_json::to_string_pretty(&stale_journal)?,
    )?;
    fs::write(
        tmp.path().join("backup_tx_journal.committed.json"),
        r#"{"tx_id":"9999-1"}"#,
    )?;

    // Restart EngineRuntime -> MUST NOT roll back overlay_port 19999 to 17890 or wipe imported_p!
    let tr2 = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt2 = EngineRuntime::start(
        tr2,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let snap2 = rt2.handle().snapshot();
    assert_eq!(
        snap2.settings.overlay_port, 19999,
        "CONCURRENCY-009: committed backup journal marker must prevent rollback of post-import user config!"
    );
    assert!(
        snap2.profile_ids.iter().any(|id| id == "imported_p"),
        "CONCURRENCY-009: imported_p must NOT be wiped on restart!"
    );
    assert!(!tmp.path().join("backup_tx_journal.json").exists());

    // Verify real Win32 exclusive lock on settings.json at startup refuses background clobber:
    rt2.stop();
    {
        let _exclusive_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(tmp.path().join("settings.json"))?;
        let tr3 = Arc::new(MockTransport::new(ConnectionMode::Usb));
        let mut rt3 = EngineRuntime::start(
            tr3,
            EngineConfig {
                data_dir: Some(tmp.path().to_path_buf()),
                ..EngineConfig::default()
            },
            None,
            None,
        )?;
        let sel_err = rt3.handle().request(|reply| EngineCommand::SelectProfile {
            profile_id: "fps_shooter".into(),
            reply: Some(reply),
        });
        assert!(
            sel_err.is_err(),
            "BUG-016: partial settings write must be refused when settings.json was locked on startup"
        );
        rt3.stop();
    }
    let preserved_txt = read_bounded_json_file(&tmp.path().join("settings.json"), 512 * 1024)?;
    let preserved = AppSettings::parse_tolerant(&preserved_txt)?;
    assert_eq!(preserved.overlay_port, 19999);
    Ok(())
}

#[test]
fn concurrency_010_priority_panic_reset_under_flood_and_queued_write_flush_on_shutdown()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        Arc::clone(&transport) as _,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let handle = rt.handle();

    for i in 0..200 {
        let mut f = TelemetryFrame::inactive(TelemetrySource::Forza, "forza");
        f.is_race_on = true;
        f.speed_kmh = 180.0 + f64::from(i % 40);
        f.rpm = 7200.0;
        f.max_rpm = 8000.0;
        f.gear = 4;
        f.abs_active = true;
        let _ = handle.send(EngineCommand::InjectTelemetryFrame { frame: f });
    }

    let t0 = Instant::now();
    handle.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    let panic_latency = t0.elapsed();
    assert!(
        panic_latency < Duration::from_millis(120),
        "CONCURRENCY-010: Panic Reset must preempt queued flood promptly, took {panic_latency:?}"
    );
    let snap = handle.snapshot();
    assert_eq!(snap.left_trigger.mode, TriggerMode::Off);
    assert_eq!(snap.right_trigger.mode, TriggerMode::Off);
    assert_eq!((snap.motor_left, snap.motor_right), (0, 0));

    let (tx, rx) = tokio::sync::oneshot::channel();
    handle.send(EngineCommand::SaveAutoChains {
        rules: vec![AutoChainRule {
            id: "flush_before_stop".into(),
            enabled: true,
            match_exe: "flushed_game.exe".into(),
            profile_id: "default".into(),
            start_haptics: None,
            start_dsu: None,
            start_dsx: None,
            extra: Default::default(),
        }],
        reply: Some(tx),
    })?;
    rt.stop();
    assert!(
        rx.blocking_recv()?.is_ok(),
        "CONCURRENCY-010: queued SaveAutoChains write before stop() must complete before teardown"
    );
    assert!(tmp.path().join("auto_chains.json").is_file());
    Ok(())
}

struct ControlledRealTransport {
    inner: MockTransport,
    dev: Mutex<DeviceInfo>,
    custom_input: Mutex<Option<InputState>>,
    sent_cmds: Mutex<Vec<OutputCommand>>,
    connected: std::sync::atomic::AtomicBool,
}

impl ControlledRealTransport {
    fn new(path: &str, mode: ConnectionMode) -> Self {
        let inner = MockTransport::new(mode);
        let mut info = inner.device_info();
        info.path = path.to_string();
        info.connection_mode = mode;
        info.hardware_info = Some("0x00000400".to_string());
        info.update_version = Some("0x0458".to_string());
        Self {
            inner,
            dev: Mutex::new(info),
            custom_input: Mutex::new(None),
            sent_cmds: Mutex::new(Vec::new()),
            connected: std::sync::atomic::AtomicBool::new(true),
        }
    }

    fn set_connected(&self, c: bool) {
        self.connected.store(c, std::sync::atomic::Ordering::SeqCst);
    }

    fn push_input(&self, inp: InputState) {
        *self.custom_input.lock().unwrap_or_else(|p| p.into_inner()) = Some(inp);
    }

    fn sent_commands(&self) -> Vec<OutputCommand> {
        self.sent_cmds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl ControllerTransport for ControlledRealTransport {
    fn device_info(&self) -> DeviceInfo {
        self.dev.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
    fn wire_mode(&self) -> ConnectionMode {
        self.dev
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .connection_mode
    }
    fn is_connected(&self) -> bool {
        self.connected.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn open(&self) -> Result<(), TransportError> {
        self.connected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.inner.open()
    }
    fn close(&self) -> Result<(), TransportError> {
        self.connected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.inner.close()
    }
    fn read_input(&self, _timeout_ms: u32) -> Result<Option<InputState>, TransportError> {
        if !self.is_connected() {
            return Err(TransportError::NotConnected);
        }
        Ok(self
            .custom_input
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take())
    }
    fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
        if !self.is_connected() {
            return Err(TransportError::NotConnected);
        }
        self.sent_cmds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(cmd.clone());
        self.inner.send_output(cmd)
    }
    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
        self.inner.send_bt_haptics(tlv_64b)
    }
    fn prime_bt_audio(&self) -> Result<Vec<u8>, TransportError> {
        self.inner.prime_bt_audio()
    }
    fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
        self.inner.raw_imu_calibration()
    }
    fn apply_simulated_input(&self, patch: SimulatedInputPatch) -> bool {
        self.inner.apply_simulated_input(patch)
    }
}

struct TestPlatform {
    attached: Mutex<Vec<DeviceInfo>>,
    next_primary: Mutex<Arc<dyn ControllerTransport>>,
    secondaries: Mutex<Vec<Arc<dyn ControllerTransport>>>,
}

impl EnginePlatform for TestPlatform {
    fn open_primary_transport(
        &self,
        _prefer_mock: bool,
        _wire_mode: ConnectionMode,
    ) -> Arc<dyn ControllerTransport> {
        Arc::clone(
            &self
                .next_primary
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        )
    }

    fn enumerate_secondary_transports(&self) -> Vec<Arc<dyn ControllerTransport>> {
        self.secondaries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn enumerate_attached_devices(&self) -> Option<Vec<DeviceInfo>> {
        Some(
            self.attached
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        )
    }

    fn start_hotplug_watcher(
        &self,
        _on_event: Arc<dyn Fn(HotplugEvent) + Send + Sync>,
    ) -> Option<ds5_transport::HotplugWatcher> {
        None
    }
}

#[test]
fn hw_003_hotplug_removal_arrival_secondary_pads_and_math_010_constant_rate_yaw() -> TestResult {
    let p1 = Arc::new(ControlledRealTransport::new(
        r"\\?\hid#vid_054c&pid_0ce6#p1",
        ConnectionMode::Usb,
    ));
    let p2 = Arc::new(ControlledRealTransport::new(
        r"\\?\hid#vid_054c&pid_0ce6#p2",
        ConnectionMode::Usb,
    ));
    let p1_reconn = Arc::new(ControlledRealTransport::new(
        r"\\?\hid#vid_054c&pid_0ce6#p1_reconnected",
        ConnectionMode::Bluetooth,
    ));

    let platform = Arc::new(TestPlatform {
        attached: Mutex::new(vec![p1.device_info(), p2.device_info()]),
        next_primary: Mutex::new(Arc::clone(&p1_reconn) as _),
        secondaries: Mutex::new(vec![Arc::clone(&p2) as _]),
    });

    let mut rt = EngineRuntime::start_with_platform(
        Arc::clone(&p1) as _,
        EngineConfig::default(),
        None,
        None,
        Arc::clone(&platform) as _,
    )?;
    let handle = rt.handle();

    assert!(
        wait_for_snapshot(&handle, |s| s.pad_slots[1].connected),
        "PROTO-021/022: secondary pad P2 must connect via injected EnginePlatform"
    );

    // MATH-010: Feed 30 packets of CONSTANT gyro_z rotation (advancing 3 MHz sensor_timestamp by
    // 12,000 ticks = 4 ms per packet, while buttons/sticks/gyro values stay identical!).
    for step in 1u32..=30 {
        p1.push_input(InputState {
            accel: [0, 0, 8192],
            gyro: [0, 0, 2000],
            sensor_timestamp: step * 12_000,
            ..InputState::default()
        });
        std::thread::sleep(Duration::from_millis(9));
    }
    let yaw_after = handle.snapshot().imu_euler_deg[2].abs();
    assert!(
        yaw_after > 1.5,
        "MATH-010: constant-velocity gyro rotation must integrate yaw instead of freezing (got yaw={yaw_after})"
    );

    // HW-003: Unplug P1 (remove from attached bus + HidRemoval) -> must mark connected = false!
    platform
        .attached
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|d| !d.path.ends_with("p1"));
    p1.set_connected(false);
    handle.send(EngineCommand::HotplugTriggered {
        event: HotplugEvent::HidRemoval,
    })?;
    assert!(
        wait_for_snapshot(&handle, |s| !s.connected),
        "HW-003: HotplugEvent::HidRemoval when P1 left bus must mark P1 disconnected"
    );

    // HW-003: Plug in p1_reconn + HidArrival -> must reconnect cleanly on Bluetooth!
    platform
        .attached
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(p1_reconn.device_info());
    handle.send(EngineCommand::HotplugTriggered {
        event: HotplugEvent::HidArrival,
    })?;
    assert!(
        wait_for_snapshot(&handle, |s| {
            s.connected && s.device.connection_mode == ConnectionMode::Bluetooth
        }),
        "HW-003: HotplugEvent::HidArrival must automatically reconnect primary DualSense"
    );

    // PROTO-024: On Bluetooth p1_reconn, test Low-Battery Discharging Eco (0x33, Low) -> Charging Exit (0x00, High)!
    let mut eco_settings = handle.snapshot().settings.clone();
    eco_settings.eco_battery_enabled = true;
    eco_settings.eco_battery_threshold_pct = 20;
    eco_settings.battery_led_indicator = true;
    handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(eco_settings),
        reply: Some(reply),
    })?;

    p1_reconn.push_input(InputState {
        battery_percent: 15,
        battery_status: BatteryStatus::Discharging,
        ..InputState::default()
    });
    assert!(
        wait_for_snapshot(&handle, |s| s.lightbar_rgb == [239, 68, 68]),
        "PROTO-024: low-battery red RGB must render even while Eco DimLeds is active!"
    );

    p1_reconn.push_input(InputState {
        battery_percent: 80,
        battery_status: BatteryStatus::Charging,
        ..InputState::default()
    });
    assert!(
        wait_for_snapshot(&handle, |s| s.lightbar_rgb == [16, 185, 129]),
        "BUG-019 / PROTO-024: Charging battery must exit Eco and update battery indicator to green"
    );
    let wire_cmds = p1_reconn.sent_commands();
    assert!(
        wire_cmds.iter().any(|c| c.motor_power_reduction == Some(0x33)),
        "PROTO-024: Eco entry must transmit motor_power_reduction = Some(0x33)"
    );
    assert!(
        wire_cmds
            .iter()
            .any(|c| c.motor_power_reduction == Some(0x00) && c.led_brightness == LedBrightness::High),
        "PROTO-024: Eco exit must explicitly transmit motor_power_reduction = Some(0x00) and LedBrightness::High!"
    );

    rt.stop();
    Ok(())
}

#[test]
fn proto_017_live_dsx_wav_audio_sink_and_perf_003_shared_list() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let transport = Arc::new(MockTransport::new(ConnectionMode::Bluetooth));
    let endpoint = Arc::new(MockAudioEndpointController::default());
    let mut rt = EngineRuntime::start(
        Arc::clone(&transport) as _,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        Some(endpoint),
    )?;
    let handle = rt.handle();

    let bound_dsx = handle.request(|reply| EngineCommand::StartDsx {
        port: 0,
        reply: Some(reply),
    })?;
    assert!(bound_dsx > 0 && handle.snapshot().dsx_running);

    // Invalid port 3240 StartDsx attempt MUST fail WITHOUT marking the running server stopped (BUG-022)!
    assert!(
        handle
            .request(|reply| EngineCommand::StartDsx {
                port: 3240,
                reply: Some(reply),
            })
            .is_err()
    );
    assert!(
        handle.snapshot().dsx_running,
        "BUG-022: failed StartDsx(3240) must not mark already-running DSX server as stopped"
    );

    let wav_b64 = encode_b64(&build_mini_pcm16_wav(1200, 18_000));
    let dsx_wav_pkt = format!(r#"{{"instructions":[{{"type":10,"parameters":[0,"{wav_b64}"]}}]}}"#);
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.send_to(dsx_wav_pkt.as_bytes(), format!("127.0.0.1:{bound_dsx}"))?;
    assert!(
        wait_for_snapshot(&handle, |s| {
            s.wiretap.iter().any(|w| w.channel == "dsx_audio")
        }),
        "PROTO-017: live DSX Type 10 valid WAV must be decoded by wav_guard audio sink"
    );

    // Forged RIFF AVI header inside offline SendDsxTestPacket must be rejected!
    let mut avi = b"RIFF".to_vec();
    avi.extend_from_slice(&36u32.to_le_bytes());
    avi.extend_from_slice(b"AVI LIST");
    avi.resize(44, 0);
    let avi_b64 = encode_b64(&avi);
    handle.send(EngineCommand::StopDsx)?;
    assert!(wait_for_snapshot(&handle, |s| !s.dsx_running));
    let avi_pkt = format!(r#"{{"instructions":[{{"type":10,"parameters":[0,"{avi_b64}"]}}]}}"#);
    assert!(
        handle
            .request(|reply| EngineCommand::SendDsxTestPacket {
                packet_json: avi_pkt,
                reply: Some(reply),
            })
            .is_err(),
        "PROTO-017: forged RIFF AVI payload must be rejected"
    );

    // PERF-003: Save 40 profiles and verify SharedList Arc::ptr_eq stays O(1) identical across input ticks!
    let base_prof = handle.snapshot().profiles[0].clone();
    for i in 0..40 {
        let mut p = base_prof.clone();
        p.id = format!("perf_prof_{i:03}");
        p.name = format!("Perf {i}");
        handle.request(|reply| EngineCommand::SaveProfile {
            profile: Box::new(p),
            reply: Some(reply),
        })?;
    }
    let s_before = handle.snapshot();
    handle.send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            lx: Some(200),
            ..SimulatedInputPatch::default()
        },
    })?;
    assert!(wait_for_snapshot(&handle, |s| s.input.lx == 200));
    let s_after = handle.snapshot();
    assert!(
        s_before.profiles.ptr_eq(&s_after.profiles)
            && s_before.profile_ids.ptr_eq(&s_after.profile_ids)
            && s_before.auto_chains.ptr_eq(&s_after.auto_chains),
        "PERF-003: unchanged profiles, profile_ids, and auto_chains must share identical Arc<[T]> allocations across 125 Hz input ticks!"
    );

    rt.stop();
    Ok(())
}

#[test]
fn full_engine_command_surface_and_pure_helpers_coverage() -> TestResult {
    let sl = SharedList::from(vec![10, 20, 30]);
    assert_eq!(sl.as_slice(), &[10, 20, 30]);
    assert_eq!(sl.as_ref(), &[10, 20, 30]);
    assert_eq!(sl, vec![10, 20, 30]);
    assert_eq!(sl, *[10, 20, 30].as_slice());
    assert_eq!(sl, [10, 20, 30].as_slice());
    let collected: Vec<i32> = sl.clone().into_iter().collect();
    assert_eq!(collected, vec![10, 20, 30]);
    let sl_arc = SharedList::from(Arc::<[i32]>::from(vec![1, 2]));
    let json_sl = serde_json::to_string(&sl_arc)?;
    let de_sl: SharedList<i32> = serde_json::from_str(&json_sl)?;
    assert_eq!(de_sl, vec![1, 2]);

    assert_eq!(
        coerce_mute_led(0),
        Some(ds5_protocol::constants::MuteLedMode::Off)
    );
    assert_eq!(
        coerce_mute_led(1),
        Some(ds5_protocol::constants::MuteLedMode::On)
    );
    assert_eq!(
        coerce_mute_led(2),
        Some(ds5_protocol::constants::MuteLedMode::Pulse)
    );
    assert_eq!(coerce_mute_led(99), None);
    assert!(sanitize_profile_id("valid_slug-1").is_ok());
    let slug = derive_unique_profile_slug(
        "Мой Киберпанк Профиль!",
        &["moy_kiberpank_profil".into()],
    );
    assert_ne!(slug, "moy_kiberpank_profil");

    let mut dp = DesktopPrefs::default();
    assert!(dp.validate().is_ok());
    dp.ui_open_mode = "invalid_mode".into();
    assert!(dp.validate().is_err());

    let tmp = tempfile::tempdir()?;
    let atom_p = tmp.path().join("sub").join("test_atom.json");
    atomic_write_json_file(&atom_p, r#"{"ok":true}"#)?;
    assert_eq!(read_bounded_json_file(&atom_p, 1024)?, r#"{"ok":true}"#);

    let mut pstore = ProfileStore::open(tmp.path().join("pstore"))?;
    assert_eq!(pstore.origin("default")?, ProfileOrigin::Builtin);
    let mut def_ov = pstore.get("default")?.clone();
    def_ov.description = "User override of builtin default".into();
    pstore.save(def_ov)?;
    assert_eq!(pstore.origin("default")?, ProfileOrigin::BuiltinOverride);
    pstore.delete("default")?;
    assert_eq!(pstore.origin("default")?, ProfileOrigin::Builtin);
    let mut cust = pstore.get("default")?.clone();
    cust.id = "my_custom_1".into();
    pstore.save(cust)?;
    assert_eq!(pstore.origin("my_custom_1")?, ProfileOrigin::Custom);

    let probe = Arc::new(MockProcessWindowProbe::default());
    struct ProbeWrap(Arc<MockProcessWindowProbe>);
    impl ds5_core::ProcessWindowProbe for ProbeWrap {
        fn list_running_exes(&self) -> Vec<(u32, String)> {
            self.0.list_running_exes()
        }
        fn foreground_pid(&self) -> Option<u32> {
            self.0.foreground_pid()
        }
        fn has_visible_window(&self, pid: u32) -> bool {
            self.0.has_visible_window(pid)
        }
    }

    let transport = Arc::new(ControlledRealTransport::new(
        "mock://primary",
        ConnectionMode::Usb,
    ));
    let mut rt = EngineRuntime::start(
        Arc::clone(&transport) as _,
        EngineConfig {
            data_dir: Some(tmp.path().join("engine_data")),
            override_no_pause: false,
            release_safe_gate: true,
            game_catalog: vec![GameCatalogEntry {
                id: "cemu_emu".into(),
                title: "Cemu Emulator".into(),
                exe_names: vec!["Cemu.exe".into()],
                profile_id: "default".into(),
                category: "Emulator".into(),
                native_dualsense_usb: false,
                native_dualsense_bt: false,
                passthrough_mode: PassthroughMode::Dsu,
                telemetry_source: None,
                recommended_mods: vec![],
                steam_app_id: None,
                notes: String::new(),
            }],
        },
        Some(Box::new(ProbeWrap(Arc::clone(&probe)))),
        None,
    )?;
    let h = rt.handle();
    let mut sub = h.subscribe();
    assert!(sub.borrow_and_update().running);

    // Easy presets & Eco preset & cycle & Pro haptics preservation (BUG-022)
    let custom_hd = HapticsConfig {
        crossover_hz: 155.0,
        haptics_mode: HapticsMode::TransientCenterDuck,
        ..HapticsConfig::default()
    };
    h.request(|reply| EngineCommand::UpdateHapticsConfig {
        config: Box::new(custom_hd),
        reply: Some(reply),
    })?;
    for preset in [
        EasyPresetId::Fps,
        EasyPresetId::Race,
        EasyPresetId::Story,
        EasyPresetId::Eco,
        EasyPresetId::Auto,
    ] {
        h.request(|reply| EngineCommand::SetEasyPreset {
            preset,
            reply: Some(reply),
        })?;
    }
    assert_eq!(
        h.snapshot().settings.haptics.crossover_hz,
        155.0,
        "BUG-022: switching Easy presets and returning to Auto must preserve saved Pro HapticsConfig!"
    );
    let _ = h.request(|reply| EngineCommand::CycleEasyPreset { reply: Some(reply) })?;
    h.request(|reply| EngineCommand::SetEasyState {
        state: EasyModeState::default(),
        reply: Some(reply),
    })?;

    for sens in [
        PlaygroundSensation::InstantFeelTour,
        PlaygroundSensation::Weapon,
        PlaygroundSensation::BowRamp,
        PlaygroundSensation::AbsBrake,
        PlaygroundSensation::RainVcm,
        PlaygroundSensation::Stop,
    ] {
        let _ = h.query(|reply| EngineCommand::TriggerPlayground {
            sensation: sens,
            reply: Some(reply),
        })?;
    }

    h.send(EngineCommand::StartRecording {
        name: "Session 1".into(),
    })?;
    h.request(|reply| EngineCommand::ApplyManualTrigger {
        side: TriggerSide::Left,
        effect: TriggerEffect {
            mode: TriggerMode::Feedback,
            position: 2,
            strength: 5,
            ..TriggerEffect::off()
        },
        label: "left_only".into(),
        ttl_s: Some(1.0),
        reply: Some(reply),
    })?;
    for step in [
        ActuatorBenchStep::L2Soft,
        ActuatorBenchStep::R2Soft,
        ActuatorBenchStep::BothMedium,
        ActuatorBenchStep::RumbleLeft,
        ActuatorBenchStep::RumbleRight,
        ActuatorBenchStep::Off,
    ] {
        h.send(EngineCommand::RunActuatorBench { step })?;
    }
    let recorded = h.query(|reply| EngineCommand::StopRecording { reply: Some(reply) })?;
    assert!(!recorded.events.is_empty());
    h.send(EngineCommand::StartReplay { recording: None })?;
    std::thread::sleep(Duration::from_millis(25));
    h.send(EngineCommand::StopReplay)?;

    h.send(EngineCommand::UpdateDetentsConfig {
        config: TriggerDetentsConfig {
            enabled: true,
            stops: vec![80, 160],
            intensity: 0.75,
        },
    })?;
    transport.push_input(InputState {
        l2: 100,
        ..InputState::default()
    });
    assert!(
        wait_for_snapshot(&h, |s| s.motor_left > 0),
        "BUG-022: TriggerDetentsEngine crossing stop=80 must hold a visible 20ms motor pulse"
    );
    h.send(EngineCommand::UpdateDetentsConfig {
        config: TriggerDetentsConfig {
            enabled: false,
            ..TriggerDetentsConfig::default()
        },
    })?;
    transport.push_input(InputState::default());

    h.send(EngineCommand::UpdateReactiveConfig {
        config: ReactiveTriggerConfig {
            enabled: true,
            ads_l2_threshold: 90,
            r2_ads_strength: 7,
            r2_hip_strength: 2,
            min_bt_interval_s: 0.05,
        },
    })?;
    h.send(EngineCommand::UpdateReactiveConfig {
        config: ReactiveTriggerConfig {
            enabled: false,
            ..ReactiveTriggerConfig::default()
        },
    })?;

    h.request(|reply| EngineCommand::UpdateAudioTriggerConfig {
        config: AudioTriggerConfig {
            enabled: true,
            target: AudioTriggerTarget::Both,
            effect_style: AudioTriggerStyle::VibrationBurst,
            ..AudioTriggerConfig::default()
        },
        reply: Some(reply),
    })?;
    h.request(|reply| EngineCommand::UpdateAudioTriggerConfig {
        config: AudioTriggerConfig::default(),
        reply: Some(reply),
    })?;

    for lm in [
        DynamicLightbarMode::Battery,
        DynamicLightbarMode::AudioPulse,
        DynamicLightbarMode::TriggerHeat,
        DynamicLightbarMode::Rainbow,
        DynamicLightbarMode::Static,
    ] {
        h.send(EngineCommand::SetLedMode {
            mode: lm,
            rgb: Some([20, 100, 220]),
        })?;
    }

    let mut dsb2 = DecodedRecipe {
        name: "DSB2_AllOverrides".into(),
        ..DecodedRecipe::default()
    };
    dsb2.v2_overrides.insert(
        "hd".into(),
        serde_json::json!({"ch": 140.0, "hg": 1.1, "hm": "transient_center_duck", "cd": 0.4, "tb": 0.3}),
    );
    dsb2.v2_overrides.insert(
        "rt".into(),
        serde_json::json!({"en": false, "lt": 100, "pr": "heavy_rifle", "dm": "off", "iv": 0.15}),
    );
    dsb2.v2_overrides.insert(
        "td".into(),
        serde_json::json!({"en": false, "dp": [60, 140], "st": 0.5}),
    );
    let dsb2_code = encode_recipe(&dsb2)?;
    h.request(|reply| EngineCommand::ApplyRecipeCode {
        code: dsb2_code,
        reply: Some(reply),
    })?;

    // DeckOverrides profile (TriggerShift toggle ON -> OFF clears layer cleanly + touchpad zone cycle!)
    let mut deck_prof = h.snapshot().profiles[0].clone();
    deck_prof.id = "deck_test_prof".into();
    deck_prof.deck_overrides = Some(DeckOverrides {
        edge_left_paddle: DeckAction::TriggerShift {
            left_trigger: Some(TriggerEffect {
                mode: TriggerMode::Weapon,
                position: 2,
                end_position: 5,
                strength: 6,
                ..TriggerEffect::off()
            }),
            right_trigger: None,
            label: "edge_shift".into(),
        },
        touchpad_right_zone: DeckAction::CycleTriggerPreset {
            presets: vec!["fps".into(), "auto".into()],
        },
        ..DeckOverrides::default()
    });
    h.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(deck_prof),
        reply: Some(reply),
    })?;
    h.request(|reply| EngineCommand::SelectProfile {
        profile_id: "deck_test_prof".into(),
        reply: Some(reply),
    })?;
    transport.push_input(InputState {
        buttons_2: 0x40,
        ..InputState::default()
    });
    assert!(wait_for_snapshot(&h, |s| s.deck_shift_active));
    transport.push_input(InputState::default());
    std::thread::sleep(Duration::from_millis(20));
    transport.push_input(InputState {
        buttons_2: 0x40,
        ..InputState::default()
    });
    assert!(wait_for_snapshot(&h, |s| !s.deck_shift_active));
    transport.push_input(InputState {
        buttons_2: 0x02,
        touch_0: TouchPoint {
            active: true,
            contact_id: 1,
            x: 1400,
            y: 400,
        },
        ..InputState::default()
    });
    std::thread::sleep(Duration::from_millis(20));
    transport.push_input(InputState::default());

    h.send(EngineCommand::SetSystemVolume {
        level: f32::INFINITY,
    })?;
    h.send(EngineCommand::SetSystemVolume { level: 0.55 })?;
    h.send(EngineCommand::SetSystemMute { muted: true })?;
    h.send(EngineCommand::SetControllerAudio {
        speaker: Some(75),
        headphone: Some(70),
        mic: Some(50),
        mic_muted: Some(true),
        led_brightness: Some(1),
    })?;
    h.send(EngineCommand::SetManualAudioPid {
        pid: Some(4242),
        mode: ProcessLoopbackMode::IncludeTree,
    })?;
    h.send(EngineCommand::ClearDeniedAudioPids)?;
    h.send(EngineCommand::SelectPadSlot { slot: PadSlotId::P2 })?;
    h.send(EngineCommand::RefreshMultiPad)?;
    h.send(EngineCommand::SetAutoYield { enabled: true })?;
    h.send(EngineCommand::SetOverlayRuntimeState {
        running: true,
        port: 17876,
    })?;
    h.send(EngineCommand::SetExternalServiceFlags {
        dsu_running: Some(false),
        dsx_running: Some(false),
        telemetry_source: Some(None),
    })?;

    let dsu_port = h.request(|reply| EngineCommand::StartDsu {
        port: 0,
        reply: Some(reply),
    })?;
    assert!(dsu_port > 0);
    h.send(EngineCommand::SetDsuFilters {
        drift_calibration: true,
        one_euro_filter: true,
    })?;
    h.send(EngineCommand::SetDsuFilterConfig {
        config: ImuFilterConfig {
            gyro_deadzone_dps: f64::NAN,
            ..ImuFilterConfig::default()
        },
    })?;
    h.send(EngineCommand::StartGyroTare)?;
    assert!(wait_for_snapshot(&h, |s| s.gyro_tare_active));
    h.send(EngineCommand::ClearGyroTare)?;
    assert!(wait_for_snapshot(&h, |s| !s.gyro_tare_active));
    h.send(EngineCommand::StopDsu)?;

    h.send(EngineCommand::SetDsxTtl { ttl_seconds: 3.0 })?;
    h.request(|reply| EngineCommand::StartTelemetry {
        source: TelemetrySource::Forza,
        port_override: Some(0),
        reply: Some(reply),
    })?;
    h.send(EngineCommand::StopTelemetry)?;

    h.send(EngineCommand::ResetHealthBench)?;
    let passport = h.query(|reply| EngineCommand::ExportHealthPassport { reply })?;
    assert_eq!(passport.schema_version, 1);

    let exported = h.request(|reply| EngineCommand::ExportConfigBackup { reply })?;
    let diff = h.request(|reply| EngineCommand::PreviewConfigBackup {
        json: exported.clone(),
        mode: BackupImportMode::Merge,
        reply,
    })?;
    assert!(diff.changed_settings_sections.is_empty());
    h.request(|reply| EngineCommand::ImportConfigBackup {
        json: exported,
        mode: BackupImportMode::Merge,
        reply,
    })?;
    h.send(EngineCommand::ClearWiretap)?;

    rt.stop();
    Ok(())
}

#[test]
fn pure_config_detector_health_a2t_and_rollback_edge_branches() -> TestResult {
    // 1. AppSettings::parse_tolerant legacy Python v0.8.3 migration + schema_version=2 forward-compat
    let legacy_v083 = r#"{
        "theme": "light",
        "ui_mode": "studio",
        "default_profile_id": "fps_shooter",
        "dsx_udp": { "enabled": true, "ttl_seconds": 4.5 },
        "dsu": { "enabled": true },
        "power_guardian": { "enabled": true, "idle_dim_s": 120, "idle_disarm_s": 300 },
        "desktop_prefs": { "global_hotkeys_enabled": true },
        "audio_haptics": { "lowpass_hz": 135.0, "haptic_gain": 1.4, "rumble_to_vcm": 0.9 }
    }"#;
    let migrated = AppSettings::parse_tolerant(legacy_v083)?;
    assert_eq!(migrated.ui_theme, "light");
    assert_eq!(migrated.ui_mode, "pro");
    assert_eq!(migrated.selected_profile_id, "fps_shooter");
    assert!(migrated.dsx_udp_enabled);
    assert!((migrated.dsx_ttl_seconds - 4.5).abs() < 1e-6);
    assert!(migrated.dsu_enabled);
    assert_eq!(migrated.power_idle_dim_s, 120);
    assert_eq!(migrated.power_idle_disarm_s, 300);
    assert!(migrated.hotkeys_enabled);
    assert!((migrated.haptics.crossover_hz - 135.0).abs() < 1e-6);

    let future_v2 = r#"{
        "schema_version": 2,
        "ui_mode": "easy",
        "dsu_gyro_activation_gate": "quantum_future_gate_v9",
        "mic_dsp": { "enabled": true, "future_mode": 999, "sample_rate": 0 }
    }"#;
    let parsed_v2 = AppSettings::parse_tolerant(future_v2)?;
    assert_eq!(parsed_v2.schema_version, 2);
    assert_eq!(parsed_v2.ui_mode, "simple");
    assert!(parsed_v2.extra.contains_key("_future_dsu_gyro_activation_gate"));
    assert!(parsed_v2.extra.contains_key("_future_mic_dsp"));

    // 2. AppSettings::validate negative branches & AutoChainRule::validate negative branches
    let bad_settings_cases = [
        AppSettings {
            language: "fr".into(),
            ..AppSettings::default()
        },
        AppSettings {
            ui_mode: "ultra".into(),
            ..AppSettings::default()
        },
        AppSettings {
            selected_profile_id: " default ".into(),
            ..AppSettings::default()
        },
        AppSettings {
            hotkey_cycle_preset: "Ctrl/Slash".into(),
            ..AppSettings::default()
        },
        AppSettings {
            direct_hid_yield_games: vec!["".into()],
            ..AppSettings::default()
        },
        AppSettings {
            dsx_ttl_seconds: -1.0,
            ..AppSettings::default()
        },
        AppSettings {
            dsu_gyro_deadzone_dps: 50.0,
            ..AppSettings::default()
        },
        AppSettings {
            gyro_tare_by_device: std::iter::once(("dev".into(), [99.0, 0.0, 0.0])).collect(),
            ..AppSettings::default()
        },
    ];
    for bad in bad_settings_cases {
        assert!(bad.validate().is_err());
    }

    for bad_rule in [
        AutoChainRule {
            id: " bad_space ".into(),
            enabled: true,
            match_exe: "game.exe".into(),
            profile_id: "default".into(),
            start_haptics: None,
            start_dsu: None,
            start_dsx: None,
            extra: Default::default(),
        },
        AutoChainRule {
            id: "r1".into(),
            enabled: true,
            match_exe: "../escape.exe".into(),
            profile_id: "default".into(),
            start_haptics: None,
            start_dsu: None,
            start_dsx: None,
            extra: Default::default(),
        },
        AutoChainRule {
            id: "r2".into(),
            enabled: true,
            match_exe: "game.exe".into(),
            profile_id: " default ".into(),
            start_haptics: None,
            start_dsu: None,
            start_dsx: None,
            extra: Default::default(),
        },
    ] {
        assert!(bad_rule.validate().is_err());
    }

    // 3. ConfigBackup::compute_diff_with_chains exhaustive 17-section diff + Merge vs Replace chains
    let mut alt_settings = AppSettings {
        schema_version: 1,
        ui_theme: "light".into(),
        selected_profile_id: "racing_sim".into(),
        overlay_enabled: true,
        dsu_enabled: true,
        dsx_udp_enabled: true,
        power_idle_dim_s: 99,
        hotkeys_enabled: true,
        auto_dsu_emulators: false,
        couch_control_enabled: true,
        eco_battery_threshold_pct: 35,
        direct_hid_yield_games: vec!["cyberpunk2077".into()],
        custom_scan_dirs: vec![r"D:\Games".into()],
        ..AppSettings::default()
    };
    alt_settings.haptics.haptics_gain = 1.7;
    alt_settings.mic_dsp.open_threshold_db = -38.0;
    alt_settings
        .gyro_tare_by_device
        .insert("054c:0ce6:dualsense".into(), [0.1, -0.1, 0.05]);
    alt_settings
        .extra
        .insert("custom_key".into(), serde_json::json!(true));

    let mut alt_easy = EasyModeState {
        preset: EasyPresetId::Fps,
        auto_adapt: false,
        first_run_playground_open: false,
        ..EasyModeState::default()
    };
    alt_easy.desktop_prefs.global_hotkeys_enabled = true;
    alt_easy.extra.insert("e".into(), serde_json::json!(1));

    let rule_a = AutoChainRule {
        id: "ra".into(),
        enabled: true,
        match_exe: "alpha.exe".into(),
        profile_id: "default".into(),
        start_haptics: Some(true),
        start_dsu: Some(true),
        start_dsx: Some(true),
        extra: Default::default(),
    };
    let prof_add = serde_json::json!({"id": "new_p", "name": "alice@example.com"});
    let prof_upd = serde_json::json!({"id": "EXIST_P", "name": "Updated"});
    let bak = ConfigBackup::new(
        alt_settings,
        alt_easy,
        vec![rule_a],
        vec![prof_add, prof_upd],
    );
    let scrubbed_bak = bak.to_scrubbed_json()?;
    assert!(!scrubbed_bak.contains("alice@example.com"));
    let diff_rep = bak.compute_diff_with_chains(
        &AppSettings::default(),
        &EasyModeState::default(),
        &[],
        &["exist_p".into(), "old_removed".into()],
        BackupImportMode::Replace,
    );
    assert_eq!(diff_rep.added_profiles, vec!["new_p".to_string()]);
    assert_eq!(diff_rep.updated_profiles, vec!["exist_p".to_string()]);
    assert_eq!(diff_rep.removed_profiles, vec!["old_removed".to_string()]);
    assert!(diff_rep.changed_settings_sections.len() >= 15);
    assert_eq!(diff_rep.changed_easy_sections.len(), 5);
    assert!(diff_rep.has_overwrites);

    // 4. GameDetector foreground (rank 3) > visible (rank 2) > background (rank 1) prioritization
    let gprobe = MockProcessWindowProbe::new(
        vec![
            (101, "bg_game.exe".into(), false),
            (102, "vis_game.exe".into(), true),
            (103, "fg_game.exe".into(), true),
        ],
        Some(103),
    );
    let make_cat = |id: &str, exe: &str| GameCatalogEntry {
        id: id.into(),
        title: id.into(),
        exe_names: vec![exe.into()],
        profile_id: "default".into(),
        category: "Action".into(),
        native_dualsense_usb: false,
        native_dualsense_bt: false,
        passthrough_mode: PassthroughMode::Profile,
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
    };
    let mut gdet = ds5_core::GameDetector::new(
        vec![
            make_cat("bg", "bg_game.exe"),
            make_cat("vis", "vis_game.exe"),
            make_cat("fg", "fg_game.exe"),
        ],
        Box::new(gprobe),
    );
    let best_game = gdet.poll();
    assert_eq!(best_game.as_ref().map(|g| g.id.as_str()), Some("fg"));
    assert_eq!(gdet.current_game_id().as_deref(), Some("fg"));

    // 5. HealthPassport JSON & Markdown Zero-PII export + AudioTrigger styles (RecoilKick, HeavyWall, Both)
    let mut hb = ds5_core::HealthBench::default();
    hb.record(&InputState::default(), f64::NAN);
    let hp = hb.build_passport(
        "DualSense C:\\Users\\Secret\\pad",
        "usb",
        Some("0458".into()),
        92,
        &ds5_transport::JitterSnapshot {
            polling_hz: f64::NAN,
            p99_us: 120,
            ..Default::default()
        },
    );
    let hp_json = hp.to_scrubbed_json()?;
    let hp_md = hp.to_scrubbed_markdown();
    assert!(!hp_json.contains("Secret") && !hp_md.contains("Secret"));

    for style in [
        AudioTriggerStyle::RecoilKick,
        AudioTriggerStyle::VibrationBurst,
        AudioTriggerStyle::HeavyWall,
    ] {
        let mut a2t = ds5_core::AudioTriggerEngine::new(AudioTriggerConfig {
            enabled: true,
            target: AudioTriggerTarget::Both,
            effect_style: style,
            threshold: 0.2,
            transient_delta: 0.0,
            cooldown_ms: 50,
            ..AudioTriggerConfig::default()
        })?;
        let fired = a2t.evaluate(0.95, &InputState::default(), ConnectionMode::Usb, 1.0);
        assert!(fired.is_some());
        assert_eq!(a2t.fire_count(), 1);
    }

    // 6. Crash-interrupted uncommitted backup_tx_journal.json startup rollback recovery!
    let tmp = tempfile::tempdir()?;
    fs::create_dir_all(tmp.path().join("catalogs"))?;
    fs::create_dir_all(tmp.path().join("profiles"))?;
    fs::write(
        tmp.path().join("settings.json"),
        serde_json::to_string_pretty(&AppSettings {
            overlay_port: 22222,
            ..AppSettings::default()
        })?,
    )?;
    let uncommitted_journal = serde_json::json!({
        "tx_id": "777-uncommitted",
        "committed": false,
        "settings_json": serde_json::to_string_pretty(&AppSettings { overlay_port: 17171, ..AppSettings::default() })?,
        "easy_mode_json": serde_json::to_string_pretty(&EasyModeState::default())?,
        "auto_chains": [],
        "raw_profiles": {}
    });
    fs::write(
        tmp.path().join("backup_tx_journal.json"),
        serde_json::to_string_pretty(&uncommitted_journal)?,
    )?;
    let tr = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        tr,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    assert_eq!(
        rt.handle().snapshot().settings.overlay_port,
        17171,
        "Uncommitted backup_tx_journal.json must roll back partial crash state on startup!"
    );
    rt.stop();
    Ok(())
}

struct BurstHidTransport {
    dev: DeviceInfo,
    queue: Mutex<VecDeque<InputState>>,
    connected: std::sync::atomic::AtomicBool,
    inner: MockTransport,
}

impl BurstHidTransport {
    fn new() -> Self {
        let inner = MockTransport::new(ConnectionMode::Usb);
        let mut dev = inner.device_info();
        dev.path = r"\\?\hid#vid_054c&pid_0ce6#burst_test".to_string();
        dev.connection_mode = ConnectionMode::Usb;
        Self {
            dev,
            queue: Mutex::new(VecDeque::new()),
            connected: std::sync::atomic::AtomicBool::new(true),
            inner,
        }
    }

    fn enqueue_burst(&self, packets: impl IntoIterator<Item = InputState>) {
        let mut q = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        q.extend(packets);
    }

    fn queue_len(&self) -> usize {
        self.queue.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl ControllerTransport for BurstHidTransport {
    fn device_info(&self) -> DeviceInfo {
        self.dev.clone()
    }
    fn wire_mode(&self) -> ConnectionMode {
        ConnectionMode::Usb
    }
    fn is_connected(&self) -> bool {
        self.connected.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn open(&self) -> Result<(), TransportError> {
        self.connected
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.inner.open()
    }
    fn close(&self) -> Result<(), TransportError> {
        self.connected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.inner.close()
    }
    fn read_input(&self, _timeout_ms: u32) -> Result<Option<InputState>, TransportError> {
        if !self.is_connected() {
            return Err(TransportError::NotConnected);
        }
        Ok(self
            .queue
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front())
    }
    fn send_output(&self, cmd: &OutputCommand) -> Result<Vec<u8>, TransportError> {
        self.inner.send_output(cmd)
    }
    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, TransportError> {
        self.inner.send_bt_haptics(tlv_64b)
    }
    fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
        self.inner.raw_imu_calibration()
    }
}

#[test]
fn hid_burst_drain_publishes_freshest_triggers_in_single_tick_with_zero_stale_lag() -> TestResult {
    let burst_tr = Arc::new(BurstHidTransport::new());
    let platform = Arc::new(TestPlatform {
        attached: Mutex::new(vec![burst_tr.device_info()]),
        next_primary: Mutex::new(Arc::clone(&burst_tr) as _),
        secondaries: Mutex::new(Vec::new()),
    });

    let mut rt = EngineRuntime::start_with_platform(
        Arc::clone(&burst_tr) as _,
        EngineConfig::default(),
        None,
        None,
        platform,
    )?;
    let handle = rt.handle();
    // Let the engine settle into connected idle state.
    std::thread::sleep(Duration::from_millis(25));

    let mut rx = handle.subscribe();
    let _ = rx.borrow_and_update();

    // Enqueue a 32-packet 1 kHz HID burst ramping L2 -> 248 and R2 -> 255.
    // A single-packet-per-tick reader would publish stale r2=8 first and lag 250+ ms!
    let burst_up: Vec<InputState> = (1u32..=32)
        .map(|i| InputState {
            l2: ((i * 8).min(248)) as u8,
            r2: if i == 32 { 255 } else { (i * 8) as u8 },
            seq: i as u8,
            sensor_timestamp: i * 3_000, // 1 ms @ 3 MHz
            ..InputState::default()
        })
        .collect();
    burst_tr.enqueue_burst(burst_up);

    let deadline = Instant::now() + Duration::from_secs(1);
    let mut first_observed_triggers = None;
    while Instant::now() < deadline {
        if rx.has_changed().unwrap_or(false) {
            let snap = rx.borrow_and_update().clone();
            if snap.input.l2 > 0 || snap.input.r2 > 0 {
                first_observed_triggers = Some((snap.input.l2, snap.input.r2));
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        first_observed_triggers,
        Some((248, 255)),
        "first published snapshot after 32-packet HID burst MUST contain freshest L2=248/R2=255 with zero stale intermediate lag"
    );
    assert_eq!(
        burst_tr.queue_len(),
        0,
        "all 32 queued HID packets must be drained completely in a single tick"
    );

    // Enqueue a second 16-packet release burst ramping down to (0, 0) -> single tick straight to (0, 0).
    let burst_down: Vec<InputState> = (1u32..=16)
        .map(|i| {
            let rem = 16 - i;
            InputState {
                l2: (rem * 15) as u8,
                r2: (rem * 15) as u8,
                seq: (32 + i) as u8,
                sensor_timestamp: (32 + i) * 3_000,
                ..InputState::default()
            }
        })
        .collect();
    burst_tr.enqueue_burst(burst_down);

    let deadline2 = Instant::now() + Duration::from_secs(1);
    let mut first_release_triggers = None;
    while Instant::now() < deadline2 {
        if rx.has_changed().unwrap_or(false) {
            let snap = rx.borrow_and_update().clone();
            if snap.input.l2 != 248 || snap.input.r2 != 255 {
                first_release_triggers = Some((snap.input.l2, snap.input.r2));
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        first_release_triggers,
        Some((0, 0)),
        "release burst must drain directly to L2=0/R2=0 in a single tick"
    );
    assert_eq!(burst_tr.queue_len(), 0);

    rt.stop();
    Ok(())
}

#[test]
fn legacy_user_scan_dirs_json_auto_migrates_safely_without_overriding_existing() -> TestResult {
    // 1. Legacy Python `<data_dir>/catalogs/user_scan_dirs.json` with BOM, whitespace, duplicates,
    //    UNC/relative junk, and valid `D:\Games` migrates cleanly on EngineRuntime startup!
    let tmp = tempfile::tempdir()?;
    let cat_dir = tmp.path().join("catalogs");
    fs::create_dir_all(&cat_dir)?;
    let legacy_payload = concat!(
        "\u{FEFF}",
        r#"["  D:\\Games  ", "d:/games/", "\\\\evil-smb\\share\\games", "relative\\dir", "", 42, "C:\\Games\\RDR2"]"#
    );
    fs::write(cat_dir.join("user_scan_dirs.json"), legacy_payload)?;

    let mut rt = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let snap = rt.handle().snapshot();
    assert_eq!(
        snap.settings.custom_scan_dirs,
        vec![r"D:\Games".to_string(), r"C:\Games\RDR2".to_string()],
        "legacy catalogs/user_scan_dirs.json must auto-import safe trimmed deduplicated paths"
    );
    snap.settings.validate()?;
    rt.stop();

    // 2. Non-empty `settings.custom_scan_dirs` MUST NOT be overridden by legacy `user_scan_dirs.json`!
    let tmp_keep = tempfile::tempdir()?;
    let existing_lib = tmp_keep.path().join("MySteamLibrary");
    fs::create_dir_all(&existing_lib)?;
    let existing_lib_str = existing_lib.to_string_lossy().to_string();
    fs::create_dir_all(tmp_keep.path().join("catalogs"))?;
    fs::write(
        tmp_keep.path().join("catalogs").join("user_scan_dirs.json"),
        r#"["D:\\Games"]"#,
    )?;
    let existing_settings = AppSettings {
        custom_scan_dirs: vec![existing_lib_str.clone()],
        ..AppSettings::default()
    };
    fs::write(
        tmp_keep.path().join("settings.json"),
        serde_json::to_string_pretty(&existing_settings)?,
    )?;
    let mut rt_keep = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(tmp_keep.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    assert_eq!(
        rt_keep.handle().snapshot().settings.custom_scan_dirs,
        vec![existing_lib_str],
        "non-empty settings.custom_scan_dirs must never be overridden by legacy user_scan_dirs.json"
    );
    rt_keep.stop();

    // 3. Oversized (> 64 KiB) legacy file is refused, and > 64 entries are capped cleanly.
    let tmp_caps = tempfile::tempdir()?;
    fs::create_dir_all(tmp_caps.path().join("catalogs"))?;
    let huge = format!(r#"["D:\\Games\\{}"]"#, "a".repeat(70 * 1024));
    fs::write(
        tmp_caps.path().join("catalogs").join("user_scan_dirs.json"),
        huge,
    )?;
    let mut s_huge = AppSettings::default();
    assert!(
        !import_legacy_user_scan_dirs(tmp_caps.path(), &mut s_huge),
        "legacy user_scan_dirs.json > 64 KiB must be ignored"
    );
    assert!(s_huge.custom_scan_dirs.is_empty());

    let many_dirs: Vec<String> = (0..80).map(|i| format!(r"D:\Games\Lib_{i:02}")).collect();
    fs::write(
        tmp_caps.path().join("catalogs").join("user_scan_dirs.json"),
        serde_json::to_string(&many_dirs)?,
    )?;
    let mut s_many = AppSettings::default();
    assert!(import_legacy_user_scan_dirs(tmp_caps.path(), &mut s_many));
    assert_eq!(s_many.custom_scan_dirs.len(), MAX_CUSTOM_SCAN_DIRS);
    s_many.validate()?;
    Ok(())
}
