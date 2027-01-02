//! Wave 2 `ds5-core` integration tests:
//! - 4-Channel USB + Bluetooth `0x32` Channel Test (mock, yield block, single-flight, BT USB-only
//!   notice, BT TLV streaming & Panic Reset abort, LiveHapticsWorker pause/resume coordination)
//! - Programmatic Bluetooth Disconnect (mock backend success, AccessDenied/NotConnected/NoRadio
//!   Zero-PII fallbacks, HW-001 disarm before close, PowerGuardian `bt_auto_off_minutes` unit + e2e)
//! - Real DSX Type 10 WAV (8-bit & 16-bit PCM) -> `LiveHapticsWorker` VCM mix-in (no longer silenced
//!   by `HidRumbleArbiter`), standalone BT `0x32` burst, replace-latest, and Panic Reset / Yield cancel
//! - 5-LED Battery Fuel Bar (`battery_player_leds` across all 6 buckets & BDM-010/BDM-020+ layouts)
//! - Hardware Haptic Low-Pass Filter (`haptic_lpf` -> `OutputCommand.haptic_lpf` & HID wire report)
//! - `SaveCurrentToProfile` (atomic custom profile update + built-in immutable profile rejection)
//! - Mod Hub Dependency Bundle `PreviewModBundle` & `InstallModBundle` (topological plan, commit,
//!   mid-bundle reverse rollback, Zero-PII status).

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fs;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ds5_audio::live_worker::{CaptureSource, UsbRenderSink};
use ds5_audio::{
    AudioError, ChannelTestTarget, LiveSinkMode, LiveStreamFactory, MockAudioEndpointController,
    WasapiCaptureTarget,
};
use ds5_core::{
    AppSettings, BackupImportMode, CoreError, DeckAction, DeckOverrides, DynamicLightbarMode,
    EasyPresetId, EngineCommand, EngineConfig, EngineHandle, EnginePlatform, EngineRuntime,
    EngineSnapshot, PowerGuardian, ProfileConfig, ProfileStore, battery_percent_to_fuel_bar,
    mirror_player_led_mask,
};
use ds5_mods::{HttpFetcher, HttpResponse, ModCatalogEntry, ModsError, validate_allowlisted_https_url};
use ds5_protocol::constants::valid_flag1;
use ds5_protocol::hardware::PlayerLedLayout;
use ds5_protocol::reports::InputState;
use ds5_protocol::triggers::{TriggerEffect, TriggerMode, TriggerSide};
use ds5_safety::zip_guard::sha256_file_safe;
use ds5_transport::{
    BtDisconnectBackend, BtDisconnectError, BtDisconnectOutcome, ConnectionMode,
    ControllerTransport, MockTransport, SYNTHETIC_MOCK_BT_MAC_BYTES, SYNTHETIC_MOCK_BTH_ADDR,
    SimulatedInputPatch,
};

type TestResult = Result<(), Box<dyn Error>>;

fn wait_for_snapshot(
    handle: &EngineHandle,
    timeout: Duration,
    mut pred: impl FnMut(&EngineSnapshot) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let snap = handle.snapshot();
        if pred(&snap) {
            return true;
        }
        thread::sleep(Duration::from_millis(8));
    }
    pred(&handle.snapshot())
}

fn encode_b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn build_pcm8_mono_wav_sr(sample_rate: u32, frames: usize, amplitude: u8) -> Vec<u8> {
    let data_bytes = frames as u32;
    let riff_size = 36u32 + data_bytes;
    let mut wav = Vec::with_capacity((44 + data_bytes) as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8u16.to_le_bytes()); // 8-bit unsigned PCM
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..frames {
        let phase = (i as f32) * 2.0 * std::f32::consts::PI * 95.0 / (sample_rate as f32);
        let sample = (128.0 + phase.sin() * f32::from(amplitude)).clamp(0.0, 255.0) as u8;
        wav.push(sample);
    }
    wav
}

fn build_pcm8_mono_wav(frames: usize, amplitude: u8) -> Vec<u8> {
    build_pcm8_mono_wav_sr(48_000, frames, amplitude)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Minimal pure-Rust uncompressed (STORE) ZIP builder for zero-extra-dependency integration tests.
fn make_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        let name_b = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // STORE
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);

        // Central directory entry
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of central directory
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

struct MockBtBackend {
    result: Mutex<Result<BtDisconnectOutcome, BtDisconnectError>>,
    calls: Mutex<Vec<u64>>,
}

impl MockBtBackend {
    fn new(result: Result<BtDisconnectOutcome, BtDisconnectError>) -> Self {
        Self {
            result: Mutex::new(result),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<u64> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl BtDisconnectBackend for MockBtBackend {
    fn disconnect_bt_device(
        &self,
        bth_addr: u64,
    ) -> Result<BtDisconnectOutcome, BtDisconnectError> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(bth_addr);
        self.result.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

struct SilentCaptureSource;

impl CaptureSource for SilentCaptureSource {
    fn sample_rate(&self) -> u32 {
        48_000
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        thread::sleep(Duration::from_millis(4));
        let n = out_l.len().min(out_r.len()).min(240);
        out_l[..n].fill(0.0);
        out_r[..n].fill(0.0);
        Ok(n)
    }
}

struct RecordingUsbSink {
    peak_vcm: Arc<AtomicU64>,
    non_zero_vcm_frames: Arc<AtomicUsize>,
}

impl UsbRenderSink for RecordingUsbSink {
    fn write_4ch_pcm16(&mut self, interleaved_4ch: &[i16]) -> Result<(), AudioError> {
        let mut max_abs = 0u64;
        let mut nz = 0usize;
        for frame in interleaved_4ch.as_chunks::<4>().0 {
            let bl = i32::from(frame[2]).unsigned_abs() as u64;
            let br = i32::from(frame[3]).unsigned_abs() as u64;
            let m = bl.max(br);
            if m > 50 {
                nz += 1;
            }
            if m > max_abs {
                max_abs = m;
            }
        }
        if nz > 0 {
            self.non_zero_vcm_frames.fetch_add(nz, Ordering::SeqCst);
        }
        let mut prev = self.peak_vcm.load(Ordering::SeqCst);
        while max_abs > prev {
            match self.peak_vcm.compare_exchange(
                prev,
                max_abs,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(cur) => prev = cur,
            }
        }
        Ok(())
    }
}

struct RecordingStreamFactory {
    peak_vcm: Arc<AtomicU64>,
    non_zero_vcm_frames: Arc<AtomicUsize>,
}

impl LiveStreamFactory for RecordingStreamFactory {
    fn open_capture(
        &mut self,
        _target: WasapiCaptureTarget,
        _dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        Ok(Box::new(SilentCaptureSource))
    }

    fn open_dualsense_render(
        &mut self,
        _device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        Ok(Box::new(RecordingUsbSink {
            peak_vcm: Arc::clone(&self.peak_vcm),
            non_zero_vcm_frames: Arc::clone(&self.non_zero_vcm_frames),
        }))
    }
}

/// Wrapper presenting a MockTransport as non-mock USB hardware so live-haptics stream factory
/// and real USB channel-test coordination paths can be verified deterministically without WASAPI.
struct SyntheticUsbTransport {
    inner: MockTransport,
    hw_info: String,
}

impl SyntheticUsbTransport {
    fn new(hw_info: &str) -> Self {
        Self {
            inner: MockTransport::new(ConnectionMode::Usb),
            hw_info: hw_info.to_string(),
        }
    }
}

impl ControllerTransport for SyntheticUsbTransport {
    fn open(&self) -> Result<(), ds5_transport::TransportError> {
        self.inner.open()
    }

    fn close(&self) -> Result<(), ds5_transport::TransportError> {
        self.inner.close()
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    fn wire_mode(&self) -> ConnectionMode {
        ConnectionMode::Usb
    }

    fn device_info(&self) -> ds5_transport::DeviceInfo {
        let mut info = self.inner.device_info();
        info.connection_mode = ConnectionMode::Usb;
        info.hardware_info = Some(self.hw_info.clone());
        info
    }

    fn read_input(&self, timeout_ms: u32) -> Result<Option<InputState>, ds5_transport::TransportError> {
        self.inner.read_input(timeout_ms)
    }

    fn send_output(
        &self,
        cmd: &ds5_protocol::reports::OutputCommand,
    ) -> Result<Vec<u8>, ds5_transport::TransportError> {
        self.inner.send_output(cmd)
    }

    fn send_bt_haptics(&self, tlv_64b: &[u8; 64]) -> Result<Vec<u8>, ds5_transport::TransportError> {
        self.inner.send_bt_haptics(tlv_64b)
    }

    fn jitter_snapshot(&self) -> ds5_transport::JitterSnapshot {
        self.inner.jitter_snapshot()
    }

    fn raw_imu_calibration(&self) -> Option<Vec<u8>> {
        self.inner.raw_imu_calibration()
    }

    fn apply_simulated_input(&self, patch: SimulatedInputPatch) -> bool {
        self.inner.apply_simulated_input(patch)
    }
}

struct TestPlatform {
    bt_backend: Arc<dyn BtDisconnectBackend>,
    clock_offset_ms: Arc<AtomicU64>,
    usb_channel_test_calls: Arc<AtomicUsize>,
    usb_channel_test_delay_ms: u64,
    usb_channel_test_saw_cancel: Arc<AtomicBool>,
    stream_factory_vcm: Option<(Arc<AtomicU64>, Arc<AtomicUsize>)>,
    mod_fetcher: Option<Arc<dyn HttpFetcher>>,
    mod_catalog: Option<Vec<ModCatalogEntry>>,
}

impl TestPlatform {
    fn new(bt_backend: Arc<dyn BtDisconnectBackend>) -> Self {
        Self {
            bt_backend,
            clock_offset_ms: Arc::new(AtomicU64::new(0)),
            usb_channel_test_calls: Arc::new(AtomicUsize::new(0)),
            usb_channel_test_delay_ms: 0,
            usb_channel_test_saw_cancel: Arc::new(AtomicBool::new(false)),
            stream_factory_vcm: None,
            mod_fetcher: None,
            mod_catalog: None,
        }
    }
}

impl EnginePlatform for TestPlatform {
    fn open_primary_transport(
        &self,
        _prefer_mock: bool,
        wire_mode: ConnectionMode,
    ) -> Arc<dyn ControllerTransport> {
        Arc::new(MockTransport::new(wire_mode).with_synthetic_bt_mac())
    }

    fn enumerate_secondary_transports(&self) -> Vec<Arc<dyn ControllerTransport>> {
        Vec::new()
    }

    fn start_hotplug_watcher(
        &self,
        _on_event: Arc<dyn Fn(ds5_transport::HotplugEvent) + Send + Sync>,
    ) -> Option<ds5_transport::HotplugWatcher> {
        None
    }

    fn bt_disconnect_backend(&self) -> Arc<dyn BtDisconnectBackend> {
        Arc::clone(&self.bt_backend)
    }

    fn run_usb_channel_test(
        &self,
        _target: ChannelTestTarget,
        _duration_ms: u32,
        cancel: &AtomicBool,
    ) -> Result<(), AudioError> {
        self.usb_channel_test_calls.fetch_add(1, Ordering::SeqCst);
        let mut rem = Duration::from_millis(self.usb_channel_test_delay_ms);
        while !rem.is_zero() {
            if cancel.load(Ordering::Acquire) {
                self.usb_channel_test_saw_cancel
                    .store(true, Ordering::Release);
                return Ok(());
            }
            let step = rem.min(Duration::from_millis(5));
            thread::sleep(step);
            rem = rem.saturating_sub(step);
        }
        if cancel.load(Ordering::Acquire) {
            self.usb_channel_test_saw_cancel
                .store(true, Ordering::Release);
        }
        Ok(())
    }

    fn make_live_stream_factory(&self) -> Option<Box<dyn LiveStreamFactory>> {
        self.stream_factory_vcm.as_ref().map(|(peak, nz)| {
            Box::new(RecordingStreamFactory {
                peak_vcm: Arc::clone(peak),
                non_zero_vcm_frames: Arc::clone(nz),
            }) as Box<dyn LiveStreamFactory>
        })
    }

    fn mod_http_fetcher(&self) -> Result<Arc<dyn HttpFetcher>, CoreError> {
        self.mod_fetcher
            .clone()
            .ok_or_else(|| CoreError::Storage("no mock fetcher configured".into()))
    }

    fn mod_catalog_override(&self) -> Option<Vec<ModCatalogEntry>> {
        self.mod_catalog.clone()
    }

    fn clock_offset_ms(&self) -> u64 {
        self.clock_offset_ms.load(Ordering::Acquire)
    }
}

struct FakeModFetcher {
    responses: HashMap<String, (u16, Vec<u8>)>,
}

impl HttpFetcher for FakeModFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        validate_allowlisted_https_url(url)?;
        if let Some((status, body)) = self.responses.get(url) {
            if body.len() > max_bytes {
                return Err(ModsError::ModHub("exceeded max_bytes".into()));
            }
            return Ok(HttpResponse {
                status: *status,
                final_url: url.to_string(),
                body: body.clone(),
            });
        }
        Ok(HttpResponse {
            status: 404,
            final_url: url.to_string(),
            body: Vec::new(),
        })
    }
}

fn synthetic_mod_entry(
    id: &str,
    requires: Vec<&str>,
    api_url: &str,
    pin: String,
) -> ModCatalogEntry {
    ModCatalogEntry {
        id: id.into(),
        name: format!("Mod {id}"),
        tier: "github_release".into(),
        category: "Game Mod".into(),
        games: vec!["rdr2".into()],
        repo: Some(format!("owner/{id}")),
        version: "v1.0.0".into(),
        license: "MIT".into(),
        bridge_mode: "dsx_udp".into(),
        asset_type: "zip".into(),
        release_api_url: Some(api_url.into()),
        page_url: Some(format!("https://github.com/owner/{id}/releases/tag/v1.0.0")),
        pinned_sha256: Some(pin),
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: requires.into_iter().map(str::to_string).collect(),
        extra: BTreeMap::new(),
    }
}

#[test]
fn channel_test_mock_yield_guard_bt_0x32_and_usb_live_haptics_coordination() -> TestResult {
    // 1. Mock USB: completes cleanly + fails closed when paused/yielding.
    let mock_usb = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        Arc::clone(&mock_usb) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
    )?;
    let handle = rt.handle();

    let ok_msg = handle.run_channel_test(ChannelTestTarget::HapticLeft)?;
    assert!(ok_msg.contains("mock") && ok_msg.contains("HapticLeft"));
    assert!(!handle.snapshot().channel_test_busy);
    assert_eq!(
        handle.snapshot().last_channel_test_status.as_deref(),
        Some(ok_msg.as_str())
    );

    // Yield / Manual Pause blocks RunChannelTest deterministically.
    handle.send(EngineCommand::SetManualPause { paused: true })?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| s.yield_state.paused));
    let blocked = handle.run_channel_test(ChannelTestTarget::All);
    assert!(blocked.is_err(), "RunChannelTest must fail closed while yielding");
    assert!(
        handle
            .snapshot()
            .last_channel_test_status
            .as_deref()
            .unwrap_or("")
            .contains("paused/yielding")
    );
    rt.stop();

    // 2. Bluetooth 0x32: FrontLeft returns non-fatal USB-only notice; HapticLeft streams BT TLV;
    //    Panic Reset aborts in-flight BT channel test early!
    let mock_bt = Arc::new(MockTransport::new(ConnectionMode::Bluetooth));
    let mut rt_bt = EngineRuntime::start(
        Arc::clone(&mock_bt) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
    )?;
    let h_bt = rt_bt.handle();

    let notice = h_bt.run_channel_test(ChannelTestTarget::FrontLeft)?;
    assert!(notice.contains("USB-only"));
    assert_eq!(mock_bt.bt_haptics_count(), 0);

    let bt_ok = h_bt.run_channel_test(ChannelTestTarget::HapticLeft)?;
    assert!(bt_ok.contains("Bluetooth 0x32") && bt_ok.contains("HapticLeft"));
    assert!(
        mock_bt.bt_haptics_count() >= 30,
        "expected BT 0x32 channel test TLV packets, got {}",
        mock_bt.bt_haptics_count()
    );

    // Single-flight guard + Panic Reset abort during BT All channel test.
    let (tx_abort, rx_abort) = tokio::sync::oneshot::channel();
    h_bt.send(EngineCommand::RunChannelTest {
        target: ChannelTestTarget::All,
        reply: Some(tx_abort),
    })?;
    assert!(wait_for_snapshot(
        &h_bt,
        Duration::from_secs(2),
        |s| s.channel_test_busy
    ));
    let overlap = h_bt.run_channel_test(ChannelTestTarget::HapticRight);
    assert!(overlap.is_err(), "concurrent RunChannelTest must be rejected");
    h_bt.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    let aborted = rx_abort.blocking_recv()?;
    assert!(aborted.is_err(), "Panic Reset must abort in-flight BT channel test");
    assert!(wait_for_snapshot(
        &h_bt,
        Duration::from_secs(2),
        |s| !s.channel_test_busy
    ));
    rt_bt.stop();

    // 3. USB hardware + LiveHapticsWorker coordination: pauses live haptics during channel test,
    //    runs platform USB channel test, and resumes live haptics afterward!
    let bt_backend = Arc::new(MockBtBackend::new(Ok(BtDisconnectOutcome {
        masked_mac: "02:11:22:**:**:**".into(),
        radios_tried: 1,
    })));
    let peak = Arc::new(AtomicU64::new(0));
    let nz = Arc::new(AtomicUsize::new(0));
    let mut plat = TestPlatform::new(bt_backend);
    plat.usb_channel_test_delay_ms = 60;
    plat.stream_factory_vcm = Some((Arc::clone(&peak), Arc::clone(&nz)));
    let usb_calls = Arc::clone(&plat.usb_channel_test_calls);
    let synth_usb = Arc::new(SyntheticUsbTransport::new("0x00000300"));
    let mut rt_usb = EngineRuntime::start_with_platform(
        Arc::clone(&synth_usb) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::new(plat),
    )?;
    let h_usb = rt_usb.handle();
    h_usb.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Usb4Ch,
        reply: Some(reply),
    })?;
    assert!(wait_for_snapshot(
        &h_usb,
        Duration::from_secs(2),
        |s| s.haptics_status.running && !s.haptics_status.paused
    ));
    let usb_ok = h_usb.run_channel_test(ChannelTestTarget::All)?;
    assert!(usb_ok.contains("USB 4-ch"));
    assert_eq!(usb_calls.load(Ordering::SeqCst), 1);
    assert!(
        wait_for_snapshot(&h_usb, Duration::from_secs(2), |s| {
            s.haptics_status.running && !s.haptics_status.paused && !s.channel_test_busy
        }),
        "LiveHapticsWorker must resume cleanly after USB channel test"
    );
    rt_usb.stop();
    Ok(())
}

#[test]
fn bt_disconnect_success_access_denied_zero_pii_and_power_guardian_auto_off() -> TestResult {
    // 1. PowerGuardian unit contract for bt_auto_off_minutes (one-shot latch + resets).
    let mut pg = PowerGuardian::new(true, 60, 120, 0.0);
    pg.set_config(true, 60, 120, 1);
    assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Usb, true, 120.0));
    assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 59.9));
    assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 60.0));
    assert!(
        !pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 61.0),
        "bt_auto_off_minutes latch must fire only once until reset"
    );
    // Input activity resets latch & idle clock.
    let active_input = InputState {
        lx: 220,
        ..InputState::default()
    };
    pg.observe_input(&active_input, 65.0);
    assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 124.0));
    assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 125.0));
    // Disconnect/reconnect resets latch & idle clock cleanly.
    assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, false, 130.0));
    assert!(!pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 189.0));
    assert!(pg.take_bt_auto_off_trigger(ConnectionMode::Bluetooth, true, 190.0));

    // 2. Manual DisconnectBluetooth success + HW-001 disarm + Zero-PII check.
    let raw_mac_tail = "33:44:55";
    let raw_mac_full = "02:11:22:33:44:55";
    let masked_mac = "02:11:22:**:**:**";
    let mock_ok_backend = Arc::new(MockBtBackend::new(Ok(BtDisconnectOutcome {
        masked_mac: masked_mac.into(),
        radios_tried: 1,
    })));
    let mock_bt = Arc::new(MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac());
    assert_eq!(mock_bt.controller_bt_mac_bytes(), Some(SYNTHETIC_MOCK_BT_MAC_BYTES));

    let mut rt_ok = EngineRuntime::start_with_bt_backend(
        Arc::clone(&mock_bt) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::clone(&mock_ok_backend) as _,
    )?;
    let h_ok = rt_ok.handle();
    h_ok.request(|reply| EngineCommand::ApplyManualTrigger {
        side: TriggerSide::Right,
        effect: TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 6,
            strength: 7,
            ..TriggerEffect::off()
        },
        label: "pre_bt_off".into(),
        ttl_s: None,
        reply: Some(reply),
    })?;

    let status = h_ok.disconnect_bluetooth()?;
    assert!(status.contains(masked_mac));
    assert!(!status.contains(raw_mac_tail));
    assert_eq!(mock_ok_backend.calls(), vec![SYNTHETIC_MOCK_BTH_ADDR]);
    assert!(!h_ok.snapshot().connected, "HID handle must be closed");

    let last_sent = mock_bt
        .sent_reports()
        .last()
        .cloned()
        .ok_or("expected disarm report before BT disconnect")?;
    assert_eq!(last_sent.command.motor_left, 0);
    assert_eq!(last_sent.command.motor_right, 0);
    assert_eq!(
        last_sent.command.left_trigger.as_ref().map(|t| t.mode),
        Some(TriggerMode::Off)
    );
    assert_eq!(
        last_sent.command.right_trigger.as_ref().map(|t| t.mode),
        Some(TriggerMode::Off)
    );

    let snap_json = serde_json::to_string(&*h_ok.snapshot())?;
    assert!(!snap_json.contains(raw_mac_full) && !snap_json.contains(raw_mac_tail));
    rt_ok.stop();

    // 3. AccessDenied Zero-PII fallback.
    let mock_denied_backend = Arc::new(MockBtBackend::new(Err(BtDisconnectError::AccessDenied {
        masked_mac: masked_mac.into(),
        radios_tried: 1,
    })));
    let mock_bt2 = Arc::new(MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac());
    let mut rt_denied = EngineRuntime::start_with_bt_backend(
        Arc::clone(&mock_bt2) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::clone(&mock_denied_backend) as _,
    )?;
    let h_denied = rt_denied.handle();
    let denied_res = h_denied.disconnect_bluetooth();
    assert!(denied_res.is_err());
    let denied_status = h_denied
        .snapshot()
        .last_bt_disconnect_status
        .clone()
        .unwrap_or_default();
    assert!(denied_status.contains(masked_mac) && denied_status.contains("denied"));
    assert!(!denied_status.contains(raw_mac_tail));
    rt_denied.stop();

    // 4. End-to-end PowerGuardian `bt_auto_off_minutes` auto-trigger via EnginePlatform clock offset.
    let auto_backend = Arc::new(MockBtBackend::new(Ok(BtDisconnectOutcome {
        masked_mac: masked_mac.into(),
        radios_tried: 1,
    })));
    let plat = TestPlatform::new(Arc::clone(&auto_backend) as _);
    let clock_offset = Arc::clone(&plat.clock_offset_ms);
    let mock_bt3 = Arc::new(MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac());
    let mut rt_auto = EngineRuntime::start_with_platform(
        Arc::clone(&mock_bt3) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::new(plat),
    )?;
    let h_auto = rt_auto.handle();
    let mut settings = h_auto.snapshot().settings.clone();
    settings.bt_auto_off_minutes = 1;
    h_auto.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(settings),
        reply: Some(reply),
    })?;
    assert_eq!(h_auto.snapshot().bt_auto_off_minutes, 1);

    clock_offset.store(65_000, Ordering::Release);
    assert!(
        wait_for_snapshot(&h_auto, Duration::from_secs(2), |s| {
            !s.connected
                && !s.bt_disconnect_busy
                && s.last_bt_disconnect_status
                    .as_deref()
                    .is_some_and(|st| st.contains(masked_mac))
        }),
        "PowerGuardian bt_auto_off_minutes must auto-trigger BT disconnect once"
    );
    thread::sleep(Duration::from_millis(60));
    assert_eq!(
        auto_backend.calls(),
        vec![SYNTHETIC_MOCK_BTH_ADDR],
        "auto-off must fire exactly once and never loop"
    );
    rt_auto.stop();
    Ok(())
}

#[test]
fn dsx_type10_wav_routes_to_live_haptics_mixin_and_bt_standalone_with_panic_cancel() -> TestResult {
    // 1. LiveHapticsWorker mix-in: 8-bit PCM DSX Type 10 WAV mixes non-zero VCM samples into ch3/4
    //    (even while LiveHapticsWorker capture is pure silence, and WITHOUT flat HID rumble fallback!).
    let peak_vcm = Arc::new(AtomicU64::new(0));
    let nz_vcm = Arc::new(AtomicUsize::new(0));
    let bt_backend = Arc::new(MockBtBackend::new(Ok(BtDisconnectOutcome {
        masked_mac: "02:11:22:**:**:**".into(),
        radios_tried: 1,
    })));
    let mut plat = TestPlatform::new(bt_backend);
    plat.stream_factory_vcm = Some((Arc::clone(&peak_vcm), Arc::clone(&nz_vcm)));
    let synth_usb = Arc::new(SyntheticUsbTransport::new("0x00000300"));
    let mut rt = EngineRuntime::start_with_platform(
        Arc::clone(&synth_usb) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::new(plat),
    )?;
    let handle = rt.handle();
    handle.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Usb4Ch,
        reply: Some(reply),
    })?;
    let bound_dsx = handle.request(|reply| EngineCommand::StartDsx {
        port: 0,
        reply: Some(reply),
    })?;
    assert!(wait_for_snapshot(
        &handle,
        Duration::from_secs(2),
        |s| s.haptics_status.running && !s.haptics_status.paused
    ));

    let wav8_b64 = encode_b64(&build_pcm8_mono_wav(4_800, 110));
    let dsx_pkt = format!(r#"{{"instructions":[{{"type":10,"parameters":[0,"{wav8_b64}"]}}]}}"#);
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.send_to(dsx_pkt.as_bytes(), format!("127.0.0.1:{bound_dsx}"))?;

    assert!(
        wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
            s.wiretap
                .iter()
                .any(|w| w.channel == "dsx_audio" && w.detail.contains("live_vcm_mixin"))
        }),
        "DSX Type 10 WAV must route to live_vcm_mixin when LiveHapticsWorker is running"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && nz_vcm.load(Ordering::SeqCst) == 0 {
        thread::sleep(Duration::from_millis(8));
    }
    assert!(
        nz_vcm.load(Ordering::SeqCst) > 0 && peak_vcm.load(Ordering::SeqCst) > 2_000,
        "LiveHapticsWorker must render non-zero VCM samples from DSX Type 10 8-bit WAV"
    );
    // Verify no flat rumble fallback was injected onto ModUdp layer!
    assert_eq!(handle.snapshot().motor_left, 0);
    assert_eq!(handle.snapshot().motor_right, 0);

    // Panic Reset clears live VCM burst and suppresses subsequent DSX WAV packets.
    handle.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    let prev_tap_count = handle
        .snapshot()
        .wiretap
        .iter()
        .filter(|w| w.channel == "dsx_audio")
        .count();
    sock.send_to(dsx_pkt.as_bytes(), format!("127.0.0.1:{bound_dsx}"))?;
    thread::sleep(Duration::from_millis(80));
    let next_tap_count = handle
        .snapshot()
        .wiretap
        .iter()
        .filter(|w| w.channel == "dsx_audio")
        .count();
    assert_eq!(
        next_tap_count, prev_tap_count,
        "DSX Type 10 WAV must be dropped immediately while Panic Reset is active"
    );
    rt.stop();

    // 2. Standalone BT 0x32 WAV burst (LiveHapticsWorker stopped) + immediate cancel on Panic Reset.
    let mock_bt = Arc::new(MockTransport::new(ConnectionMode::Bluetooth));
    let mut rt_bt = EngineRuntime::start(
        Arc::clone(&mock_bt) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
    )?;
    let h_bt = rt_bt.handle();
    let bound_bt_dsx = h_bt.request(|reply| EngineCommand::StartDsx {
        port: 0,
        reply: Some(reply),
    })?;
    // 1.0 s (16 kHz 8-bit PCM -> resampled 3x to 48,000 frames -> 94 BT 0x32 packets @ ~10.67 ms,
    // fitting comfortably inside a single UDP datagram!)
    let wav_1s_b64 = encode_b64(&build_pcm8_mono_wav_sr(16_000, 16_000, 110));
    let pkt_1s = format!(r#"{{"instructions":[{{"type":10,"parameters":[0,"{wav_1s_b64}"]}}]}}"#);
    sock.send_to(pkt_1s.as_bytes(), format!("127.0.0.1:{bound_bt_dsx}"))?;

    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(2) && mock_bt.bt_haptics_count() < 2 {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        mock_bt.bt_haptics_count() >= 2,
        "standalone BT 0x32 DSX Type 10 WAV burst must stream TLV chunks"
    );
    // Cancel mid-burst via Panic Reset!
    h_bt.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    thread::sleep(Duration::from_millis(45));
    let after_cancel = mock_bt.bt_haptics_count();
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        mock_bt.bt_haptics_count(),
        after_cancel,
        "Panic Reset must cancel standalone BT 0x32 VCM burst immediately"
    );
    assert!(
        after_cancel < 80,
        "burst should have been cancelled well before all 94 packets (got {after_cancel})"
    );
    rt_bt.stop();
    Ok(())
}

#[test]
fn five_led_battery_fuel_bar_and_haptic_lpf_and_save_current_to_profile() -> TestResult {
    // 1. Pure fuel-bar bucket & BDM layout tests.
    let expected = [
        (0u8, 0x00u8),
        (5, 0x00),
        (6, 0x04),
        (20, 0x04),
        (21, 0x0A),
        (40, 0x0A),
        (41, 0x15),
        (60, 0x15),
        (61, 0x1B),
        (80, 0x1B),
        (81, 0x1F),
        (100, 0x1F),
    ];
    for (pct, mask) in expected {
        assert_eq!(battery_percent_to_fuel_bar(pct, None), mask);
        assert_eq!(
            battery_percent_to_fuel_bar(pct, Some(PlayerLedLayout::Full)),
            mask
        );
        assert_eq!(
            battery_percent_to_fuel_bar(pct, Some(PlayerLedLayout::Mirrored)),
            mask
        );
    }
    assert_eq!(mirror_player_led_mask(0x01), 0x10);
    assert_eq!(mirror_player_led_mask(0x02), 0x08);
    assert_eq!(mirror_player_led_mask(0x04), 0x04);

    // 2. Engine runtime: 5-LED fuel bar + haptic_lpf + SaveCurrentToProfile.
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        Arc::clone(&mock) as _,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
    )?;
    let handle = rt.handle();

    // Enable battery_player_leds + battery_led_indicator + eco threshold and check snapshot + wire.
    let mut s = handle.snapshot().settings.clone();
    s.battery_player_leds = true;
    s.battery_led_indicator = true;
    s.eco_battery_threshold_pct = 30;
    handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(s),
        reply: Some(reply),
    })?;
    assert!(handle.snapshot().battery_player_leds);
    assert!(handle.snapshot().battery_led_indicator);
    assert_eq!(handle.snapshot().eco_battery_threshold_pct, 30);

    for (pct, expected_mask) in [(5u8, 0x00u8), (15, 0x04), (35, 0x0A), (55, 0x15), (75, 0x1B), (95, 0x1F)] {
        handle.send(EngineCommand::SimulateMockInput {
            patch: SimulatedInputPatch {
                battery_percent: Some(pct),
                ..Default::default()
            },
        })?;
        assert!(
            wait_for_snapshot(&handle, Duration::from_secs(2), |sn| {
                sn.input.battery_percent == pct && sn.player_leds == expected_mask
            }),
            "expected player_leds 0x{expected_mask:02X} for battery {pct}%"
        );
        let last_rep = mock.sent_reports().last().cloned().ok_or("missing HID report")?;
        assert_eq!(last_rep.command.player_leds, Some(expected_mask));
        // USB output report byte 44 (offset 1 + 43) holds player_leds | 0x20 (instant).
        assert_eq!(last_rep.raw_bytes[44] & 0x1F, expected_mask);
    }

    // Toggle hardware haptic_lpf ON and OFF, verifying wire report valid_flag1::HAPTIC_LPF & byte 40 (offset 1 + 39).
    handle.set_haptic_lpf(true)?;
    assert!(wait_for_snapshot(
        &handle,
        Duration::from_secs(2),
        |sn| sn.haptic_lpf && sn.settings.haptic_lpf
    ));
    let lpf_on_rep = mock.sent_reports().last().cloned().ok_or("missing LPF ON report")?;
    assert_eq!(lpf_on_rep.command.haptic_lpf, Some(true));
    assert_ne!(lpf_on_rep.raw_bytes[2] & valid_flag1::HAPTIC_LPF, 0);
    assert_eq!(lpf_on_rep.raw_bytes[40], 1);

    // SaveCurrentToProfile MUST reject built-in immutable profiles!
    let reject_default = handle.save_current_to_profile("default");
    assert!(reject_default.is_err());
    let reject_fps = handle.save_current_to_profile("fps_shooter");
    assert!(reject_fps.is_err());

    // Create a custom profile, apply manual L2/R2 + LED + haptic_lpf=true, and snapshot into it!
    let mut custom: ProfileConfig = handle
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("missing default profile")?;
    custom.id = "my_tactical".into();
    custom.name = "My Tactical".into();
    handle.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom),
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::SelectProfile {
        profile_id: "my_tactical".into(),
        reply: Some(reply),
    })?;

    let l2_eff = TriggerEffect {
        mode: TriggerMode::Feedback,
        position: 3,
        strength: 5,
        ..TriggerEffect::off()
    };
    let r2_eff = TriggerEffect {
        mode: TriggerMode::Weapon,
        position: 2,
        end_position: 6,
        strength: 8,
        ..TriggerEffect::off()
    };
    handle.request(|reply| EngineCommand::ApplyManualTrigger {
        side: TriggerSide::Left,
        effect: l2_eff.clone(),
        label: "manual_l2".into(),
        ttl_s: None,
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::ApplyManualTrigger {
        side: TriggerSide::Right,
        effect: r2_eff.clone(),
        label: "manual_r2".into(),
        ttl_s: None,
        reply: Some(reply),
    })?;
    handle.send(EngineCommand::SetLedMode {
        mode: DynamicLightbarMode::Rainbow,
        rgb: Some([12, 180, 240]),
    })?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |sn| {
        sn.led_mode == DynamicLightbarMode::Rainbow && sn.led_base_rgb == [12, 180, 240]
    }));

    handle.save_current_to_profile("my_tactical")?;

    // Verify saved atomically on disk with triggers, LED settings, and haptic_lpf!
    let reloaded_store = ProfileStore::open(tmp.path().join("profiles"))?;
    let saved = reloaded_store.get("my_tactical")?;
    assert_eq!(saved.left_trigger.to_effect()?, l2_eff);
    assert_eq!(saved.right_trigger.to_effect()?, r2_eff);
    assert_eq!(saved.lightbar_rgb, [12, 180, 240]);
    assert_eq!(saved.led_mode.as_deref(), Some("rainbow"));
    assert!(saved.haptic_lpf);

    // Toggle haptic_lpf OFF and verify wire report disables it.
    handle.set_haptic_lpf(false)?;
    assert!(wait_for_snapshot(
        &handle,
        Duration::from_secs(2),
        |sn| !sn.haptic_lpf && !sn.settings.haptic_lpf
    ));
    let lpf_off_rep = mock.sent_reports().last().cloned().ok_or("missing LPF OFF report")?;
    assert_eq!(lpf_off_rep.command.haptic_lpf, Some(false));
    assert_ne!(lpf_off_rep.raw_bytes[2] & valid_flag1::HAPTIC_LPF, 0);
    assert_eq!(lpf_off_rep.raw_bytes[40], 0);

    // Backwards-compat serde default check for AppSettings without new fields.
    let old_settings: AppSettings = serde_json::from_str(r#"{"schema_version": 1}"#)?;
    assert!(!old_settings.battery_player_leds);
    assert!(!old_settings.haptic_lpf);

    rt.stop();
    Ok(())
}

#[test]
fn mod_bundle_preview_install_commit_and_mid_bundle_rollback_zero_pii() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path().join("appdata");
    let game_dir = tmp.path().join("Games").join("RDR2");
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&game_dir)?;

    let dep_zip = make_store_zip(&[("dinput8.dll", b"dep-loader-binary")]);
    let target_zip = make_store_zip(&[("scripts/ds5.asi", b"target-mod-binary")]);

    let dep_zip_tmp = tmp.path().join("dep.zip");
    let target_zip_tmp = tmp.path().join("target.zip");
    fs::write(&dep_zip_tmp, &dep_zip)?;
    fs::write(&target_zip_tmp, &target_zip)?;
    let dep_sha = sha256_file_safe(&dep_zip_tmp, 1024 * 1024)?;
    let target_sha = sha256_file_safe(&target_zip_tmp, 1024 * 1024)?;

    let dep_api = "https://api.github.com/repos/owner/dep_loader/releases/tags/v1.0.0";
    let dep_dl = "https://github.com/owner/dep_loader/releases/download/v1.0.0/dep_loader.zip";
    let tgt_api = "https://api.github.com/repos/owner/target_mod/releases/tags/v1.0.0";
    let tgt_dl = "https://github.com/owner/target_mod/releases/download/v1.0.0/target_mod.zip";

    let dep_release_json = serde_json::json!({
        "tag_name": "v1.0.0",
        "assets": [{ "name": "dep_loader.zip", "browser_download_url": dep_dl }]
    })
    .to_string()
    .into_bytes();
    let tgt_release_json = serde_json::json!({
        "tag_name": "v1.0.0",
        "assets": [{ "name": "target_mod.zip", "browser_download_url": tgt_dl }]
    })
    .to_string()
    .into_bytes();

    // 1. Mid-bundle failure at step 2 (wrong SHA-256 on target_mod) MUST roll back dep_loader!
    let mut bad_responses = HashMap::new();
    bad_responses.insert(dep_api.to_string(), (200, dep_release_json.clone()));
    bad_responses.insert(dep_dl.to_string(), (200, dep_zip.clone()));
    bad_responses.insert(tgt_api.to_string(), (200, tgt_release_json.clone()));
    bad_responses.insert(tgt_dl.to_string(), (200, target_zip.clone()));

    let bt_backend = Arc::new(MockBtBackend::new(Ok(BtDisconnectOutcome {
        masked_mac: "02:11:22:**:**:**".into(),
        radios_tried: 1,
    })));
    let mut plat_fail = TestPlatform::new(Arc::clone(&bt_backend) as _);
    plat_fail.mod_fetcher = Some(Arc::new(FakeModFetcher {
        responses: bad_responses,
    }));
    plat_fail.mod_catalog = Some(vec![
        synthetic_mod_entry("dep_loader", vec![], dep_api, dep_sha.clone()),
        synthetic_mod_entry("target_mod", vec!["dep_loader"], tgt_api, "0".repeat(64)),
    ]);

    let mut rt_fail = EngineRuntime::start_with_platform(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir.clone()),
            ..EngineConfig::default()
        },
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::new(plat_fail),
    )?;
    let h_fail = rt_fail.handle();

    let plan = h_fail.preview_mod_bundle("target_mod")?;
    assert_eq!(plan.step_mod_ids(), vec!["dep_loader", "target_mod"]);
    assert!(plan.can_auto_install_all);

    let fail_res = h_fail.install_mod_bundle("target_mod", "rdr2", game_dir.clone());
    match fail_res {
        Err(CoreError::Mods(ModsError::BundleInstallFailed(ref report))) => {
            assert_eq!(report.failed_mod_id, "target_mod");
            assert_eq!(report.step_index, 1);
            assert!(report.rollback_complete);
            assert_eq!(report.rolled_back_mod_ids, vec!["dep_loader".to_string()]);
        }
        other => {
            return Err(format!("expected BundleInstallFailed with rollback, got {other:?}").into());
        }
    }
    assert!(
        !game_dir.join("dinput8.dll").exists(),
        "step 1 dep_loader must have been rolled back cleanly from game_dir"
    );
    let rb_status = h_fail
        .snapshot()
        .last_mod_bundle_status
        .clone()
        .unwrap_or_default();
    assert!(rb_status.contains("Rolled back 1 mod(s): dep_loader"));
    assert!(!h_fail.snapshot().mod_bundle_busy);
    rt_fail.stop();

    // 2. Full valid bundle install succeeds and persists both steps.
    let mut ok_responses = HashMap::new();
    ok_responses.insert(dep_api.to_string(), (200, dep_release_json));
    ok_responses.insert(dep_dl.to_string(), (200, dep_zip));
    ok_responses.insert(tgt_api.to_string(), (200, tgt_release_json));
    ok_responses.insert(tgt_dl.to_string(), (200, target_zip));

    let mut plat_ok = TestPlatform::new(bt_backend);
    plat_ok.mod_fetcher = Some(Arc::new(FakeModFetcher {
        responses: ok_responses,
    }));
    plat_ok.mod_catalog = Some(vec![
        synthetic_mod_entry("dep_loader", vec![], dep_api, dep_sha),
        synthetic_mod_entry("target_mod", vec!["dep_loader"], tgt_api, target_sha),
    ]);

    let mut rt_ok = EngineRuntime::start_with_platform(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir),
            ..EngineConfig::default()
        },
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::new(plat_ok),
    )?;
    let h_ok = rt_ok.handle();

    let report = h_ok.install_mod_bundle("target_mod", "rdr2", game_dir.clone())?;
    assert_eq!(report.installed.len(), 2);
    assert!(game_dir.join("dinput8.dll").exists());
    assert!(game_dir.join("scripts").join("ds5.asi").exists());
    let ok_status = h_ok
        .snapshot()
        .last_mod_bundle_status
        .clone()
        .unwrap_or_default();
    assert!(ok_status.contains("Installed mod bundle 'target_mod' (2 installed"));

    // Preview after install skips already-installed mods!
    let post_plan = h_ok.preview_mod_bundle("target_mod")?;
    assert!(post_plan.steps.is_empty());
    assert!(post_plan.target_already_installed);
    assert_eq!(post_plan.already_installed_deps, vec!["dep_loader".to_string()]);
    rt_ok.stop();
    Ok(())
}

#[test]
fn usb_channel_test_aborts_mid_flight_on_panic_reset() -> TestResult {
    let bt_backend = Arc::new(MockBtBackend::new(Ok(BtDisconnectOutcome {
        masked_mac: "02:11:22:**:**:**".into(),
        radios_tried: 1,
    })));
    let mut plat = TestPlatform::new(bt_backend);
    plat.usb_channel_test_delay_ms = 600;
    let usb_calls = Arc::clone(&plat.usb_channel_test_calls);
    let saw_cancel = Arc::clone(&plat.usb_channel_test_saw_cancel);
    let synth_usb = Arc::new(SyntheticUsbTransport::new("0x00000300"));
    let mut rt = EngineRuntime::start_with_platform(
        Arc::clone(&synth_usb) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
        Arc::new(plat),
    )?;
    let handle = rt.handle();

    let started = Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle.send(EngineCommand::RunChannelTest {
        target: ChannelTestTarget::All,
        reply: Some(tx),
    })?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.channel_test_busy && usb_calls.load(Ordering::SeqCst) == 1
    }));

    // Panic Reset must propagate cancel token into run_usb_channel_test and abort mid-flight.
    handle.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    let res = rx.blocking_recv()?;
    let elapsed = started.elapsed();
    assert!(res.is_err(), "Panic Reset must abort in-flight USB channel test");
    assert!(
        saw_cancel.load(Ordering::Acquire),
        "run_usb_channel_test must observe cancel flag set mid-flight"
    );
    assert!(
        elapsed < Duration::from_millis(450),
        "USB channel test should abort promptly instead of waiting full 600 ms (elapsed {elapsed:?})"
    );
    assert!(wait_for_snapshot(
        &handle,
        Duration::from_secs(2),
        |s| !s.channel_test_busy
    ));
    rt.stop();
    Ok(())
}

#[test]
fn import_config_backup_syncs_and_rolls_back_haptic_lpf_override() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        Arc::clone(&mock) as _,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
    )?;
    let handle = rt.handle();

    // Activate hardware haptic_lpf override = true.
    handle.set_haptic_lpf(true)?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |sn| {
        sn.haptic_lpf && sn.settings.haptic_lpf
    }));
    let on_rep = mock.sent_reports().last().cloned().ok_or("missing LPF ON report")?;
    assert_eq!(on_rep.command.haptic_lpf, Some(true));
    assert_eq!(on_rep.raw_bytes[40], 1);

    // Seed a custom disk profile so Merge mode can deterministically fail on case-collision AFTER
    // apply_res mutates settings & arbiter, exercising the rollback path.
    let mut custom: ProfileConfig = handle
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("missing default profile")?;
    custom.id = "CustomLpfCase".into();
    custom.name = "Custom LPF Case".into();
    handle.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom.clone()),
        reply: Some(reply),
    })?;

    let exported = handle.request(|reply| EngineCommand::ExportConfigBackup { reply })?;
    let mut backup_lpf_false: serde_json::Value = serde_json::from_str(&exported)?;
    backup_lpf_false["settings"]["haptic_lpf"] = serde_json::Value::Bool(false);

    // 1. Rollback branch: Merge backup with haptic_lpf: false + colliding profile casing fails
    //    inside apply_backup_profiles -> rollback MUST restore active haptic_lpf == true!
    let mut rollback_backup = backup_lpf_false.clone();
    let mut colliding = custom;
    colliding.id = "customlpfcase".into();
    rollback_backup["profiles"] = serde_json::json!([serde_json::to_value(&colliding)?]);
    let rollback_json = serde_json::to_string(&rollback_backup)?;
    let rb_res = handle.request(|reply| EngineCommand::ImportConfigBackup {
        json: rollback_json,
        mode: BackupImportMode::Merge,
        reply,
    });
    assert!(rb_res.is_err(), "colliding Merge import must fail and roll back");
    let snap_after_rb = handle.snapshot();
    assert!(snap_after_rb.haptic_lpf, "rollback must restore arbiter haptic_lpf=true");
    assert!(snap_after_rb.settings.haptic_lpf);
    let rb_rep = mock.sent_reports().last().cloned().ok_or("missing post-rollback report")?;
    assert_eq!(rb_rep.command.haptic_lpf, Some(true));
    assert_eq!(rb_rep.raw_bytes[40], 1);

    // 2. Valid import with haptic_lpf: false MUST clear active true override on snapshot & wire!
    let lpf_false_json = serde_json::to_string(&backup_lpf_false)?;
    handle.request(|reply| EngineCommand::ImportConfigBackup {
        json: lpf_false_json,
        mode: BackupImportMode::Replace,
        reply,
    })?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |sn| {
        !sn.haptic_lpf && !sn.settings.haptic_lpf
    }));
    let off_rep = mock.sent_reports().last().cloned().ok_or("missing post-import LPF OFF report")?;
    assert_eq!(off_rep.command.haptic_lpf, Some(false));
    assert_ne!(off_rep.raw_bytes[2] & valid_flag1::HAPTIC_LPF, 0);
    assert_eq!(off_rep.raw_bytes[40], 0);

    // 3. Reverse direction: importing backup with haptic_lpf: true re-enables override on wire!
    let mut backup_lpf_true = backup_lpf_false;
    backup_lpf_true["settings"]["haptic_lpf"] = serde_json::Value::Bool(true);
    let lpf_true_json = serde_json::to_string(&backup_lpf_true)?;
    handle.request(|reply| EngineCommand::ImportConfigBackup {
        json: lpf_true_json,
        mode: BackupImportMode::Replace,
        reply,
    })?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |sn| {
        sn.haptic_lpf && sn.settings.haptic_lpf
    }));
    let re_on_rep = mock.sent_reports().last().cloned().ok_or("missing post-import LPF ON report")?;
    assert_eq!(re_on_rep.command.haptic_lpf, Some(true));
    assert_eq!(re_on_rep.raw_bytes[40], 1);

    rt.stop();
    Ok(())
}

#[test]
fn deck_cycle_preset_resolves_trigger_presets_profiles_and_easy_presets() -> TestResult {
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        Arc::clone(&mock) as _,
        EngineConfig::default(),
        None,
        Some(Arc::new(MockAudioEndpointController::default())),
    )?;
    let handle = rt.handle();

    let mut custom: ProfileConfig = handle
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("missing default profile")?;
    custom.id = "deck_cycle_test".into();
    custom.name = "Deck Cycle Test".into();
    custom.deck_overrides = Some(DeckOverrides {
        edge_left_paddle: DeckAction::CycleTriggerPreset {
            presets: vec![
                "heavy_rifle".into(),
                "bow_draw".into(),
                "off".into(),
                "fps_shooter".into(),
                "fps".into(),
                "nonexistent_preset".into(),
            ],
        },
        ..DeckOverrides::default()
    });
    handle.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom),
        reply: Some(reply),
    })?;
    handle.request(|reply| EngineCommand::SelectProfile {
        profile_id: "deck_cycle_test".into(),
        reply: Some(reply),
    })?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.selected_profile_id == "deck_cycle_test"
    }));

    let tap_left_paddle = |h: &EngineHandle| -> Result<(), Box<dyn Error>> {
        h.send(EngineCommand::SimulateMockInput {
            patch: SimulatedInputPatch {
                buttons_2: Some(0x40),
                ..Default::default()
            },
        })?;
        assert!(wait_for_snapshot(h, Duration::from_secs(2), |s| {
            (s.input.buttons_2 & 0x40) != 0
        }));
        h.send(EngineCommand::SimulateMockInput {
            patch: SimulatedInputPatch {
                buttons_2: Some(0x00),
                ..Default::default()
            },
        })?;
        assert!(wait_for_snapshot(h, Duration::from_secs(2), |s| {
            (s.input.buttons_2 & 0x40) == 0
        }));
        Ok(())
    };

    // 1. Official trigger preset fallback: "heavy_rifle" -> Weapon(pos=3, end=6, strength=8).
    tap_left_paddle(&handle)?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.active_label == "deck:heavy_rifle"
            && s.left_trigger.mode == TriggerMode::Weapon
            && s.right_trigger.mode == TriggerMode::Weapon
            && s.right_trigger.strength == 8
    }));

    // 2. Unofficial trigger preset fallback: "bow_draw" -> Bow(pos=1, end=7, strength=6, snap_force=7).
    tap_left_paddle(&handle)?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.active_label == "deck:bow_draw"
            && s.left_trigger.mode == TriggerMode::Bow
            && s.right_trigger.mode == TriggerMode::Bow
            && s.right_trigger.snap_force == 7
    }));

    // 3. Trigger preset fallback: "off" -> Off on both L2 and R2.
    tap_left_paddle(&handle)?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.active_label == "deck:off"
            && s.left_trigger.mode == TriggerMode::Off
            && s.right_trigger.mode == TriggerMode::Off
    }));

    // 4. Profile resolution still works: "fps_shooter".
    tap_left_paddle(&handle)?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.active_label == "deck:fps_shooter"
    }));

    // 5. EasyPresetId resolution still works: "fps".
    tap_left_paddle(&handle)?;
    assert!(wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.easy_mode.preset == EasyPresetId::Fps
    }));

    // 6. Unknown preset name cleanly no-ops without error.
    tap_left_paddle(&handle)?;
    let final_snap = handle.snapshot();
    assert_eq!(final_snap.easy_mode.preset, EasyPresetId::Fps);
    assert!(final_snap.last_error.is_none());

    rt.stop();
    Ok(())
}
