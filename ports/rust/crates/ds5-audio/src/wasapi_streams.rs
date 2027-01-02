//! Live Win32 WASAPI loopback capture (System + Win11 Per-Process Loopback),
//! 4-channel `0x0033` DualSense USB render sink, Hann-faded channel test, default-device watcher,
//! and deterministic injectable stream/COM backend traits (`BUG-004`, `CONCURRENCY-004`,
//! `BUG-007`, `HW-005`, `PROTO-007`, `PERF-006`, `TEST-001`, `TEST-009`).

use std::any::Any;
use std::f32::consts::{PI, TAU};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;

use crate::dsp_haptics::BT_HAPTICS_TLV_BYTES;
use crate::error::AudioError;
use crate::resampler::{FixedStereoRing, StereoLinearResampler, downmix_frame_to_stereo};
use crate::session_probe::ProcessLoopbackMode;
use crate::wasapi_win32::ChannelTestTarget;

pub const MIN_PPL_WINDOWS_BUILD: u32 = 20_348;
const MAX_PACKETS_PER_READ: usize = 32;
const CAPTURE_RING_CAPACITY_FRAMES: usize = 8_192;
const DECODE_CHUNK_FRAMES: usize = 1_024;
const RENDER_STALL_TIMEOUT: Duration = Duration::from_millis(160);

pub trait CaptureSource: Send {
    fn sample_rate(&self) -> u32;
    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError>;
}

pub trait UsbRenderSink: Send {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError>;
}

pub trait BtHapticsSink: Send {
    fn send_bt_tlv(&mut self, payload: &[u8; BT_HAPTICS_TLV_BYTES]) -> Result<(), AudioError>;
}

/// Validated PCM / IEEE-Float sample encodings supported by [`PacketCaptureEngine`] (`HW-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureSampleFormat {
    Float32,
    Pcm16,
    Pcm24,
    Pcm32,
}

impl CaptureSampleFormat {
    #[inline]
    pub fn bytes_per_sample(self) -> usize {
        match self {
            Self::Pcm16 => 2,
            Self::Pcm24 => 3,
            Self::Float32 | Self::Pcm32 => 4,
        }
    }
}

/// Callback invoked on a captured packet `(frame_count, Some(raw_bytes) | None_for_silence)`.
pub type CapturePacketCallback<'a> = dyn FnMut(usize, Option<&[u8]>) -> Result<(), AudioError> + 'a;

/// Thin packet-level WASAPI capture backend seam (`TEST-009`).
pub trait CaptureClientBackend: Send {
    /// Drain at most one pending capture packet. Returns `Ok(false)` when no packet is available
    /// (`GetNextPacketSize() == 0`, `AUDCLNT_S_BUFFER_EMPTY`, or `num_frames == 0`).
    /// Implementations MUST release any acquired WASAPI buffer and propagate `ReleaseBuffer` errors.
    fn drain_one_packet(
        &mut self,
        bytes_per_frame: usize,
        on_packet: &mut CapturePacketCallback<'_>,
    ) -> Result<bool, AudioError>;

    fn stop(&mut self);
}

/// Zero-allocation RT capture engine decoding raw unaligned byte packets (`Float32`, `Pcm16`,
/// `Pcm24`, `Pcm32`), folding `1..=8` surround/LFE channels into stereo, resampling into a
/// fixed-capacity ring buffer, and bounding per-call drain iterations (`CONCURRENCY-004`, `PERF-006`).
pub struct PacketCaptureEngine<C: CaptureClientBackend> {
    client: C,
    channels: usize,
    sample_format: CaptureSampleFormat,
    bytes_per_frame: usize,
    resampler: StereoLinearResampler,
    raw_l: Box<[f32; DECODE_CHUNK_FRAMES]>,
    raw_r: Box<[f32; DECODE_CHUNK_FRAMES]>,
    ring: FixedStereoRing,
}

impl<C: CaptureClientBackend> PacketCaptureEngine<C> {
    pub fn new(
        client: C,
        src_sample_rate: u32,
        channels: usize,
        sample_format: CaptureSampleFormat,
    ) -> Result<Self, AudioError> {
        if channels == 0 || channels > 32 {
            return Err(AudioError::InvalidConfig(format!(
                "invalid capture channel count: {channels}"
            )));
        }
        let bytes_per_frame = channels
            .checked_mul(sample_format.bytes_per_sample())
            .ok_or_else(|| AudioError::InvalidConfig("capture frame byte size overflow".into()))?;
        let resampler = StereoLinearResampler::new(src_sample_rate, USB_AUDIO_SAMPLE_RATE)?;
        Ok(Self {
            client,
            channels,
            sample_format,
            bytes_per_frame,
            resampler,
            raw_l: Box::new([0.0; DECODE_CHUNK_FRAMES]),
            raw_r: Box::new([0.0; DECODE_CHUNK_FRAMES]),
            ring: FixedStereoRing::with_capacity(CAPTURE_RING_CAPACITY_FRAMES),
        })
    }
}

impl<C: CaptureClientBackend> Drop for PacketCaptureEngine<C> {
    fn drop(&mut self) {
        self.client.stop();
    }
}

#[inline]
fn decode_capture_sample(bytes: &[u8], fmt: CaptureSampleFormat) -> f32 {
    let v = match fmt {
        CaptureSampleFormat::Float32 => {
            f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        }
        CaptureSampleFormat::Pcm16 => {
            f32::from(i16::from_le_bytes([bytes[0], bytes[1]])) / 32_768.0
        }
        CaptureSampleFormat::Pcm24 => {
            let signed = i32::from_le_bytes([0, bytes[0], bytes[1], bytes[2]]) >> 8;
            (signed as f32) / 8_388_608.0
        }
        CaptureSampleFormat::Pcm32 => {
            (i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as f64 / 2_147_483_648.0)
                as f32
        }
    };
    if v.is_finite() {
        v.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

impl<C: CaptureClientBackend> CaptureSource for PacketCaptureEngine<C> {
    fn sample_rate(&self) -> u32 {
        USB_AUDIO_SAMPLE_RATE
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        let max_frames = out_l.len().min(out_r.len());
        if max_frames == 0 {
            return Ok(0);
        }

        let ch = self.channels;
        let fmt = self.sample_format;
        let bps = fmt.bytes_per_sample();
        let bpf = self.bytes_per_frame;

        for _ in 0..MAX_PACKETS_PER_READ {
            if self.ring.len() >= max_frames {
                break;
            }
            let raw_l = &mut *self.raw_l;
            let raw_r = &mut *self.raw_r;
            let resampler = &mut self.resampler;
            let ring = &mut self.ring;

            let had_packet = self.client.drain_one_packet(bpf, &mut |frames, opt_bytes| {
                if frames == 0 {
                    return Ok(());
                }
                match opt_bytes {
                    None => {
                        let mut rem = frames;
                        while rem > 0 {
                            let step = rem.min(DECODE_CHUNK_FRAMES);
                            raw_l[..step].fill(0.0);
                            raw_r[..step].fill(0.0);
                            resampler.process_into_ring(&raw_l[..step], &raw_r[..step], ring);
                            rem -= step;
                        }
                        Ok(())
                    }
                    Some(bytes) => {
                        let expected = frames.checked_mul(bpf).ok_or_else(|| {
                            AudioError::Wasapi("capture packet byte length overflow".into())
                        })?;
                        if bytes.len() < expected {
                            return Err(AudioError::Wasapi(
                                "truncated WASAPI capture packet buffer".into(),
                            ));
                        }
                        let valid = &bytes[..expected];
                        let mut frame_scratch = [0.0f32; 32];
                        let mut chunk_idx = 0usize;
                        for frame_bytes in valid.chunks_exact(bpf) {
                            for (c, sb) in frame_bytes.chunks_exact(bps).take(32).enumerate() {
                                frame_scratch[c] = decode_capture_sample(sb, fmt);
                            }
                            let (l, r) = downmix_frame_to_stereo(&frame_scratch[..ch.min(32)]);
                            raw_l[chunk_idx] = l;
                            raw_r[chunk_idx] = r;
                            chunk_idx += 1;
                            if chunk_idx == DECODE_CHUNK_FRAMES {
                                resampler.process_into_ring(raw_l, raw_r, ring);
                                chunk_idx = 0;
                            }
                        }
                        if chunk_idx > 0 {
                            resampler.process_into_ring(
                                &raw_l[..chunk_idx],
                                &raw_r[..chunk_idx],
                                ring,
                            );
                        }
                        Ok(())
                    }
                }
            })?;

            if !had_packet {
                break;
            }
        }

        Ok(self.ring.pop_into(&mut out_l[..max_frames], &mut out_r[..max_frames]))
    }
}

/// Thin event-driven 4-ch WASAPI render client seam (`TEST-009`).
pub trait RenderClientBackend: Send {
    fn buffer_frames(&self) -> u32;
    fn current_padding(&mut self) -> Result<u32, AudioError>;
    fn wait_for_space(&mut self, timeout_ms: u32) -> Result<(), AudioError>;
    fn write_pcm16_frames(&mut self, frames: u32, pcm_bytes: &[u8]) -> Result<(), AudioError>;
    fn stop(&mut self);
}

/// Safe 4-channel `0x0033` render engine validating alignment/multiples, `buffer_frames > 0`,
/// `WAIT_FAILED`, and per-progress stall timeouts (`CONCURRENCY-004`).
pub struct EventRenderEngine<R: RenderClientBackend> {
    client: R,
    stall_timeout: Duration,
}

impl<R: RenderClientBackend> EventRenderEngine<R> {
    pub fn new(client: R) -> Result<Self, AudioError> {
        Self::with_stall_timeout(client, RENDER_STALL_TIMEOUT)
    }

    pub fn with_stall_timeout(client: R, stall_timeout: Duration) -> Result<Self, AudioError> {
        if client.buffer_frames() == 0 {
            return Err(AudioError::Wasapi(
                "WASAPI render endpoint reported buffer_frames == 0".into(),
            ));
        }
        Ok(Self {
            client,
            stall_timeout,
        })
    }
}

impl<R: RenderClientBackend> Drop for EventRenderEngine<R> {
    fn drop(&mut self) {
        self.client.stop();
    }
}

impl<R: RenderClientBackend> UsbRenderSink for EventRenderEngine<R> {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
        if !interleaved.len().is_multiple_of(4) {
            return Err(AudioError::InvalidConfig(format!(
                "4-ch PCM16 slice length {} is not a multiple of 4 samples",
                interleaved.len()
            )));
        }
        let buf_frames = self.client.buffer_frames();
        if buf_frames == 0 {
            return Err(AudioError::Wasapi(
                "WASAPI render buffer_frames == 0".into(),
            ));
        }
        let total_frames = interleaved.len() / 4;
        if total_frames == 0 {
            return Ok(());
        }

        let mut offset = 0usize;
        let mut stall_deadline = Instant::now() + self.stall_timeout;
        let mut raw_bytes = [0u8; 480 * 4 * 2];

        while offset < total_frames {
            let padding = self.client.current_padding()?;
            let avail = buf_frames.saturating_sub(padding) as usize;
            if avail == 0 {
                if Instant::now() >= stall_deadline {
                    return Err(AudioError::Wasapi(
                        "WASAPI 4-ch render buffer stalled/timed out".into(),
                    ));
                }
                self.client.wait_for_space(40)?;
                continue;
            }

            let to_write = (total_frames - offset).min(avail).min(480);
            let src = &interleaved[offset * 4..(offset + to_write) * 4];
            let byte_len = src.len() * 2;
            for (idx, &sample) in src.iter().enumerate() {
                let le = sample.to_le_bytes();
                raw_bytes[idx * 2] = le[0];
                raw_bytes[idx * 2 + 1] = le[1];
            }
            self.client
                .write_pcm16_frames(to_write as u32, &raw_bytes[..byte_len])?;
            offset += to_write;
            stall_deadline = Instant::now() + self.stall_timeout;
        }
        Ok(())
    }
}

/// Injectable DualSense 4-ch render open seam enforcing `GetMixFormat() == 4ch` and
/// fresh `IAudioClient` activation before fallback `Initialize` (`PROTO-007`).
pub trait DualSenseRenderOpenBackend {
    fn query_mix_channels(&mut self) -> Result<u16, AudioError>;
    fn activate_and_init_primary(&mut self) -> Result<Box<dyn RenderClientBackend>, AudioError>;
    fn activate_and_init_fallback(&mut self) -> Result<Box<dyn RenderClientBackend>, AudioError>;
}

pub fn open_dualsense_render_with_backend(
    backend: &mut dyn DualSenseRenderOpenBackend,
) -> Result<Box<dyn UsbRenderSink>, AudioError> {
    let mix_ch = backend.query_mix_channels()?;
    if mix_ch != 4 {
        return Err(AudioError::InvalidConfig(format!(
            "DualSense USB audio endpoint is configured as {mix_ch}-channel (requires 4-channel quadraphonic mode in Windows Sound Settings so VCM channels 3-4 are preserved)"
        )));
    }
    let client = match backend.activate_and_init_primary() {
        Ok(primary) => primary,
        Err(_primary_err) => backend.activate_and_init_fallback()?,
    };
    Ok(Box::new(EventRenderEngine::new(client)?))
}

impl RenderClientBackend for Box<dyn RenderClientBackend> {
    fn buffer_frames(&self) -> u32 {
        (**self).buffer_frames()
    }
    fn current_padding(&mut self) -> Result<u32, AudioError> {
        (**self).current_padding()
    }
    fn wait_for_space(&mut self, timeout_ms: u32) -> Result<(), AudioError> {
        (**self).wait_for_space(timeout_ms)
    }
    fn write_pcm16_frames(&mut self, frames: u32, pcm_bytes: &[u8]) -> Result<(), AudioError> {
        (**self).write_pcm16_frames(frames, pcm_bytes)
    }
    fn stop(&mut self) {
        (**self).stop();
    }
}

/// Validates capture open invariants shared by Win32 and mock stream factories (`HW-005`, `BUG-007`, `BUG-008`).
pub fn validate_capture_target_preconditions(
    target: WasapiCaptureTarget,
    default_render_is_dualsense: bool,
    os_build: u32,
    self_pid: u32,
) -> Result<(), AudioError> {
    match target {
        WasapiCaptureTarget::SystemLoopback => {
            if default_render_is_dualsense {
                return Err(AudioError::InvalidConfig(
                    "AUDIO_DEFAULT_HIJACK: Windows default render device is DualSense Wireless Controller; refusing SystemLoopback self-feedback loop".into(),
                ));
            }
            Ok(())
        }
        WasapiCaptureTarget::ProcessLoopback { pid, .. } => {
            if pid == 0 || pid == 4 || pid == self_pid {
                return Err(AudioError::InvalidConfig(format!(
                    "invalid process loopback target PID {pid} (system/self PID rejected)"
                )));
            }
            if os_build < MIN_PPL_WINDOWS_BUILD {
                return Err(AudioError::DeviceUnavailable(format!(
                    "Win11 Per-Process Loopback requires Windows build >= {MIN_PPL_WINDOWS_BUILD} (detected build {os_build})"
                )));
            }
            Ok(())
        }
    }
}

/// Generates a click-free raised-cosine (Hann) faded test sine wave into `sink` followed by a
/// 20 ms silent buffer drain so the endpoint finishes playback cleanly before stop (`BUG-007`).
pub fn write_channel_test_waveform(
    sink: &mut dyn UsbRenderSink,
    target: ChannelTestTarget,
    duration_ms: u32,
) -> Result<(), AudioError> {
    let dur_ms = duration_ms.clamp(50, 3_000);
    let total_frames = (u64::from(USB_AUDIO_SAMPLE_RATE) * u64::from(dur_ms) / 1000) as usize;
    let fade_frames = (total_frames / 4).clamp(1, 480);
    let freq_hz: f32 = match target {
        ChannelTestTarget::FrontLeft | ChannelTestTarget::FrontRight => 440.0,
        ChannelTestTarget::HapticLeft | ChannelTestTarget::HapticRight => 85.0,
        ChannelTestTarget::All => 110.0,
    };
    let amp = 0.35_f32 * 32_767.0_f32;
    let mut chunk = [0i16; 480 * 4];
    let mut phase = 0.0_f32;
    let inc = TAU * freq_hz / (USB_AUDIO_SAMPLE_RATE as f32);
    let mut written = 0usize;

    while written < total_frames {
        let n = (total_frames - written).min(480);
        for i in 0..n {
            let global_idx = written + i;
            let env = if global_idx < fade_frames {
                0.5 * (1.0 - (PI * (global_idx as f32) / (fade_frames as f32)).cos())
            } else if global_idx >= total_frames.saturating_sub(fade_frames) {
                let rem = total_frames.saturating_sub(1).saturating_sub(global_idx);
                0.5 * (1.0 - (PI * (rem as f32) / (fade_frames as f32)).cos())
            } else {
                1.0
            };
            let s = (phase.sin() * amp * env).round().clamp(-32_768.0, 32_767.0) as i16;
            phase = (phase + inc) % TAU;
            let base = i * 4;
            chunk[base] = matches!(
                target,
                ChannelTestTarget::FrontLeft | ChannelTestTarget::All
            )
            .then_some(s)
            .unwrap_or(0);
            chunk[base + 1] = matches!(
                target,
                ChannelTestTarget::FrontRight | ChannelTestTarget::All
            )
            .then_some(s)
            .unwrap_or(0);
            chunk[base + 2] = matches!(
                target,
                ChannelTestTarget::HapticLeft | ChannelTestTarget::All
            )
            .then_some(s)
            .unwrap_or(0);
            chunk[base + 3] = matches!(
                target,
                ChannelTestTarget::HapticRight | ChannelTestTarget::All
            )
            .then_some(s)
            .unwrap_or(0);
        }
        sink.write_4ch_pcm16(&chunk[..n * 4])?;
        written += n;
    }

    // Drain trailing 20 ms shared-mode ring buffer with silence before Stop() runs on drop.
    let drain_silence = [0i16; 480 * 4];
    sink.write_4ch_pcm16(&drain_silence)?;
    sink.write_4ch_pcm16(&drain_silence)?;
    Ok(())
}

/// Interruptible worker stop signal backed by an `AtomicBool` and (on Windows) a manual-reset
/// kernel `HANDLE` event so both `ActivateAudioInterfaceAsync` and retry sleeps wake in `< 1 ms`
/// (`CONCURRENCY-004`).
#[derive(Clone)]
pub struct WorkerStopSignal {
    flag: Arc<AtomicBool>,
    #[cfg(windows)]
    event: Option<Arc<win32_streams::Win32Event>>,
}

impl Default for WorkerStopSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerStopSignal {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            event: win32_streams::Win32Event::new_manual_reset().ok().map(Arc::new),
        }
    }

    pub fn signal(&self) {
        self.flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        if let Some(ref ev) = self.event {
            ev.set();
        }
    }

    pub fn reset(&self) {
        self.flag.store(false, Ordering::SeqCst);
        #[cfg(windows)]
        if let Some(ref ev) = self.event {
            ev.reset();
        }
    }

    #[inline]
    pub fn is_stopped(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// Wait up to `duration`, returning `true` immediately if stop was signaled.
    pub fn wait_timeout(&self, duration: Duration) -> bool {
        if self.is_stopped() {
            return true;
        }
        #[cfg(windows)]
        if let Some(ref ev) = self.event {
            return ev.wait_signaled(duration.as_millis().min(u128::from(u32::MAX - 1)) as u32)
                || self.is_stopped();
        }
        let step = Duration::from_millis(5);
        let start = Instant::now();
        while start.elapsed() < duration {
            if self.is_stopped() {
                return true;
            }
            thread::sleep(step.min(duration.saturating_sub(start.elapsed())));
        }
        self.is_stopped()
    }
}

/// Injectable factory seam allowing `LiveHapticsWorker` to run identically against real Win32
/// WASAPI MTA streams or deterministic offline mock streams (`TEST-009`).
pub trait LiveStreamFactory: Send {
    /// Initialize per-thread COM/apartment resources, returning an opaque RAII guard kept alive
    /// on the worker thread stack until all capture/render streams drop.
    fn enter_worker_thread(&mut self) -> Result<Box<dyn Any>, AudioError> {
        Ok(Box::new(()))
    }

    fn device_generation(&self) -> u64 {
        0
    }

    fn open_capture(
        &mut self,
        target: WasapiCaptureTarget,
        dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError>;

    fn open_dualsense_render(
        &mut self,
        device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError>;
}

pub(crate) fn build_default_live_stream_factory(
    stop_signal: WorkerStopSignal,
) -> Box<dyn LiveStreamFactory> {
    #[cfg(windows)]
    {
        Box::new(win32_streams::Win32LiveStreamFactory::new(stop_signal))
    }
    #[cfg(not(windows))]
    {
        let _ = stop_signal;
        Box::new(UnsupportedPlatformStreamFactory)
    }
}

#[cfg(not(windows))]
struct UnsupportedPlatformStreamFactory;

#[cfg(not(windows))]
impl LiveStreamFactory for UnsupportedPlatformStreamFactory {
    fn open_capture(
        &mut self,
        _target: WasapiCaptureTarget,
        _dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        Err(AudioError::DeviceUnavailable(
            "Win32 WASAPI capture unavailable".into(),
        ))
    }

    fn open_dualsense_render(
        &mut self,
        _device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        Err(AudioError::DeviceUnavailable(
            "Win32 WASAPI DualSense render unavailable".into(),
        ))
    }
}

pub struct MockCaptureSource {
    sample_rate: u32,
    freq_hz: f32,
    phase: f32,
}

impl MockCaptureSource {
    pub fn new(sample_rate: u32, freq_hz: f32) -> Self {
        Self {
            sample_rate: sample_rate.max(1000),
            freq_hz,
            phase: 0.0,
        }
    }
}

impl CaptureSource for MockCaptureSource {
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        let n = out_l.len().min(out_r.len()).min(480);
        let inc = TAU * self.freq_hz / (self.sample_rate as f32);
        for i in 0..n {
            let s = self.phase.sin() * 0.45;
            out_l[i] = s;
            out_r[i] = s;
            self.phase = (self.phase + inc) % TAU;
        }
        thread::sleep(Duration::from_millis(10));
        Ok(n)
    }
}

#[derive(Default)]
pub struct MockUsbSink {
    pub frames_written: u64,
}

impl UsbRenderSink for MockUsbSink {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
        self.frames_written = self
            .frames_written
            .saturating_add((interleaved.len() / 4) as u64);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasapiCaptureTarget {
    SystemLoopback,
    ProcessLoopback { pid: u32, mode: ProcessLoopbackMode },
}

/// Watches Windows default render audio endpoint changes via `IMMNotificationClient`.
pub struct DefaultAudioDeviceWatcher {
    generation: Arc<AtomicU64>,
    #[cfg(windows)]
    _inner: Option<win32_streams::Win32DeviceWatcherInner>,
}

impl DefaultAudioDeviceWatcher {
    pub fn start() -> Result<Self, AudioError> {
        let generation = Arc::new(AtomicU64::new(0));
        #[cfg(windows)]
        {
            let inner = win32_streams::Win32DeviceWatcherInner::register(Arc::clone(&generation))?;
            Ok(Self {
                generation,
                _inner: Some(inner),
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self { generation })
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

pub(crate) fn with_dualsense_render_mta<T>(
    device_id: Option<&str>,
    f: impl FnOnce(&mut dyn UsbRenderSink) -> Result<T, AudioError>,
) -> Result<T, AudioError> {
    #[cfg(windows)]
    {
        win32_streams::with_dualsense_render_mta_win32(device_id, f)
    }
    #[cfg(not(windows))]
    {
        let _ = (device_id, f);
        Err(AudioError::DeviceUnavailable(
            "Win32 WASAPI DualSense render unavailable on this platform".into(),
        ))
    }
}

/// Run a short safe Hann-faded sine-wave channel test on the DualSense 4-channel (`0x0033`) WASAPI endpoint.
pub fn run_channel_test(
    target: ChannelTestTarget,
    duration_ms: u32,
    device_id: Option<&str>,
) -> Result<(), AudioError> {
    with_dualsense_render_mta(device_id, |sink| {
        write_channel_test_waveform(sink, target, duration_ms)
    })
}

#[cfg(windows)]
pub use win32_streams::parse_raw_wave_format;
#[cfg(windows)]
#[doc(hidden)]
pub use win32_streams::win32_streams_com_self_test;

#[cfg(windows)]
mod win32_streams {
    use std::any::Any;
    use std::ffi::OsString;
    use std::marker::PhantomData;
    use std::mem::{ManuallyDrop, size_of};
    use std::os::windows::ffi::OsStringExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
    use ds5_safety::pii::sanitize_audio_error;
    use windows::Win32::Foundation::{
        CloseHandle, E_ACCESSDENIED, HANDLE, PROPERTYKEY, RPC_E_CHANGED_MODE, WAIT_EVENT,
        WAIT_FAILED, WAIT_OBJECT_0,
    };
    use windows::Win32::Media::Audio::{
        AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
        AUDCLNT_STREAMFLAGS_EVENTCALLBACK, AUDCLNT_STREAMFLAGS_LOOPBACK,
        AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, AUDIOCLIENT_ACTIVATION_PARAMS,
        AUDIOCLIENT_ACTIVATION_PARAMS_0, AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
        AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS, ActivateAudioInterfaceAsync, DEVICE_STATE, EDataFlow,
        ERole, IActivateAudioInterfaceAsyncOperation, IActivateAudioInterfaceCompletionHandler,
        IActivateAudioInterfaceCompletionHandler_Impl, IAudioCaptureClient, IAudioClient,
        IAudioRenderClient, IMMDevice, IMMDeviceEnumerator, IMMNotificationClient,
        IMMNotificationClient_Impl, MMDeviceEnumerator,
        PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
        PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE, VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
        WAVE_FORMAT_PCM, WAVEFORMATEX, WAVEFORMATEXTENSIBLE, WAVEFORMATEXTENSIBLE_0, eConsole,
        eRender,
    };
    use windows::Win32::Media::KernelStreaming::{
        KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE,
    };
    use windows::Win32::Media::Multimedia::{
        KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT,
    };
    use windows::Win32::System::Com::StructuredStorage::{
        PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0,
    };
    use windows::Win32::System::Com::{
        BLOB, CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
        CoUninitialize, IAgileObject, IAgileObject_Impl,
    };
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };
    use windows::Win32::System::Variant::VT_BLOB;
    use windows::core::{ HRESULT, HSTRING, Interface, PCWSTR, Ref, implement, w };

    use crate::error::AudioError;
    use crate::session_probe::ProcessLoopbackMode;
    use crate::wasapi_streams::{
        CaptureClientBackend, CaptureSampleFormat, CaptureSource, DefaultAudioDeviceWatcher,
        DualSenseRenderOpenBackend, LiveStreamFactory, PacketCaptureEngine, RenderClientBackend,
        UsbRenderSink, WasapiCaptureTarget, WorkerStopSignal, open_dualsense_render_with_backend,
        validate_capture_target_preconditions,
    };
    use crate::wasapi_win32::{
        ChannelTestTarget, enumerate_wasapi_render_endpoints, is_dualsense_mmdevice,
        read_mmdevice_id,
    };

    const DUALSENSE_4CH_MASK: u32 = 0x0033;
    const BUFFER_HNS_20MS: i64 = 200_000;
    // `<Audioclient.h>` MAKE_HRESULT(SEVERITY_SUCCESS, FACILITY_AUDCLNT, 0x001)
    const AUDCLNT_S_BUFFER_EMPTY_HR: HRESULT = HRESULT(0x0889_0001);
    const WAIT_OBJECT_1: WAIT_EVENT = WAIT_EVENT(WAIT_OBJECT_0.0 + 1);

    struct CoTaskMemGuard<T>(*mut T);

    impl<T> Drop for CoTaskMemGuard<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Non-null pointer allocated by COM task allocator (`GetMixFormat`). (WAIVER-003)
                unsafe { CoTaskMemFree(Some(self.0.cast())) };
            }
        }
    }

    /// Thread-affine (`!Send + !Sync`) COM MTA apartment guard rejecting `RPC_E_CHANGED_MODE` (`BUG-004`).
    pub(crate) struct ComMtaGuard {
        should_uninit: bool,
        _not_send_sync: PhantomData<*const ()>,
    }

    impl ComMtaGuard {
        pub(crate) fn enter() -> Result<Self, AudioError> {
            // SAFETY: Thread-local COM MTA initialization balanced with CoUninitialize on this thread (`!Send`). (WAIVER-003)
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_ok() {
                Ok(Self {
                    should_uninit: true,
                    _not_send_sync: PhantomData,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                Err(AudioError::Wasapi(
                    "COM apartment mode mismatch (RPC_E_CHANGED_MODE): WASAPI RT streams require MTA thread".into(),
                ))
            } else {
                Err(AudioError::Wasapi(sanitize_audio_error(&format!(
                    "CoInitializeEx(MTA) failed: {hr}"
                ))))
            }
        }
    }

    impl Drop for ComMtaGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Paired with successful CoInitializeEx on this exact OS thread (`!Send`). (WAIVER-003)
                unsafe { CoUninitialize() };
            }
        }
    }

    pub(crate) struct Win32Event(HANDLE);

    // SAFETY: Win32 Event kernel handles are thread-safe for SetEvent / ResetEvent / Wait*. (WAIVER-003)
    unsafe impl Send for Win32Event {}
    // SAFETY: Win32 Event kernel handles are safe to share concurrently across threads. (WAIVER-003)
    unsafe impl Sync for Win32Event {}

    impl Win32Event {
        pub(crate) fn new_auto_reset() -> Result<Self, AudioError> {
            // SAFETY: Standard Win32 auto-reset anonymous kernel event. (WAIVER-003)
            let h = unsafe { CreateEventW(None, false, false, None) }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!("CreateEventW failed: {e}")))
            })?;
            Ok(Self(h))
        }

        pub(crate) fn new_manual_reset() -> Result<Self, AudioError> {
            // SAFETY: Standard Win32 manual-reset anonymous kernel event. (WAIVER-003)
            let h = unsafe { CreateEventW(None, true, false, None) }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!("CreateEventW failed: {e}")))
            })?;
            Ok(Self(h))
        }

        pub(crate) fn set(&self) {
            // SAFETY: Valid owned Win32 event handle. (WAIVER-003)
            let _ = unsafe { SetEvent(self.0) };
        }

        pub(crate) fn reset(&self) {
            // SAFETY: Valid owned Win32 event handle. (WAIVER-003)
            let _ = unsafe { ResetEvent(self.0) };
        }

        pub(crate) fn wait_signaled(&self, timeout_ms: u32) -> bool {
            // SAFETY: Waiting on valid owned Win32 event handle with bounded timeout. (WAIVER-003)
            unsafe { WaitForSingleObject(self.0, timeout_ms) == WAIT_OBJECT_0 }
        }

        pub(crate) fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for Win32Event {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Owned event handle created by CreateEventW. (WAIVER-003)
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// Heap-allocated async activation payload shared with [`ActivationHandler`] so early timeout
    /// or stop cancellation can NEVER cause a stack use-after-free (`BUG-004`).
    #[repr(C)]
    struct ActivationPayload {
        params: AUDIOCLIENT_ACTIVATION_PARAMS,
    }

    // SAFETY: `AUDIOCLIENT_ACTIVATION_PARAMS` is plain immutable POD once constructed inside `Arc`. (WAIVER-003)
    unsafe impl Send for ActivationPayload {}
    // SAFETY: `AUDIOCLIENT_ACTIVATION_PARAMS` is read-only POD shared via `Arc`. (WAIVER-003)
    unsafe impl Sync for ActivationPayload {}

    #[implement(IActivateAudioInterfaceCompletionHandler, IAgileObject)]
    struct ActivationHandler {
        event: Arc<Win32Event>,
        _payload: Arc<ActivationPayload>,
    }

    impl IAgileObject_Impl for ActivationHandler_Impl {}

    impl IActivateAudioInterfaceCompletionHandler_Impl for ActivationHandler_Impl {
        fn ActivateCompleted(
            &self,
            _activateoperation: Ref<'_, IActivateAudioInterfaceAsyncOperation>,
        ) -> windows::core::Result<()> {
            self.event.set();
            Ok(())
        }
    }

    fn query_windows_build_number_ro() -> u32 {
        let mut buf = [0u16; 32];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: Read-only HKLM registry value query into stack UTF-16 buffer. (WAIVER-003)
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
                w!("CurrentBuildNumber"),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut bytes),
            )
        };
        if status.is_err() {
            return 0;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..nul])
            .to_string_lossy()
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
    }

    /// Safely parses a raw `*const WAVEFORMATEX` (including `WAVEFORMATEXTENSIBLE` extensions)
    /// using `ptr::read_unaligned` without narrowing reference provenance or reading OOB (`BUG-004`).
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn parse_raw_wave_format(
        fmt_ptr: *const WAVEFORMATEX,
    ) -> Result<(u32, usize, CaptureSampleFormat), AudioError> {
        if fmt_ptr.is_null() {
            return Err(AudioError::Wasapi("null WAVEFORMATEX pointer".into()));
        }
        // SAFETY: Non-null `fmt_ptr` read via `read_unaligned` without shrinking Stacked Borrows provenance. (WAIVER-003)
        let (tag, ch_u16, sr, block_align, bits, cb_size) = unsafe {
            (
                std::ptr::addr_of!((*fmt_ptr).wFormatTag).read_unaligned(),
                std::ptr::addr_of!((*fmt_ptr).nChannels).read_unaligned(),
                std::ptr::addr_of!((*fmt_ptr).nSamplesPerSec).read_unaligned(),
                std::ptr::addr_of!((*fmt_ptr).nBlockAlign).read_unaligned(),
                std::ptr::addr_of!((*fmt_ptr).wBitsPerSample).read_unaligned(),
                std::ptr::addr_of!((*fmt_ptr).cbSize).read_unaligned(),
            )
        };

        if ch_u16 == 0 || ch_u16 > 32 {
            return Err(AudioError::Wasapi(format!(
                "invalid WAVEFORMATEX nChannels={ch_u16}"
            )));
        }
        if !(8_000..=768_000).contains(&sr) {
            return Err(AudioError::Wasapi(format!(
                "invalid WAVEFORMATEX nSamplesPerSec={sr}"
            )));
        }

        let min_ext_cb = (size_of::<WAVEFORMATEXTENSIBLE>() - size_of::<WAVEFORMATEX>()) as u16;
        let sample_format = if tag == WAVE_FORMAT_IEEE_FLOAT as u16 && bits == 32 {
            CaptureSampleFormat::Float32
        } else if tag == WAVE_FORMAT_PCM as u16 && bits == 16 {
            CaptureSampleFormat::Pcm16
        } else if tag == WAVE_FORMAT_PCM as u16 && bits == 24 {
            CaptureSampleFormat::Pcm24
        } else if tag == WAVE_FORMAT_PCM as u16 && bits == 32 {
            CaptureSampleFormat::Pcm32
        } else if tag == WAVE_FORMAT_EXTENSIBLE as u16 {
            if cb_size < min_ext_cb {
                return Err(AudioError::Wasapi(format!(
                    "truncated WAVEFORMATEXTENSIBLE cbSize={cb_size} (< {min_ext_cb})"
                )));
            }
            let ext_ptr = fmt_ptr.cast::<WAVEFORMATEXTENSIBLE>();
            // SAFETY: `tag == WAVE_FORMAT_EXTENSIBLE` and `cb_size >= 22` guarantee 40-byte allocation on `fmt_ptr`. (WAIVER-003)
            let sub = unsafe { std::ptr::addr_of!((*ext_ptr).SubFormat).read_unaligned() };
            if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT && bits == 32 {
                CaptureSampleFormat::Float32
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM && bits == 16 {
                CaptureSampleFormat::Pcm16
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM && bits == 24 {
                CaptureSampleFormat::Pcm24
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM && bits == 32 {
                CaptureSampleFormat::Pcm32
            } else {
                return Err(AudioError::Wasapi(format!(
                    "unsupported extensible capture format ({bits} bits)"
                )));
            }
        } else {
            return Err(AudioError::Wasapi(format!(
                "unsupported capture format tag=0x{tag:04X} bits={bits}"
            )));
        };

        let expected_align = ch_u16
            .checked_mul(sample_format.bytes_per_sample() as u16)
            .ok_or_else(|| AudioError::Wasapi("WAVEFORMATEX nBlockAlign overflow".into()))?;
        if block_align == 0 || block_align != expected_align {
            return Err(AudioError::Wasapi(format!(
                "WAVEFORMATEX nBlockAlign={block_align} mismatch (expected {expected_align})"
            )));
        }

        Ok((sr, usize::from(ch_u16), sample_format))
    }

    fn build_stereo_float_48k() -> WAVEFORMATEX {
        WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_IEEE_FLOAT as u16,
            nChannels: 2,
            nSamplesPerSec: USB_AUDIO_SAMPLE_RATE,
            nAvgBytesPerSec: USB_AUDIO_SAMPLE_RATE * 8,
            nBlockAlign: 8,
            wBitsPerSample: 32,
            cbSize: 0,
        }
    }

    fn build_dualsense_4ch_pcm16() -> WAVEFORMATEXTENSIBLE {
        WAVEFORMATEXTENSIBLE {
            Format: WAVEFORMATEX {
                wFormatTag: WAVE_FORMAT_EXTENSIBLE as u16,
                nChannels: 4,
                nSamplesPerSec: USB_AUDIO_SAMPLE_RATE,
                nAvgBytesPerSec: USB_AUDIO_SAMPLE_RATE * 8,
                nBlockAlign: 8,
                wBitsPerSample: 16,
                cbSize: (size_of::<WAVEFORMATEXTENSIBLE>() - size_of::<WAVEFORMATEX>()) as u16,
            },
            Samples: WAVEFORMATEXTENSIBLE_0 {
                wValidBitsPerSample: 16,
            },
            dwChannelMask: DUALSENSE_4CH_MASK,
            SubFormat: KSDATAFORMAT_SUBTYPE_PCM,
        }
    }

    struct Win32CaptureClientBackend {
        capture_client: IAudioCaptureClient,
        audio_client: IAudioClient,
    }

    // SAFETY: Constructed and operated exclusively on an MTA COM thread owning a stack-bound `ComMtaGuard`. (WAIVER-003)
    unsafe impl Send for Win32CaptureClientBackend {}

    impl CaptureClientBackend for Win32CaptureClientBackend {
        fn drain_one_packet(
            &mut self,
            bytes_per_frame: usize,
            on_packet: &mut crate::wasapi_streams::CapturePacketCallback<'_>,
        ) -> Result<bool, AudioError> {
            // SAFETY: Querying pending packet frame count on live IAudioCaptureClient. (WAIVER-003)
            let packet_len =
                unsafe { self.capture_client.GetNextPacketSize() }.map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "GetNextPacketSize failed: {e}"
                    )))
                })?;
            if packet_len == 0 {
                return Ok(false);
            }

            let mut data_ptr: *mut u8 = std::ptr::null_mut();
            let mut num_frames = 0u32;
            let mut flags = 0u32;
            // SAFETY: Valid COM call acquiring temporary capture packet buffer. (WAIVER-003)
            let get_res = unsafe {
                self.capture_client.GetBuffer(
                    &mut data_ptr,
                    &mut num_frames,
                    &mut flags,
                    None,
                    None,
                )
            };
            let hr = match get_res {
                Ok(()) => HRESULT(0),
                Err(e) if e.code() == AUDCLNT_S_BUFFER_EMPTY_HR => AUDCLNT_S_BUFFER_EMPTY_HR,
                Err(e) => {
                    return Err(AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Capture GetBuffer failed: {e}"
                    ))));
                }
            };

            struct CaptureReleaseGuard<'a> {
                client: &'a IAudioCaptureClient,
                frames: u32,
                active: bool,
            }
            impl Drop for CaptureReleaseGuard<'_> {
                fn drop(&mut self) {
                    if self.active {
                        // SAFETY: Emergency release on early error/panic so capture stream never deadlocks. (WAIVER-003)
                        let _ = unsafe { self.client.ReleaseBuffer(self.frames) };
                    }
                }
            }

            let mut release_guard = CaptureReleaseGuard {
                client: &self.capture_client,
                frames: num_frames,
                active: true,
            };

            if hr == AUDCLNT_S_BUFFER_EMPTY_HR || num_frames == 0 {
                release_guard.active = false;
                // SAFETY: Matching ReleaseBuffer(0) for empty GetBuffer success return. (WAIVER-003)
                unsafe { self.capture_client.ReleaseBuffer(num_frames) }.map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Capture ReleaseBuffer(0) failed: {e}"
                    )))
                })?;
                return Ok(false);
            }

            let frames = num_frames as usize;
            let is_silent = (flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32) != 0;
            if is_silent {
                on_packet(frames, None)?;
            } else {
                if data_ptr.is_null() {
                    return Err(AudioError::Wasapi(
                        "Capture GetBuffer returned null data pointer without SILENT flag".into(),
                    ));
                }
                let total_bytes = frames.checked_mul(bytes_per_frame).ok_or_else(|| {
                    AudioError::Wasapi("WASAPI capture buffer byte size overflow".into())
                })?;
                // SAFETY: `data_ptr` is non-null, `total_bytes > 0` checked, and `u8` has alignment 1. (WAIVER-003)
                let raw_bytes = unsafe { std::slice::from_raw_parts(data_ptr, total_bytes) };
                on_packet(frames, Some(raw_bytes))?;
            }

            release_guard.active = false;
            // SAFETY: Releasing `num_frames` acquired from `GetBuffer` and propagating any COM failure. (WAIVER-003)
            unsafe { self.capture_client.ReleaseBuffer(num_frames) }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "Capture ReleaseBuffer failed: {e}"
                )))
            })?;
            Ok(true)
        }

        fn stop(&mut self) {
            // SAFETY: Stopping WASAPI capture stream before releasing COM interfaces. (WAIVER-003)
            let _ = unsafe { self.audio_client.Stop() };
        }
    }

    fn activate_process_loopback_client(
        pid: u32,
        mode: ProcessLoopbackMode,
        stop_event: Option<&Win32Event>,
    ) -> Result<IAudioClient, AudioError> {
        let done_event = Arc::new(Win32Event::new_auto_reset()?);
        let pl_mode = match mode {
            ProcessLoopbackMode::IncludeTree => PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE,
            ProcessLoopbackMode::ExcludeTree => PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
        };
        let payload = Arc::new(ActivationPayload {
            params: AUDIOCLIENT_ACTIVATION_PARAMS {
                ActivationType: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
                Anonymous: AUDIOCLIENT_ACTIVATION_PARAMS_0 {
                    ProcessLoopbackParams: AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS {
                        TargetProcessId: pid,
                        ProcessLoopbackMode: pl_mode,
                    },
                },
            },
        });

        // Wrapped in ManuallyDrop so PropVariantClear never calls CoTaskMemFree on `Arc`-owned `payload`.
        let prop = ManuallyDrop::new(PROPVARIANT {
            Anonymous: PROPVARIANT_0 {
                Anonymous: ManuallyDrop::new(PROPVARIANT_0_0 {
                    vt: VT_BLOB,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: PROPVARIANT_0_0_0 {
                        blob: BLOB {
                            cbSize: size_of::<AUDIOCLIENT_ACTIVATION_PARAMS>() as u32,
                            pBlobData: (&raw const payload.params).cast::<u8>().cast_mut(),
                        },
                    },
                }),
            },
        });

        let handler: IActivateAudioInterfaceCompletionHandler = ActivationHandler {
            event: Arc::clone(&done_event),
            _payload: Arc::clone(&payload),
        }
        .into();

        // SAFETY: `payload` is heap-allocated inside `Arc` owned by `ActivationHandler`, preventing stack UAF. (WAIVER-003)
        let op = unsafe {
            ActivateAudioInterfaceAsync(
                VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
                &IAudioClient::IID,
                Some(&*prop),
                &handler,
            )
        }
        .map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!(
                "ActivateAudioInterfaceAsync failed: {e}"
            )))
        })?;

        let wait = if let Some(stop_ev) = stop_event {
            let handles = [done_event.raw(), stop_ev.raw()];
            // SAFETY: Both event handles in `handles` are valid live kernel event objects. (WAIVER-003)
            unsafe { WaitForMultipleObjects(&handles, false, 5_000) }
        } else {
            // SAFETY: Waiting up to 5 s on valid `done_event` kernel handle. (WAIVER-003)
            unsafe { WaitForSingleObject(done_event.raw(), 5_000) }
        };

        if wait == WAIT_OBJECT_1 {
            return Err(AudioError::Wasapi(
                "ActivateAudioInterfaceAsync cancelled by worker stop".into(),
            ));
        }
        if wait == WAIT_FAILED || wait != WAIT_OBJECT_0 {
            return Err(AudioError::Wasapi(
                "ActivateAudioInterfaceAsync timed out or wait failed".into(),
            ));
        }

        let mut hr = HRESULT(0);
        let mut iface = None;
        // SAFETY: `done_event` signaled completion of `op`. (WAIVER-003)
        unsafe { op.GetActivateResult(&mut hr, &mut iface) }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!(
                "GetActivateResult failed: {e}"
            )))
        })?;

        if hr == E_ACCESSDENIED {
            return Err(AudioError::AccessDenied(pid));
        }
        hr.ok().map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!(
                "Process loopback activation error: {e}"
            )))
        })?;

        let unknown = iface
            .ok_or_else(|| AudioError::Wasapi("Process loopback returned null interface".into()))?;
        unknown.cast::<IAudioClient>().map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!(
                "IAudioClient cast failed: {e}"
            )))
        })
    }

    fn initialize_system_loopback_on_device(
        device: &IMMDevice,
    ) -> Result<(IAudioClient, u32, usize, CaptureSampleFormat), AudioError> {
        // SAFETY: Activating IAudioClient on render endpoint. (WAIVER-003)
        let client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
        // SAFETY: Querying mix format pointer (freed via RAII `CoTaskMemGuard`). (WAIVER-003)
        let mix_ptr = unsafe { client.GetMixFormat() }
            .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
        let _mix_guard = CoTaskMemGuard(mix_ptr);

        match parse_raw_wave_format(mix_ptr.cast_const()) {
            Ok((sr, ch, fmt)) => {
                // SAFETY: Initializing shared loopback capture using validated endpoint mix format. (WAIVER-003)
                unsafe {
                    client.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        AUDCLNT_STREAMFLAGS_LOOPBACK,
                        BUFFER_HNS_20MS,
                        0,
                        mix_ptr.cast_const(),
                        None,
                    )
                }
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Loopback Initialize failed: {e}"
                    )))
                })?;
                Ok((client, sr, ch, fmt))
            }
            Err(_unsupported_mix) => {
                drop(client);
                // SAFETY: Activating fresh IAudioClient to request 48 kHz stereo float via AUTOCONVERTPCM (`HW-005`). (WAIVER-003)
                let fallback_client: IAudioClient =
                    unsafe { device.Activate(CLSCTX_ALL, None) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                let stereo_fmt = build_stereo_float_48k();
                let flags = AUDCLNT_STREAMFLAGS_LOOPBACK
                    | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
                    | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
                // SAFETY: Requesting standard 48 kHz stereo IEEE float loopback conversion. (WAIVER-003)
                unsafe {
                    fallback_client.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        flags,
                        BUFFER_HNS_20MS,
                        0,
                        &stereo_fmt,
                        None,
                    )
                }
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "Loopback AUTOCONVERTPCM Initialize failed: {e}"
                    )))
                })?;
                Ok((
                    fallback_client,
                    USB_AUDIO_SAMPLE_RATE,
                    2,
                    CaptureSampleFormat::Float32,
                ))
            }
        }
    }

    pub(crate) fn open_capture_mta_win32(
        target: WasapiCaptureTarget,
        dualsense_audio_id: Option<&str>,
        stop_event: Option<&Win32Event>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        let (audio_client, src_sr, channels, sample_format) = match target {
            WasapiCaptureTarget::SystemLoopback => {
                // SAFETY: Standard CoreAudio enumerator instantiation on caller's MTA thread. (WAIVER-003)
                let enumerator: IMMDeviceEnumerator =
                    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                        .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
                // SAFETY: Querying default console render endpoint for loopback capture. (WAIVER-003)
                let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
                    .map_err(|e| {
                        AudioError::DeviceUnavailable(sanitize_audio_error(&e.to_string()))
                    })?;

                let default_id = read_mmdevice_id(&device).unwrap_or_default();
                let matches_ds_id = dualsense_audio_id
                    .is_some_and(|ds_id| !ds_id.is_empty() && ds_id.eq_ignore_ascii_case(&default_id));
                let is_ds_default = matches_ds_id || is_dualsense_mmdevice(&device);
                validate_capture_target_preconditions(target, is_ds_default, 0, std::process::id())?;
                initialize_system_loopback_on_device(&device)?
            }
            WasapiCaptureTarget::ProcessLoopback { pid, mode } => {
                let build = query_windows_build_number_ro();
                validate_capture_target_preconditions(target, false, build, std::process::id())?;
                let client = activate_process_loopback_client(pid, mode, stop_event)?;
                let fmt = build_stereo_float_48k();
                // SAFETY: Process loopback requires caller-supplied PCM/float WAVEFORMATEX. (WAIVER-003)
                unsafe {
                    client.Initialize(
                        AUDCLNT_SHAREMODE_SHARED,
                        AUDCLNT_STREAMFLAGS_LOOPBACK,
                        BUFFER_HNS_20MS,
                        0,
                        &fmt,
                        None,
                    )
                }
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!("PPL Initialize failed: {e}")))
                })?;
                (client, USB_AUDIO_SAMPLE_RATE, 2, CaptureSampleFormat::Float32)
            }
        };

        // SAFETY: Obtaining IAudioCaptureClient service from initialized IAudioClient. (WAIVER-003)
        let capture_client: IAudioCaptureClient =
            unsafe { audio_client.GetService() }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "GetService(IAudioCaptureClient) failed: {e}"
                )))
            })?;

        // Validate resampler / engine construction BEFORE `audio_client.Start()` so a config
        // failure never leaks an un-stopped running WASAPI stream (`HW-005`).
        let backend = Win32CaptureClientBackend {
            capture_client,
            audio_client: audio_client.clone(),
        };
        let engine = PacketCaptureEngine::new(backend, src_sr, channels, sample_format)?;

        // SAFETY: Starting loopback audio stream; `engine` owns `Win32CaptureClientBackend` which calls `Stop()` on drop. (WAIVER-003)
        unsafe { audio_client.Start() }.map_err(|e| {
            AudioError::Wasapi(sanitize_audio_error(&format!("Capture Start failed: {e}")))
        })?;

        Ok(Box::new(engine))
    }

    /// Field declaration order is load-bearing (`BUG-004`): Rust drops struct fields top-to-bottom,
    /// ensuring `render_client` and `audio_client` release BEFORE `event` closes its `HANDLE`.
    struct Win32DualSenseRenderBackend {
        render_client: IAudioRenderClient,
        audio_client: IAudioClient,
        event: Win32Event,
        buffer_frames: u32,
    }

    // SAFETY: Created and used exclusively on an MTA COM thread owning a stack-bound `ComMtaGuard`. (WAIVER-003)
    unsafe impl Send for Win32DualSenseRenderBackend {}

    impl RenderClientBackend for Win32DualSenseRenderBackend {
        fn buffer_frames(&self) -> u32 {
            self.buffer_frames
        }

        fn current_padding(&mut self) -> Result<u32, AudioError> {
            // SAFETY: Querying unread frame padding on live IAudioClient. (WAIVER-003)
            unsafe { self.audio_client.GetCurrentPadding() }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "GetCurrentPadding failed: {e}"
                )))
            })
        }

        fn wait_for_space(&mut self, timeout_ms: u32) -> Result<(), AudioError> {
            // SAFETY: Waiting on live owned `Win32Event` registered with `audio_client`. (WAIVER-003)
            let wait = unsafe { WaitForSingleObject(self.event.raw(), timeout_ms) };
            if wait == WAIT_FAILED {
                return Err(AudioError::Wasapi(
                    "WaitForSingleObject(WAIT_FAILED) on DualSense render event".into(),
                ));
            }
            Ok(())
        }

        fn write_pcm16_frames(&mut self, frames: u32, pcm_bytes: &[u8]) -> Result<(), AudioError> {
            let expected_bytes = (frames as usize).checked_mul(8).ok_or_else(|| {
                AudioError::Wasapi("render frame byte count overflow".into())
            })?;
            if pcm_bytes.len() != expected_bytes {
                return Err(AudioError::InvalidConfig(
                    "render byte slice does not match 4-ch 16-bit frame count".into(),
                ));
            }
            // SAFETY: Acquiring render buffer for `frames` 4-channel 16-bit frames. (WAIVER-003)
            let ptr = unsafe { self.render_client.GetBuffer(frames) }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "Render GetBuffer failed: {e}"
                )))
            })?;
            if ptr.is_null() {
                // SAFETY: Releasing buffer as silent when driver unexpectedly returned null pointer. (WAIVER-003)
                let _ = unsafe {
                    self.render_client
                        .ReleaseBuffer(frames, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)
                };
                return Err(AudioError::Wasapi(
                    "Render GetBuffer returned null buffer pointer".into(),
                ));
            }
            // SAFETY: `ptr` is non-null WASAPI buffer of `frames * 8` bytes; byte-level copy has alignment 1. (WAIVER-003)
            unsafe {
                std::ptr::copy_nonoverlapping(pcm_bytes.as_ptr(), ptr, expected_bytes);
                self.render_client.ReleaseBuffer(frames, 0)
            }
            .map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "Render ReleaseBuffer failed: {e}"
                )))
            })
        }

        fn stop(&mut self) {
            // SAFETY: Stopping render stream before COM interfaces and `event` drop. (WAIVER-003)
            let _ = unsafe { self.audio_client.Stop() };
        }
    }

    fn resolve_dualsense_device(
        enumerator: &IMMDeviceEnumerator,
        device_id: Option<&str>,
    ) -> Result<IMMDevice, AudioError> {
        let target_id = if let Some(id) = device_id {
            id.to_string()
        } else {
            let endpoints = enumerate_wasapi_render_endpoints()?;
            endpoints
                .iter()
                .find(|e| e.is_dualsense && e.channels == 4)
                .or_else(|| endpoints.iter().find(|e| e.is_dualsense))
                .map(|e| e.id.clone())
                .ok_or_else(|| {
                    AudioError::DeviceUnavailable(
                        "No DualSense 4-ch USB audio endpoint found".into(),
                    )
                })?
        };
        let wide = HSTRING::from(target_id);
        // SAFETY: Valid COM call retrieving IMMDevice by endpoint ID string. (WAIVER-003)
        let device = unsafe { enumerator.GetDevice(&wide) }.map_err(|e| {
            AudioError::DeviceUnavailable(sanitize_audio_error(&format!("GetDevice failed: {e}")))
        })?;
        if !is_dualsense_mmdevice(&device) {
            return Err(AudioError::InvalidConfig(
                "Target WASAPI render endpoint is not a Sony DualSense USB audio device".into(),
            ));
        }
        Ok(device)
    }

    struct Win32DualSenseRenderOpen<'a> {
        device: &'a IMMDevice,
    }

    impl Win32DualSenseRenderOpen<'_> {
        fn activate_and_init_with_flags(
            &self,
            flags: u32,
        ) -> Result<Box<dyn RenderClientBackend>, AudioError> {
            // Declare `event` BEFORE `audio_client` so on any early `?` failure, `audio_client`
            // drops FIRST and `event` (`CloseHandle`) drops LAST (`BUG-004`).
            let event = Win32Event::new_auto_reset()?;
            // SAFETY: Activating fresh IAudioClient instance on DualSense IMMDevice (`PROTO-007`). (WAIVER-003)
            let audio_client: IAudioClient = unsafe { self.device.Activate(CLSCTX_ALL, None) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            let fmt = build_dualsense_4ch_pcm16();
            // SAFETY: Calling IAudioClient::Initialize at most ONCE on this fresh COM instance. (WAIVER-003)
            unsafe {
                audio_client.Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    flags,
                    BUFFER_HNS_20MS,
                    0,
                    &fmt.Format,
                    None,
                )
            }
            .map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!(
                    "DualSense 4-ch Initialize(flags=0x{flags:X}) failed: {e}"
                )))
            })?;

            // SAFETY: Registering owned `event` handle (which outlives `audio_client`). (WAIVER-003)
            unsafe { audio_client.SetEventHandle(event.raw()) }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!("SetEventHandle failed: {e}")))
            })?;
            // SAFETY: Querying allocated endpoint buffer size in frames. (WAIVER-003)
            let buffer_frames = unsafe { audio_client.GetBufferSize() }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!("GetBufferSize failed: {e}")))
            })?;
            if buffer_frames == 0 {
                return Err(AudioError::Wasapi(
                    "DualSense GetBufferSize returned 0 frames".into(),
                ));
            }
            // SAFETY: Obtaining IAudioRenderClient service on initialized IAudioClient. (WAIVER-003)
            let render_client: IAudioRenderClient =
                unsafe { audio_client.GetService() }.map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "GetService(IAudioRenderClient) failed: {e}"
                    )))
                })?;
            // SAFETY: Starting DualSense 4-ch render stream. (WAIVER-003)
            unsafe { audio_client.Start() }.map_err(|e| {
                AudioError::Wasapi(sanitize_audio_error(&format!("Render Start failed: {e}")))
            })?;

            Ok(Box::new(Win32DualSenseRenderBackend {
                render_client,
                audio_client,
                event,
                buffer_frames,
            }))
        }
    }

    impl DualSenseRenderOpenBackend for Win32DualSenseRenderOpen<'_> {
        fn query_mix_channels(&mut self) -> Result<u16, AudioError> {
            // SAFETY: Activating probe IAudioClient to inspect Windows mix format channel count (`PROTO-007`). (WAIVER-003)
            let probe_client: IAudioClient = unsafe { self.device.Activate(CLSCTX_ALL, None) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            // SAFETY: Querying mix format pointer freed by `CoTaskMemGuard`. (WAIVER-003)
            let mix_ptr = unsafe { probe_client.GetMixFormat() }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
            let _guard = CoTaskMemGuard(mix_ptr);
            if mix_ptr.is_null() {
                return Err(AudioError::Wasapi(
                    "DualSense GetMixFormat returned null pointer".into(),
                ));
            }
            // SAFETY: `mix_ptr` verified non-null; reading `nChannels` via `read_unaligned`. (WAIVER-003)
            let ch = unsafe { std::ptr::addr_of!((*mix_ptr).nChannels).read_unaligned() };
            Ok(ch)
        }

        fn activate_and_init_primary(&mut self) -> Result<Box<dyn RenderClientBackend>, AudioError> {
            self.activate_and_init_with_flags(AUDCLNT_STREAMFLAGS_EVENTCALLBACK)
        }

        fn activate_and_init_fallback(&mut self) -> Result<Box<dyn RenderClientBackend>, AudioError> {
            let flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK
                | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
                | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
            self.activate_and_init_with_flags(flags)
        }
    }

    pub(crate) fn open_dualsense_render_mta_win32(
        device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        // SAFETY: Standard CoreAudio enumerator instantiation on caller's MTA thread. (WAIVER-003)
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .map_err(|e| AudioError::Wasapi(sanitize_audio_error(&e.to_string())))?;
        let device = resolve_dualsense_device(&enumerator, device_id)?;
        let mut opener = Win32DualSenseRenderOpen { device: &device };
        open_dualsense_render_with_backend(&mut opener)
    }

    pub(crate) fn with_dualsense_render_mta_win32<T>(
        device_id: Option<&str>,
        f: impl FnOnce(&mut dyn UsbRenderSink) -> Result<T, AudioError>,
    ) -> Result<T, AudioError> {
        let _com = ComMtaGuard::enter()?;
        let mut sink = open_dualsense_render_mta_win32(device_id)?;
        f(sink.as_mut())
    }

    pub(crate) struct Win32LiveStreamFactory {
        stop_signal: WorkerStopSignal,
        watcher: Option<DefaultAudioDeviceWatcher>,
    }

    impl Win32LiveStreamFactory {
        pub(crate) fn new(stop_signal: WorkerStopSignal) -> Self {
            Self {
                stop_signal,
                watcher: None,
            }
        }
    }

    impl LiveStreamFactory for Win32LiveStreamFactory {
        fn enter_worker_thread(&mut self) -> Result<Box<dyn Any>, AudioError> {
            let com = ComMtaGuard::enter()?;
            self.watcher = DefaultAudioDeviceWatcher::start().ok();
            Ok(Box::new(com))
        }

        fn device_generation(&self) -> u64 {
            self.watcher.as_ref().map(|w| w.generation()).unwrap_or(0)
        }

        fn open_capture(
            &mut self,
            target: WasapiCaptureTarget,
            dualsense_audio_id: Option<&str>,
        ) -> Result<Box<dyn CaptureSource>, AudioError> {
            if self.stop_signal.is_stopped() {
                return Err(AudioError::Wasapi("worker stop requested".into()));
            }
            open_capture_mta_win32(
                target,
                dualsense_audio_id,
                self.stop_signal.event.as_deref(),
            )
        }

        fn open_dualsense_render(
            &mut self,
            device_id: Option<&str>,
        ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
            if self.stop_signal.is_stopped() {
                return Err(AudioError::Wasapi("worker stop requested".into()));
            }
            open_dualsense_render_mta_win32(device_id)
        }
    }

    impl Drop for Win32LiveStreamFactory {
        fn drop(&mut self) {
            self.watcher = None;
        }
    }

    #[implement(IMMNotificationClient)]
    struct DeviceChangeCallback {
        generation: Arc<AtomicU64>,
    }

    impl IMMNotificationClient_Impl for DeviceChangeCallback_Impl {
        fn OnDeviceStateChanged(
            &self,
            _pwstrdeviceid: &PCWSTR,
            _dwnewstate: DEVICE_STATE,
        ) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDeviceAdded(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDeviceRemoved(&self, _pwstrdeviceid: &PCWSTR) -> windows::core::Result<()> {
            Ok(())
        }

        fn OnDefaultDeviceChanged(
            &self,
            flow: EDataFlow,
            role: ERole,
            _pwstrdefaultdeviceid: &PCWSTR,
        ) -> windows::core::Result<()> {
            if flow == eRender && role == eConsole {
                self.generation.fetch_add(1, Ordering::AcqRel);
            }
            Ok(())
        }

        fn OnPropertyValueChanged(
            &self,
            _pwstrdeviceid: &PCWSTR,
            _key: &PROPERTYKEY,
        ) -> windows::core::Result<()> {
            Ok(())
        }
    }

    /// Owns COM MTA initialization, `IMMDeviceEnumerator`, and `IMMNotificationClient`
    /// exclusively on a dedicated parked OS thread so `UnregisterEndpointNotificationCallback`,
    /// COM `Release()`, and `CoUninitialize()` always run on the exact originating thread.
    pub(crate) struct Win32DeviceWatcherInner {
        stop_tx: Option<std::sync::mpsc::SyncSender<()>>,
        join_handle: Option<thread::JoinHandle<()>>,
    }

    impl Win32DeviceWatcherInner {
        pub(crate) fn register(generation: Arc<AtomicU64>) -> Result<Self, AudioError> {
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), AudioError>>(1);
            let (stop_tx, stop_rx) = std::sync::mpsc::sync_channel::<()>(1);

            let jh = thread::Builder::new()
                .name("ds5-audio-devwatch".to_string())
                .spawn(move || {
                    let com = match ComMtaGuard::enter() {
                        Ok(g) => g,
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                            return;
                        }
                    };
                    // SAFETY: Standard CoreAudio enumerator instantiation on this thread's MTA. (WAIVER-003)
                    let enumerator: IMMDeviceEnumerator =
                        match unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) } {
                            Ok(e) => e,
                            Err(err) => {
                                let _ = ready_tx.send(Err(AudioError::Wasapi(
                                    sanitize_audio_error(&err.to_string()),
                                )));
                                return;
                            }
                        };
                    let callback: IMMNotificationClient =
                        DeviceChangeCallback { generation }.into();
                    // SAFETY: Registering COM notification callback (unregistered before thread exit). (WAIVER-003)
                    if let Err(err) =
                        unsafe { enumerator.RegisterEndpointNotificationCallback(&callback) }
                    {
                        let _ = ready_tx.send(Err(AudioError::Wasapi(sanitize_audio_error(
                            &format!("RegisterEndpointNotificationCallback failed: {err}"),
                        ))));
                        return;
                    }
                    let _ = ready_tx.send(Ok(()));
                    let _ = stop_rx.recv();
                    // SAFETY: Matching unregister BEFORE releasing `callback`/`enumerator`/`com`. (WAIVER-003)
                    let _ = unsafe { enumerator.UnregisterEndpointNotificationCallback(&callback) };
                    drop(callback);
                    drop(enumerator);
                    drop(com);
                })
                .map_err(|e| {
                    AudioError::Wasapi(sanitize_audio_error(&format!(
                        "spawn audio watcher thread: {e}"
                    )))
                })?;

            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    stop_tx: Some(stop_tx),
                    join_handle: Some(jh),
                }),
                Ok(Err(err)) => {
                    let _ = jh.join();
                    Err(err)
                }
                Err(_) => {
                    let _ = jh.join();
                    Err(AudioError::Wasapi(
                        "audio device watcher exited unexpectedly during startup".into(),
                    ))
                }
            }
        }
    }

    impl Drop for Win32DeviceWatcherInner {
        fn drop(&mut self) {
            if let Some(tx) = self.stop_tx.take() {
                let _ = tx.send(());
            }
            if let Some(jh) = self.join_handle.take() {
                let _ = jh.join();
            }
        }
    }

    #[doc(hidden)]
    pub fn win32_streams_com_self_test(
        mock_device: &IMMDevice,
        null_render_device: &IMMDevice,
        esoteric_mix_device: &IMMDevice,
        mock_audio_client: IAudioClient,
        mock_capture_client: IAudioCaptureClient,
    ) -> Result<(), AudioError> {
        let generation = Arc::new(AtomicU64::new(0));
        let cb: IMMNotificationClient = DeviceChangeCallback {
            generation: Arc::clone(&generation),
        }
        .into();
        let empty = PCWSTR::null();
        // SAFETY: Invoking in-process Rust COM implementation methods with benign test arguments. (WAIVER-003)
        unsafe {
            let _ = cb.OnDeviceStateChanged(empty, DEVICE_STATE(1));
            let _ = cb.OnDeviceAdded(empty);
            let _ = cb.OnDeviceRemoved(empty);
            let _ = cb.OnDefaultDeviceChanged(eRender, eConsole, empty);
            let _ = cb.OnPropertyValueChanged(empty, PROPERTYKEY::default());
        }

        let _ = thread::spawn(|| {
            // SAFETY: Initializing dedicated short-lived test thread in STA mode paired with CoUninitialize. (WAIVER-003)
            let hr = unsafe {
                CoInitializeEx(None, windows::Win32::System::Com::COINIT_APARTMENTTHREADED)
            };
            let _ = ComMtaGuard::enter();
            if hr.is_ok() {
                // SAFETY: Matching CoUninitialize for STA test thread. (WAIVER-003)
                unsafe { CoUninitialize() };
            }
        })
        .join();

        let mut cap_eng = PacketCaptureEngine::new(
            Win32CaptureClientBackend {
                capture_client: mock_capture_client,
                audio_client: mock_audio_client,
            },
            USB_AUDIO_SAMPLE_RATE,
            2,
            CaptureSampleFormat::Pcm16,
        )?;
        let mut out_l = [0.0f32; 64];
        let mut out_r = [0.0f32; 64];
        for _ in 0..6 {
            let _ = cap_eng.read_stereo(&mut out_l, &mut out_r);
        }
        drop(cap_eng);

        let _ = initialize_system_loopback_on_device(esoteric_mix_device)?;

        let mut opener = Win32DualSenseRenderOpen {
            device: mock_device,
        };
        let mut sink = open_dualsense_render_with_backend(&mut opener)?;
        sink.write_4ch_pcm16(&[1200i16; 32 * 4])?;
        drop(sink);

        // Exercise null GetBuffer / zero GetBufferSize / null GetMixFormat error paths on render backend.
        let mut null_opener = Win32DualSenseRenderOpen {
            device: null_render_device,
        };
        if let Ok(mut bad_sink) = open_dualsense_render_with_backend(&mut null_opener) {
            let _ = bad_sink.write_4ch_pcm16(&[500i16; 16 * 4]);
        }

        let _ = thread::spawn(|| {
            let mut factory = Win32LiveStreamFactory::new(WorkerStopSignal::new());
            let Ok(_guard) = factory.enter_worker_thread() else {
                return;
            };
            let _ = factory.device_generation();
            if let Ok(mut sys_cap) =
                factory.open_capture(WasapiCaptureTarget::SystemLoopback, None)
            {
                let mut l = [0.0f32; 128];
                let mut r = [0.0f32; 128];
                let _ = sys_cap.read_stereo(&mut l, &mut r);
            }
            if let Ok(eps) = enumerate_wasapi_render_endpoints()
                && let Some(def_ep) = eps.iter().find(|e| e.is_default)
            {
                let _ =
                    factory.open_capture(WasapiCaptureTarget::SystemLoopback, Some(&def_ep.id));
            }
            if query_windows_build_number_ro() >= crate::wasapi_streams::MIN_PPL_WINDOWS_BUILD {
                if let Ok(stop_ev) = Win32Event::new_manual_reset() {
                    stop_ev.set();
                    let _ = activate_process_loopback_client(
                        4242,
                        ProcessLoopbackMode::ExcludeTree,
                        Some(&stop_ev),
                    );
                }
                let _ = open_capture_mta_win32(
                    WasapiCaptureTarget::ProcessLoopback {
                        pid: 4242,
                        mode: ProcessLoopbackMode::ExcludeTree,
                    },
                    None,
                    None,
                );
            }
            let _ = open_dualsense_render_mta_win32(Some("invalid-endpoint-id"));
        })
        .join();
        let _ = crate::wasapi_streams::run_channel_test(
            ChannelTestTarget::FrontLeft,
            50,
            Some("invalid-endpoint-id"),
        );
        Ok(())
    }
}
