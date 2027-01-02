#![deny(unsafe_code)]

//! Bounded 1 s (<= 48,000-frame) USB 4-ch WASAPI VCM burst player, pure deterministic
//! Bluetooth `0x32` 3 kHz TLV (`0x12`) packet generator, and non-blocking single-slot
//! replace-latest VCM burst buffer for [`crate::LiveHapticsWorker`].

use std::f32::consts::{PI, TAU};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
use ds5_protocol::reports::build_bt_haptics_report;

use crate::dsp_haptics::{BT_HAPTICS_CHUNK_FRAMES, BT_HAPTICS_TLV_BYTES, encode_bt_haptics_tlv};
use crate::error::AudioError;
use crate::wasapi_streams::{UsbRenderSink, with_dualsense_render_mta};
use crate::wasapi_win32::ChannelTestTarget;

/// Hard 1-second frame cap at 48 kHz for bounded VCM bursts (USB 4-ch, BT `0x32`, and live mix-in).
pub const MAX_VCM_BURST_FRAMES: usize = USB_AUDIO_SAMPLE_RATE as usize;

/// Hard upper bound on Bluetooth `0x32` TLV packets produced for a 1-second burst (`ceil(48_000 / 512) = 94`).
pub const MAX_BT_0X32_BURST_PACKETS: usize = MAX_VCM_BURST_FRAMES.div_ceil(BT_HAPTICS_CHUNK_FRAMES);

/// Nominal inter-packet cadence for 512-frame 48 kHz -> 3 kHz BT `0x32` TLV `0x12` streams (~10.667 ms).
pub const BT_0X32_PACKET_CADENCE: Duration = Duration::from_micros(10_667);

/// Default channel-test duration in milliseconds for deterministic BT `0x32` bursts.
pub const DEFAULT_CHANNEL_TEST_DURATION_MS: u32 = 350;

const USB_BURST_CHUNK_FRAMES: usize = 480;
const USB_BURST_MAX_FADE_FRAMES: usize = 240; // 5 ms anti-click Hann ramp @ 48 kHz
const MAX_BURST_GAIN: f32 = 2.0;
const BT_CHANNEL_TEST_GAIN: f32 = 0.60;

#[inline]
fn sanitize_unit(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

#[inline]
fn to_pcm16(v: f32) -> i16 {
    (sanitize_unit(v) * 32_767.0)
        .round()
        .clamp(-32_768.0, 32_767.0) as i16
}

#[inline]
fn hann_fade_gain(idx: usize, total_frames: usize, fade_frames: usize) -> f32 {
    if fade_frames == 0 {
        return 1.0;
    }
    if idx < fade_frames {
        0.5 * (1.0 - (PI * (idx as f32) / (fade_frames as f32)).cos())
    } else if idx >= total_frames.saturating_sub(fade_frames) {
        let rem = total_frames.saturating_sub(1).saturating_sub(idx);
        0.5 * (1.0 - (PI * (rem as f32) / (fade_frames as f32)).cos())
    } else {
        1.0
    }
}

/// Stream a bounded (`<= 48,000` frames = 1 s) 48 kHz stereo VCM waveform into channels 3 & 4
/// (`BackLeft`/`BackRight`) of a 4-channel (`0x0033`) [`UsbRenderSink`].
///
/// Channels 1 & 2 (`FrontLeft`/`FrontRight`) are written as exact silence (`0`), a short raised-cosine
/// (Hann) anti-click fade-in/out is applied to the VCM edges, cancellation is polled before every
/// 10 ms chunk, and 20 ms of trailing silence is written on normal completion so the shared-mode
/// ring buffer drains cleanly before `IAudioClient::Stop()`.
pub fn write_usb_vcm_burst_stereo_48k(
    sink: &mut dyn UsbRenderSink,
    frames: &[(f32, f32)],
    cancel: Option<&AtomicBool>,
) -> Result<usize, AudioError> {
    let total_frames = frames.len().min(MAX_VCM_BURST_FRAMES);
    if total_frames == 0 || cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Ok(0);
    }

    let fade_frames = (total_frames / 4).min(USB_BURST_MAX_FADE_FRAMES);
    let mut chunk = [0i16; USB_BURST_CHUNK_FRAMES * 4];
    let mut written = 0usize;

    while written < total_frames {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Ok(written);
        }
        let n = (total_frames - written).min(USB_BURST_CHUNK_FRAMES);
        for i in 0..n {
            let global_idx = written + i;
            let env = hann_fade_gain(global_idx, total_frames, fade_frames);
            let (raw_l, raw_r) = frames[global_idx];
            let base = i * 4;
            chunk[base] = 0;
            chunk[base + 1] = 0;
            chunk[base + 2] = to_pcm16(sanitize_unit(raw_l) * env);
            chunk[base + 3] = to_pcm16(sanitize_unit(raw_r) * env);
        }
        sink.write_4ch_pcm16(&chunk[..n * 4])?;
        written += n;
    }

    // Drain trailing 20 ms (2 x 10 ms) of shared-mode render buffer with silence unless cancelled.
    let drain_silence = [0i16; USB_BURST_CHUNK_FRAMES * 4];
    for _ in 0..2 {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Ok(written);
        }
        sink.write_4ch_pcm16(&drain_silence)?;
    }
    Ok(written)
}

/// Play a bounded (`<= 48,000` frames = 1 s) stereo 48 kHz VCM waveform into channels 3/4
/// (`BackLeft`/`BackRight`) of the PnP VID/PID + 4-channel `0x0033` verified DualSense USB render
/// sink, with short anti-click Hann fade-in/out, 20 ms silent drain, and optional cancellation.
pub fn play_usb_vcm_burst_stereo_48k(
    frames: &[(f32, f32)],
    cancel: Option<&AtomicBool>,
) -> Result<(), AudioError> {
    play_usb_vcm_burst_stereo_48k_on_device(frames, None, cancel)
}

/// Same as [`play_usb_vcm_burst_stereo_48k`], targeting an explicit DualSense WASAPI endpoint ID
/// (still verified as Sony DualSense PnP VID/PID + 4-channel quadraphonic `0x0033`).
pub fn play_usb_vcm_burst_stereo_48k_on_device(
    frames: &[(f32, f32)],
    device_id: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<(), AudioError> {
    if frames.is_empty() || cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Ok(());
    }
    with_dualsense_render_mta(device_id, |sink| {
        let _ = write_usb_vcm_burst_stereo_48k(sink, frames, cancel)?;
        Ok(())
    })
}

/// Generates a click-free raised-cosine (Hann) faded test sine wave into `sink`, polling `cancel`
/// before every 10 ms chunk and before each 10 ms silent drain chunk so Panic Reset, Yield, or
/// shutdown aborts mid-flight cleanly (`BUG-007`).
pub fn write_channel_test_waveform_cancellable(
    sink: &mut dyn UsbRenderSink,
    target: ChannelTestTarget,
    duration_ms: u32,
    cancel: Option<&AtomicBool>,
) -> Result<(), AudioError> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Ok(());
    }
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
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Ok(());
        }
        let n = (total_frames - written).min(480);
        for i in 0..n {
            let global_idx = written + i;
            let env = hann_fade_gain(global_idx, total_frames, fade_frames);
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

    // Drain trailing 20 ms shared-mode ring buffer with silence unless cancelled.
    let drain_silence = [0i16; 480 * 4];
    for _ in 0..2 {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Ok(());
        }
        sink.write_4ch_pcm16(&drain_silence)?;
    }
    Ok(())
}

/// Generates a click-free raised-cosine (Hann) faded test sine wave into `sink` followed by a
/// 20 ms silent buffer drain so the endpoint finishes playback cleanly before stop (`BUG-007`).
pub fn write_channel_test_waveform(
    sink: &mut dyn UsbRenderSink,
    target: ChannelTestTarget,
    duration_ms: u32,
) -> Result<(), AudioError> {
    write_channel_test_waveform_cancellable(sink, target, duration_ms, None)
}

/// Run a short safe Hann-faded sine-wave channel test on the DualSense 4-channel (`0x0033`) WASAPI
/// endpoint, polling `cancel` before device open and before every 10 ms chunk so Panic Reset,
/// Yield, or shutdown can abort mid-flight.
pub fn run_channel_test_cancellable(
    target: ChannelTestTarget,
    duration_ms: u32,
    device_id: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<(), AudioError> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Ok(());
    }
    with_dualsense_render_mta(device_id, |sink| {
        write_channel_test_waveform_cancellable(sink, target, duration_ms, cancel)
    })
}

/// Run a short safe Hann-faded sine-wave channel test on the DualSense 4-channel (`0x0033`) WASAPI endpoint.
pub fn run_channel_test(
    target: ChannelTestTarget,
    duration_ms: u32,
    device_id: Option<&str>,
) -> Result<(), AudioError> {
    run_channel_test_cancellable(target, duration_ms, device_id, None)
}

/// Pure, deterministic encoder converting bounded (`<= 48,000` frames = 1 s) 48 kHz stereo VCM
/// samples into 64-byte Bluetooth `0x32` TLV `0x12` payloads (32 stereo `i8` samples @ 3 kHz each,
/// 16:1 decimation via [`encode_bt_haptics_tlv`]).
///
/// The final partial 512-frame chunk is zero-padded; output length is strictly capped at
/// [`MAX_BT_0X32_BURST_PACKETS`] (`94`). Non-finite `gain` or sample values are sanitized to `0.0`.
pub fn encode_stereo_48k_to_bt_tlv_chunks(
    frames_48k: &[(f32, f32)],
    gain: f32,
) -> Vec<[u8; BT_HAPTICS_TLV_BYTES]> {
    let total = frames_48k.len().min(MAX_VCM_BURST_FRAMES);
    if total == 0 {
        return Vec::new();
    }
    let eff_gain = if gain.is_finite() && gain > 0.0 {
        gain.min(MAX_BURST_GAIN)
    } else {
        0.0
    };

    let packet_count = total.div_ceil(BT_HAPTICS_CHUNK_FRAMES).min(MAX_BT_0X32_BURST_PACKETS);
    let mut out = Vec::with_capacity(packet_count);
    let mut buf_l = [0.0f32; BT_HAPTICS_CHUNK_FRAMES];
    let mut buf_r = [0.0f32; BT_HAPTICS_CHUNK_FRAMES];

    for chunk in frames_48k[..total].chunks(BT_HAPTICS_CHUNK_FRAMES) {
        buf_l.fill(0.0);
        buf_r.fill(0.0);
        for (i, &(raw_l, raw_r)) in chunk.iter().enumerate() {
            buf_l[i] = sanitize_unit(sanitize_unit(raw_l) * eff_gain);
            buf_r[i] = sanitize_unit(sanitize_unit(raw_r) * eff_gain);
        }
        if let Ok(tlv) = encode_bt_haptics_tlv(&buf_l, &buf_r) {
            out.push(tlv);
        }
    }
    out
}

fn wrap_tlv_chunks_as_bt_0x32_packets(chunks: &[[u8; BT_HAPTICS_TLV_BYTES]]) -> Vec<Vec<u8>> {
    let mut packets = Vec::with_capacity(chunks.len());
    for (idx, tlv) in chunks.iter().enumerate() {
        let seq = (idx & 0x0F) as u8;
        let pkt_counter = (idx & 0xFF) as u8;
        if let Ok(pkt) = build_bt_haptics_report(seq, pkt_counter, tlv) {
            packets.push(pkt.to_vec());
        }
    }
    packets
}

/// Pure, deterministic encoder converting bounded (`<= 48,000` frames = 1 s) 48 kHz stereo VCM
/// samples into spec-compliant 142-byte Bluetooth `0x32` packets containing AudioSync TLV (`0x11`),
/// 3 kHz Haptics TLV (`0x12`), and a valid DualSense BT output CRC-32 (`BT_CRC_SEED_OUTPUT`).
///
/// Output is strictly capped at [`MAX_BT_0X32_BURST_PACKETS`] (`94`) packets.
pub fn encode_stereo_48k_to_bt_0x32_packets(
    frames_48k: &[(f32, f32)],
    gain: f32,
) -> Vec<Vec<u8>> {
    let chunks = encode_stereo_48k_to_bt_tlv_chunks(frames_48k, gain);
    wrap_tlv_chunks_as_bt_0x32_packets(&chunks)
}

fn generate_bt_channel_test_frames(
    target: ChannelTestTarget,
    duration_ms: u32,
) -> Vec<(f32, f32)> {
    let (freq_hz, drive_l, drive_r) = match target {
        ChannelTestTarget::HapticLeft => (85.0_f32, true, false),
        ChannelTestTarget::HapticRight => (85.0_f32, false, true),
        ChannelTestTarget::All => (110.0_f32, true, true),
        // FrontLeft / FrontRight target USB 4-ch headphone/speaker channels (ch 1-2), which have
        // no BT 0x32 TLV 0x12 VCM counterpart; return empty so callers report USB-only cleanly.
        ChannelTestTarget::FrontLeft | ChannelTestTarget::FrontRight => return Vec::new(),
    };

    let dur_ms = duration_ms.clamp(50, 1_000);
    let total_frames = ((u64::from(USB_AUDIO_SAMPLE_RATE) * u64::from(dur_ms)) / 1_000)
        .min(MAX_VCM_BURST_FRAMES as u64) as usize;
    let fade_frames = (total_frames / 4).clamp(1, 480);
    let inc = TAU * freq_hz / (USB_AUDIO_SAMPLE_RATE as f32);

    let mut frames = Vec::with_capacity(total_frames);
    let mut phase = 0.0_f32;
    for i in 0..total_frames {
        let env = hann_fade_gain(i, total_frames, fade_frames);
        let s = phase.sin() * BT_CHANNEL_TEST_GAIN * env;
        phase = (phase + inc) % TAU;
        frames.push((if drive_l { s } else { 0.0 }, if drive_r { s } else { 0.0 }));
    }
    frames
}

/// Pure, deterministic Bluetooth `0x32` 3 kHz TLV (`0x12`) chunk generator for DualSense channel tests.
///
/// Channel mapping on Bluetooth `0x32` (which carries stereo VCM L/R only):
/// - [`ChannelTestTarget::HapticLeft`]: 85 Hz Hann-faded sine on Left VCM only (Right VCM = 0).
/// - [`ChannelTestTarget::HapticRight`]: 85 Hz Hann-faded sine on Right VCM only (Left VCM = 0).
/// - [`ChannelTestTarget::All`]: 110 Hz Hann-faded sine on both Left & Right VCM equally.
/// - [`ChannelTestTarget::FrontLeft`] / [`ChannelTestTarget::FrontRight`]: USB-only headphone /
///   speaker channels (channels 1 & 2 on USB `0x0033`); returns empty `Vec` because BT `0x32`
///   TLV `0x12` drives VCM motors exclusively.
pub fn render_channel_test_bt_tlv_chunks(
    target: ChannelTestTarget,
) -> Vec<[u8; BT_HAPTICS_TLV_BYTES]> {
    let frames = generate_bt_channel_test_frames(target, DEFAULT_CHANNEL_TEST_DURATION_MS);
    encode_stereo_48k_to_bt_tlv_chunks(&frames, 1.0)
}

/// Pure, deterministic Bluetooth `0x32` packet generator for DualSense channel tests.
///
/// Emits spec-compliant 142-byte BT `0x32` packets containing AudioSync TLV (`0x11`), 3 kHz
/// Haptics TLV (`0x12`), and a valid DualSense CRC-32 for [`ChannelTestTarget::HapticLeft`],
/// [`ChannelTestTarget::HapticRight`], and [`ChannelTestTarget::All`].
///
/// Returns an empty `Vec` for USB-only [`ChannelTestTarget::FrontLeft`] and
/// [`ChannelTestTarget::FrontRight`] (see [`render_channel_test_bt_tlv_chunks`]).
pub fn render_channel_test_bt_0x32_packets(target: ChannelTestTarget) -> Vec<Vec<u8>> {
    let chunks = render_channel_test_bt_tlv_chunks(target);
    wrap_tlv_chunks_as_bt_0x32_packets(&chunks)
}

type PendingBurst = (u64, Vec<(f32, f32)>);

#[derive(Default)]
struct BurstSlotState {
    paused: bool,
    pending: Option<PendingBurst>,
}

/// Bounded single-slot replace-latest VCM burst handoff between control threads and the
/// real-time audio worker thread. The RT consumer never blocks (`try_lock` + atomic fast path),
/// while `push` and `set_paused` synchronize strictly under `pending`'s mutex to eliminate any
/// TOCTOU window where a burst could sneak in after pause and replay on unpause.
pub(crate) struct VcmBurstSlot {
    latest_seq: AtomicU64,
    clear_seq: AtomicU64,
    paused_fast: AtomicBool,
    pending: Mutex<BurstSlotState>,
}

impl Default for VcmBurstSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl VcmBurstSlot {
    pub(crate) fn new() -> Self {
        Self {
            latest_seq: AtomicU64::new(0),
            clear_seq: AtomicU64::new(0),
            paused_fast: AtomicBool::new(false),
            pending: Mutex::new(BurstSlotState::default()),
        }
    }

    pub(crate) fn push(&self, mut stereo_48k: Vec<(f32, f32)>) -> bool {
        if stereo_48k.is_empty() || self.paused_fast.load(Ordering::Acquire) {
            return false;
        }
        stereo_48k.truncate(MAX_VCM_BURST_FRAMES);
        for (l, r) in &mut stereo_48k {
            *l = sanitize_unit(*l);
            *r = sanitize_unit(*r);
        }
        let (accepted, dropped) = {
            let mut g = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            if g.paused {
                (false, Some(stereo_48k))
            } else {
                let seq = self.latest_seq.fetch_add(1, Ordering::AcqRel) + 1;
                (true, g.pending.replace((seq, stereo_48k)).map(|(_, b)| b))
            }
        };
        drop(dropped);
        accepted
    }

    pub(crate) fn set_paused(&self, paused: bool) {
        let prev = {
            let mut g = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            g.paused = paused;
            self.paused_fast.store(paused, Ordering::Release);
            if paused {
                let seq = self.latest_seq.fetch_add(1, Ordering::AcqRel) + 1;
                self.clear_seq.store(seq, Ordering::Release);
                g.pending.take()
            } else {
                None
            }
        };
        drop(prev);
    }

    pub(crate) fn clear(&self) {
        let prev = {
            let mut g = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            let seq = self.latest_seq.fetch_add(1, Ordering::AcqRel) + 1;
            self.clear_seq.store(seq, Ordering::Release);
            g.pending.take()
        };
        drop(prev);
    }

    #[inline]
    pub(crate) fn clear_seq(&self) -> u64 {
        self.clear_seq.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn latest_seq(&self) -> u64 {
        self.latest_seq.load(Ordering::Acquire)
    }

    /// Non-blocking RT poll helper: returns `None` if a control thread currently holds the slot lock.
    pub(crate) fn try_take_pending(&self) -> Option<(u64, u64, Option<PendingBurst>)> {
        let mut g = self.pending.try_lock().ok()?;
        let locked_seq = self.latest_seq.load(Ordering::Acquire);
        let locked_clear = self.clear_seq.load(Ordering::Acquire);
        let item = if g.paused { None } else { g.pending.take() };
        drop(g);
        Some((locked_seq, locked_clear, item))
    }
}

/// RT-thread-local playback cursor fed non-blockingly from [`VcmBurstSlot`].
#[derive(Default)]
pub(crate) struct RtBurstPlayer {
    seen_seq: u64,
    active_seq: u64,
    active: Vec<(f32, f32)>,
    cursor: usize,
}

impl RtBurstPlayer {
    pub(crate) fn clear_local(&mut self) {
        self.active.clear();
        self.cursor = 0;
    }

    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.active.len().saturating_sub(self.cursor)
    }

    #[inline]
    pub(crate) fn has_remaining(&self) -> bool {
        self.remaining() > 0
    }

    /// Non-blocking poll: never stalls the RT audio thread.
    pub(crate) fn poll(&mut self, slot: &VcmBurstSlot) {
        let cseq = slot.clear_seq();
        if cseq > self.active_seq {
            self.clear_local();
            self.active_seq = cseq;
        }
        let lseq = slot.latest_seq();
        if lseq == self.seen_seq {
            return;
        }
        let Some((locked_seq, locked_clear, item)) = slot.try_take_pending() else {
            return;
        };
        self.seen_seq = locked_seq;
        match item {
            Some((bseq, buf)) if bseq > locked_clear => {
                let old = std::mem::replace(&mut self.active, buf);
                self.cursor = 0;
                self.active_seq = bseq;
                drop(old);
            }
            _ => {
                self.clear_local();
                self.active_seq = locked_seq.max(locked_clear);
            }
        }
    }

    /// Mixes up to `out_l.len().min(out_r.len())` active burst frames into `out_l`/`out_r`,
    /// clamping each output sample strictly to `[-1.0, 1.0]`. Returns `true` if any frame was mixed.
    pub(crate) fn mix_add_into(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> bool {
        let rem = self.remaining();
        let take = out_l.len().min(out_r.len()).min(rem);
        if take == 0 {
            return false;
        }
        let start = self.cursor;
        for i in 0..take {
            let (bl, br) = self.active[start + i];
            let base_l = if out_l[i].is_finite() { out_l[i] } else { 0.0 };
            let base_r = if out_r[i].is_finite() { out_r[i] } else { 0.0 };
            out_l[i] = (base_l + bl).clamp(-1.0, 1.0);
            out_r[i] = (base_r + br).clamp(-1.0, 1.0);
        }
        self.cursor = start + take;
        if self.cursor >= self.active.len() {
            self.clear_local();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn burst_slot_pause_synchronizes_against_concurrent_push_without_replay() {
        let slot = Arc::new(VcmBurstSlot::new());
        let mut player = RtBurstPlayer::default();

        for _ in 0..40 {
            slot.set_paused(false);
            let stop_push = Arc::new(AtomicBool::new(false));
            let s_clone = Arc::clone(&slot);
            let stop_clone = Arc::clone(&stop_push);
            let pusher = thread::spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    let _ = s_clone.push(vec![(0.8, -0.8); 64]);
                }
            });

            thread::yield_now();
            slot.set_paused(true);
            // Pushers may still be racing against the paused slot; none may enqueue a burst.
            thread::yield_now();
            stop_push.store(true, Ordering::Release);
            let _ = pusher.join();

            // Unpausing after all pre-pause/during-pause pushes completed must never replay stale data.
            slot.set_paused(false);
            player.poll(&slot);
            assert!(
                !player.has_remaining(),
                "burst pushed before/during set_paused(true) must never replay after unpause"
            );
        }
    }
}
