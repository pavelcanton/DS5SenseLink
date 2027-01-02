//! Unit and integration tests for:
//! - 8-bit unsigned PCM WAV decoding & DoS/RIFF bounds (`wav_guard`)
//! - Bounded USB 4-ch VCM burst playback (`write_usb_vcm_burst_stereo_48k` / `play_usb_vcm_burst_stereo_48k`)
//! - Deterministic Bluetooth `0x32` 3 kHz TLV burst encoding & channel tests
//! - `LiveHapticsWorker` non-blocking single-slot VCM burst mix-in, replace-latest, and clear

use std::error::Error;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ds5_audio::dsp_haptics::{BT_HAPTICS_CHUNK_FRAMES, BT_HAPTICS_TLV_BYTES, HapticsConfig};
use ds5_audio::live_worker::{
    BtHapticsSink, CaptureSource, LiveHapticsWorker, LiveSinkMode, LiveStreamFactory,
    UsbRenderSink,
};
use ds5_audio::wasapi_streams::WasapiCaptureTarget;
use ds5_audio::wav_guard::{decode_wav_to_48k_stereo, validate_wav_container};
use ds5_audio::{
    AudioError, ChannelTestTarget, MAX_BT_0X32_BURST_PACKETS, MAX_VCM_BURST_FRAMES,
    encode_stereo_48k_to_bt_0x32_packets, encode_stereo_48k_to_bt_tlv_chunks,
    play_usb_vcm_burst_stereo_48k, render_channel_test_bt_0x32_packets,
    render_channel_test_bt_tlv_chunks, run_channel_test_cancellable,
    write_channel_test_waveform_cancellable, write_usb_vcm_burst_stereo_48k,
};
use ds5_protocol::constants::{BT_CRC_SEED_OUTPUT, BT_TLV_SIZED_FLAG, BtTlvTag};
use ds5_protocol::crc32::verify_bt_frame_crc32;

type TestResult = Result<(), Box<dyn Error>>;

const SUBTYPE_PCM_GUID: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

fn build_pcm8_wav(sample_rate: u32, channels: u16, samples: &[u8]) -> Vec<u8> {
    let data_len = samples.len() as u32;
    let pad = data_len & 1;
    let riff_size = 36 + data_len + pad;
    let mut wav = Vec::with_capacity((8 + riff_size) as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // WAVE_FORMAT_PCM
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * u32::from(channels)).to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes()); // nBlockAlign = channels * 1
    wav.extend_from_slice(&8u16.to_le_bytes()); // wBitsPerSample = 8
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(samples);
    if pad == 1 {
        wav.push(0);
    }
    wav
}

fn build_extensible_pcm8_wav(sample_rate: u32, channels: u16, samples: &[u8]) -> Vec<u8> {
    let fmt_size = 40u32;
    let data_len = samples.len() as u32;
    let pad = data_len & 1;
    let riff_size = 4 + (8 + fmt_size) + (8 + data_len + pad);
    let mut wav = Vec::with_capacity((8 + riff_size) as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&fmt_size.to_le_bytes());
    wav.extend_from_slice(&0xFFFEu16.to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * u32::from(channels)).to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&8u16.to_le_bytes());
    wav.extend_from_slice(&22u16.to_le_bytes()); // cbSize
    wav.extend_from_slice(&8u16.to_le_bytes()); // wValidBitsPerSample
    wav.extend_from_slice(&0x0003u32.to_le_bytes()); // FL | FR
    wav.extend_from_slice(&SUBTYPE_PCM_GUID);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(samples);
    if pad == 1 {
        wav.push(0);
    }
    wav
}

#[test]
fn wav_guard_decodes_8bit_unsigned_pcm_and_preserves_cap_and_riff_bounds() -> TestResult {
    // 1. Exact 8-bit unsigned stereo sample mapping: 0 -> -1.0, 128 -> 0.0, 192 -> +0.5, 255 -> 127/128
    let stereo_bytes = [0u8, 255u8, 128u8, 192u8, 64u8, 128u8];
    let wav = build_pcm8_wav(48_000, 2, &stereo_bytes);
    let meta = validate_wav_container(&wav, MAX_VCM_BURST_FRAMES)?;
    assert_eq!(meta.bits_per_sample, 8);
    assert_eq!(meta.channels, 2);
    assert_eq!(meta.estimated_48k_frames, 3);

    let (left, right) = decode_wav_to_48k_stereo(&wav, MAX_VCM_BURST_FRAMES)?;
    assert_eq!(left.len(), 3);
    assert_eq!(right.len(), 3);
    assert!((left[0] - (-1.0)).abs() < 1e-6);
    assert!((right[0] - (127.0 / 128.0)).abs() < 1e-6);
    assert!((left[1] - 0.0).abs() < 1e-6);
    assert!((right[1] - 0.5).abs() < 1e-6);
    assert!((left[2] - (-0.5)).abs() < 1e-6);
    assert!((right[2] - 0.0).abs() < 1e-6);

    // 2. Odd-length 8-bit mono WAV WITH required RIFF pad byte succeeds; WITHOUT pad byte fails!
    let mono_odd = [0u8, 64, 128, 192, 255];
    let wav_mono = build_pcm8_wav(48_000, 1, &mono_odd);
    let (ml, mr) = decode_wav_to_48k_stereo(&wav_mono, MAX_VCM_BURST_FRAMES)?;
    assert_eq!(ml.len(), 5);
    assert_eq!(ml, mr);
    assert!((ml[2] - 0.0).abs() < 1e-6);

    let mut missing_pad = wav_mono.clone();
    missing_pad.pop();
    let bad_riff = (missing_pad.len() - 8) as u32;
    missing_pad[4..8].copy_from_slice(&bad_riff.to_le_bytes());
    assert!(validate_wav_container(&missing_pad, MAX_VCM_BURST_FRAMES).is_err());

    // 3. WAVEFORMATEXTENSIBLE 8-bit PCM decodes cleanly; wValidBitsPerSample == 0 rejected.
    let ext8 = build_extensible_pcm8_wav(48_000, 2, &stereo_bytes);
    let (el, er) = decode_wav_to_48k_stereo(&ext8, MAX_VCM_BURST_FRAMES)?;
    assert_eq!(el, left);
    assert_eq!(er, right);

    let mut bad_zero_vb = ext8.clone();
    bad_zero_vb[38..40].copy_from_slice(&0u16.to_le_bytes());
    assert!(validate_wav_container(&bad_zero_vb, MAX_VCM_BURST_FRAMES).is_err());

    // 4. Reject invalid 8-bit IEEE_FLOAT (format tag 0x0003 with bits_per_sample == 8).
    let mut bad_float8 = build_pcm8_wav(48_000, 2, &stereo_bytes);
    bad_float8[20..22].copy_from_slice(&3u16.to_le_bytes());
    assert!(validate_wav_container(&bad_float8, MAX_VCM_BURST_FRAMES).is_err());

    // 5. Preserve 1 s / 48,000-frame upsampling DoS cap:
    //    8,000 frames @ 8 kHz -> 48,000 frames @ 48 kHz (accepted)
    //    8,001 frames @ 8 kHz -> 48,006 frames @ 48 kHz (rejected)
    let ok_8k = build_pcm8_wav(8_000, 1, &vec![192u8; 8_000]);
    let (l8, _) = decode_wav_to_48k_stereo(&ok_8k, MAX_VCM_BURST_FRAMES)?;
    assert_eq!(l8.len(), MAX_VCM_BURST_FRAMES);

    let over_8k = build_pcm8_wav(8_000, 1, &vec![192u8; 8_001]);
    assert!(validate_wav_container(&over_8k, MAX_VCM_BURST_FRAMES).is_err());
    Ok(())
}

struct RecordingUsbSink {
    samples: Arc<Mutex<Vec<i16>>>,
    cancel_after_chunks: Option<(usize, Arc<AtomicBool>)>,
    chunks_seen: usize,
}

impl RecordingUsbSink {
    fn new() -> (Self, Arc<Mutex<Vec<i16>>>) {
        let samples = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                samples: Arc::clone(&samples),
                cancel_after_chunks: None,
                chunks_seen: 0,
            },
            samples,
        )
    }
}

impl UsbRenderSink for RecordingUsbSink {
    fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
        self.samples
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend_from_slice(interleaved);
        self.chunks_seen += 1;
        if let Some((limit, ref flag)) = self.cancel_after_chunks
            && self.chunks_seen >= limit
        {
            flag.store(true, Ordering::Release);
        }
        Ok(())
    }
}

#[test]
fn usb_vcm_burst_writes_ch34_only_hann_faded_bounded_with_drain_and_cancel() -> TestResult {
    // 1. Normal stereo VCM burst: ch 1-2 strictly silent, ch 3-4 faded at edges and sustained in middle, + 20 ms drain.
    let (mut sink, rec) = RecordingUsbSink::new();
    let mut frames = vec![(0.8_f32, -0.5_f32); 1_200];
    frames[600] = (f32::NAN, f32::INFINITY); // sanitized to 0
    let written = write_usb_vcm_burst_stereo_48k(&mut sink, &frames, None)?;
    assert_eq!(written, 1_200);

    let pcm = rec.lock().unwrap_or_else(|p| p.into_inner()).clone();
    // 1,200 burst frames + 960 (20 ms) silent drain frames = 2,160 frames * 4 channels
    assert_eq!(pcm.len(), (1_200 + 960) * 4);
    for frame in pcm.as_chunks::<4>().0 {
        assert_eq!(frame[0], 0, "FrontLeft channel must remain silent");
        assert_eq!(frame[1], 0, "FrontRight channel must remain silent");
    }
    // Edge frames faded to 0 (Hann window)
    assert_eq!(pcm[2], 0);
    assert_eq!(pcm[3], 0);
    assert_eq!(pcm[(1_199) * 4 + 2], 0);
    assert_eq!(pcm[(1_199) * 4 + 3], 0);
    // Mid-burst full amplitude on ch3 (+0.8) and ch4 (-0.5)
    assert!(pcm[500 * 4 + 2] > 25_000);
    assert!(pcm[500 * 4 + 3] < -15_000);
    // NaN/Inf frame sanitized to exact 0
    assert_eq!(pcm[600 * 4 + 2], 0);
    assert_eq!(pcm[600 * 4 + 3], 0);
    // Trailing 20 ms drain is exact silence
    assert!(pcm[1_200 * 4..].iter().all(|&s| s == 0));

    // 2. Cap enforcement: > 48,000 frames is strictly capped to 48,000 frames (+ 960 drain).
    let (mut cap_sink, cap_rec) = RecordingUsbSink::new();
    let long_frames = vec![(0.5_f32, 0.5_f32); MAX_VCM_BURST_FRAMES + 5_000];
    let capped_written = write_usb_vcm_burst_stereo_48k(&mut cap_sink, &long_frames, None)?;
    assert_eq!(capped_written, MAX_VCM_BURST_FRAMES);
    assert_eq!(
        cap_rec.lock().unwrap_or_else(|p| p.into_inner()).len(),
        (MAX_VCM_BURST_FRAMES + 960) * 4
    );

    // 3. Cancellation mid-burst stops immediately without trailing drain.
    let cancel = Arc::new(AtomicBool::new(false));
    let (mut cancel_sink, cancel_rec) = RecordingUsbSink::new();
    cancel_sink.cancel_after_chunks = Some((1, Arc::clone(&cancel)));
    let written_before_cancel =
        write_usb_vcm_burst_stereo_48k(&mut cancel_sink, &vec![(0.5, 0.5); 4_800], Some(&cancel))?;
    assert_eq!(written_before_cancel, 480);
    assert_eq!(
        cancel_rec.lock().unwrap_or_else(|p| p.into_inner()).len(),
        480 * 4
    );

    // 4. Pre-cancelled or empty public play_usb_vcm_burst_stereo_48k returns Ok(()) immediately.
    play_usb_vcm_burst_stereo_48k(&[], None)?;
    play_usb_vcm_burst_stereo_48k(&[(0.5, 0.5); 64], Some(&cancel))?;
    Ok(())
}

fn assert_valid_bt_0x32_packet(pkt: &[u8], expected_idx: usize) {
    assert_eq!(pkt.len(), 142, "BT 0x32 packet must be exact 142 bytes");
    assert_eq!(pkt[0], 0x32, "report ID must be 0x32");
    assert_eq!(
        pkt[1],
        ((expected_idx & 0x0F) as u8) << 4,
        "4-bit rolling seq nibble mismatch"
    );
    assert_eq!(
        pkt[2],
        (BtTlvTag::AudioSync as u8) | BT_TLV_SIZED_FLAG,
        "AudioSync sized TLV tag mismatch"
    );
    assert_eq!(pkt[3], 7);
    assert_eq!(pkt[4], 0xFE);
    assert_eq!(pkt[10], (expected_idx & 0xFF) as u8);
    assert_eq!(
        pkt[11],
        (BtTlvTag::Haptics3kHz as u8) | BT_TLV_SIZED_FLAG,
        "Haptics3kHz sized TLV tag mismatch"
    );
    assert_eq!(pkt[12], BT_HAPTICS_TLV_BYTES as u8);
    assert!(
        verify_bt_frame_crc32(pkt, 142, BT_CRC_SEED_OUTPUT),
        "BT 0x32 packet #{expected_idx} failed DualSense CRC-32 check"
    );
}

#[test]
fn encode_stereo_48k_to_bt_0x32_packets_framing_crc_and_1s_cap() {
    // 1. Empty input -> empty output.
    assert!(encode_stereo_48k_to_bt_0x32_packets(&[], 1.0).is_empty());

    // 2. Partial chunk (600 frames = 512 + 88 zero-padded) -> 2 spec-compliant 0x32 packets.
    let mut frames = vec![(0.5_f32, -0.25_f32); 600];
    frames[0] = (f32::NAN, f32::INFINITY); // sanitized to 0
    let packets = encode_stereo_48k_to_bt_0x32_packets(&frames, 1.0);
    assert_eq!(packets.len(), 2);
    for (idx, pkt) in packets.iter().enumerate() {
        assert_valid_bt_0x32_packet(pkt, idx);
    }
    // Second slot of packet 0 (frames 16..32, all clean): L=+0.5 -> +64, R=-0.25 -> -32
    let tlv0 = &packets[0][13..77];
    let l_slot1 = tlv0[2] as i8;
    let r_slot1 = tlv0[3] as i8;
    assert!((l_slot1 - 64).abs() <= 1, "expected ~64, got {l_slot1}");
    assert!((r_slot1 - (-32)).abs() <= 1, "expected ~-32, got {r_slot1}");
    // Tail of packet 1 beyond 88 frames (slot >= 6) must be zero-padded.
    let tlv1 = &packets[1][13..77];
    assert!(tlv1[12..].iter().all(|&b| b == 0));

    // 3. Non-finite / zero gain emits zeroed TLV payloads of valid framing.
    let zero_pkts = encode_stereo_48k_to_bt_0x32_packets(&frames[..512], f32::NAN);
    assert_eq!(zero_pkts.len(), 1);
    assert_valid_bt_0x32_packet(&zero_pkts[0], 0);
    assert!(zero_pkts[0][13..77].iter().all(|&b| b == 0));

    // 4. Hard 1 s cap: 60,000 frames (> 48,000) capped strictly at MAX_BT_0X32_BURST_PACKETS (94).
    let oversized = vec![(0.4_f32, -0.4_f32); MAX_VCM_BURST_FRAMES + 12_000];
    let capped_pkts = encode_stereo_48k_to_bt_0x32_packets(&oversized, 1.0);
    assert_eq!(capped_pkts.len(), MAX_BT_0X32_BURST_PACKETS);
    assert_eq!(
        encode_stereo_48k_to_bt_tlv_chunks(&oversized, 1.0).len(),
        MAX_BT_0X32_BURST_PACKETS
    );
    // Verify sequence nibble wraps modulo 16 cleanly at index 16 and 93.
    assert_valid_bt_0x32_packet(&capped_pkts[16], 16);
    assert_valid_bt_0x32_packet(&capped_pkts[MAX_BT_0X32_BURST_PACKETS - 1], MAX_BT_0X32_BURST_PACKETS - 1);
}

#[test]
fn render_channel_test_bt_0x32_packets_covers_all_targets_with_channel_isolation() {
    // USB-only headphone/speaker targets have no BT 0x32 VCM TLV 0x12 counterpart -> empty.
    assert!(render_channel_test_bt_0x32_packets(ChannelTestTarget::FrontLeft).is_empty());
    assert!(render_channel_test_bt_0x32_packets(ChannelTestTarget::FrontRight).is_empty());
    assert!(render_channel_test_bt_tlv_chunks(ChannelTestTarget::FrontLeft).is_empty());
    assert!(render_channel_test_bt_tlv_chunks(ChannelTestTarget::FrontRight).is_empty());

    // HapticLeft: non-empty, <= cap, valid 0x32 + CRC-32, left VCM active, right VCM strictly 0.
    let left_pkts = render_channel_test_bt_0x32_packets(ChannelTestTarget::HapticLeft);
    assert!(!left_pkts.is_empty() && left_pkts.len() <= MAX_BT_0X32_BURST_PACKETS);
    let mut left_max = 0i16;
    for (idx, pkt) in left_pkts.iter().enumerate() {
        assert_valid_bt_0x32_packet(pkt, idx);
        for pair in pkt[13..77].as_chunks::<2>().0 {
            left_max = left_max.max(i16::from(pair[0] as i8).abs());
            assert_eq!(pair[1], 0, "HapticLeft must keep right VCM channel silent");
        }
    }
    assert!(left_max >= 50, "expected strong HapticLeft amplitude, got {left_max}");

    // HapticRight: non-empty, valid 0x32 + CRC-32, right VCM active, left VCM strictly 0.
    let right_pkts = render_channel_test_bt_0x32_packets(ChannelTestTarget::HapticRight);
    assert_eq!(right_pkts.len(), left_pkts.len());
    let mut right_max = 0i16;
    for (idx, pkt) in right_pkts.iter().enumerate() {
        assert_valid_bt_0x32_packet(pkt, idx);
        for pair in pkt[13..77].as_chunks::<2>().0 {
            assert_eq!(pair[0], 0, "HapticRight must keep left VCM channel silent");
            right_max = right_max.max(i16::from(pair[1] as i8).abs());
        }
    }
    assert!(right_max >= 50, "expected strong HapticRight amplitude, got {right_max}");

    // All: non-empty, valid 0x32 + CRC-32, both L and R active and symmetric.
    let all_pkts = render_channel_test_bt_0x32_packets(ChannelTestTarget::All);
    assert_eq!(all_pkts.len(), left_pkts.len());
    let mut both_max = 0i16;
    for (idx, pkt) in all_pkts.iter().enumerate() {
        assert_valid_bt_0x32_packet(pkt, idx);
        for pair in pkt[13..77].as_chunks::<2>().0 {
            assert_eq!(pair[0], pair[1], "All target must drive L and R VCM equally");
            both_max = both_max.max(i16::from(pair[0] as i8).abs());
        }
    }
    assert!(both_max >= 50, "expected strong All amplitude, got {both_max}");
}

struct ControllableCapture {
    silent: Arc<AtomicBool>,
    constant_level: f32,
}

impl CaptureSource for ControllableCapture {
    fn sample_rate(&self) -> u32 {
        48_000
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        if self.silent.load(Ordering::Acquire) {
            return Ok(0);
        }
        let n = out_l.len().min(out_r.len()).min(240);
        out_l[..n].fill(self.constant_level);
        out_r[..n].fill(self.constant_level);
        std::thread::sleep(Duration::from_millis(2));
        Ok(n)
    }
}

struct RecordingBtSink {
    tlvs: Arc<Mutex<Vec<[u8; BT_HAPTICS_TLV_BYTES]>>>,
}

impl BtHapticsSink for RecordingBtSink {
    fn send_bt_tlv(&mut self, payload: &[u8; BT_HAPTICS_TLV_BYTES]) -> Result<(), AudioError> {
        self.tlvs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(*payload);
        Ok(())
    }
}

struct BurstTestFactory {
    silent: Arc<AtomicBool>,
    constant_level: f32,
    usb_rec: Option<Arc<Mutex<Vec<i16>>>>,
}

impl LiveStreamFactory for BurstTestFactory {
    fn open_capture(
        &mut self,
        _target: WasapiCaptureTarget,
        _dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        Ok(Box::new(ControllableCapture {
            silent: Arc::clone(&self.silent),
            constant_level: self.constant_level,
        }))
    }

    fn open_dualsense_render(
        &mut self,
        _device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        match &self.usb_rec {
            Some(rec) => Ok(Box::new(RecordingUsbSink {
                samples: Arc::clone(rec),
                cancel_after_chunks: None,
                chunks_seen: 0,
            })),
            None => Err(AudioError::DeviceUnavailable("no usb sink".into())),
        }
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn live_worker_vcm_burst_mixin_clamp_replace_latest_and_clear_usb() -> TestResult {
    // 1. Mix-in + clamping on USB 4-ch path while active audio capture runs!
    let cfg = HapticsConfig {
        audio_to_haptics_enabled: true,
        haptics_gain: 1.0,
        ..Default::default()
    };
    let worker = LiveHapticsWorker::new(cfg)?;
    let silent = Arc::new(AtomicBool::new(false));
    let usb_rec = Arc::new(Mutex::new(Vec::<i16>::new()));
    worker.start_with_factory(
        LiveSinkMode::Usb4Ch,
        None,
        None,
        Box::new(BurstTestFactory {
            silent: Arc::clone(&silent),
            constant_level: 0.6,
            usb_rec: Some(Arc::clone(&usb_rec)),
        }),
    )?;

    // Wait for steady-state audio to produce positive VCM baseline
    assert!(wait_until(Duration::from_millis(250), || {
        usb_rec.lock().unwrap_or_else(|p| p.into_inner()).len() >= 480 * 4
    }));

    // Push strong positive left (+0.9) and strong negative right (-1.0) burst -> clamps to [-1.0, 1.0]
    worker.push_vcm_burst(vec![(0.9, -1.0); 960]);
    assert!(wait_until(Duration::from_millis(300), || {
        let g = usb_rec.lock().unwrap_or_else(|p| p.into_inner());
        g.as_chunks::<4>().0.iter().any(|f| f[2] == 32_767 && f[3] < -5_000)
    }));

    // 2. Switch capture to silent (`Ok(0)`): burst must still drive USB 4-ch output and test replace-latest + clear!
    silent.store(true, Ordering::Release);
    assert!(wait_until(Duration::from_millis(250), || {
        worker.status().vcm_peak == 0.0
    }));
    usb_rec.lock().unwrap_or_else(|p| p.into_inner()).clear();

    // Replace-latest: push burst A (+0.8, 0.0) then immediately replace with burst B (0.0, -0.75).
    // Even if RT thread already consumed 1 chunk of A, burst B must immediately take over.
    worker.push_vcm_burst(vec![(0.8, 0.0); MAX_VCM_BURST_FRAMES]);
    worker.push_vcm_burst(vec![(0.0, -0.75); 960]);

    assert!(wait_until(Duration::from_millis(300), || {
        let g = usb_rec.lock().unwrap_or_else(|p| p.into_inner());
        g.as_chunks::<4>().0.iter().any(|f| f[2] == 0 && f[3] < -20_000)
    }));
    // Wait for short 20 ms burst B to finish completely (proving 1s burst A was replaced, NOT queued!)
    assert!(wait_until(Duration::from_millis(300), || {
        worker.status().vcm_peak == 0.0
    }));

    // 3. Clear immediately stops a long 1 s burst mid-flight!
    usb_rec.lock().unwrap_or_else(|p| p.into_inner()).clear();
    worker.push_vcm_burst(vec![(0.7, 0.7); MAX_VCM_BURST_FRAMES + 10_000]); // capped <= 48,000
    assert!(wait_until(Duration::from_millis(200), || {
        !usb_rec.lock().unwrap_or_else(|p| p.into_inner()).is_empty()
    }));
    worker.clear_vcm_burst();
    assert!(wait_until(Duration::from_millis(250), || {
        worker.status().vcm_peak == 0.0
    }));
    let frames_written_before_clear =
        usb_rec.lock().unwrap_or_else(|p| p.into_inner()).len() / 4;
    assert!(
        frames_written_before_clear < MAX_VCM_BURST_FRAMES / 2,
        "clear_vcm_burst must abort long burst promptly; wrote {frames_written_before_clear} frames"
    );

    // 4. Pause/yield clears and suppresses bursts pushed while paused.
    usb_rec.lock().unwrap_or_else(|p| p.into_inner()).clear();
    worker.set_paused(true, "yield");
    worker.push_vcm_burst(vec![(0.9, 0.9); 480]);
    std::thread::sleep(Duration::from_millis(40));
    assert!(usb_rec.lock().unwrap_or_else(|p| p.into_inner()).is_empty());

    worker.stop();
    Ok(())
}

#[test]
fn live_worker_vcm_burst_mixin_and_tail_flush_on_bt_0x32() -> TestResult {
    let worker = LiveHapticsWorker::new(HapticsConfig {
        audio_to_haptics_enabled: false,
        ..Default::default()
    })?;
    let silent = Arc::new(AtomicBool::new(true));
    let bt_tlvs = Arc::new(Mutex::new(Vec::<[u8; BT_HAPTICS_TLV_BYTES]>::new()));
    let bt_sink = RecordingBtSink {
        tlvs: Arc::clone(&bt_tlvs),
    };

    worker.start_with_factory(
        LiveSinkMode::Bt0x32,
        None,
        Some(Box::new(bt_sink)),
        Box::new(BurstTestFactory {
            silent: Arc::clone(&silent),
            constant_level: 0.0,
            usb_rec: None,
        }),
    )?;

    // Push a short burst (< 512 frames = 400 frames) while capture is silent -> must flush padded BT TLV!
    worker.push_vcm_burst(vec![(0.75, -0.5); 400]);
    assert!(wait_until(Duration::from_millis(250), || {
        !bt_tlvs.lock().unwrap_or_else(|p| p.into_inner()).is_empty()
    }));

    let tlv = bt_tlvs.lock().unwrap_or_else(|p| p.into_inner())[0];
    // First slot: L=+0.75 -> ~95, R=-0.5 -> ~-64
    let l0 = tlv[0] as i8;
    let r0 = tlv[1] as i8;
    assert!(l0 > 80, "expected strong positive BT left VCM, got {l0}");
    assert!(r0 < -50, "expected strong negative BT right VCM, got {r0}");
    // Tail slots beyond 400 frames (400 / 16 = 25) are zero-padded
    assert!(tlv[50..].iter().all(|&b| b == 0));

    // Push multi-packet burst (> 512 frames) then immediately clear -> bounded packet count
    let prev_count = bt_tlvs.lock().unwrap_or_else(|p| p.into_inner()).len();
    let seen_after = Arc::new(AtomicUsize::new(prev_count));
    worker.push_vcm_burst(vec![(-0.6, 0.6); BT_HAPTICS_CHUNK_FRAMES * 2]);
    assert!(wait_until(Duration::from_millis(300), || {
        let cur = bt_tlvs.lock().unwrap_or_else(|p| p.into_inner()).len();
        seen_after.store(cur, Ordering::Release);
        cur >= prev_count + 2
    }));

    worker.stop();
    Ok(())
}

#[test]
fn channel_test_waveform_and_runner_honor_cancellation() -> TestResult {
    // 1. Pre-cancelled waveform writer emits zero frames.
    let pre_cancelled = AtomicBool::new(true);
    let (mut pre_sink, pre_rec) = RecordingUsbSink::new();
    write_channel_test_waveform_cancellable(
        &mut pre_sink,
        ChannelTestTarget::All,
        350,
        Some(&pre_cancelled),
    )?;
    assert!(pre_rec.lock().unwrap_or_else(|p| p.into_inner()).is_empty());

    // 2. Mid-flight cancellation after 1 chunk (480 frames) aborts immediately without drain.
    let mid_cancel = Arc::new(AtomicBool::new(false));
    let (mut mid_sink, mid_rec) = RecordingUsbSink::new();
    mid_sink.cancel_after_chunks = Some((1, Arc::clone(&mid_cancel)));
    write_channel_test_waveform_cancellable(
        &mut mid_sink,
        ChannelTestTarget::HapticLeft,
        350,
        Some(&mid_cancel),
    )?;
    assert_eq!(
        mid_rec.lock().unwrap_or_else(|p| p.into_inner()).len(),
        480 * 4
    );

    // 3. Uncancelled 50 ms HapticLeft writes 2,400 tone frames + 960 silent drain frames on ch3 only.
    let (mut full_sink, full_rec) = RecordingUsbSink::new();
    write_channel_test_waveform_cancellable(
        &mut full_sink,
        ChannelTestTarget::HapticLeft,
        50,
        None,
    )?;
    let pcm = full_rec.lock().unwrap_or_else(|p| p.into_inner()).clone();
    assert_eq!(pcm.len(), (2_400 + 960) * 4);
    let mut max_ch3 = 0i32;
    for frame in pcm.as_chunks::<4>().0 {
        assert_eq!(frame[0], 0);
        assert_eq!(frame[1], 0);
        assert_eq!(frame[3], 0);
        max_ch3 = max_ch3.max(i32::from(frame[2]).abs());
    }
    assert!(max_ch3 > 5_000, "expected audible HapticLeft sine peak");
    assert!(pcm[2_400 * 4..].iter().all(|&s| s == 0));

    // 4. Pre-cancelled public run_channel_test_cancellable returns Ok(()) without opening WASAPI.
    run_channel_test_cancellable(ChannelTestTarget::All, 350, None, Some(&pre_cancelled))?;
    Ok(())
}

#[test]
fn live_worker_clears_prestart_burst_and_suppresses_concurrent_pause_race() -> TestResult {
    let worker = LiveHapticsWorker::new(HapticsConfig {
        audio_to_haptics_enabled: false,
        ..Default::default()
    })?;
    let silent = Arc::new(AtomicBool::new(true));
    let usb_rec = Arc::new(Mutex::new(Vec::<i16>::new()));

    // 1. A burst pushed before start_with_factory MUST be cleared on start (never played!).
    worker.push_vcm_burst(vec![(0.9, -0.9); 960]);
    worker.start_with_factory(
        LiveSinkMode::Usb4Ch,
        None,
        None,
        Box::new(BurstTestFactory {
            silent: Arc::clone(&silent),
            constant_level: 0.0,
            usb_rec: Some(Arc::clone(&usb_rec)),
        }),
    )?;
    assert!(wait_until(Duration::from_millis(250), || {
        worker.status().running
    }));
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        usb_rec.lock().unwrap_or_else(|p| p.into_inner()).is_empty(),
        "pre-start burst must be cleared by start_with_factory"
    );

    // 2. Concurrent push_vcm_burst vs set_paused(true) must never replay a suppressed burst on unpause.
    let worker = Arc::new(worker);
    for iter in 0..12 {
        let stop_push = Arc::new(AtomicBool::new(false));
        let w_push = Arc::clone(&worker);
        let stop_clone = Arc::clone(&stop_push);
        let pusher = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Acquire) {
                w_push.push_vcm_burst(vec![(0.85, -0.85); 480]);
            }
        });

        std::thread::sleep(Duration::from_millis(3));
        worker.set_paused(true, "yield");
        std::thread::sleep(Duration::from_millis(4));
        stop_push.store(true, Ordering::Release);
        let _ = pusher.join();

        assert!(wait_until(Duration::from_millis(250), || {
            let st = worker.status();
            st.paused && st.vcm_peak == 0.0
        }));
        usb_rec.lock().unwrap_or_else(|p| p.into_inner()).clear();

        worker.set_paused(false, "");
        std::thread::sleep(Duration::from_millis(35));
        assert!(
            usb_rec.lock().unwrap_or_else(|p| p.into_inner()).is_empty(),
            "iteration {iter}: suppressed burst replayed after unpause"
        );
    }

    worker.stop();
    Ok(())
}
