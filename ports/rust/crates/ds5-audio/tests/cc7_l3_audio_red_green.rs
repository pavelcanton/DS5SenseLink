//! Wave A Lane L3 (`ds5-audio`) Strict TDD Red->Green & high-coverage regression suite covering:
//! BUG-004..009, CONCURRENCY-004, SEC-013..014, HW-004..005, MATH-003..008,
//! PERF-006, PERF-011, PROTO-007..008, TEST-001, and TEST-009.

use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::f32::consts::TAU;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ds5_audio::biquad::BiquadFilter;
use ds5_audio::dsp_haptics::{
    AudioToHapticsProcessor, BT_HAPTICS_TLV_BYTES, HapticsConfig, HapticsMode,
    RumbleToVcmSynthesizer, encode_bt_haptics_tlv, pack_4ch_usb_pcm16,
};
use ds5_audio::dsp_mic::{MicDspConfig, MicDspProcessor, db_to_linear, linear_to_db};
use ds5_audio::fft::SpectrumAnalyzer16;
use ds5_audio::live_worker::{
    BtHapticsSink, CaptureSource, LiveHapticsWorker, LiveSinkMode, LiveStreamFactory, MockUsbSink,
    UsbRenderSink,
};
use ds5_audio::resampler::StereoLinearResampler;
use ds5_audio::session_probe::{
    AudioSessionProbeBackend, DeniedPidCache, ProcessLoopbackMode, RawAudioSession,
    list_active_audio_sessions, list_active_audio_sessions_with_backend,
    snapshot_process_basenames,
};
use ds5_audio::wasapi_streams::{
    CaptureClientBackend, CaptureSampleFormat, DualSenseRenderOpenBackend, EventRenderEngine,
    MIN_PPL_WINDOWS_BUILD, PacketCaptureEngine, RenderClientBackend, WasapiCaptureTarget,
    WorkerStopSignal, open_dualsense_render_with_backend, validate_capture_target_preconditions,
    write_channel_test_waveform,
};
use ds5_audio::wasapi_win32::{
    AudioEndpointController, ChannelTestTarget, EndpointDiscoveryBackend,
    MockAudioEndpointController, MmcssGuard, RawWasapiEndpoint, Win32AudioEndpointController,
    enumerate_endpoints_with_backend, is_dualsense_pnp_hardware,
    unmute_and_set_dualsense_volume_with_backend,
};
use ds5_audio::wav_guard::{MAX_WAV_BYTES, decode_wav_to_48k_stereo, validate_wav_container};
use ds5_audio::AudioError;

type TestResult = Result<(), Box<dyn Error>>;

const SUBTYPE_PCM_GUID: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
const SUBTYPE_FLOAT_GUID: [u8; 16] = [
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

fn build_pcm16_wav(sample_rate: u32, channels: u16, frames: usize) -> Vec<u8> {
    let data_len = (frames * usize::from(channels) * 2) as u32;
    let riff_size = 36 + data_len;
    let mut wav = Vec::with_capacity(44 + data_len as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * u32::from(channels) * 2).to_le_bytes());
    wav.extend_from_slice(&(channels * 2).to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    for f in 0..frames {
        let s = (((f as f32) * 0.2).sin() * 16000.0) as i16;
        for _ in 0..channels {
            wav.extend_from_slice(&s.to_le_bytes());
        }
    }
    wav
}

fn build_extensible_wav(
    sample_rate: u32,
    channels: u16,
    bits: u16,
    subformat: &[u8; 16],
    payload: &[u8],
) -> Vec<u8> {
    let fmt_size = 40u32;
    let data_len = payload.len() as u32;
    let pad = data_len & 1;
    let riff_size = 4 + (8 + fmt_size) + (8 + data_len + pad);
    let block_align = channels * (bits / 8);
    let byte_rate = sample_rate * u32::from(block_align);
    let mut wav = Vec::with_capacity(8 + riff_size as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&fmt_size.to_le_bytes());
    wav.extend_from_slice(&0xFFFEu16.to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&block_align.to_le_bytes());
    wav.extend_from_slice(&bits.to_le_bytes());
    wav.extend_from_slice(&22u16.to_le_bytes()); // cbSize
    wav.extend_from_slice(&bits.to_le_bytes()); // wValidBitsPerSample
    wav.extend_from_slice(&0x003Fu32.to_le_bytes()); // dwChannelMask
    wav.extend_from_slice(subformat);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(payload);
    if pad == 1 {
        wav.push(0);
    }
    wav
}

#[test]
fn sec_013_and_bug_006_mic_dsp_bounds_serde_telemetry_and_lookahead_hold() -> TestResult {
    let bad_configs = [
        MicDspConfig {
            sample_rate: 0,
            ..Default::default()
        },
        MicDspConfig {
            sample_rate: 900_000,
            ..Default::default()
        },
        MicDspConfig {
            lookahead_ms: 1e12,
            ..Default::default()
        },
        MicDspConfig {
            lookahead_ms: -1.0,
            ..Default::default()
        },
        MicDspConfig {
            lookahead_ms: f64::NAN,
            ..Default::default()
        },
        MicDspConfig {
            hop_ms: 0.2,
            ..Default::default()
        },
        MicDspConfig {
            hop_ms: f64::INFINITY,
            ..Default::default()
        },
        MicDspConfig {
            attack_open_ms: 0.0,
            ..Default::default()
        },
        MicDspConfig {
            release_ms: 10_000.0,
            ..Default::default()
        },
        MicDspConfig {
            open_threshold_db: f64::NAN,
            ..Default::default()
        },
        MicDspConfig {
            close_threshold_db: f64::NAN,
            ..Default::default()
        },
        MicDspConfig {
            open_threshold_db: -45.0,
            close_threshold_db: -30.0,
            ..Default::default()
        },
        MicDspConfig {
            closed_floor_db: f64::NAN,
            ..Default::default()
        },
        MicDspConfig {
            closed_floor_db: -150.0,
            ..Default::default()
        },
        MicDspConfig {
            boost_db: f64::NAN,
            ..Default::default()
        },
        MicDspConfig {
            boost_db: 90.0,
            ..Default::default()
        },
        MicDspConfig {
            hpf_cutoff_hz: 23_950.0,
            ..Default::default()
        },
    ];
    for (idx, cfg) in bad_configs.iter().enumerate() {
        assert!(
            cfg.validate().is_err(),
            "SEC-013 case #{idx} must fail validate(): {cfg:?}"
        );
        assert!(
            MicDspProcessor::new(cfg.clone()).is_err(),
            "SEC-013 case #{idx} must fail MicDspProcessor::new()"
        );
    }

    assert_eq!(db_to_linear(f64::NAN), 0.0);
    assert_eq!(linear_to_db(f64::NAN), -120.0);

    // BUG-006: #[serde(default)] partial JSON deserialization
    let partial: MicDspConfig = serde_json::from_str(r#"{"boost_db": 6.0}"#)?;
    assert_eq!(partial.boost_db, 6.0);
    assert_eq!(partial.lookahead_ms, MicDspConfig::default().lookahead_ms);

    // BUG-006: empty slice reports -120.0 dBFS silence, NOT 0.0 dBFS full-scale
    let mut mic = MicDspProcessor::new(MicDspConfig::default())?;
    let empty_tel = mic.process_in_place(&mut []);
    assert!(
        empty_tel.input_rms_db <= -119.9 && empty_tel.output_rms_db <= -119.9,
        "empty slice must report -120 dBFS silence, got {empty_tel:?}"
    );

    // BUG-006: disabled processor reports unity bypass telemetry on both empty and active buffers
    let mut disabled = MicDspProcessor::new(MicDspConfig {
        enabled: false,
        ..Default::default()
    })?;
    let dis_empty = disabled.process_in_place(&mut []);
    assert!(dis_empty.gate_open && dis_empty.gate_gain_db == 0.0 && dis_empty.input_rms_db <= -119.9);
    let mut probe = vec![0.25f32, f32::NAN, -0.25, f32::INFINITY];
    let bypass_tel = disabled.process_in_place(&mut probe);
    assert!(bypass_tel.gate_open);
    assert!(bypass_tel.gate_gain_db.abs() < 1e-6);
    assert!(probe.iter().all(|v| v.is_finite()));

    // Zero-lookahead (`lookahead_ms = 0.0`) branch + NaN input handling
    let mut zero_la = MicDspProcessor::new(MicDspConfig {
        lookahead_ms: 0.0,
        ..Default::default()
    })?;
    let mut zbuf = vec![f32::NAN; 480];
    let ztel = zero_la.process_in_place(&mut zbuf);
    assert!(ztel.output_rms_db <= -119.9);

    // BUG-006: 20 ms short speech burst must NOT be attenuated while traversing 30 ms delay line
    let mut burst_mic = MicDspProcessor::new(MicDspConfig {
        boost_db: 0.0,
        lookahead_ms: 30.0,
        attack_open_ms: 15.0,
        release_ms: 20.0,
        ..Default::default()
    })?;
    let mut stream = vec![0.0f32; 960 + 4800];
    for (i, s) in stream[..960].iter_mut().enumerate() {
        *s = (TAU * 440.0 * (i as f32) / 48_000.0).sin() * 0.25;
    }
    let in_burst_rms = (stream[..960].iter().map(|v| v * v).sum::<f32>() / 960.0).sqrt();
    let mut final_tel = ds5_audio::MicDspTelemetry::default();
    for chunk in stream.chunks_mut(240) {
        final_tel = burst_mic.process_in_place(chunk);
    }
    let out_burst_rms = (stream[1440..2400].iter().map(|v| v * v).sum::<f32>() / 960.0).sqrt();
    assert!(
        out_burst_rms > in_burst_rms * 0.75,
        "short speech burst was attenuated through delay line: in={in_burst_rms}, out={out_burst_rms}"
    );
    assert!(!final_tel.gate_open, "gate must close cleanly after hold + silence");
    Ok(())
}

#[test]
fn math_003_and_bug_005_biquad_nan_immunity_and_haptics_validate_alignment() -> TestResult {
    assert!(BiquadFilter::butterworth_lowpass(100.0, 0).is_err());
    assert!(BiquadFilter::butterworth_highpass(100.0, 0).is_err());
    assert_eq!(BiquadFilter::bypass().process_sample(0.25), 0.25);
    assert!(BiquadFilter::butterworth_lowpass(100.0, 900_000).is_err());
    assert!(BiquadFilter::butterworth_lowpass(-5.0, 48_000).is_err());
    assert!(BiquadFilter::butterworth_lowpass(24_000.0, 48_000).is_err());
    assert!(BiquadFilter::butterworth_lowpass(0.001, 768_000).is_err());

    assert!(BiquadFilter::peaking_eq(120.0, 1.0, 3.0, 0).is_err());
    assert!(BiquadFilter::peaking_eq(120.0, 1.0, f64::NAN, 48_000).is_err());
    assert!(BiquadFilter::peaking_eq(120.0, 1.0, f64::INFINITY, 48_000).is_err());
    assert!(BiquadFilter::peaking_eq(-10.0, 1.0, 0.0, 48_000).is_err());
    assert!(BiquadFilter::peaking_eq(120.0, 0.01, 0.0, 48_000).is_err());
    assert!(BiquadFilter::peaking_eq(120.0, 1e15, 6.0, 48_000).is_err());

    let mut filt = BiquadFilter::butterworth_lowpass(160.0, 48_000)?;
    let _ = filt.process_sample(0.5);
    assert_eq!(filt.process_sample(f64::NAN), 0.0);
    assert_eq!(filt.process_sample(1e305), 0.0);
    let recovery = filt.process_sample(0.5);
    assert!(recovery.is_finite() && recovery > 0.0);

    let mut nan_coeff_filt = BiquadFilter::from_coeffs(1.0, f64::NAN, 0.0, 0.0, 0.0);
    assert_eq!(nan_coeff_filt.process_sample(0.5), 0.0);

    // Exercise HapticsConfig serde field defaults on empty JSON `{}`
    let deser_default: HapticsConfig = serde_json::from_str("{}")?;
    assert_eq!(deser_default, HapticsConfig::default());

    // Exhaustive HapticsConfig::validate edge checks + BUG-005 Nyquist alignment
    let invalid_haptics = [
        HapticsConfig {
            sample_rate: 100,
            ..Default::default()
        },
        HapticsConfig {
            sample_rate: 450,
            crossover_hz: 100.0,
            eq_texture_db: 3.0,
            ..Default::default()
        },
        HapticsConfig {
            crossover_hz: 20.0,
            ..Default::default()
        },
        HapticsConfig {
            hpf_cutoff_hz: 10.0,
            ..Default::default()
        },
        HapticsConfig {
            haptics_gain: 5.0,
            ..Default::default()
        },
        HapticsConfig {
            speaker_passthrough_gain: 3.0,
            ..Default::default()
        },
        HapticsConfig {
            rumble_vcm_gain: -0.1,
            ..Default::default()
        },
        HapticsConfig {
            center_duck_strength: 1.5,
            ..Default::default()
        },
        HapticsConfig {
            transient_boost: 3.0,
            ..Default::default()
        },
        HapticsConfig {
            eq_punch_db: 15.0,
            ..Default::default()
        },
        HapticsConfig {
            sub_harmonic_mix: 1.2,
            ..Default::default()
        },
    ];
    for cfg in invalid_haptics {
        assert!(cfg.validate().is_err());
        assert!(AudioToHapticsProcessor::new(cfg.clone()).is_err());
        assert!(LiveHapticsWorker::new(cfg).is_err());
    }

    // BUG-005: AudioToHapticsProcessor::reset() must reset sub_prev_sign & sub_flip deterministically
    let v2_cfg = HapticsConfig {
        dsp_v2_enabled: true,
        sub_harmonic_mix: 0.7,
        ..Default::default()
    };
    let mut proc_a = AudioToHapticsProcessor::new(v2_cfg.clone())?;
    assert_eq!(proc_a.config().sub_harmonic_mix, 0.7);
    let mut proc_b = AudioToHapticsProcessor::new(v2_cfg)?;
    let signal: Vec<f32> = (0..1200)
        .map(|i| (TAU * 80.0 * (i as f32) / 48_000.0).sin() * 0.5)
        .collect();
    let mut out_a_l = vec![0.0f32; 1200];
    let mut out_a_r = vec![0.0f32; 1200];
    proc_a.process_block(
        &signal[..300],
        &signal[..300],
        &mut out_a_l[..300],
        &mut out_a_r[..300],
    );
    proc_a.reset();

    let mut out_b_l = vec![0.0f32; 1200];
    let mut out_b_r = vec![0.0f32; 1200];
    proc_a.process_block(&signal, &signal, &mut out_a_l, &mut out_a_r);
    proc_b.process_block(&signal, &signal, &mut out_b_l, &mut out_b_r);
    assert_eq!(
        out_a_l, out_b_l,
        "reset() failed to restore sub-harmonic state"
    );

    // Disabled audio_to_haptics zero-fills cleanly
    let mut disabled_h = AudioToHapticsProcessor::new(HapticsConfig {
        audio_to_haptics_enabled: false,
        ..Default::default()
    })?;
    out_a_l.fill(0.9);
    disabled_h.process_block(&signal[..64], &signal[..64], &mut out_a_l[..64], &mut out_a_r[..64]);
    assert!(out_a_l[..64].iter().all(|&v| v == 0.0));
    Ok(())
}

#[test]
fn math_004_005_006_007_and_perf_011_dsp_accuracy_and_denormals() -> TestResult {
    // MATH-004: speaker_gain in (1.0, 2.0] must scale speaker PCM16 distinctly
    let spk = [0.4f32, f32::NAN, -0.4, 0.2];
    let vcm = [0.1f32, f32::NAN, -0.1, 0.0];
    let p_nan = pack_4ch_usb_pcm16(&spk, &spk, &vcm, &vcm, f32::NAN);
    assert_eq!(p_nan[0], 0);
    let p10 = pack_4ch_usb_pcm16(&spk, &spk, &vcm, &vcm, 1.0);
    let p15 = pack_4ch_usb_pcm16(&spk, &spk, &vcm, &vcm, 1.5);
    let p20 = pack_4ch_usb_pcm16(&spk, &spk, &vcm, &vcm, 2.0);
    assert!(
        p10[0] < p15[0] && p15[0] < p20[0],
        "speaker_gain 1.0/1.5/2.0 must produce distinct scaled outputs: {}, {}, {}",
        p10[0],
        p15[0],
        p20[0]
    );

    // BT TLV validation & NaN resilience
    assert!(encode_bt_haptics_tlv(&[0.0; 16], &[0.0; 16]).is_err());
    let mut tlv_in = [0.5f32; 512];
    tlv_in[0] = f32::NAN;
    tlv_in[1] = f32::INFINITY;
    assert_eq!(encode_bt_haptics_tlv(&tlv_in, &tlv_in)?.len(), 64);

    // MATH-005: RumbleToVcmSynthesizer sanitizes NaN buffers (even when idle) and tanh soft-limits
    assert!(RumbleToVcmSynthesizer::new(100).is_err());
    let mut synth = RumbleToVcmSynthesizer::new(48_000)?;
    synth.synthesize_add(255, 255, 1.0, &mut [], &mut []);
    let mut idle_nan_l = vec![f32::NAN; 16];
    let mut idle_nan_r = vec![f32::INFINITY; 16];
    synth.synthesize_add(0, 0, 1.0, &mut idle_nan_l, &mut idle_nan_r);
    assert!(idle_nan_l.iter().all(|&v| v == 0.0) && idle_nan_r.iter().all(|&v| v == 0.0));

    let mut out_l = vec![f32::NAN; 480];
    let mut out_r = vec![0.4f32; 480];
    synth.synthesize_add(255, 255, 1.5, &mut out_l, &mut out_r);
    assert!(out_l.iter().all(|v| v.is_finite()));
    assert!(out_r.iter().all(|v| v.is_finite()));
    let hard_clipped = out_r.iter().filter(|&&v| v.abs() >= 0.9999).count();
    assert_eq!(
        hard_clipped, 0,
        "synthesize_add must tanh soft-limit without flat-top clipping at gain=1.5"
    );
    synth.reset();

    // MATH-006: SpectrumAnalyzer16 resolves 40, 60, 100, 160, 1000, 2400 Hz within <= 1 bin of GUI BAND_LABELS
    let mut empty_fft = SpectrumAnalyzer16::default();
    assert_eq!(empty_fft.analyze(&[]), [0.0; 16]);
    let _ = empty_fft.analyze(&[0.5]);
    let _ = empty_fft.analyze(&vec![f32::NAN; 5000]);
    empty_fft.reset();
    assert_eq!(empty_fft.analyze(&[]), [0.0; 16]);

    let expected_bands: &[(f32, usize)] = &[
        (40.0, 1),
        (60.0, 2),
        (100.0, 4),
        (160.0, 5),
        (1000.0, 13),
        (2400.0, 15),
    ];
    for &(hz, target_band) in expected_bands {
        let mut fft = SpectrumAnalyzer16::new();
        let tone: Vec<f32> = (0..4096)
            .map(|i| (TAU * hz * (i as f32) / 48_000.0).sin() * 0.8)
            .collect();
        let bands = fft.analyze(&tone);
        let (peak_idx, &peak_val) = bands
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .ok_or("empty bands")?;
        assert!(peak_val > 0.2, "tone {hz} Hz produced weak peak {peak_val}");
        assert!(
            peak_idx.abs_diff(target_band) <= 1,
            "tone {hz} Hz peaked at band {peak_idx}, expected {target_band} (+/-1); bands={bands:?}"
        );
    }

    // MATH-007 & PERF-011: in-phase stereo sub-harmonic silence decay, 20 Hz subsonic HPF, and denormal flush
    let mut proc = AudioToHapticsProcessor::new(HapticsConfig {
        dsp_v2_enabled: true,
        hpf_subsonic_enabled: true,
        hpf_cutoff_hz: 28.0,
        sub_harmonic_mix: 0.9,
        haptics_mode: HapticsMode::TransientCenterDuck,
        ..Default::default()
    })?;
    let active: Vec<f32> = (0..24_000)
        .map(|i| {
            if i == 5 {
                f32::NAN
            } else {
                (TAU * 80.0 * (i as f32) / 48_000.0).sin() * 0.6
            }
        })
        .collect();
    let mut vl = vec![0.0f32; 96_000];
    let mut vr = vec![0.0f32; 96_000];
    proc.process_block(&active, &active, &mut vl[..24_000], &mut vr[..24_000]);

    let silence = vec![0.0f32; 96_000];
    proc.process_block(&silence, &silence, &mut vl, &mut vr);
    // Tail after 100 ms of silence (samples 4800..24000) must have decayed near zero (no phantom DC rumble)
    let tail_rms = (vl[4800..24_000].iter().map(|v| v * v).sum::<f32>() / 19_200.0).sqrt();
    assert!(
        tail_rms < 1e-4,
        "MATH-007 phantom sub-harmonic silence rumble detected: tail_rms={tail_rms}"
    );
    // After 2.0s of silence across the 4-filter cascade, all envelopes (<1e-15) and biquads (<1e-20) flush to exact 0.0
    assert_eq!(vl[95_999], 0.0);

    // Verify 40 Hz input -> 20 Hz octave-divided subsonic is attenuated by post-sub-harmonic 28 Hz HPF
    let sine_40: Vec<f32> = (0..24_000)
        .map(|i| (TAU * 40.0 * (i as f32) / 48_000.0).sin() * 0.5)
        .collect();
    proc.reset();
    proc.process_block(&sine_40, &sine_40, &mut vl[..24_000], &mut vr[..24_000]);
    // Measure DC offset in steady-state second half: post-sub HPF guarantees ~0 DC bias
    let dc_mean: f32 = vl[12_000..24_000].iter().sum::<f32>() / 12_000.0;
    assert!(
        dc_mean.abs() < 0.01,
        "post-sub-harmonic HPF must eliminate DC bias: dc_mean={dc_mean}"
    );
    Ok(())
}

#[test]
fn proto_008_sec_014_and_math_008_wav_guard_and_resampler_tail() -> TestResult {
    // Resampler validation, streaming carryover, and flush idempotency
    assert!(StereoLinearResampler::new(0, 48_000).is_err());
    assert!(StereoLinearResampler::new(10, 48_000).is_err()); // > 1024x upsample
    let mut rs = StereoLinearResampler::new(44_100, 48_000)?;
    assert_eq!(rs.rates(), (44_100, 48_000));
    let (e_l, _) = rs.process(&[], &[]);
    assert!(e_l.is_empty());
    // Stream 441 frames across tiny odd-sized chunks to exercise `has_prev && pos_num < 0` carryover
    let src_l = vec![0.5f32; 441];
    let src_r = vec![-0.5f32; 441];
    let mut acc_l = Vec::new();
    let mut acc_r = Vec::new();
    for (cl, cr) in src_l.chunks(17).zip(src_r.chunks(17)) {
        rs.process_into(cl, cr, &mut acc_l, &mut acc_r);
    }
    let (fl, fr) = rs.flush();
    acc_l.extend(fl);
    acc_r.extend(fr);
    assert_eq!(acc_l.len(), 480);
    assert_eq!(acc_r.len(), 480);
    assert!(rs.flush().0.is_empty()); // second flush is idempotent empty

    let mut passthrough_rs = StereoLinearResampler::new(48_000, 48_000)?;
    let (pl, _) = passthrough_rs.process(&[0.25, f32::NAN, 2.0], &[0.25, 0.0, -2.0]);
    assert_eq!(pl, vec![0.25, 0.0, 1.0]);

    // MATH-008: 100 frames @ 8 kHz -> 48 kHz must decode to exact 600 frames (not 595)
    let wav_8k = build_pcm16_wav(8_000, 2, 100);
    let (l8, r8) = decode_wav_to_48k_stereo(&wav_8k, 48_000)?;
    assert_eq!(l8.len(), 600, "expected 600 flushed frames, got {}", l8.len());
    assert_eq!(r8.len(), 600);

    // Container size & malformed chunk guards (SEC-014 & PROTO-008)
    assert!(validate_wav_container(&[0u8; 20], 48_000).is_err());
    assert!(validate_wav_container(&vec![0u8; MAX_WAV_BYTES + 1], 48_000).is_err());

    let mut trailing = build_pcm16_wav(48_000, 2, 32);
    trailing.extend_from_slice(b"JUNK");
    assert!(validate_wav_container(&trailing, 48_000).is_err());

    // Valid odd-sized metadata chunk WITH required pad byte passes, WITHOUT pad byte fails
    let mut with_odd_junk = Vec::new();
    with_odd_junk.extend_from_slice(b"RIFF");
    with_odd_junk.extend_from_slice(&0u32.to_le_bytes()); // placeholder
    with_odd_junk.extend_from_slice(b"WAVE");
    with_odd_junk.extend_from_slice(b"JUNK");
    with_odd_junk.extend_from_slice(&3u32.to_le_bytes());
    with_odd_junk.extend_from_slice(b"abc");
    with_odd_junk.push(0); // required RIFF pad byte
    let base_wav = build_pcm16_wav(48_000, 1, 16);
    with_odd_junk.extend_from_slice(&base_wav[12..]);
    let riff_sz = (with_odd_junk.len() - 8) as u32;
    with_odd_junk[4..8].copy_from_slice(&riff_sz.to_le_bytes());
    assert!(validate_wav_container(&with_odd_junk, 48_000).is_ok());

    // Remove the pad byte and adjust riff_size -> must fail missing odd-chunk pad byte!
    let mut missing_pad = Vec::new();
    missing_pad.extend_from_slice(b"RIFF");
    missing_pad.extend_from_slice(&0u32.to_le_bytes());
    missing_pad.extend_from_slice(b"WAVE");
    missing_pad.extend_from_slice(&base_wav[12..]);
    missing_pad.extend_from_slice(b"JUNK");
    missing_pad.extend_from_slice(&3u32.to_le_bytes());
    missing_pad.extend_from_slice(b"abc"); // missing pad byte at EOF!
    let bad_riff_sz = (missing_pad.len() - 8) as u32;
    missing_pad[4..8].copy_from_slice(&bad_riff_sz.to_le_bytes());
    assert!(validate_wav_container(&missing_pad, 48_000).is_err());

    // Duplicate fmt chunk & duplicate data chunk must fail
    let mut dup_fmt = base_wav.clone();
    dup_fmt.extend_from_slice(&base_wav[12..36]);
    let dup_fmt_sz = (dup_fmt.len() - 8) as u32;
    dup_fmt[4..8].copy_from_slice(&dup_fmt_sz.to_le_bytes());
    assert!(validate_wav_container(&dup_fmt, 48_000).is_err());

    let mut dup_data = base_wav.clone();
    dup_data.extend_from_slice(&base_wav[36..]);
    let dup_data_sz = (dup_data.len() - 8) as u32;
    dup_data[4..8].copy_from_slice(&dup_data_sz.to_le_bytes());
    assert!(validate_wav_container(&dup_data, 48_000).is_err());

    // Short (< 16 byte) fmt chunk inside >= 44-byte RIFF container must fail parse_fmt_chunk
    let mut short_fmt = Vec::new();
    short_fmt.extend_from_slice(b"RIFF");
    short_fmt.extend_from_slice(&44u32.to_le_bytes());
    short_fmt.extend_from_slice(b"WAVEfmt ");
    short_fmt.extend_from_slice(&8u32.to_le_bytes());
    short_fmt.extend_from_slice(&[0u8; 8]);
    short_fmt.extend_from_slice(b"data");
    short_fmt.extend_from_slice(&16u32.to_le_bytes());
    short_fmt.extend_from_slice(&[0u8; 16]);
    assert!(validate_wav_container(&short_fmt, 48_000).is_err());

    // Additional malformed RIFF/WAVE vectors: bad channels (9), unknown tag (0x0002),
    // <40B 0xFFFE, bad cbSize (<22), wValidBitsPerSample > bits, <8B trailing subchunk,
    // truncated subchunk payload, and partial-frame data_len.
    let mut bad_ch9 = build_pcm16_wav(48_000, 2, 16);
    bad_ch9[22..24].copy_from_slice(&9u16.to_le_bytes());
    assert!(validate_wav_container(&bad_ch9, 48_000).is_err());

    let mut bad_tag = build_pcm16_wav(48_000, 2, 16);
    bad_tag[20..22].copy_from_slice(&2u16.to_le_bytes());
    assert!(validate_wav_container(&bad_tag, 48_000).is_err());

    let mut ext_short_fmt = build_pcm16_wav(48_000, 2, 16);
    ext_short_fmt[20..22].copy_from_slice(&0xFFFEu16.to_le_bytes());
    assert!(validate_wav_container(&ext_short_fmt, 48_000).is_err());

    let mut bad_cb = build_extensible_wav(48_000, 2, 16, &SUBTYPE_PCM_GUID, &[0u8; 64]);
    bad_cb[36..38].copy_from_slice(&10u16.to_le_bytes());
    assert!(validate_wav_container(&bad_cb, 48_000).is_err());

    let mut bad_valid_bits = build_extensible_wav(48_000, 2, 16, &SUBTYPE_PCM_GUID, &[0u8; 64]);
    bad_valid_bits[38..40].copy_from_slice(&32u16.to_le_bytes());
    assert!(validate_wav_container(&bad_valid_bits, 48_000).is_err());

    let mut trailing_4b = build_pcm16_wav(48_000, 2, 16);
    trailing_4b.extend_from_slice(b"ABCD");
    let t4_sz = (trailing_4b.len() - 8) as u32;
    trailing_4b[4..8].copy_from_slice(&t4_sz.to_le_bytes());
    assert!(validate_wav_container(&trailing_4b, 48_000).is_err());

    let mut trunc_data = build_pcm16_wav(48_000, 2, 16);
    trunc_data[40..44].copy_from_slice(&9999u32.to_le_bytes());
    assert!(validate_wav_container(&trunc_data, 48_000).is_err());

    let mut partial_frame = build_pcm16_wav(48_000, 2, 16);
    partial_frame[40..44].copy_from_slice(&6u32.to_le_bytes()); // 6 is not a multiple of 4B frame!
    partial_frame.truncate(44 + 6);
    let pf_sz = (partial_frame.len() - 8) as u32;
    partial_frame[4..8].copy_from_slice(&pf_sz.to_le_bytes());
    assert!(validate_wav_container(&partial_frame, 48_000).is_err());

    // PROTO-008: reject invalid (IEEE_FLOAT 0x0003, 16-bit) and wrong blockAlign
    let mut bad_float16 = build_pcm16_wav(48_000, 2, 32);
    bad_float16[20..22].copy_from_slice(&0x0003u16.to_le_bytes());
    assert!(validate_wav_container(&bad_float16, 48_000).is_err());

    let mut bad_align = build_pcm16_wav(48_000, 2, 32);
    bad_align[32..34].copy_from_slice(&6u16.to_le_bytes());
    assert!(validate_wav_container(&bad_align, 48_000).is_err());

    // PROTO-008: 24-bit PCM and 32-bit PCM must both validate AND decode cleanly
    let frames_24 = 32usize;
    let mut payload_24 = Vec::with_capacity(frames_24 * 3 * 3); // 3-ch (2.1) 24-bit PCM
    for _ in 0..(frames_24 * 3) {
        let s24: i32 = 4_194_304; // +0.5 full-scale 24-bit
        let le = s24.to_le_bytes();
        payload_24.extend_from_slice(&[le[0], le[1], le[2]]);
    }
    let wav_24 = build_extensible_wav(48_000, 3, 24, &SUBTYPE_PCM_GUID, &payload_24);
    let (l24, r24) = decode_wav_to_48k_stereo(&wav_24, 48_000)?;
    assert_eq!(l24.len(), frames_24);
    assert!((l24[0] - 0.5).abs() < 0.05 && (r24[0] - 0.5).abs() < 0.05);

    let frames_32 = 64usize;
    let data_len_32 = (frames_32 * 2 * 4) as u32;
    let mut pcm32 = Vec::new();
    pcm32.extend_from_slice(b"RIFF");
    pcm32.extend_from_slice(&(36 + data_len_32).to_le_bytes());
    pcm32.extend_from_slice(b"WAVEfmt ");
    pcm32.extend_from_slice(&16u32.to_le_bytes());
    pcm32.extend_from_slice(&1u16.to_le_bytes());
    pcm32.extend_from_slice(&2u16.to_le_bytes());
    pcm32.extend_from_slice(&48_000u32.to_le_bytes());
    pcm32.extend_from_slice(&(48_000u32 * 8).to_le_bytes());
    pcm32.extend_from_slice(&8u16.to_le_bytes());
    pcm32.extend_from_slice(&32u16.to_le_bytes());
    pcm32.extend_from_slice(b"data");
    pcm32.extend_from_slice(&data_len_32.to_le_bytes());
    for _ in 0..(frames_32 * 2) {
        pcm32.extend_from_slice(&(i32::MAX / 2).to_le_bytes());
    }
    let (l32, _) = decode_wav_to_48k_stereo(&pcm32, 48_000)?;
    assert_eq!(l32.len(), frames_32);
    assert!((l32[0] - 0.5).abs() < 0.02);

    // 0x0003 IEEE_FLOAT 32-bit + surround channel counts (4, 5, 6, 7, 8 ch) including NaN float
    for ch in [4u16, 5, 6, 7, 8] {
        let frames_mc = 480usize;
        let mut payload = Vec::with_capacity(frames_mc * usize::from(ch) * 4);
        for f in 0..frames_mc {
            let bass = (TAU * 60.0 * (f as f32) / 48_000.0).sin() * 0.8;
            for c in 0..ch {
                let v = if f == 0 && c == 0 {
                    f32::NAN
                } else if c == 3 || (ch < 6 && c == 2) {
                    bass
                } else {
                    0.0
                };
                payload.extend_from_slice(&v.to_le_bytes());
            }
        }
        let wav_mc = build_extensible_wav(48_000, ch, 32, &SUBTYPE_FLOAT_GUID, &payload);
        let (lmc, rmc) = decode_wav_to_48k_stereo(&wav_mc, 48_000)?;
        let rms = (lmc.iter().map(|v| v * v).sum::<f32>() / (lmc.len() as f32)).sqrt();
        assert!(
            rms > 0.05 && rmc.iter().all(|v| v.is_finite()),
            "{ch}-ch surround/LFE downmix failed: rms={rms}"
        );
    }

    // Reject unknown SubFormat GUID and truncated <40B extensible fmt
    let bad_ext = build_extensible_wav(48_000, 2, 16, &[0xAAu8; 16], &[0u8; 64]);
    assert!(validate_wav_container(&bad_ext, 48_000).is_err());
    Ok(())
}

struct MockSessionBackend {
    pids: HashMap<u32, String>,
    sessions: Result<Vec<RawAudioSession>, AudioError>,
}

impl AudioSessionProbeBackend for MockSessionBackend {
    fn process_basenames(&self) -> HashMap<u32, String> {
        self.pids.clone()
    }
    fn raw_sessions(&self) -> Result<Vec<RawAudioSession>, AudioError> {
        self.sessions.clone()
    }
}

#[test]
fn bug_009_session_probe_cache_aggregation_and_nan_min_peak() -> TestResult {
    let mut cache = DeniedPidCache::default();
    for pid in 1..=256 {
        cache.mark_denied(pid);
    }
    cache.mark_denied(256);
    assert_eq!(cache.snapshot().len(), 256);
    assert!(cache.is_denied(1));
    cache.mark_denied(257);
    assert_eq!(cache.snapshot().len(), 256);
    assert!(!cache.is_denied(1));
    assert!(cache.is_denied(2) && cache.is_denied(257));
    cache.clear(None);
    assert!(cache.snapshot().is_empty());

    let mut pids = HashMap::new();
    pids.insert(1010, "game_a.exe".into());
    pids.insert(2020, "music.exe".into());
    pids.insert(3030, "muted_app.exe".into());

    let backend = MockSessionBackend {
        pids: pids.clone(),
        sessions: Ok(vec![
            RawAudioSession {
                pid: 1010,
                active: true,
                is_system_sounds: false,
                peak: 0.25,
                muted: true,
            },
            // Second session for same PID 1010 (unmuted, higher peak -> aggregated peak=0.75, muted=false)
            RawAudioSession {
                pid: 1010,
                active: true,
                is_system_sounds: false,
                peak: 0.75,
                muted: false,
            },
            RawAudioSession {
                pid: 2020,
                active: true,
                is_system_sounds: false,
                peak: f32::NAN, // sanitized to 0.0
                muted: false,
            },
            RawAudioSession {
                pid: 3030,
                active: true,
                is_system_sounds: false,
                peak: 0.90,
                muted: true,
            },
            RawAudioSession {
                pid: 1010,
                active: false, // inactive skipped
                is_system_sounds: false,
                peak: 1.0,
                muted: false,
            },
            RawAudioSession {
                pid: 1010,
                active: true,
                is_system_sounds: true, // system sounds skipped
                peak: 1.0,
                muted: false,
            },
            RawAudioSession {
                pid: 9999, // unknown PID skipped
                active: true,
                is_system_sounds: false,
                peak: 0.8,
                muted: false,
            },
        ]),
    };

    // NaN min_peak must sanitize to 0.0 rather than hiding all sessions
    let list = list_active_audio_sessions_with_backend(&backend, f32::NAN);
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].pid, 1010);
    assert!(!list[0].muted && (list[0].peak - 0.75).abs() < 1e-6);
    assert_eq!(list[1].pid, 2020);
    assert_eq!(list[1].peak, 0.0);
    assert_eq!(list[2].pid, 3030); // muted sorted after unmuted
    assert!(list[2].muted);

    let filtered = list_active_audio_sessions_with_backend(&backend, 0.5);
    assert_eq!(filtered.len(), 2);

    let err_backend = MockSessionBackend {
        pids,
        sessions: Err(AudioError::Wasapi("com err".into())),
    };
    assert!(list_active_audio_sessions_with_backend(&err_backend, 0.0).is_empty());

    let _ = snapshot_process_basenames();
    let _ = list_active_audio_sessions(f32::NAN);
    Ok(())
}

struct MockEndpointBackend {
    default_id: Option<String>,
    endpoints: Vec<RawWasapiEndpoint>,
    last_set: Mutex<Option<(String, f32)>>,
}

impl EndpointDiscoveryBackend for MockEndpointBackend {
    fn default_render_id(&self) -> Option<String> {
        self.default_id.clone()
    }
    fn raw_render_endpoints(&self) -> Result<Vec<RawWasapiEndpoint>, AudioError> {
        Ok(self.endpoints.clone())
    }
    fn unmute_and_set_endpoint_volume(
        &self,
        endpoint_id: &str,
        level: f32,
    ) -> Result<(), AudioError> {
        *self.last_set.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((endpoint_id.to_string(), level));
        Ok(())
    }
}

#[test]
fn hw_004_and_bug_007_endpoint_vid_pid_matching_and_4ch_volume_guard() -> TestResult {
    // Exact Sony DualSense / Edge VID+PID matches
    assert!(is_dualsense_pnp_hardware(&[
        r"USB\VID_054C&PID_0CE6&MI_00\7&1234".into()
    ]));
    assert!(is_dualsense_pnp_hardware(&[
        r"\\?\usb#vid_054c&pid_0df2&mi_00#8&abcd".into()
    ]));
    // DualShock 4 (05C4 / 09CC) and bogus GUID containing 054c/0ce6 MUST be rejected!
    assert!(!is_dualsense_pnp_hardware(&[
        r"USB\VID_054C&PID_09CC&MI_00\7&9999".into(),
        r"{0.0.0.00000000}.{054c0ce6-0000-0000-0000-000000000000}".into(),
    ]));

    // Case 1: Only DualShock 4 ("Wireless Controller") + Speakers -> must NOT match or boost DS4!
    let ds4_only = MockEndpointBackend {
        default_id: Some("spk-1".into()),
        endpoints: vec![
            RawWasapiEndpoint {
                id: "spk-1".into(),
                friendly_name: "Speakers (Realtek Audio)".into(),
                hardware_ids: vec![r"HDAUDIO\FUNC_01&VEN_10EC".into()],
                mix_channels: Some(2),
            },
            RawWasapiEndpoint {
                id: "ds4-1".into(),
                friendly_name: "Speakers (Wireless Controller)".into(),
                hardware_ids: vec![r"USB\VID_054C&PID_09CC&MI_00\1".into()],
                mix_channels: Some(2),
            },
        ],
        last_set: Mutex::new(None),
    };
    let eps = enumerate_endpoints_with_backend(&ds4_only)?;
    assert!(!eps.iter().any(|e| e.is_dualsense));
    assert!(unmute_and_set_dualsense_volume_with_backend(&ds4_only, 1.0).is_err());
    assert!(ds4_only.last_set.lock().unwrap_or_else(|p| p.into_inner()).is_none());

    // Case 2: Broken DualSense endpoint (`mix_channels: None` -> `channels == 0`, NOT fail-open 4!)
    let broken_ds5 = MockEndpointBackend {
        default_id: Some("ds5-broken".into()),
        endpoints: vec![RawWasapiEndpoint {
            id: "ds5-broken".into(),
            friendly_name: "Speakers (Wireless Controller)".into(),
            hardware_ids: vec![r"USB\VID_054C&PID_0CE6&MI_00\2".into()],
            mix_channels: None,
        }],
        last_set: Mutex::new(None),
    };
    let broken_eps = enumerate_endpoints_with_backend(&broken_ds5)?;
    assert!(broken_eps[0].is_dualsense && broken_eps[0].is_default);
    assert_eq!(broken_eps[0].channels, 0);
    assert!(unmute_and_set_dualsense_volume_with_backend(&broken_ds5, 1.0).is_err());

    // Case 3: Valid 4-channel DualSense Edge (`PID_0DF2`, `mix_channels: Some(4)`) succeeds
    let valid_ds5 = MockEndpointBackend {
        default_id: Some("spk-1".into()),
        endpoints: vec![RawWasapiEndpoint {
            id: "ds5-4ch".into(),
            friendly_name: "Speakers (DualSense Edge Wireless Controller)".into(),
            hardware_ids: vec![r"USB\VID_054C&PID_0DF2&MI_00\3".into()],
            mix_channels: Some(4),
        }],
        last_set: Mutex::new(None),
    };
    assert!(unmute_and_set_dualsense_volume_with_backend(&valid_ds5, f32::NAN).is_err());
    let name = unmute_and_set_dualsense_volume_with_backend(&valid_ds5, 0.95)?;
    assert!(name.contains("DualSense Edge"));
    assert_eq!(
        *valid_ds5.last_set.lock().unwrap_or_else(|p| p.into_inner()),
        Some(("ds5-4ch".into(), 0.95))
    );

    // MockAudioEndpointController & read-only Win32 controller guards
    let mock_ep = MockAudioEndpointController::default();
    assert!((mock_ep.get_master_volume_scalar()? - 0.8).abs() < 1e-6);
    assert!(mock_ep.set_master_volume_scalar(f32::NAN).is_err());
    mock_ep.set_master_volume_scalar(0.5)?;
    assert_eq!(mock_ep.get_master_volume_scalar()?, 0.5);
    assert!(!mock_ep.get_mute()?);
    mock_ep.set_mute(true)?;
    assert!(mock_ep.get_mute()?);

    let win_ep = Win32AudioEndpointController;
    assert!(win_ep.set_master_volume_scalar(f32::NAN).is_err());
    let _ = win_ep.get_master_volume_scalar();
    let _ = win_ep.get_mute();
    assert!(ds5_audio::unmute_and_set_dualsense_haptics_volume(f32::NAN).is_err());
    let _ = ds5_audio::unmute_and_set_dualsense_haptics_volume(0.8);
    let _mmcss = MmcssGuard::enter_pro_audio();
    Ok(())
}

enum QueuedPacket {
    Empty,
    Silent(usize),
    Data(usize, Vec<u8>),
    ReleaseErr,
}

struct MockCaptureClientBackend {
    packets: VecDeque<QueuedPacket>,
    stopped: Arc<AtomicBool>,
}

impl CaptureClientBackend for MockCaptureClientBackend {
    fn drain_one_packet(
        &mut self,
        _bytes_per_frame: usize,
        on_packet: &mut ds5_audio::wasapi_streams::CapturePacketCallback<'_>,
    ) -> Result<bool, AudioError> {
        match self.packets.pop_front() {
            None | Some(QueuedPacket::Empty) => Ok(false),
            Some(QueuedPacket::Silent(frames)) => {
                on_packet(frames, None)?;
                Ok(true)
            }
            Some(QueuedPacket::Data(frames, bytes)) => {
                on_packet(frames, Some(&bytes))?;
                Ok(true)
            }
            Some(QueuedPacket::ReleaseErr) => {
                Err(AudioError::Wasapi("Capture ReleaseBuffer failed".into()))
            }
        }
    }

    fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

struct MockRenderClientBackend {
    buf_frames: u32,
    paddings: VecDeque<u32>,
    wait_err: bool,
    written_bytes: Vec<u8>,
    stopped: Arc<AtomicBool>,
}

impl RenderClientBackend for MockRenderClientBackend {
    fn buffer_frames(&self) -> u32 {
        self.buf_frames
    }
    fn current_padding(&mut self) -> Result<u32, AudioError> {
        Ok(self.paddings.pop_front().unwrap_or(self.buf_frames))
    }
    fn wait_for_space(&mut self, _timeout_ms: u32) -> Result<(), AudioError> {
        if self.wait_err {
            return Err(AudioError::Wasapi("WAIT_FAILED".into()));
        }
        std::thread::sleep(Duration::from_millis(2));
        Ok(())
    }
    fn write_pcm16_frames(&mut self, frames: u32, pcm_bytes: &[u8]) -> Result<(), AudioError> {
        assert_eq!(pcm_bytes.len(), (frames as usize) * 8);
        self.written_bytes.extend_from_slice(pcm_bytes);
        Ok(())
    }
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

struct MockRenderOpener {
    mix_ch: u16,
    primary_ok: bool,
    primary_calls: usize,
    fallback_calls: usize,
}

impl DualSenseRenderOpenBackend for MockRenderOpener {
    fn query_mix_channels(&mut self) -> Result<u16, AudioError> {
        Ok(self.mix_ch)
    }
    fn activate_and_init_primary(&mut self) -> Result<Box<dyn RenderClientBackend>, AudioError> {
        self.primary_calls += 1;
        if self.primary_ok {
            Ok(Box::new(MockRenderClientBackend {
                buf_frames: 960,
                paddings: VecDeque::from([0]),
                wait_err: false,
                written_bytes: Vec::new(),
                stopped: Arc::new(AtomicBool::new(false)),
            }))
        } else {
            Err(AudioError::Wasapi("AUDCLNT_E_UNSUPPORTED_FORMAT".into()))
        }
    }
    fn activate_and_init_fallback(&mut self) -> Result<Box<dyn RenderClientBackend>, AudioError> {
        self.fallback_calls += 1;
        Ok(Box::new(MockRenderClientBackend {
            buf_frames: 960,
            paddings: VecDeque::from([0, 0, 0]),
            wait_err: false,
            written_bytes: Vec::new(),
            stopped: Arc::new(AtomicBool::new(false)),
        }))
    }
}

#[test]
fn bug_004_concurrency_004_hw_005_proto_007_wasapi_engines_and_channel_test() -> TestResult {
    // HW-005 & BUG-007: Capture target preconditions (AUDIO_DEFAULT_HIJACK & Win11 Build >= 20348 & PID guards)
    assert!(
        validate_capture_target_preconditions(WasapiCaptureTarget::SystemLoopback, true, 26100, 99)
            .is_err()
    );
    assert!(
        validate_capture_target_preconditions(
            WasapiCaptureTarget::SystemLoopback,
            false,
            19045,
            99
        )
        .is_ok()
    );
    for bad_pid in [0u32, 4u32, 999u32] {
        assert!(
            validate_capture_target_preconditions(
                WasapiCaptureTarget::ProcessLoopback {
                    pid: bad_pid,
                    mode: ProcessLoopbackMode::IncludeTree,
                },
                false,
                22631,
                999,
            )
            .is_err()
        );
    }
    assert!(
        validate_capture_target_preconditions(
            WasapiCaptureTarget::ProcessLoopback {
                pid: 4242,
                mode: ProcessLoopbackMode::ExcludeTree,
            },
            false,
            MIN_PPL_WINDOWS_BUILD - 1,
            999,
        )
        .is_err()
    );
    assert!(
        validate_capture_target_preconditions(
            WasapiCaptureTarget::ProcessLoopback {
                pid: 4242,
                mode: ProcessLoopbackMode::IncludeTree,
            },
            false,
            MIN_PPL_WINDOWS_BUILD,
            999,
        )
        .is_ok()
    );

    // PacketCaptureEngine: Empty break (CONCURRENCY-004), Silent, 6-ch 24-bit LFE downmix (HW-005), ReleaseErr
    assert!(
        PacketCaptureEngine::new(
            MockCaptureClientBackend {
                packets: VecDeque::new(),
                stopped: Arc::new(AtomicBool::new(false)),
            },
            48_000,
            0,
            CaptureSampleFormat::Float32,
        )
        .is_err()
    );

    let cap_stopped = Arc::new(AtomicBool::new(false));
    let mut pcm24_51_bytes = Vec::new();
    for _ in 0..64 {
        // 6-ch 5.1 24-bit PCM with LFE = +0.5 (`4_194_304`)
        for c in 0..6 {
            let v: i32 = if c == 3 { 4_194_304 } else { 0 };
            let le = v.to_le_bytes();
            pcm24_51_bytes.extend_from_slice(&[le[0], le[1], le[2]]);
        }
    }
    let mut cap_engine = PacketCaptureEngine::new(
        MockCaptureClientBackend {
            packets: VecDeque::from([
                QueuedPacket::Silent(32),
                QueuedPacket::Data(64, pcm24_51_bytes),
                QueuedPacket::Empty,
                QueuedPacket::ReleaseErr,
            ]),
            stopped: Arc::clone(&cap_stopped),
        },
        48_000,
        6,
        CaptureSampleFormat::Pcm24,
    )?;
    assert_eq!(cap_engine.sample_rate(), 48_000);
    assert_eq!(cap_engine.read_stereo(&mut [], &mut [])?, 0);
    let mut cl = [0.0f32; 128];
    let mut cr = [0.0f32; 128];
    let got = cap_engine.read_stereo(&mut cl, &mut cr)?;
    assert_eq!(got, 96);
    assert!(cl[..32].iter().all(|&v| v == 0.0));
    assert!(cl[32..96].iter().all(|&v| v > 0.05) && cr[32..96].iter().all(|&v| v > 0.05));
    // Next read hits ReleaseErr and propagates cleanly
    assert!(cap_engine.read_stereo(&mut cl, &mut cr).is_err());
    drop(cap_engine);
    assert!(cap_stopped.load(Ordering::SeqCst));

    // Also cover Float32, Pcm16, Pcm32 & large (>1024 frame) chunking in PacketCaptureEngine
    for fmt in [
        CaptureSampleFormat::Float32,
        CaptureSampleFormat::Pcm16,
        CaptureSampleFormat::Pcm32,
    ] {
        let frames = 1100usize;
        let raw = vec![0x10u8; frames * 2 * fmt.bytes_per_sample()];
        let mut eng = PacketCaptureEngine::new(
            MockCaptureClientBackend {
                packets: VecDeque::from([QueuedPacket::Data(frames, raw)]),
                stopped: Arc::new(AtomicBool::new(false)),
            },
            48_000,
            2,
            fmt,
        )?;
        let mut bl = [0.0f32; 512];
        let mut br = [0.0f32; 512];
        assert_eq!(eng.read_stereo(&mut bl, &mut br)?, 512);
    }

    // PROTO-007: DualSense render open rejects 2-ch stereo mix format, and re-activates fresh instance on fallback
    let mut bad_2ch = MockRenderOpener {
        mix_ch: 2,
        primary_ok: true,
        primary_calls: 0,
        fallback_calls: 0,
    };
    assert!(open_dualsense_render_with_backend(&mut bad_2ch).is_err());
    assert_eq!(bad_2ch.primary_calls, 0);

    let mut fallback_opener = MockRenderOpener {
        mix_ch: 4,
        primary_ok: false,
        primary_calls: 0,
        fallback_calls: 0,
    };
    let mut render_sink = open_dualsense_render_with_backend(&mut fallback_opener)?;
    assert_eq!(fallback_opener.primary_calls, 1);
    assert_eq!(fallback_opener.fallback_calls, 1);
    assert!(render_sink.write_4ch_pcm16(&[0i16; 3]).is_err()); // non-4-multiple rejected!
    render_sink.write_4ch_pcm16(&[])?;
    render_sink.write_4ch_pcm16(&[1000i16; 64 * 4])?;

    // EventRenderEngine: buffer_frames == 0, WAIT_FAILED, and stall timeout
    assert!(
        EventRenderEngine::new(MockRenderClientBackend {
            buf_frames: 0,
            paddings: VecDeque::new(),
            wait_err: false,
            written_bytes: Vec::new(),
            stopped: Arc::new(AtomicBool::new(false)),
        })
        .is_err()
    );
    let mut wait_fail_eng = EventRenderEngine::new(MockRenderClientBackend {
        buf_frames: 480,
        paddings: VecDeque::from([480]),
        wait_err: true,
        written_bytes: Vec::new(),
        stopped: Arc::new(AtomicBool::new(false)),
    })?;
    assert!(wait_fail_eng.write_4ch_pcm16(&[0i16; 16]).is_err());

    let mut stall_eng = EventRenderEngine::with_stall_timeout(
        MockRenderClientBackend {
            buf_frames: 480,
            paddings: VecDeque::new(), // always full (padding == 480 -> avail == 0)
            wait_err: false,
            written_bytes: Vec::new(),
            stopped: Arc::new(AtomicBool::new(false)),
        },
        Duration::from_millis(15),
    )?;
    assert!(stall_eng.write_4ch_pcm16(&[0i16; 16]).is_err());

    // BUG-007: write_channel_test_waveform applies Hann fade-in/out + 20 ms trailing silence drain across all targets
    #[derive(Default)]
    struct RecordingSink(Vec<i16>);
    impl UsbRenderSink for RecordingSink {
        fn write_4ch_pcm16(&mut self, interleaved: &[i16]) -> Result<(), AudioError> {
            self.0.extend_from_slice(interleaved);
            Ok(())
        }
    }
    for target in [
        ChannelTestTarget::FrontLeft,
        ChannelTestTarget::FrontRight,
        ChannelTestTarget::HapticLeft,
        ChannelTestTarget::HapticRight,
        ChannelTestTarget::All,
    ] {
        let mut rec = RecordingSink::default();
        write_channel_test_waveform(&mut rec, target, 50)?;
        // First frame (index 0..4) starts at exact 0 due to Hann fade-in (`cos(0) == 1`)
        assert_eq!(&rec.0[0..4], &[0, 0, 0, 0]);
        // Last 960 frames (3840 samples) are exact 0 drain silence
        let n = rec.0.len();
        assert!(rec.0[n - 960 * 4..].iter().all(|&s| s == 0));
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn bug_004_win32_raw_wave_format_unaligned_and_bounds_safety() -> TestResult {
    use ds5_audio::wasapi_streams::parse_raw_wave_format;
    use std::mem::size_of;
    use windows::Win32::Media::Audio::{
        WAVE_FORMAT_PCM, WAVEFORMATEX, WAVEFORMATEXTENSIBLE, WAVEFORMATEXTENSIBLE_0,
    };
    use windows::Win32::Media::KernelStreaming::{
        KSDATAFORMAT_SUBTYPE_PCM, WAVE_FORMAT_EXTENSIBLE,
    };
    use windows::Win32::Media::Multimedia::{
        KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, WAVE_FORMAT_IEEE_FLOAT,
    };

    // Null pointer rejected without UB
    assert!(parse_raw_wave_format(std::ptr::null()).is_err());

    // Zero channels and mismatched nBlockAlign rejected
    let zero_ch = WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_PCM as u16,
        nChannels: 0,
        nSamplesPerSec: 48_000,
        nAvgBytesPerSec: 0,
        nBlockAlign: 0,
        wBitsPerSample: 16,
        cbSize: 0,
    };
    assert!(parse_raw_wave_format(&raw const zero_ch).is_err());

    let bad_align = WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_IEEE_FLOAT as u16,
        nChannels: 2,
        nSamplesPerSec: 48_000,
        nAvgBytesPerSec: 48_000 * 8,
        nBlockAlign: 4, // wrong for 2ch * 4B
        wBitsPerSample: 32,
        cbSize: 0,
    };
    assert!(parse_raw_wave_format(&raw const bad_align).is_err());

    // Truncated WAVEFORMATEXTENSIBLE (cbSize < 22), plain WAVE_FORMAT_PCM (16/24/32), and unknown tag/SubFormat
    for bits in [16u16, 24, 32] {
        let plain_pcm = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM as u16,
            nChannels: 2,
            nSamplesPerSec: 48_000,
            nAvgBytesPerSec: 48_000 * 2 * u32::from(bits / 8),
            nBlockAlign: 2 * (bits / 8),
            wBitsPerSample: bits,
            cbSize: 0,
        };
        assert!(parse_raw_wave_format(&raw const plain_pcm).is_ok());
    }
    let bad_tag_wfx = WAVEFORMATEX {
        wFormatTag: 0x9999,
        nChannels: 2,
        nSamplesPerSec: 48_000,
        nAvgBytesPerSec: 48_000 * 4,
        nBlockAlign: 4,
        wBitsPerSample: 16,
        cbSize: 0,
    };
    assert!(parse_raw_wave_format(&raw const bad_tag_wfx).is_err());
    let bad_sub_ext = WAVEFORMATEXTENSIBLE {
        Format: WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_EXTENSIBLE as u16,
            nChannels: 2,
            nSamplesPerSec: 48_000,
            nAvgBytesPerSec: 48_000 * 4,
            nBlockAlign: 4,
            wBitsPerSample: 16,
            cbSize: (size_of::<WAVEFORMATEXTENSIBLE>() - size_of::<WAVEFORMATEX>()) as u16,
        },
        Samples: WAVEFORMATEXTENSIBLE_0 {
            wValidBitsPerSample: 16,
        },
        dwChannelMask: 0x0003,
        SubFormat: windows::core::GUID::from_u128(0xdeadbeef_0000_0000_0000_000000000000),
    };
    assert!(parse_raw_wave_format((&raw const bad_sub_ext).cast()).is_err());

    let trunc_ext = WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_EXTENSIBLE as u16,
        nChannels: 2,
        nSamplesPerSec: 48_000,
        nAvgBytesPerSec: 48_000 * 8,
        nBlockAlign: 8,
        wBitsPerSample: 32,
        cbSize: 10,
    };
    assert!(parse_raw_wave_format(&raw const trunc_ext).is_err());

    // Unaligned (+1 byte offset!) valid WAVEFORMATEXTENSIBLE 24-bit PCM & 32-bit Float parsed safely via read_unaligned
    for (bits, sub, expected_fmt) in [
        (24u16, KSDATAFORMAT_SUBTYPE_PCM, CaptureSampleFormat::Pcm24),
        (
            32u16,
            KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
            CaptureSampleFormat::Float32,
        ),
        (16u16, KSDATAFORMAT_SUBTYPE_PCM, CaptureSampleFormat::Pcm16),
        (32u16, KSDATAFORMAT_SUBTYPE_PCM, CaptureSampleFormat::Pcm32),
    ] {
        let ext = WAVEFORMATEXTENSIBLE {
            Format: WAVEFORMATEX {
                wFormatTag: WAVE_FORMAT_EXTENSIBLE as u16,
                nChannels: 6,
                nSamplesPerSec: 48_000,
                nAvgBytesPerSec: 48_000 * 6 * u32::from(bits / 8),
                nBlockAlign: 6 * (bits / 8),
                wBitsPerSample: bits,
                cbSize: (size_of::<WAVEFORMATEXTENSIBLE>() - size_of::<WAVEFORMATEX>()) as u16,
            },
            Samples: WAVEFORMATEXTENSIBLE_0 {
                wValidBitsPerSample: bits,
            },
            dwChannelMask: 0x003F,
            SubFormat: sub,
        };
        let mut unaligned_buf = [0u8; 64];
        let sz = size_of::<WAVEFORMATEXTENSIBLE>();
        // Copy raw struct bytes into offset +1 (deliberately misaligned!)
        let src_bytes =
            unsafe { std::slice::from_raw_parts((&raw const ext).cast::<u8>(), sz) };
        unaligned_buf[1..1 + sz].copy_from_slice(src_bytes);
        let unaligned_ptr = unaligned_buf[1..].as_ptr().cast::<WAVEFORMATEX>();
        let (sr, ch, fmt) = parse_raw_wave_format(unaligned_ptr)?;
        assert_eq!((sr, ch, fmt), (48_000, 6, expected_fmt));
    }
    Ok(())
}

struct SilentCaptureSource {
    silent: Arc<AtomicBool>,
    phase: f32,
}

impl CaptureSource for SilentCaptureSource {
    fn sample_rate(&self) -> u32 {
        48_000
    }

    fn read_stereo(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> Result<usize, AudioError> {
        if self.silent.load(Ordering::Acquire) {
            return Ok(0);
        }
        let n = out_l.len().min(out_r.len()).min(480);
        let inc = TAU * 80.0 / 48_000.0;
        for i in 0..n {
            let s = self.phase.sin() * 0.5;
            out_l[i] = s;
            out_r[i] = s;
            self.phase = (self.phase + inc) % TAU;
        }
        std::thread::sleep(Duration::from_millis(4));
        Ok(n)
    }
}

struct TrackedUsbSink {
    alive: Arc<AtomicUsize>,
    writes: Arc<AtomicUsize>,
    fail_after: Option<usize>,
}

impl Drop for TrackedUsbSink {
    fn drop(&mut self) {
        self.alive.fetch_sub(1, Ordering::SeqCst);
    }
}

impl UsbRenderSink for TrackedUsbSink {
    fn write_4ch_pcm16(&mut self, _interleaved: &[i16]) -> Result<(), AudioError> {
        let prev = self.writes.fetch_add(1, Ordering::SeqCst);
        if self.fail_after.is_some_and(|lim| prev >= lim) {
            return Err(AudioError::DeviceUnavailable("USB unplugged".into()));
        }
        Ok(())
    }
}

struct TrackedBtSink {
    packets: Arc<AtomicUsize>,
    fail_first: bool,
}

impl BtHapticsSink for TrackedBtSink {
    fn send_bt_tlv(&mut self, _payload: &[u8; BT_HAPTICS_TLV_BYTES]) -> Result<(), AudioError> {
        let n = self.packets.fetch_add(1, Ordering::SeqCst);
        if self.fail_first && n == 0 {
            return Err(AudioError::Wasapi("BT HID report 0x32 stalled".into()));
        }
        Ok(())
    }
}

struct MockLiveFactory {
    generation: Arc<AtomicU64>,
    usb_opens: Arc<AtomicUsize>,
    usb_alive: Arc<AtomicUsize>,
    usb_writes: Arc<AtomicUsize>,
    ppl_attempts: Arc<AtomicUsize>,
    deny_ppl_once: bool,
    silent: Arc<AtomicBool>,
}

impl LiveStreamFactory for MockLiveFactory {
    fn device_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn open_capture(
        &mut self,
        target: WasapiCaptureTarget,
        _dualsense_audio_id: Option<&str>,
    ) -> Result<Box<dyn CaptureSource>, AudioError> {
        if let WasapiCaptureTarget::ProcessLoopback { pid, .. } = target {
            let attempt = self.ppl_attempts.fetch_add(1, Ordering::SeqCst);
            if self.deny_ppl_once && attempt == 0 {
                return Err(AudioError::AccessDenied(pid));
            }
        }
        Ok(Box::new(SilentCaptureSource {
            silent: Arc::clone(&self.silent),
            phase: 0.0,
        }))
    }

    fn open_dualsense_render(
        &mut self,
        _device_id: Option<&str>,
    ) -> Result<Box<dyn UsbRenderSink>, AudioError> {
        self.usb_opens.fetch_add(1, Ordering::SeqCst);
        self.usb_alive.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(TrackedUsbSink {
            alive: Arc::clone(&self.usb_alive),
            writes: Arc::clone(&self.usb_writes),
            fail_after: None,
        }))
    }
}

#[test]
fn bug_008_and_concurrency_004_worker_factory_bt_auto_pause_release_ppl_and_fast_stop() -> TestResult
{
    let worker = LiveHapticsWorker::new(HapticsConfig::default())?;

    // BUG-008: reject PID 0, 4, and self-PID in set_process_loopback_target
    for bad_pid in [0u32, 4u32, std::process::id()] {
        worker.set_process_loopback_target(Some(bad_pid), ProcessLoopbackMode::IncludeTree);
        assert_ne!(worker.status().target_pid, Some(bad_pid));
        assert!(worker.status().last_error.is_some());
    }

    // 1. Auto mode with active BT sink MUST NOT probe USB 4-ch WASAPI, MUST surface BT errors, and recover!
    let usb_opens = Arc::new(AtomicUsize::new(0));
    let bt_packets = Arc::new(AtomicUsize::new(0));
    worker.start_with_factory(
        LiveSinkMode::Auto,
        None,
        Some(Box::new(TrackedBtSink {
            packets: Arc::clone(&bt_packets),
            fail_first: true,
        })),
        Box::new(MockLiveFactory {
            generation: Arc::new(AtomicU64::new(0)),
            usb_opens: Arc::clone(&usb_opens),
            usb_alive: Arc::new(AtomicUsize::new(0)),
            usb_writes: Arc::new(AtomicUsize::new(0)),
            ppl_attempts: Arc::new(AtomicUsize::new(0)),
            deny_ppl_once: false,
            silent: Arc::new(AtomicBool::new(false)),
        }),
    )?;
    std::thread::sleep(Duration::from_millis(65));
    assert_eq!(
        usb_opens.load(Ordering::SeqCst),
        0,
        "Auto mode with active bt_sink must NEVER probe USB 4-ch WASAPI!"
    );
    assert!(bt_packets.load(Ordering::SeqCst) >= 2);
    worker.stop();

    // 2. USB mode + PPL AccessDenied fallback -> clear_denied_pids retry + pause/yield USB drop & resume reopen
    let generation = Arc::new(AtomicU64::new(0));
    let usb_opens2 = Arc::new(AtomicUsize::new(0));
    let usb_alive2 = Arc::new(AtomicUsize::new(0));
    let usb_writes2 = Arc::new(AtomicUsize::new(0));
    let ppl_attempts = Arc::new(AtomicUsize::new(0));
    let silent2 = Arc::new(AtomicBool::new(false));

    worker.set_headphones_connected(true);
    worker.set_process_loopback_target(Some(7777), ProcessLoopbackMode::IncludeTree);
    worker.start_with_factory(
        LiveSinkMode::Auto,
        Some("ds5-mock-id".into()),
        None,
        Box::new(MockLiveFactory {
            generation: Arc::clone(&generation),
            usb_opens: Arc::clone(&usb_opens2),
            usb_alive: Arc::clone(&usb_alive2),
            usb_writes: Arc::clone(&usb_writes2),
            ppl_attempts: Arc::clone(&ppl_attempts),
            deny_ppl_once: true,
            silent: Arc::clone(&silent2),
        }),
    )?;
    std::thread::sleep(Duration::from_millis(55));
    assert!(worker.is_pid_denied(7777));
    assert_eq!(usb_alive2.load(Ordering::SeqCst), 1);
    assert!(usb_writes2.load(Ordering::SeqCst) > 0);

    // clear_denied_pids sets target_dirty so worker retries ProcessLoopback for PID 7777!
    worker.clear_denied_pids(Some(7777));
    std::thread::sleep(Duration::from_millis(45));
    assert!(!worker.is_pid_denied(7777));
    assert!(ppl_attempts.load(Ordering::SeqCst) >= 2);

    // Hot-reload config & bump device generation watcher
    worker.update_config(HapticsConfig {
        haptics_gain: 1.5,
        ..Default::default()
    })?;
    generation.fetch_add(1, Ordering::AcqRel);
    std::thread::sleep(Duration::from_millis(35));

    // Pause/yield MUST drop/close USB render sink (`usb_alive2 == 0`) and zero VCM telemetry!
    worker.set_paused(true, "direct_hid_yield");
    std::thread::sleep(Duration::from_millis(35));
    assert_eq!(
        usb_alive2.load(Ordering::SeqCst),
        0,
        "USB render sink must be closed during pause/yield!"
    );
    let st_paused = worker.status();
    assert_eq!(st_paused.vcm_rms_left, 0.0);
    assert_eq!(st_paused.vcm_peak, 0.0);

    // Resume MUST reopen USB render sink cleanly (`usb_opens2 >= 2`, `usb_alive2 == 1`)!
    worker.set_paused(false, "");
    std::thread::sleep(Duration::from_millis(45));
    assert_eq!(usb_alive2.load(Ordering::SeqCst), 1);
    assert!(usb_opens2.load(Ordering::SeqCst) >= 2);

    // Silence without rumble MUST zero VCM telemetry cleanly (not freeze stale levels!)
    worker.set_rumble_motors(0, 0);
    silent2.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(85));
    assert_eq!(worker.status().vcm_rms_left, 0.0);
    assert_eq!(worker.status().vcm_peak, 0.0);

    // Enabling rumble while capture still returns Ok(0) MUST synthesize Rumble-to-VCM!
    worker.set_rumble_motors(220, 140);
    std::thread::sleep(Duration::from_millis(55));
    let st_rumble = worker.status();
    assert!(
        st_rumble.vcm_rms_left > 0.05,
        "Rumble-to-VCM stayed silent on Ok(0): {st_rumble:?}"
    );

    // CONCURRENCY-004: stop() wakes interruptible wait in milliseconds
    let stop_t0 = Instant::now();
    worker.stop();
    assert!(
        stop_t0.elapsed() < Duration::from_millis(100),
        "worker.stop() blocked too long: {:?}",
        stop_t0.elapsed()
    );
    let st_stopped = worker.status();
    assert!(!st_stopped.running && st_stopped.vcm_rms_left == 0.0);

    // Also verify start_with_backends, restart-without-stop, runtime capture/USB error recovery, start_live, & WorkerStopSignal
    let sig = WorkerStopSignal::default();
    assert!(!sig.wait_timeout(Duration::from_millis(2)));
    sig.signal();
    assert!(sig.wait_timeout(Duration::from_secs(5)));
    sig.reset();
    assert!(!sig.is_stopped());

    struct RuntimeErrorCapture(usize);
    impl CaptureSource for RuntimeErrorCapture {
        fn sample_rate(&self) -> u32 {
            48_000
        }
        fn read_stereo(&mut self, _l: &mut [f32], _r: &mut [f32]) -> Result<usize, AudioError> {
            self.0 += 1;
            if self.0 == 1 {
                Err(AudioError::AccessDenied(8888))
            } else {
                Err(AudioError::Wasapi("stream invalidated".into()))
            }
        }
    }

    worker.start_with_backends(
        LiveSinkMode::Mock,
        Box::new(SilentCaptureSource {
            silent: Arc::new(AtomicBool::new(true)),
            phase: 0.0,
        }),
        Some(Box::new(MockUsbSink::default())),
    )?;
    // Restart directly without calling stop() first to exercise previous-thread join path
    worker.start_with_backends(
        LiveSinkMode::Mock,
        Box::new(RuntimeErrorCapture(0)),
        Some(Box::new(TrackedUsbSink {
            alive: Arc::new(AtomicUsize::new(1)),
            writes: Arc::new(AtomicUsize::new(0)),
            fail_after: Some(0),
        })),
    )?;
    std::thread::sleep(Duration::from_millis(35));
    assert!(worker.is_pid_denied(8888));
    worker.stop();

    // Smoke-run live Win32 worker (`start_live`) for 25 ms and stop cleanly
    worker.start_live(LiveSinkMode::Auto, None, None)?;
    std::thread::sleep(Duration::from_millis(25));
    worker.stop();
    Ok(())
}
