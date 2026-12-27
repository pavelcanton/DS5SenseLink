use std::error::Error;

use ds5_audio::biquad::BiquadFilter;
use ds5_audio::dsp_haptics::{
    AudioToHapticsProcessor, HapticsConfig, HapticsMode, RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv, pack_4ch_usb_pcm16,
};
use ds5_audio::dsp_mic::{MicDspConfig, MicDspProcessor};
use ds5_audio::fft::SpectrumAnalyzer16;
use ds5_audio::live_worker::{LiveHapticsWorker, LiveSinkMode, MockCaptureSource, MockUsbSink};
use ds5_audio::resampler::StereoLinearResampler;
use ds5_audio::session_probe::DeniedPidCache;
use ds5_audio::wav_guard::{decode_wav_to_48k_stereo, validate_wav_container};

type TestResult = Result<(), Box<dyn Error>>;

fn build_test_wav(fourcc: &[u8; 4], sample_rate: u32, channels: u16, frames: usize) -> Vec<u8> {
    let data_len = (frames * usize::from(channels) * 2) as u32;
    let riff_size = 36 + data_len;
    let mut wav = Vec::with_capacity(44 + data_len as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(fourcc);
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    let byte_rate = sample_rate * u32::from(channels) * 2;
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&(channels * 2).to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    for i in 0..(frames * usize::from(channels)) {
        let sample = ((i as f32 * 0.1).sin() * 12000.0) as i16;
        wav.extend_from_slice(&sample.to_le_bytes());
    }
    wav
}

#[test]
fn biquad_and_haptics_v083_parity_and_dsp_v2_bounds() -> TestResult {
    let mut lpf = BiquadFilter::butterworth_lowpass(160.0, 48_000)?;
    let mut low_out = 0.0f64;
    for i in 0..480 {
        let s = (2.0 * std::f64::consts::PI * 60.0 * (i as f64) / 48_000.0).sin();
        low_out = lpf.process_sample(s);
    }
    assert!(low_out.is_finite());

    let cfg = HapticsConfig::default();
    let mut proc = AudioToHapticsProcessor::new(cfg)?;
    let mut left: Vec<f32> = (0..512)
        .map(|i| (2.0 * std::f32::consts::PI * 80.0 * (i as f32) / 48_000.0).sin() * 0.6)
        .collect();
    let mut right = left.clone();
    let mut vcm_l = vec![0.0f32; 512];
    let mut vcm_r = vec![0.0f32; 512];
    proc.process_block(&left, &right, &mut vcm_l, &mut vcm_r);
    assert!(vcm_l.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
    let rms: f32 = (vcm_l.iter().map(|v| v * v).sum::<f32>() / 512.0).sqrt();
    assert!(
        rms > 0.1,
        "expected strong 80Hz haptic output, got rms={rms}"
    );

    // DSP v2 with 28 Hz subsonic HPF + 3-band EQ + Sub-Harmonic Synth + Limiter on IN-PHASE
    // stereo signal (fixing TEST-009 anti-phase mono==0 blind spot) stays bounded <= 1.0
    // and genuinely synthesizes sub-harmonic energy vs sub_harmonic_mix == 0.0.
    let cfg_v2 = HapticsConfig {
        dsp_v2_enabled: true,
        hpf_subsonic_enabled: true,
        eq_sub_db: 6.0,
        eq_punch_db: 4.0,
        eq_texture_db: 3.0,
        sub_harmonic_mix: 0.6,
        vcm_limiter_enabled: true,
        haptics_mode: HapticsMode::TransientCenterDuck,
        ..HapticsConfig::default()
    };
    let cfg_v2_no_sub = HapticsConfig {
        sub_harmonic_mix: 0.0,
        ..cfg_v2.clone()
    };
    let mut proc_v2 = AudioToHapticsProcessor::new(cfg_v2)?;
    let mut proc_v2_no_sub = AudioToHapticsProcessor::new(cfg_v2_no_sub)?;
    for (i, (l, r)) in left.iter_mut().zip(right.iter_mut()).enumerate() {
        let s = (2.0 * std::f32::consts::PI * 90.0 * (i as f32) / 48_000.0).sin() * 0.7;
        *l = s;
        *r = s; // In-phase stereo so mono = 0.5 * (vl + vr) != 0.0!
    }
    let mut vcm_no_sub_l = vec![0.0f32; 512];
    let mut vcm_no_sub_r = vec![0.0f32; 512];
    proc_v2.process_block(&left, &right, &mut vcm_l, &mut vcm_r);
    proc_v2_no_sub.process_block(&left, &right, &mut vcm_no_sub_l, &mut vcm_no_sub_r);
    assert!(vcm_l.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
    assert!(vcm_r.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
    let sub_diff: f32 = vcm_l
        .iter()
        .zip(vcm_no_sub_l.iter())
        .map(|(a, b)| (a - b).abs())
        .sum();
    assert!(
        sub_diff > 1.0,
        "in-phase sub-harmonic synthesizer must alter VCM waveform, got diff={sub_diff}"
    );

    let tlv = encode_bt_haptics_tlv(&vcm_l, &vcm_r)?;
    assert_eq!(tlv.len(), 64);

    let pcm = pack_4ch_usb_pcm16(&left[..16], &right[..16], &vcm_l[..16], &vcm_r[..16], 0.0);
    assert_eq!(pcm.len(), 16 * 4);
    assert_eq!(pcm[0], 0);
    Ok(())
}

#[test]
fn qw_feat_01_subsonic_28hz_hpf_3band_vcm_eq_and_validation() -> TestResult {
    // Reject NaN and out-of-range EQ / HPF parameters
    let bad_eq = HapticsConfig {
        eq_sub_db: f64::NAN,
        ..HapticsConfig::default()
    };
    assert!(bad_eq.validate().is_err());

    let bad_hpf = HapticsConfig {
        hpf_cutoff_hz: 200.0,
        ..HapticsConfig::default()
    };
    assert!(bad_hpf.validate().is_err());

    // Measure 15 Hz subsonic attenuation with 28 Hz Butterworth HPF enabled vs flat bypass
    let n = 48_000usize;
    let sine_15hz: Vec<f32> = (0..n)
        .map(|i| (2.0 * std::f32::consts::PI * 15.0 * (i as f32) / 48_000.0).sin() * 0.4)
        .collect();
    let sine_60hz: Vec<f32> = (0..n)
        .map(|i| (2.0 * std::f32::consts::PI * 60.0 * (i as f32) / 48_000.0).sin() * 0.4)
        .collect();

    let mut flat_proc = AudioToHapticsProcessor::new(HapticsConfig::default())?;
    let mut hpf_proc = AudioToHapticsProcessor::new(HapticsConfig {
        hpf_subsonic_enabled: true,
        hpf_cutoff_hz: 28.0,
        ..HapticsConfig::default()
    })?;

    let mut flat_15 = vec![0.0f32; n];
    let mut flat_15_r = vec![0.0f32; n];
    let mut hpf_15 = vec![0.0f32; n];
    let mut hpf_15_r = vec![0.0f32; n];
    flat_proc.process_block(&sine_15hz, &sine_15hz, &mut flat_15, &mut flat_15_r);
    hpf_proc.process_block(&sine_15hz, &sine_15hz, &mut hpf_15, &mut hpf_15_r);

    // Compare steady-state tail (second half)
    let rms_flat_15 = (flat_15[n / 2..].iter().map(|v| v * v).sum::<f32>() / (n / 2) as f32).sqrt();
    let rms_hpf_15 = (hpf_15[n / 2..].iter().map(|v| v * v).sum::<f32>() / (n / 2) as f32).sqrt();
    let atten_db = 20.0 * (rms_flat_15 / rms_hpf_15.max(1e-9)).log10();
    assert!(
        atten_db > 6.0,
        "28 Hz HPF must attenuate 15 Hz by >6 dB, got {atten_db:.2} dB"
    );

    // 60 Hz should pass through 28 Hz HPF with minimal attenuation (< 1 dB)
    flat_proc.reset();
    hpf_proc.reset();
    flat_proc.process_block(&sine_60hz, &sine_60hz, &mut flat_15, &mut flat_15_r);
    hpf_proc.process_block(&sine_60hz, &sine_60hz, &mut hpf_15, &mut hpf_15_r);
    let rms_flat_60 = (flat_15[n / 2..].iter().map(|v| v * v).sum::<f32>() / (n / 2) as f32).sqrt();
    let rms_hpf_60 = (hpf_15[n / 2..].iter().map(|v| v * v).sum::<f32>() / (n / 2) as f32).sqrt();
    assert!(
        rms_hpf_60 > rms_flat_60 * 0.85,
        "60 Hz should pass cleanly through 28 Hz HPF"
    );

    // 3-band EQ boost on Punch (120 Hz) increases 120 Hz energy noticeably vs flat 0 dB
    let sine_120hz: Vec<f32> = (0..4096)
        .map(|i| (2.0 * std::f32::consts::PI * 120.0 * (i as f32) / 48_000.0).sin() * 0.25)
        .collect();
    let mut flat_120 = vec![0.0f32; 4096];
    let mut boosted_120 = vec![0.0f32; 4096];
    let mut scratch_r = vec![0.0f32; 4096];
    flat_proc.reset();
    flat_proc.process_block(&sine_120hz, &sine_120hz, &mut flat_120, &mut scratch_r);
    let mut eq_proc = AudioToHapticsProcessor::new(HapticsConfig {
        eq_punch_db: 6.0,
        ..HapticsConfig::default()
    })?;
    eq_proc.process_block(&sine_120hz, &sine_120hz, &mut boosted_120, &mut scratch_r);
    let rms_flat_120 = (flat_120[2048..].iter().map(|v| v * v).sum::<f32>() / 2048.0).sqrt();
    let rms_boost_120 = (boosted_120[2048..].iter().map(|v| v * v).sum::<f32>() / 2048.0).sqrt();
    assert!(
        rms_boost_120 > rms_flat_120 * 1.4,
        "Punch +6 dB should boost 120 Hz RMS (flat={rms_flat_120}, boost={rms_boost_120})"
    );
    Ok(())
}

#[test]
fn wav_guard_rejects_non_wave_riff_and_upsample_dos_sec_007() -> TestResult {
    let avi_fake = build_test_wav(b"AVI ", 48_000, 2, 64);
    assert!(validate_wav_container(&avi_fake, 48_000).is_err());

    let webp_fake = build_test_wav(b"WEBP", 48_000, 2, 64);
    assert!(validate_wav_container(&webp_fake, 48_000).is_err());

    // 8 kHz WAV with 2000 frames resamples to 12000 frames @ 48 kHz -> rejected when cap is 4096
    let upsample_dos = build_test_wav(b"WAVE", 8_000, 1, 2_000);
    assert!(validate_wav_container(&upsample_dos, 4_096).is_err());

    // Valid short stereo WAV decodes cleanly within cap
    let valid_wav = build_test_wav(b"WAVE", 24_000, 2, 240);
    let (l, r) = decode_wav_to_48k_stereo(&valid_wav, 4_096)?;
    assert_eq!(l.len(), r.len());
    assert!((475..=485).contains(&l.len()));
    assert!(l.iter().all(|v| v.is_finite() && v.abs() <= 1.0));
    Ok(())
}

#[test]
fn mic_dsp_rumble_synth_resampler_and_fft16() -> TestResult {
    let mut mic = MicDspProcessor::new(MicDspConfig::default())?;
    let mut block = vec![0.0f32; 480];
    let telem_quiet = mic.process_in_place(&mut block);
    assert!(!telem_quiet.gate_open);

    // Feed 40 ms (> 30 ms look-ahead buffer) of 440 Hz tone so look-ahead flushes and gate opens.
    let mut telem_loud = ds5_audio::MicDspTelemetry::default();
    for blk in 0..4 {
        for (i, s) in block.iter_mut().enumerate() {
            let idx = blk * 480 + i;
            *s = (2.0 * std::f32::consts::PI * 440.0 * (idx as f32) / 48_000.0).sin() * 0.4;
        }
        telem_loud = mic.process_in_place(&mut block);
    }
    assert!(telem_loud.gate_open);
    assert!(telem_loud.peak_level <= 1.0 && telem_loud.peak_level > 0.0);

    let mut synth = RumbleToVcmSynthesizer::new(48_000)?;
    let mut out_l = vec![0.0f32; 480];
    let mut out_r = vec![0.0f32; 480];
    synth.synthesize_add(255, 128, 0.85, &mut out_l, &mut out_r);
    assert!(out_l.iter().any(|&v| v.abs() > 0.1));

    let mut res = StereoLinearResampler::new(44_100, 48_000)?;
    let in_l = vec![0.5f32; 441];
    let in_r = vec![-0.5f32; 441];
    let (ol, or) = res.process(&in_l, &in_r);
    assert!((478..=482).contains(&ol.len()));
    assert_eq!(ol.len(), or.len());

    let mut fft = SpectrumAnalyzer16::new();
    let sine_100hz: Vec<f32> = (0..256)
        .map(|i| (2.0 * std::f32::consts::PI * 100.0 * (i as f32) / 48_000.0).sin())
        .collect();
    let bins = fft.analyze(&sine_100hz);
    assert!(
        bins.iter()
            .all(|&b| b.is_finite() && (0.0..=1.0).contains(&b))
    );
    assert!(bins[0] + bins[1] + bins[2] > 0.05);
    Ok(())
}

#[test]
fn denied_pid_cache_and_live_worker_lifecycle() -> TestResult {
    let mut cache = DeniedPidCache::default();
    assert!(!cache.is_denied(4242));
    cache.mark_denied(4242);
    assert!(cache.is_denied(4242));
    cache.clear(Some(4242));
    assert!(!cache.is_denied(4242));

    let worker = LiveHapticsWorker::new(HapticsConfig::default())?;
    worker.start_with_backends(
        LiveSinkMode::Mock,
        Box::new(MockCaptureSource::new(48_000, 80.0)),
        Some(Box::new(MockUsbSink::default())),
    )?;
    std::thread::sleep(std::time::Duration::from_millis(60));
    let st = worker.status();
    assert!(st.running);
    assert!(st.frames_processed > 0);
    worker.stop();
    assert!(!worker.status().running);
    Ok(())
}

#[test]
fn golden_v083_biquad_and_bt_tlv_parity() -> TestResult {
    const GOLDEN: &str = include_str!("golden/dsp_v083_vectors.json");
    let val: serde_json::Value = serde_json::from_str(GOLDEN)?;
    let py_c = val["butterworth_160_48k_lp"]
        .as_array()
        .ok_or("missing golden biquad array")?;
    let rust_c = BiquadFilter::butterworth_coeffs(160.0, 48_000, false)?;
    for i in 0..5 {
        let py_v = py_c[i].as_f64().ok_or("missing golden f64")?;
        let diff = (rust_c[i] - py_v).abs();
        assert!(diff < 1e-12, "biquad coeff[{i}] drift {diff}");
    }
    let left: Vec<f32> = (0..512)
        .map(|i| (2.0 * std::f64::consts::PI * 60.0 * (i as f64) / 48_000.0).sin() as f32 * 0.7)
        .collect();
    let right: Vec<f32> = (0..512)
        .map(|i| (2.0 * std::f64::consts::PI * 90.0 * (i as f64) / 48_000.0).cos() as f32 * 0.5)
        .collect();
    let rust_tlv = encode_bt_haptics_tlv(&left, &right)?;
    let hex_str = val["bt_tlv_0x12_hex"]
        .as_str()
        .ok_or("missing golden bt_tlv_0x12_hex")?;
    let mut py_bytes = Vec::with_capacity(64);
    for i in 0..64 {
        py_bytes.push(u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)?);
    }
    // Allow at most +/-1 LSB due to f32 vs f64 input rounding
    for i in 0..64 {
        let a = rust_tlv[i] as i8;
        let b = py_bytes[i] as i8;
        assert!(
            (i16::from(a) - i16::from(b)).abs() <= 1,
            "BT TLV byte[{i}] rust={a} py={b}"
        );
    }
    Ok(())
}

#[test]
fn win32_wasapi_endpoints_sessions_and_device_watcher_smoke() -> TestResult {
    let endpoints = ds5_audio::enumerate_wasapi_render_endpoints()?;
    for ep in &endpoints {
        assert!(!ep.id.is_empty());
    }
    let sessions = ds5_audio::list_active_audio_sessions(0.0);
    for s in &sessions {
        assert!(s.pid > 0);
        assert!(!s.exe_name.is_empty());
    }
    let watcher = ds5_audio::DefaultAudioDeviceWatcher::start()?;
    assert_eq!(watcher.generation(), 0);
    drop(watcher);
    Ok(())
}
