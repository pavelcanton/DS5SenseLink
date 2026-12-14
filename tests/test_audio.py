"""Independent mathematical DSP & raw binary RIFF/WAVE oracles for dualsense_bridge.audio."""

from __future__ import annotations

import base64
import cmath
import math
import struct
import sys
import uuid
from collections.abc import Sequence
from typing import Any, Literal

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import playback
from dualsense_bridge.audio.dsp import (
    BiquadFilter,
    ClickProofMicDsp,
    MicDspConfig,
    db_to_linear,
    linear_to_db,
    soft_clip_boost,
)
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv,
    pack_4ch_pcm16,
    resample_16_to_15,
)
from dualsense_bridge.audio.live_stream import (
    StereoLinearResampler,
    _compute_rms_peak,
    resample_stereo_linear,
)
from dualsense_bridge.audio.playback import (
    build_wave_format_extensible_4ch,
    decode_base64_audio,
    detect_loopback_capability,
    enumerate_winmm_audio_devices,
    get_windows_build_number,
)
from dualsense_bridge.audio.wasapi_ctypes import (
    WasapiRenderFormat,
    pack_render_frames,
)

# =============================================================================
# Independent Signal-Processing & Binary Oracles (zero constants from src/)
# =============================================================================

_SWEEP_FREQS_HZ: tuple[float, ...] = (
    20.0,
    60.0,
    120.0,
    250.0,
    500.0,
    1_000.0,
    4_000.0,
    12_000.0,
    20_000.0,
)

_KSDATAFORMAT_PCM_UUID = uuid.UUID("00000001-0000-0010-8000-00aa00389b71").bytes_le
_KSDATAFORMAT_FLOAT_UUID = uuid.UUID("00000003-0000-0010-8000-00aa00389b71").bytes_le


def _pure_sine(
    freq_hz: float, n: int, *, sr: int = 48_000, amp: float = 1.0, phase: float = 0.0
) -> list[float]:
    omega = 2.0 * math.pi * freq_hz / sr
    return [amp * math.sin(omega * k + phase) for k in range(n)]


def _analytical_rms(samples: Sequence[float]) -> float:
    assert samples
    return math.sqrt(sum(x * x for x in samples) / len(samples))


def _complex_dft_phasor(samples: Sequence[float], freq_hz: float, sr: int) -> complex:
    """Exact single-frequency complex DFT phasor: (2/N) * sum(x[n] * exp(-j*2*pi*f*n/Fs)).

    For x[n] = A * cos(w*n + phi) = A * sin(w*n + phi + pi/2) over an integer number of
    periods (or large N), the phasor magnitude is A and phase is phi.
    """
    n = len(samples)
    w = 2.0 * math.pi * freq_hz / sr
    acc = 0j
    for idx, x in enumerate(samples):
        acc += x * cmath.exp(-1j * w * idx)
    return (2.0 / n) * acc


def _goertzel_phasor(samples: Sequence[float], freq_hz: float, sr: int) -> complex:
    """Independent 2nd-order Goertzel DFT bin evaluator returning complex phasor."""
    n = len(samples)
    w = 2.0 * math.pi * freq_hz / sr
    coeff = 2.0 * math.cos(w)
    s_prev = 0.0
    s_prev2 = 0.0
    for x in samples:
        s = x + coeff * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s
    # Final step evaluating sum_{k=0}^{N-1} x[k] * exp(-j*w*k)
    # Using s[N-1] - exp(-j*w)*s[N-2] scaled by exp(-j*w*(N-1))
    real_part = s_prev - s_prev2 * math.cos(w)
    imag_part = s_prev2 * math.sin(w)
    dft_val = complex(real_part, imag_part) * cmath.exp(-1j * w * (n - 1))
    return (2.0 / n) * dft_val


def _dft_peak_frequency_hz(samples: Sequence[float], sr: int) -> float:
    """Find dominant positive-frequency DFT peak using pure-Python complex DFT."""
    n = len(samples)
    half = n // 2
    best_bin = 1
    best_mag = -1.0
    two_pi_over_n = 2.0 * math.pi / n
    for k in range(1, half):
        w = two_pi_over_n * k
        acc = 0j
        for idx, x in enumerate(samples):
            acc += x * cmath.exp(-1j * w * idx)
        mag = abs(acc)
        if mag > best_mag:
            best_mag = mag
            best_bin = k
    return best_bin * sr / n


def _rbj_butterworth_h(
    kind: Literal["hpf", "lpf"], cutoff_hz: float, sr: int, eval_hz: float
) -> complex:
    """Independent analytical Z-domain H(e^(j*w)) from RBJ Audio EQ Cookbook (Q = 1/sqrt(2))."""
    w0 = 2.0 * math.pi * cutoff_hz / sr
    cos_w0 = math.cos(w0)
    q_butterworth = 1.0 / math.sqrt(2.0)
    alpha = math.sin(w0) / (2.0 * q_butterworth)
    if kind == "hpf":
        b0 = (1.0 + cos_w0) / 2.0
        b1 = -(1.0 + cos_w0)
        b2 = (1.0 + cos_w0) / 2.0
    else:
        b0 = (1.0 - cos_w0) / 2.0
        b1 = 1.0 - cos_w0
        b2 = (1.0 - cos_w0) / 2.0
    a0 = 1.0 + alpha
    a1 = -2.0 * cos_w0
    a2 = 1.0 - alpha

    w = 2.0 * math.pi * eval_hz / sr
    z_inv1 = cmath.exp(-1j * w)
    z_inv2 = cmath.exp(-2j * w)
    num = b0 + b1 * z_inv1 + b2 * z_inv2
    den = a0 + a1 * z_inv1 + a2 * z_inv2
    return num / den


def _wrap_angle(rad: float) -> float:
    return math.atan2(math.sin(rad), math.cos(rad))


def _assert_frames_approx(
    got: Sequence[tuple[float, float]],
    expected: Sequence[tuple[float, float]],
    *,
    abs_tol: float = 1e-12,
) -> None:
    assert len(got) == len(expected)
    for g_pair, e_pair in zip(got, expected, strict=True):
        assert g_pair[0] == pytest.approx(e_pair[0], abs=abs_tol)
        assert g_pair[1] == pytest.approx(e_pair[1], abs=abs_tol)


def _riff_chunk(fourcc: bytes, payload: bytes) -> bytes:
    assert len(fourcc) == 4
    pad = b"\x00" if (len(payload) % 2) == 1 else b""
    return fourcc + struct.pack("<I", len(payload)) + payload + pad


def _build_riff_wave(
    *,
    fmt_tag: int,
    channels: int,
    sample_rate: int,
    bits_per_sample: int,
    data_bytes: bytes,
    extensible_subformat: bytes | None = None,
    channel_mask: int = 0x0003,
    pre_fmt_chunks: Sequence[tuple[bytes, bytes]] = (),
    between_chunks: Sequence[tuple[bytes, bytes]] = (),
    post_data_chunks: Sequence[tuple[bytes, bytes]] = (),
) -> bytes:
    """Independent raw binary RIFF/WAVE stream generator per Microsoft multimedia spec."""
    block_align = channels * (bits_per_sample // 8)
    byte_rate = sample_rate * block_align
    if fmt_tag == 0xFFFE:
        assert extensible_subformat is not None and len(extensible_subformat) == 16
        fmt_payload = (
            struct.pack(
                "<HHIIHHHHI",
                0xFFFE,
                channels,
                sample_rate,
                byte_rate,
                block_align,
                bits_per_sample,
                22,
                bits_per_sample,
                channel_mask,
            )
            + extensible_subformat
        )
    else:
        fmt_payload = struct.pack(
            "<HHIIHH",
            fmt_tag,
            channels,
            sample_rate,
            byte_rate,
            block_align,
            bits_per_sample,
        )
    parts: list[bytes] = [b"WAVE"]
    for fourcc, payload in pre_fmt_chunks:
        parts.append(_riff_chunk(fourcc, payload))
    parts.append(_riff_chunk(b"fmt ", fmt_payload))
    for fourcc, payload in between_chunks:
        parts.append(_riff_chunk(fourcc, payload))
    parts.append(_riff_chunk(b"data", data_bytes))
    for fourcc, payload in post_data_chunks:
        parts.append(_riff_chunk(fourcc, payload))
    body = b"".join(parts)
    return b"RIFF" + struct.pack("<I", len(body)) + body


# =============================================================================
# 1. Biquad / Crossover / VCM Analytical Transfer-Function Oracles
# =============================================================================


@pytest.mark.unit
class TestBiquadAnalyticalOracle:
    def test_goertzel_matches_complex_dft_oracle_identity(self) -> None:
        sr = 48_000
        sig = _pure_sine(1_000.0, 480, sr=sr, amp=0.73, phase=0.41)
        dft_val = _complex_dft_phasor(sig, 1_000.0, sr)
        goertzel_val = _goertzel_phasor(sig, 1_000.0, sr)
        assert abs(dft_val - goertzel_val) < 1e-11
        assert abs(dft_val) == pytest.approx(0.73, abs=1e-12)

    @pytest.mark.parametrize("freq_hz", _SWEEP_FREQS_HZ)
    def test_100hz_butterworth_hpf_steady_state_gain_and_phase_vs_rbj(self, freq_hz: float) -> None:
        sr = 48_000
        fc = 100.0
        # Settle >= 2.0 seconds (tau ~ 1/(2*pi*100) ~ 1.6ms -> >1000 time constants)
        # Measurement window = 2400 samples (exact integer cycles for all 9 frequencies!)
        settle = 96_000 if freq_hz <= 60.0 else 19_200
        window = 2_400
        total = settle + window
        xin = _pure_sine(freq_hz, total, sr=sr, amp=0.5)

        hpf = BiquadFilter.butterworth_highpass(fc, sr)
        yout = [hpf.process_sample(x) for x in xin]

        x_phasor = _goertzel_phasor(xin[settle:], freq_hz, sr)
        y_phasor = _goertzel_phasor(yout[settle:], freq_hz, sr)
        measured_h = y_phasor / x_phasor
        expected_h = _rbj_butterworth_h("hpf", fc, sr, freq_hz)

        assert abs(measured_h) == pytest.approx(abs(expected_h), rel=1e-3, abs=1e-5)
        phase_err = abs(_wrap_angle(cmath.phase(measured_h) - cmath.phase(expected_h)))
        assert phase_err < 2e-3

    @pytest.mark.parametrize("freq_hz", _SWEEP_FREQS_HZ)
    def test_160hz_butterworth_lpf_steady_state_gain_and_phase_vs_rbj(self, freq_hz: float) -> None:
        sr = 48_000
        fc = 160.0
        settle = 96_000 if freq_hz <= 60.0 else 19_200
        window = 2_400
        total = settle + window
        xin = _pure_sine(freq_hz, total, sr=sr, amp=0.5)

        lpf = BiquadFilter.butterworth_lowpass(fc, sr)
        yout = [lpf.process_sample(x) for x in xin]

        x_phasor = _goertzel_phasor(xin[settle:], freq_hz, sr)
        y_phasor = _goertzel_phasor(yout[settle:], freq_hz, sr)
        measured_h = y_phasor / x_phasor
        expected_h = _rbj_butterworth_h("lpf", fc, sr, freq_hz)

        assert abs(measured_h) == pytest.approx(abs(expected_h), rel=1e-3, abs=1e-6)
        if abs(expected_h) > 1e-4:
            phase_err = abs(_wrap_angle(cmath.phase(measured_h) - cmath.phase(expected_h)))
            assert phase_err < 2e-3

    def test_passband_flatness_stopband_attenuation_dc_nyquist_stability_and_reset(self) -> None:
        sr = 48_000
        # 1. HPF (100 Hz): DC -> 0, Nyquist -> 1, -3.01 dB at 100 Hz, passband flat, 20 Hz <= -28 dB
        hpf = BiquadFilter.butterworth_highpass(100.0, sr)
        dc_tail = [hpf.process_sample(1.0) for _ in range(12_000)][-1]
        assert abs(dc_tail) < 1e-6

        hpf.reset()
        nyq = [1.0 if i % 2 == 0 else -1.0 for i in range(1_024)]
        nyq_out = [hpf.process_sample(x) for x in nyq]
        assert abs(nyq_out[-1]) == pytest.approx(1.0, abs=1e-4)

        # Passband flatness across 1 kHz, 4 kHz, 12 kHz (< 0.05 dB variation)
        pb_gains_db: list[float] = []
        for f_pb in (1_000.0, 4_000.0, 12_000.0):
            hpf.reset()
            x_pb = _pure_sine(f_pb, 4_800, sr=sr, amp=0.5)
            y_pb = [hpf.process_sample(s) for s in x_pb][2_400:]
            gain = abs(_goertzel_phasor(y_pb, f_pb, sr)) / 0.5
            pb_gains_db.append(20.0 * math.log10(gain))
        assert max(pb_gains_db) - min(pb_gains_db) < 0.05
        assert all(abs(g) < 0.05 for g in pb_gains_db)

        # Corner frequency -3.0103 dB (1/sqrt(2))
        hpf.reset()
        x_fc = _pure_sine(100.0, 14_400, sr=sr, amp=0.5)
        y_fc = [hpf.process_sample(s) for s in x_fc][9_600:]
        assert abs(_goertzel_phasor(y_fc, 100.0, sr)) / 0.5 == pytest.approx(
            1.0 / math.sqrt(2.0), rel=2e-3
        )

        # 2. LPF (160 Hz): DC -> 1, Nyquist -> 0, 4 kHz stopband > 55 dB attenuation
        lpf = BiquadFilter.butterworth_lowpass(160.0, sr)
        lpf_dc = [lpf.process_sample(1.0) for _ in range(12_000)][-1]
        assert lpf_dc == pytest.approx(1.0, abs=1e-6)

        lpf.reset()
        lpf_nyq = [lpf.process_sample(x) for x in nyq]
        assert abs(lpf_nyq[-1]) < 1e-8

        # 3. 100,000-sample BIBO stability (no divergence/NaN/Inf)
        lpf.reset()
        hpf.reset()
        omega_a = 2.0 * math.pi * 83.0 / sr
        omega_b = 2.0 * math.pi * 3_117.0 / sr
        max_lpf = 0.0
        max_hpf = 0.0
        for i in range(100_000):
            s = 0.5 * math.sin(omega_a * i) + 0.5 * math.sin(omega_b * i)
            yl = lpf.process_sample(s)
            yh = hpf.process_sample(s)
            assert math.isfinite(yl) and math.isfinite(yh)
            if abs(yl) > max_lpf:
                max_lpf = abs(yl)
            if abs(yh) > max_hpf:
                max_hpf = abs(yh)
        assert max_lpf < 1.5 and max_hpf < 1.5

        # 4. Reset clears internal delay registers completely (bit-exact match with fresh filter)
        lpf.reset()
        fresh_lpf = BiquadFilter.butterworth_lowpass(160.0, sr)
        probe = _pure_sine(120.0, 256, sr=sr, amp=0.6)
        assert [lpf.process_sample(x) for x in probe] == [
            fresh_lpf.process_sample(x) for x in probe
        ]
        assert list(BiquadFilter.__slots__) == sorted(BiquadFilter.__slots__)


@pytest.mark.unit
class TestAudioToHapticsAndVcmOracle:
    @pytest.mark.parametrize("freq_hz", _SWEEP_FREQS_HZ)
    def test_vcm_crossover_matches_analytical_lpf_gain_in_linear_regime(
        self, freq_hz: float
    ) -> None:
        sr = 48_000
        fc = 160.0
        haptics_gain = 1.25
        # Small amplitude (0.01) keeps |yl * gain| <= 0.0125 so tanh(u) == u to ~5e-5!
        amp = 0.01
        settle = 96_000 if freq_hz <= 60.0 else 19_200
        window = 2_400
        xin = _pure_sine(freq_hz, settle + window, sr=sr, amp=amp)
        stereo = [(x, -x) for x in xin]

        proc = AudioToHapticsProcessor(
            HapticsConfig(sample_rate=sr, crossover_hz=fc, haptics_gain=haptics_gain)
        )
        vcm = proc.process_to_vcm_stereo(stereo)
        l_out = [f[0] for f in vcm[settle:]]
        r_out = [f[1] for f in vcm[settle:]]

        expected_mag = abs(_rbj_butterworth_h("lpf", fc, sr, freq_hz)) * haptics_gain
        meas_l = abs(_goertzel_phasor(l_out, freq_hz, sr)) / amp
        meas_r = abs(_goertzel_phasor(r_out, freq_hz, sr)) / amp

        assert meas_l == pytest.approx(expected_mag, rel=3e-3, abs=2e-5)
        assert meas_r == pytest.approx(expected_mag, rel=3e-3, abs=2e-5)
        # Odd-polarity channel symmetry: right input = -left input => VCM_R == -VCM_L
        for lv, rv in vcm[settle : settle + 128]:
            assert rv == pytest.approx(-lv, abs=1e-12)

    def test_rumble_to_vcm_synthesizer_spectral_peaks_and_100k_stability(self) -> None:
        sr = 48_000
        synth = RumbleToVcmSynthesizer(sr)
        # Heavy rumble (left motor only) -> dominant 60 Hz tone, L > R
        heavy = synth.synthesize(2_400, 255, 0, gain=0.4)
        l_heavy = [f[0] for f in heavy]
        r_heavy = [f[1] for f in heavy]
        assert _dft_peak_frequency_hz(l_heavy, sr) == pytest.approx(60.0, abs=20.0)
        heavy_l_mag = abs(_goertzel_phasor(l_heavy, 60.0, sr))
        heavy_r_mag = abs(_goertzel_phasor(r_heavy, 60.0, sr))
        assert heavy_l_mag > heavy_r_mag * 2.0

        # Light rumble (right motor only) -> dominant 160 Hz tone, R > L
        synth.reset()
        light = synth.synthesize(2_400, 0, 255, gain=0.4)
        l_light = [f[0] for f in light]
        r_light = [f[1] for f in light]
        assert _dft_peak_frequency_hz(r_light, sr) == pytest.approx(160.0, abs=20.0)
        assert abs(_goertzel_phasor(r_light, 160.0, sr)) > abs(
            _goertzel_phasor(l_light, 160.0, sr)
        ) * 2

        # 100k-sample coupled-form oscillator amplitude stability (no drift)
        synth.reset()
        long_run = synth.synthesize(100_000, 128, 128, gain=0.5)
        rms_start = _analytical_rms([f[0] for f in long_run[:2_400]])
        rms_end = _analytical_rms([f[0] for f in long_run[-2_400:]])
        assert rms_end == pytest.approx(rms_start, rel=1e-4)

        # Chunked streaming phase continuity
        synth.reset()
        mono_ref = synth.synthesize(500, 180, 90, gain=0.7)
        synth.reset()
        chunked = synth.synthesize(137, 180, 90, gain=0.7) + synth.synthesize(
            363, 180, 90, gain=0.7
        )
        for got, exp in zip(chunked, mono_ref, strict=True):
            assert got == pytest.approx(exp, abs=1e-12)

    def test_4ch_speaker_quad_0x0033_isolation_and_energy_conservation(self) -> None:
        sr = 48_000
        # 2400 samples = 50 ms -> exact integer cycles (3, 6, 50, 100) for all 4 orthogonal tones!
        n = 2_400
        fl_in = _pure_sine(1_000.0, n, sr=sr, amp=0.6)
        fr_in = _pure_sine(2_000.0, n, sr=sr, amp=0.4)
        vl_in = _pure_sine(60.0, n, sr=sr, amp=0.7)
        vr_in = _pure_sine(120.0, n, sr=sr, amp=0.3)
        stereo = list(zip(fl_in, fr_in, strict=True))
        vcm = list(zip(vl_in, vr_in, strict=True))

        # 1. pack_4ch_pcm16: [FL, FR, RL(VCM_L), RR(VCM_R)]
        pcm_bytes = pack_4ch_pcm16(stereo, vcm, speaker_passthrough_gain=0.5)
        assert len(pcm_bytes) == n * 4 * 2
        unpacked = [struct.unpack_from("<4h", pcm_bytes, i * 8) for i in range(n)]
        ch = [[row[c] / 32767.0 for row in unpacked] for c in range(4)]

        # Energy conservation per channel
        assert _analytical_rms(ch[0]) == pytest.approx(_analytical_rms(fl_in) * 0.5, abs=2e-4)
        assert _analytical_rms(ch[1]) == pytest.approx(_analytical_rms(fr_in) * 0.5, abs=2e-4)
        assert _analytical_rms(ch[2]) == pytest.approx(_analytical_rms(vl_in), abs=2e-4)
        assert _analytical_rms(ch[3]) == pytest.approx(_analytical_rms(vr_in), abs=2e-4)

        # Channel isolation (zero crosstalk across channels)
        assert abs(_goertzel_phasor(ch[0], 2_000.0, sr)) < 1e-4
        assert abs(_goertzel_phasor(ch[1], 1_000.0, sr)) < 1e-4
        assert abs(_goertzel_phasor(ch[2], 120.0, sr)) < 1e-4
        assert abs(_goertzel_phasor(ch[3], 60.0, sr)) < 1e-4

        # Speaker muted (gain=0.0) isolates ch0/ch1 to exact zero while preserving VCM
        pcm_muted = pack_4ch_pcm16(stereo, vcm, speaker_passthrough_gain=0.0)
        unpacked_m = [struct.unpack_from("<4h", pcm_muted, i * 8) for i in range(n)]
        assert all(row[0] == 0 and row[1] == 0 for row in unpacked_m)
        assert _analytical_rms([r[2] / 32767.0 for r in unpacked_m]) == pytest.approx(
            _analytical_rms(vl_in), abs=2e-4
        )

        # 2. pack_render_frames float32 & pcm16 (4-ch and 6-ch stride)
        for fmt in (
            WasapiRenderFormat(4, sr, 32, "float32"),
            WasapiRenderFormat(6, sr, 32, "float32"),
            WasapiRenderFormat(4, sr, 16, "pcm16"),
            WasapiRenderFormat(6, sr, 16, "pcm16"),
        ):
            raw = pack_render_frames(stereo, vcm, fmt, speaker_gain=0.5)
            bps = 4 if fmt.sample_format == "float32" else 2
            assert len(raw) == n * fmt.channels * bps
            fmt_str = f"<{fmt.channels}{'f' if fmt.sample_format == 'float32' else 'h'}"
            scale = 1.0 if fmt.sample_format == "float32" else 32767.0
            rows = [struct.unpack_from(fmt_str, raw, i * fmt.channels * bps) for i in range(n)]
            assert _analytical_rms([r[0] / scale for r in rows]) == pytest.approx(
                _analytical_rms(fl_in) * 0.5, abs=2e-4
            )
            assert _analytical_rms([r[2] / scale for r in rows]) == pytest.approx(
                _analytical_rms(vl_in), abs=2e-4
            )
            if fmt.channels == 6:
                assert all(r[4] == 0 and r[5] == 0 for r in rows)

        # 3. Single-pass process_to_vcm_and_4ch_pcm16 == process_to_4ch_pcm16
        cfg = HapticsConfig(crossover_hz=160.0, haptics_gain=1.0, speaker_passthrough_gain=0.8)
        p1 = AudioToHapticsProcessor(cfg)
        p2 = AudioToHapticsProcessor(cfg)
        vcm_1, pcm_1 = p1.process_to_vcm_and_4ch_pcm16(stereo, rumble_left=100, rumble_right=50)
        pcm_2 = p2.process_to_4ch_pcm16(stereo, rumble_left=100, rumble_right=50)
        assert pcm_1 == pcm_2
        assert len(vcm_1) == n

    def test_bt_haptics_tlv_decimation_oracle_and_spectrum(self) -> None:
        # 512 stereo frames @ 48 kHz -> 32 stereo signed int8 samples @ 3 kHz (16:1 decimation)
        sr_in = 48_000
        sr_out = 3_000
        # 187.5 Hz has exactly 2 full cycles in 512 samples @ 48 kHz (and in 32 samples @ 3 kHz)
        f_l = 187.5
        f_r = 375.0
        left = _pure_sine(f_l, 512, sr=sr_in, amp=0.8)
        right = _pure_sine(f_r, 512, sr=sr_in, amp=0.6)
        frames = list(zip(left, right, strict=True))

        tlv = encode_bt_haptics_tlv(frames)
        assert len(tlv) == 64
        decoded = [struct.unpack_from("<2b", tlv, i * 2) for i in range(32)]

        # Analytical 16-sample boxcar average -> int8 quantization
        for blk in range(32):
            exp_l = round((sum(left[blk * 16 : (blk + 1) * 16]) / 16.0) * 127.0)
            exp_r = round((sum(right[blk * 16 : (blk + 1) * 16]) / 16.0) * 127.0)
            assert decoded[blk] == (exp_l, exp_r)

        # Spectral peak preservation at 3 kHz output rate
        dec_l = [d[0] / 127.0 for d in decoded]
        dec_r = [d[1] / 127.0 for d in decoded]
        bin_hz = sr_out / 32.0
        assert abs(_dft_peak_frequency_hz(dec_l, sr_out) - f_l) < bin_hz
        assert abs(_dft_peak_frequency_hz(dec_r, sr_out) - f_r) < bin_hz


# =============================================================================
# 2. Resampler Mathematical Oracle
# =============================================================================


@pytest.mark.unit
class TestResamplerMathematicalOracle:
    @pytest.mark.parametrize(
        ("src_rate", "dst_rate", "tone_a_hz", "tone_b_hz"),
        [
            (44_100, 48_000, 300.0, 1_100.0),
            (96_000, 48_000, 400.0, 1_500.0),
            (192_000, 48_000, 500.0, 2_000.0),
            (22_050, 48_000, 350.0, 1_200.0),
            (32_000, 48_000, 450.0, 1_600.0),
            (48_000, 3_000, 200.0, 650.0),
        ],
    )
    def test_resampler_length_peak_frequency_and_multitone_preservation(
        self, src_rate: int, dst_rate: int, tone_a_hz: float, tone_b_hz: float
    ) -> None:
        # 50 ms duration keeps pure-Python DFT fast while giving 20 Hz bin resolution
        duration_s = 0.05
        n_in = round(src_rate * duration_s)
        expected_n_out = round(n_in * dst_rate / src_rate)

        # Pure sine on L, two-tone superposition on R
        in_l = _pure_sine(tone_a_hz, n_in, sr=src_rate, amp=0.7)
        in_r = [
            0.45 * math.sin(2.0 * math.pi * tone_a_hz * i / src_rate)
            + 0.45 * math.sin(2.0 * math.pi * tone_b_hz * i / src_rate)
            for i in range(n_in)
        ]
        frames = list(zip(in_l, in_r, strict=True))

        out = resample_stereo_linear(frames, src_rate, dst_rate)
        assert len(out) == expected_n_out

        out_l = [f[0] for f in out]
        out_r = [f[1] for f in out]
        bin_hz = dst_rate / len(out)

        # Single-tone peak frequency preserved to < 1 DFT bin
        peak_l = _dft_peak_frequency_hz(out_l, dst_rate)
        assert abs(peak_l - tone_a_hz) < bin_hz

        # Multi-tone: BOTH target frequencies carry strong energy (> 5x off-tone floor)
        mag_a = abs(_complex_dft_phasor(out_r, tone_a_hz, dst_rate))
        mag_b = abs(_complex_dft_phasor(out_r, tone_b_hz, dst_rate))
        off_freq = (tone_a_hz + tone_b_hz) * 0.5
        mag_off = abs(_complex_dft_phasor(out_r, off_freq, dst_rate))
        assert mag_a > 0.30 and mag_b > 0.30
        assert mag_off < 0.05

    def test_resampler_dc_zero_length_huge_ratio_and_16_to_15_oracle(self) -> None:
        # Zero-length input -> empty output
        assert resample_stereo_linear([], 44_100, 48_000) == []

        # Same rate & non-positive rates preserve sanitized samples
        unit_frames = [(0.25, -0.75), (0.5, -0.5)]
        assert resample_stereo_linear(unit_frames, 48_000, 48_000) == unit_frames
        assert resample_stereo_linear(unit_frames, 0, 48_000) == unit_frames
        assert resample_stereo_linear(unit_frames, 48_000, -1) == unit_frames

        # DC preservation across all non-integer ratios
        dc = [(0.37, -0.61)] * 256
        for src_r, dst_r in ((44_100, 48_000), (96_000, 48_000), (22_050, 48_000), (48_000, 3_000)):
            out_dc = resample_stereo_linear(dc, src_r, dst_r)
            assert all(
                lv == pytest.approx(0.37, abs=1e-12) and rv == pytest.approx(-0.61, abs=1e-12)
                for lv, rv in out_dc
            )

        # Huge ratios: 480x upsample & 480x downsample
        up_huge = resample_stereo_linear([(0.0, 1.0), (1.0, 0.0)], 100, 48_000)
        assert len(up_huge) == 960
        assert up_huge[0] == pytest.approx((0.0, 1.0), abs=1e-12)
        assert all(-1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0 for lv, rv in up_huge)

        down_huge = resample_stereo_linear([(0.5, -0.5)] * 4_800, 48_000, 100)
        assert len(down_huge) == 10
        assert all(f == pytest.approx((0.5, -0.5), abs=1e-12) for f in down_huge)

        # Exact independent linear interpolation oracle for resample_16_to_15 (512 -> 480)
        sig_l = _pure_sine(187.5, 512, sr=48_000, amp=0.8)
        sig_r = _pure_sine(375.0, 512, sr=48_000, amp=0.6)
        in_512 = list(zip(sig_l, sig_r, strict=True))
        out_480 = resample_16_to_15(in_512)
        assert len(out_480) == 480
        for i in range(480):
            pos = i * (512.0 / 480.0)
            lo = int(pos)
            hi = min(lo + 1, 511)
            frac = pos - lo
            exp_l = sig_l[lo] + (sig_l[hi] - sig_l[lo]) * frac
            exp_r = sig_r[lo] + (sig_r[hi] - sig_r[lo]) * frac
            assert out_480[i] == pytest.approx((exp_l, exp_r), abs=1e-12)

    @pytest.mark.parametrize(("src_rate", "dst_rate"), [(44_100, 48_000), (48_000, 44_100)])
    def test_resampler_chunked_streaming_matches_monolithic_continuity(
        self, src_rate: int, dst_rate: int
    ) -> None:
        """STRICT DSP ORACLE: 512-frame streaming chunks MUST match monolithic length & phase."""
        chunk_size = 512
        num_chunks = 10
        total_in = chunk_size * num_chunks
        sig = _pure_sine(300.0, total_in, sr=src_rate, amp=0.7)
        frames = [(x, -x) for x in sig]

        monolithic = resample_stereo_linear(frames, src_rate, dst_rate)
        resampler = StereoLinearResampler(src_rate, dst_rate)
        assert resampler.process([]) == []
        assert resampler.flush() == []

        chunked: list[tuple[float, float]] = []
        for idx in range(0, total_in, chunk_size):
            chunk = frames[idx : idx + chunk_size]
            chunked.extend(resampler.process(chunk))
        chunked.extend(resampler.flush())

        expected_len = 5_573 if (src_rate, dst_rate) == (44_100, 48_000) else 4_704
        assert len(monolithic) == expected_len
        assert len(chunked) == len(monolithic), (
            f"Chunked resampling drifted by {len(monolithic) - len(chunked)} frames "
            f"({src_rate}->{dst_rate})"
        )
        max_err = max(abs(a[0] - b[0]) for a, b in zip(chunked, monolithic, strict=True))
        assert max_err < 1e-6

        # Reset restores exact zero-phase initial behavior
        resampler.reset()
        assert resampler.flush() == []
        re_chunked: list[tuple[float, float]] = []
        for idx in range(0, total_in, chunk_size):
            re_chunked.extend(resampler.process(frames[idx : idx + chunk_size]))
        re_chunked.extend(resampler.flush())
        assert re_chunked == chunked


# =============================================================================
# 3. RMS, Limiter / Soft-Clip & Click-Proof Mic DSP Oracles
# =============================================================================


@pytest.mark.unit
class TestRmsLimiterSoftClipAndMicDspOracle:
    def test_rms_matches_analytical_sqrt_mean_squares_to_1e_6(self) -> None:
        sr = 48_000
        left = _pure_sine(440.0, 2_400, sr=sr, amp=0.8)
        right = _pure_sine(1_000.0, 2_400, sr=sr, amp=0.35)
        frames = list(zip(left, right, strict=True))
        # _compute_rms_peak rounds to 4 decimal places; verify exact match to rounded analytical RMS
        rms_l, rms_r, peak_l, peak_r = _compute_rms_peak(frames)
        exp_rms_l = _analytical_rms(left)
        exp_rms_r = _analytical_rms(right)
        assert exp_rms_l == pytest.approx(0.8 / math.sqrt(2.0), rel=1e-6)
        assert exp_rms_r == pytest.approx(0.35 / math.sqrt(2.0), rel=1e-6)
        assert rms_l == pytest.approx(round(exp_rms_l, 4), abs=1e-6)
        assert rms_r == pytest.approx(round(exp_rms_r, 4), abs=1e-6)
        assert peak_l == pytest.approx(round(max(abs(x) for x in left), 4), abs=1e-6)
        assert peak_r == pytest.approx(round(max(abs(x) for x in right), 4), abs=1e-6)
        assert _compute_rms_peak([]) == (0.0, 0.0, 0.0, 0.0)

        # Bypass MicDspTelemetry reports unrounded dB derived directly from sqrt(mean(x^2))
        bypass = ClickProofMicDsp(MicDspConfig(enabled=False))
        out_b, tel_b = bypass.process(left)
        assert out_b == left
        assert tel_b.input_rms_db == pytest.approx(20.0 * math.log10(exp_rms_l), abs=1e-6)
        assert tel_b.output_rms_db == pytest.approx(tel_b.input_rms_db, abs=1e-12)
        assert tel_b.peak_level == pytest.approx(max(abs(x) for x in left), abs=1e-12)

    def test_soft_clip_odd_symmetry_monotonicity_and_unit_bound(self) -> None:
        gains = (0.25, 1.0, db_to_linear(12.0), 10.0, 100.0)
        grid = [i * 0.05 for i in range(-200, 201)]
        for g in gains:
            # Odd symmetry: f(-x) == -f(x)
            for x in (0.0, 1e-6, 0.01, 0.1, 0.5, 1.0, 5.0, 50.0):
                assert soft_clip_boost(-x, g) == pytest.approx(-soft_clip_boost(x, g), abs=1e-15)
            assert soft_clip_boost(0.0, g) == 0.0

            # Monotonicity: x1 < x2 => f(x1) <= f(x2), and strict bound |f(x)| <= 1.0
            vals = [soft_clip_boost(x, g) for x in grid]
            for v in vals:
                assert -1.0 <= v <= 1.0
            for v1, v2 in zip(vals, vals[1:], strict=False):
                assert v1 <= v2

        # Small-signal linear gain matches 10^(dB/20)
        g12 = db_to_linear(12.0)
        assert g12 == pytest.approx(10.0 ** (12.0 / 20.0), rel=1e-12)
        assert linear_to_db(g12) == pytest.approx(12.0, abs=1e-12)
        assert soft_clip_boost(1e-4, g12) == pytest.approx(1e-4 * g12, rel=1e-5)

    def test_click_proof_mic_dsp_gate_hysteresis_lookahead_and_streaming_exactness(self) -> None:
        # 1. Default 30 ms lookahead (1440 samples @ 48 kHz), -38/-44 dB hysteresis, -30 dB floor
        dsp_chain = ClickProofMicDsp(MicDspConfig())
        assert dsp_chain.lookahead_samples == 1_440

        quiet = _pure_sine(500.0, 4_800, sr=48_000, amp=0.001)  # -63 dBFS
        out_q, tel_q = dsp_chain.process(quiet)
        assert len(out_q) == 4_800
        assert tel_q.gate_open is False
        assert tel_q.gate_gain_db == pytest.approx(-30.0, abs=0.1)

        speech = _pure_sine(500.0, 4_800, sr=48_000, amp=0.25)  # -15 dBFS
        out_s, tel_s = dsp_chain.process(speech)
        assert tel_s.gate_open is True
        assert tel_s.gate_gain_db == pytest.approx(0.0, abs=0.1)
        assert all(-1.0 <= y <= 1.0 for y in out_s)
        assert tel_s.input_rms_db == pytest.approx(
            round(20.0 * math.log10(_analytical_rms(speech)), 2), abs=0.02
        )

        # Empty block preserves gate_open state
        empty_out, empty_tel = dsp_chain.process([])
        assert empty_out == [] and empty_tel.gate_open is True

        # 2. Zero-lookahead & hysteresis band (-35 dBFS between -40 close and -30 open)
        cfg_hyst = MicDspConfig(
            lookahead_ms=0.0,
            hop_ms=5.0,
            attack_open_ms=10.0,
            release_ms=20.0,
            open_threshold_db=-30.0,
            close_threshold_db=-40.0,
            closed_floor_db=-30.0,
            boost_db=6.0,
        )
        gate = ClickProofMicDsp(cfg_hyst)
        assert gate.lookahead_samples == 0
        mid = _pure_sine(600.0, 960, sr=48_000, amp=0.025)  # ~ -35 dBFS
        assert gate.process(mid)[1].gate_open is False
        assert gate.process(_pure_sine(600.0, 2_400, sr=48_000, amp=0.25))[1].gate_open is True
        assert gate.process(mid)[1].gate_open is True  # stays open inside hysteresis band!
        assert gate.process([0.0] * 4_800)[1].gate_open is False

        # -120 dB floor thresholds always open / never close
        always_open = ClickProofMicDsp(
            MicDspConfig(open_threshold_db=-120.0, close_threshold_db=-125.0)
        )
        assert always_open.process([0.0] * 480)[1].gate_open is True

        # 3. Arbitrary chunked streaming == monolithic to 1e-12
        signal = _pure_sine(500.0, 3_000, sr=48_000, amp=0.2) + [0.0] * 1_800
        ref_out, _ = ClickProofMicDsp(MicDspConfig()).process(signal)
        stream = ClickProofMicDsp(MicDspConfig())
        stream_out: list[float] = []
        pos = 0
        for sz in (1, 13, 240, 511, 1_024, 3_011):
            part, _ = stream.process(signal[pos : pos + sz])
            stream_out.extend(part)
            pos += sz
        assert stream_out == pytest.approx(ref_out, abs=1e-12)

        # 4. Reset restores exact initial behavior
        stream.reset()
        assert stream.process(signal)[0] == pytest.approx(ref_out, abs=1e-12)


# =============================================================================
# 4. Independent Raw Binary RIFF/WAVE & Playback Oracles
# =============================================================================


@pytest.mark.unit
class TestRawRiffWavePlaybackOracle:
    def test_decode_8bit_unsigned_16bit_24bit_signed_le_exact_analytical(self) -> None:
        # 1. 8-bit unsigned PCM (mono & stereo): analytical (u - 128) / 128.0
        u8_vals = [0, 1, 64, 127, 128, 129, 192, 255]
        wav8_m = _build_riff_wave(
            fmt_tag=1, channels=1, sample_rate=44_100, bits_per_sample=8, data_bytes=bytes(u8_vals)
        )
        dec8_m = decode_base64_audio(base64.b64encode(wav8_m).decode("ascii"))
        assert dec8_m.sample_rate == 44_100 and dec8_m.channels == 1
        assert len(dec8_m.stereo_frames) == len(u8_vals)
        for got, raw_b in zip(dec8_m.stereo_frames, u8_vals, strict=True):
            exp = (raw_b - 128) / 128.0
            assert got == pytest.approx((exp, exp), abs=1e-12)

        wav8_s = _build_riff_wave(
            fmt_tag=1, channels=2, sample_rate=48_000, bits_per_sample=8, data_bytes=bytes(u8_vals)
        )
        dec8_s = decode_base64_audio(base64.b64encode(wav8_s).decode("ascii"))
        assert dec8_s.channels == 2 and len(dec8_s.stereo_frames) == 4
        for idx, got in enumerate(dec8_s.stereo_frames):
            exp_l = (u8_vals[2 * idx] - 128) / 128.0
            exp_r = (u8_vals[2 * idx + 1] - 128) / 128.0
            assert got == pytest.approx((exp_l, exp_r), abs=1e-12)

        # 2. 16-bit signed LE PCM (mono & stereo): analytical s / 32768.0
        i16_vals = [-32_768, -16_384, -1, 0, 1, 16_384, 32_766, 32_767]
        wav16_s = _build_riff_wave(
            fmt_tag=1,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=16,
            data_bytes=struct.pack(f"<{len(i16_vals)}h", *i16_vals),
        )
        dec16_s = decode_base64_audio(base64.b64encode(wav16_s).decode("ascii"))
        assert dec16_s.sample_rate == 48_000 and dec16_s.channels == 2
        for idx, got in enumerate(dec16_s.stereo_frames):
            assert got == pytest.approx(
                (i16_vals[2 * idx] / 32_768.0, i16_vals[2 * idx + 1] / 32_768.0), abs=1e-12
            )

        wav16_m = _build_riff_wave(
            fmt_tag=1,
            channels=1,
            sample_rate=32_000,
            bits_per_sample=16,
            data_bytes=struct.pack("<3h", -32_768, 0, 32_767),
        )
        dec16_m = decode_base64_audio(base64.b64encode(wav16_m).decode("ascii"))
        assert dec16_m.channels == 1 and dec16_m.sample_rate == 32_000
        _assert_frames_approx(
            dec16_m.stereo_frames,
            [(-1.0, -1.0), (0.0, 0.0), (32_767 / 32_768.0, 32_767 / 32_768.0)],
        )

        # 3. 24-bit signed LE PCM (mono & stereo): analytical s / 8388608.0
        i24_vals = [-8_388_608, -4_194_304, -1, 0, 1, 4_194_304, 8_388_606, 8_388_607]
        raw24 = b"".join(v.to_bytes(3, "little", signed=True) for v in i24_vals)
        wav24_s = _build_riff_wave(
            fmt_tag=1, channels=2, sample_rate=96_000, bits_per_sample=24, data_bytes=raw24
        )
        dec24_s = decode_base64_audio(base64.b64encode(wav24_s).decode("ascii"))
        assert dec24_s.sample_rate == 96_000 and dec24_s.channels == 2
        for idx, got in enumerate(dec24_s.stereo_frames):
            assert got == pytest.approx(
                (i24_vals[2 * idx] / 8_388_608.0, i24_vals[2 * idx + 1] / 8_388_608.0), abs=1e-12
            )

        wav24_m = _build_riff_wave(
            fmt_tag=1,
            channels=1,
            sample_rate=48_000,
            bits_per_sample=24,
            data_bytes=(-4_194_304).to_bytes(3, "little", signed=True),
        )
        dec24_m = decode_base64_audio(base64.b64encode(wav24_m).decode("ascii"))
        _assert_frames_approx(dec24_m.stereo_frames, [(-0.5, -0.5)])

    def test_decode_wav_with_extra_junk_fact_and_list_chunks(self) -> None:
        # Odd-sized JUNK (requires 1-byte RIFF pad), fact chunk, and trailing LIST/INFO chunk
        pcm_data = struct.pack("<4h", 16_384, -16_384, 8_192, -32_768)
        wav = _build_riff_wave(
            fmt_tag=1,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=16,
            data_bytes=pcm_data,
            pre_fmt_chunks=[(b"JUNK", b"odd5!")],
            between_chunks=[(b"fact", struct.pack("<I", 2))],
            post_data_chunks=[(b"LIST", b"INFOINAM\x04\x00\x00\x00test")],
        )
        dec = decode_base64_audio(base64.b64encode(wav).decode("ascii"))
        assert dec.sample_rate == 48_000 and dec.channels == 2
        _assert_frames_approx(dec.stereo_frames, [(0.5, -0.5), (0.25, -1.0)])

    def test_decode_wave_format_extensible_0xfffe_pcm_wav_analytical(self) -> None:
        # WAVEFORMATEXTENSIBLE (0xFFFE) with KSDATAFORMAT_SUBTYPE_PCM (16-bit stereo)
        wav_ext = _build_riff_wave(
            fmt_tag=0xFFFE,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=16,
            data_bytes=struct.pack("<2h", 16_384, -16_384),
            extensible_subformat=_KSDATAFORMAT_PCM_UUID,
            channel_mask=0x0003,
        )
        dec = decode_base64_audio(base64.b64encode(wav_ext).decode("ascii"))
        assert dec.sample_rate == 48_000 and dec.channels == 2
        _assert_frames_approx(dec.stereo_frames, [(0.5, -0.5)], abs_tol=1e-6)

    def test_decode_32bit_signed_le_pcm_wav_analytical(self) -> None:
        """STRICT RIFF/WAVE SPEC ORACLE: 32-bit signed LE PCM WAV (wFormatTag=1, 32-bit).

        Exposes real gap in playback.py:136 rejecting standard 32-bit signed PCM WAV.
        """
        i32_vals = [-2_147_483_648, 1_073_741_824, 0, 2_147_483_647]
        wav32 = _build_riff_wave(
            fmt_tag=1,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=32,
            data_bytes=struct.pack("<4i", *i32_vals),
        )
        dec = decode_base64_audio(base64.b64encode(wav32).decode("ascii"))
        assert dec.sample_rate == 48_000 and dec.channels == 2
        _assert_frames_approx(
            dec.stereo_frames,
            [(-1.0, 0.5), (0.0, 2_147_483_647 / 2_147_483_648.0)],
            abs_tol=1e-7,
        )

    def test_decode_32bit_ieee_float_wav_analytical(self) -> None:
        """STRICT RIFF/WAVE SPEC ORACLE: 32-bit IEEE float WAV (wFormatTag=0x0003).

        Exposes real gap in playback.py:129 (stdlib wave.open rejects format tag 3).
        """
        f32_vals = [0.25, -0.75, 1.0, -1.0]
        wav_f32 = _build_riff_wave(
            fmt_tag=3,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=32,
            data_bytes=struct.pack("<4f", *f32_vals),
            between_chunks=[(b"fact", struct.pack("<I", 2))],
        )
        dec = decode_base64_audio(base64.b64encode(wav_f32).decode("ascii"))
        assert dec.sample_rate == 48_000 and dec.channels == 2
        _assert_frames_approx(dec.stereo_frames, [(0.25, -0.75), (1.0, -1.0)], abs_tol=1e-6)

    def test_decode_wave_format_extensible_0xfffe_ieee_float_wav_analytical(self) -> None:
        """STRICT RIFF/WAVE SPEC ORACLE: WAVEFORMATEXTENSIBLE (0xFFFE) IEEE float WAV.

        Exposes real gap in playback.py:129 (stdlib wave.open rejects 0xFFFE IEEE_FLOAT subtype).
        """
        wav_ext = _build_riff_wave(
            fmt_tag=0xFFFE,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=32,
            data_bytes=struct.pack("<2f", 0.5, -0.5),
            extensible_subformat=_KSDATAFORMAT_FLOAT_UUID,
            channel_mask=0x0003,
        )
        dec = decode_base64_audio(base64.b64encode(wav_ext).decode("ascii"))
        assert dec.sample_rate == 48_000 and dec.channels == 2
        _assert_frames_approx(dec.stereo_frames, [(0.5, -0.5)], abs_tol=1e-6)

    def test_decode_multichannel_wav_stereo_downmix_analytical(self) -> None:
        """STRICT RIFF/WAVE SPEC ORACLE: 4-ch quad WAV downmixed to stereo.

        Exposes real gap in playback.py:138 rejecting >2-channel WAV files.
        """
        # 1 frame of 4-ch [FL=0.5, FR=-0.5, BL=0.5, BR=-0.5]
        wav4 = _build_riff_wave(
            fmt_tag=1,
            channels=4,
            sample_rate=48_000,
            bits_per_sample=16,
            data_bytes=struct.pack("<4h", 16_384, -16_384, 16_384, -16_384),
        )
        dec = decode_base64_audio(base64.b64encode(wav4).decode("ascii"))
        assert dec.sample_rate == 48_000
        assert len(dec.stereo_frames) == 1
        assert dec.stereo_frames[0][0] > 0.0 and dec.stereo_frames[0][1] < 0.0

    @allow_mock("WAIVER-001")
    def test_wave_format_extensible_4ch_binary_spec_and_loopback_winmm(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Verify 40-byte WAVEFORMATEXTENSIBLE against independent Microsoft ksmedia.h spec
        hdr = build_wave_format_extensible_4ch(48_000)
        assert len(hdr) == 40
        tag, ch, sr, bps, align, bits, cb, valid, mask = struct.unpack_from("<HHIIHHHHI", hdr, 0)
        assert (tag, ch, sr, bps, align, bits, cb, valid, mask) == (
            0xFFFE,
            4,
            48_000,
            48_000 * 8,
            8,
            16,
            22,
            16,
            0x0033,  # SPEAKER_FRONT_LEFT | FRONT_RIGHT | BACK_LEFT | BACK_RIGHT
        )
        assert hdr[24:40] == _KSDATAFORMAT_PCM_UUID

        for bad_sr in (0, -48_000, 0x3000_0000):
            with pytest.raises(ValueError, match="sample_rate"):
                build_wave_format_extensible_4ch(bad_sr)

        # Loopback OS-build matrix (Win10 19045 vs Win11 20348+ vs non-Windows)
        cap_19045 = detect_loopback_capability(os_build=19_045)
        assert cap_19045.mode == "system_loopback_fallback"
        assert cap_19045.process_loopback_supported is False
        assert cap_19045.warning is not None and "19045" in cap_19045.warning

        cap_20347 = detect_loopback_capability(os_build=20_347)
        assert cap_20347.mode == "system_loopback_fallback"

        cap_20348 = detect_loopback_capability(os_build=20_348)
        assert cap_20348.mode == "process_loopback"
        assert cap_20348.process_loopback_supported is True
        assert cap_20348.warning is None

        cap_non_win = detect_loopback_capability(os_build=0)
        assert cap_non_win.mode == "unavailable"

        if sys.platform == "win32":
            assert get_windows_build_number() > 0
            assert detect_loopback_capability().os_build == get_windows_build_number()
            assert isinstance(enumerate_winmm_audio_devices(), list)

        monkeypatch.setattr(sys, "platform", "linux")
        assert get_windows_build_number() == 0
        assert enumerate_winmm_audio_devices() == []

        # Mocked WinMM enumeration exercising output + input + bad device ID skip
        monkeypatch.setattr(sys, "platform", "win32")

        class _FakeWinmm:
            def waveOutGetNumDevs(self) -> int:  # noqa: N802
                return 3

            def waveOutGetDevCapsW(self, dev_id: int, caps_ptr: Any, _sz: int) -> int:  # noqa: N802
                if dev_id == 1:
                    return 2
                caps = caps_ptr._obj
                caps.szPname = "Speakers (DualSense)" if dev_id == 0 else "Speakers (Realtek)"
                caps.wChannels = 4 if dev_id == 0 else 2
                return 0

            def waveInGetNumDevs(self) -> int:  # noqa: N802
                return 2

            def waveInGetDevCapsW(self, dev_id: int, caps_ptr: Any, _sz: int) -> int:  # noqa: N802
                if dev_id == 1:
                    return 2
                caps = caps_ptr._obj
                caps.szPname = "Mic (Wireless Controller)"
                caps.wChannels = 1
                return 0

        monkeypatch.setattr(playback, "_load_winmm", lambda: _FakeWinmm())
        eps = enumerate_winmm_audio_devices()
        assert len(eps) == 3
        assert eps[0].is_dualsense is True and eps[0].channels == 4 and eps[0].direction == "output"
        assert eps[1].is_dualsense is False and eps[1].direction == "output"
        assert eps[2].is_dualsense is True and eps[2].direction == "input"


# =============================================================================
# 5. Arbitrated Mutation-Killing Regression Oracles (TA4, TA5, TA6, TA8, TA9, TA11, TA12)
# =============================================================================


@pytest.mark.unit
class TestArbitratedDspAndWavOracles:
    def test_ta4_multichannel_3_0_5_1_7_1_and_channel_mask_downmix_symmetry(self) -> None:
        """TA4 (kills A4): Center/LFE route equally to L & R and dwChannelMask is honored."""
        # 5.1 standard (FL, FR, FC, LFE, BL, BR)
        for tag, mask in ((1, 0), (0xFFFE, 0x003F)):
            kw: dict[str, Any] = (
                {"extensible_subformat": _KSDATAFORMAT_PCM_UUID, "channel_mask": mask}
                if tag == 0xFFFE
                else {}
            )
            samples = [
                (0, 0, 0, 32_767, 0, 0),  # pure LFE
                (0, 0, 32_767, 0, 0, 0),  # pure FC
                (32_767, 0, 0, 0, 0, 0),  # pure FL
                (0, 32_767, 0, 0, 0, 0),  # pure FR
                (32_767, 32_767, 32_767, 32_767, 32_767, 32_767),  # full scale
            ]
            raw = b"".join(struct.pack("<6h", *row) for row in samples)
            wav = _build_riff_wave(
                fmt_tag=tag, channels=6, sample_rate=48_000, bits_per_sample=16, data_bytes=raw,
                **kw,
            )
            frames = decode_base64_audio(base64.b64encode(wav).decode("ascii")).stereo_frames
            assert len(frames) == 5
            assert frames[0][0] > 0.0 and frames[0][0] == pytest.approx(frames[0][1], abs=1e-6)
            assert frames[1][0] > 0.0 and frames[1][0] == pytest.approx(frames[1][1], abs=1e-6)
            assert frames[2][0] > 0.0 and frames[2][1] == 0.0
            assert frames[3][0] == 0.0 and frames[3][1] > 0.0
            assert -1.0 <= frames[4][0] <= 1.0 and -1.0 <= frames[4][1] <= 1.0

        # 3.0 (FL, FR, FC)
        wav3 = _build_riff_wave(
            fmt_tag=1, channels=3, sample_rate=48_000, bits_per_sample=16,
            data_bytes=struct.pack("<3h", 0, 0, 32_767),
        )
        f3 = decode_base64_audio(base64.b64encode(wav3).decode("ascii")).stereo_frames
        assert f3[0][0] > 0.0 and f3[0][0] == pytest.approx(f3[0][1], abs=1e-6)

        # 7.1 (FL, FR, FC, LFE, BL, BR, SL, SR)
        rows8 = [
            (0, 0, 0, 32_767, 0, 0, 0, 0),  # LFE
            (0, 0, 32_767, 0, 0, 0, 0, 0),  # FC
            (0, 0, 0, 0, 0, 0, 32_767, 0),  # SL
            (0, 0, 0, 0, 0, 0, 0, 32_767),  # SR
        ]
        wav8 = _build_riff_wave(
            fmt_tag=1, channels=8, sample_rate=48_000, bits_per_sample=16,
            data_bytes=b"".join(struct.pack("<8h", *r) for r in rows8),
        )
        f8 = decode_base64_audio(base64.b64encode(wav8).decode("ascii")).stereo_frames
        assert f8[0][0] > 0.0 and f8[0][0] == pytest.approx(f8[0][1], abs=1e-6)
        assert f8[1][0] > 0.0 and f8[1][0] == pytest.approx(f8[1][1], abs=1e-6)
        assert f8[2][0] > 0.0 and f8[2][1] == 0.0
        assert f8[3][0] == 0.0 and f8[3][1] > 0.0

        # Custom dwChannelMask: 0x000D = FL | FC | LFE (3-ch), 0x000C = FC | LFE (2-ch)
        wav_custom = _build_riff_wave(
            fmt_tag=0xFFFE, channels=3, sample_rate=48_000, bits_per_sample=16,
            data_bytes=struct.pack("<6h", 0, 32_767, 0, 32_767, 32_767, 32_767),
            extensible_subformat=_KSDATAFORMAT_PCM_UUID, channel_mask=0x000D,
        )
        fc_frames = decode_base64_audio(base64.b64encode(wav_custom).decode("ascii")).stereo_frames
        assert fc_frames[0][0] > 0.0 and fc_frames[0][0] == pytest.approx(fc_frames[0][1], abs=1e-6)
        assert -1.0 <= fc_frames[1][0] <= 1.0 and -1.0 <= fc_frames[1][1] <= 1.0

        wav_2c = _build_riff_wave(
            fmt_tag=0xFFFE, channels=2, sample_rate=48_000, bits_per_sample=16,
            data_bytes=struct.pack("<2h", 32_767, 0),
            extensible_subformat=_KSDATAFORMAT_PCM_UUID, channel_mask=0x000C,
        )
        f2c = decode_base64_audio(base64.b64encode(wav_2c).decode("ascii")).stereo_frames
        assert f2c[0][0] > 0.0 and f2c[0][0] == pytest.approx(f2c[0][1], abs=1e-6)

    def test_ta5_strict_riff_wave_float32_extensible_lsb_mask_and_bounds(self) -> None:
        """TA5 (kills A5): 64-bit float rejected, 0xFFFE checks, LSB mask, alignment & bounds."""
        # (a) 64-bit IEEE float (0x0003 and 0xFFFE + FLOAT GUID) rejected per documented 32-bit
        # contract (test_dsx_udp.py:524-532); 32-bit float sanitizes NaN and clamps >1.0
        raw_f64 = struct.pack("<2d", 0.25, -0.75)
        for tag, subfmt in ((3, None), (0xFFFE, _KSDATAFORMAT_FLOAT_UUID)):
            wav64 = _build_riff_wave(
                fmt_tag=tag,
                channels=2,
                sample_rate=48_000,
                bits_per_sample=64,
                data_bytes=raw_f64,
                extensible_subformat=subfmt,
                channel_mask=0x0003,
            )
            with pytest.raises(ValueError, match="Unsupported WAV bit depth"):
                decode_base64_audio(base64.b64encode(wav64).decode("ascii"))
        raw_f32 = struct.pack("<4f", 0.25, -0.75, float("nan"), 2.5)
        wav32 = _build_riff_wave(
            fmt_tag=0xFFFE,
            channels=2,
            sample_rate=48_000,
            bits_per_sample=32,
            data_bytes=raw_f32,
            extensible_subformat=_KSDATAFORMAT_FLOAT_UUID,
            channel_mask=0x0003,
        )
        dec32 = decode_base64_audio(base64.b64encode(wav32).decode("ascii"))
        assert dec32.stereo_frames[0] == pytest.approx((0.25, -0.75), abs=1e-6)
        assert dec32.stereo_frames[1] == pytest.approx((0.0, 1.0), abs=1e-6)

        def _wrap_custom_fmt(fmt_bytes: bytes, data: bytes = b"\x00" * 8) -> str:
            body = b"WAVE" + _riff_chunk(b"fmt ", fmt_bytes) + _riff_chunk(b"data", data)
            return base64.b64encode(b"RIFF" + struct.pack("<I", len(body)) + body).decode("ascii")

        # (b) Malformed 0xFFFE: len(fmt)<40, cbSize<22, 18+cbSize>len(fmt), validBits==0 / >bits
        bad_fmts = [
            struct.pack("<HHIIHHH", 0xFFFE, 2, 48_000, 192_000, 4, 16, 22) + b"\x00" * 10,
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 192_000, 4, 16, 0, 16, 3)
            + _KSDATAFORMAT_PCM_UUID,
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 192_000, 4, 16, 30, 16, 3)
            + _KSDATAFORMAT_PCM_UUID,
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 192_000, 4, 16, 22, 0, 3)
            + _KSDATAFORMAT_PCM_UUID,
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 192_000, 4, 16, 22, 99, 3)
            + _KSDATAFORMAT_PCM_UUID,
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 384_000, 8, 32, 22, 16, 3)
            + _KSDATAFORMAT_FLOAT_UUID,
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 384_000, 8, 32, 22, 0, 3)
            + _KSDATAFORMAT_FLOAT_UUID,
            # (d) nBlockAlign mismatch, channels > 32, sample_rate out of [1000, 768000]
            struct.pack("<HHIIHH", 1, 2, 48_000, 192_000, 0, 16),
            struct.pack("<HHIIHH", 1, 2, 48_000, 192_000, 2, 16),
            struct.pack("<HHIIHH", 1, 33, 48_000, 48_000 * 66, 66, 16),
            struct.pack("<HHIIHH", 1, 65_535, 48_000, 48_000 * 65_535, 65_535, 8),
            struct.pack("<HHIIHH", 1, 2, 1, 4, 4, 16),
            struct.pack("<HHIIHH", 1, 2, 999, 3_996, 4, 16),
            struct.pack("<HHIIHH", 1, 2, 768_001, 768_001 * 4, 4, 16),
            struct.pack("<HHIIHH", 1, 2, 0xFFFF_FFFF, 0, 4, 16),
        ]
        for bad_fmt in bad_fmts:
            with pytest.raises(ValueError):
                decode_base64_audio(_wrap_custom_fmt(bad_fmt))

        # Verify valid_bits == 0 emits accurate range error (not "0 > 16-bit")
        fmt_vb0 = (
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 192_000, 4, 16, 22, 0, 3)
            + _KSDATAFORMAT_PCM_UUID
        )
        with pytest.raises(ValueError, match=r"not in \[1, 16\]"):
            decode_base64_audio(_wrap_custom_fmt(fmt_vb0))

        # Reject bool passed as int parameters in playback APIs (C3)
        with pytest.raises(ValueError, match="max_bytes"):
            decode_base64_audio("AAAA", max_bytes=True)
        with pytest.raises(ValueError, match="default_sample_rate"):
            decode_base64_audio("AAAA", default_sample_rate=True)
        with pytest.raises(ValueError, match="sample_rate"):
            build_wave_format_extensible_4ch(True)

        # (c) 24-in-32 0xFFFE masks dirty LSBs (0x0000007F -> 0.0, (-0x40000000 | 0x5A) -> -0.5)
        fmt_24in32 = (
            struct.pack("<HHIIHHHHI", 0xFFFE, 2, 48_000, 384_000, 8, 32, 22, 24, 3)
            + _KSDATAFORMAT_PCM_UUID
        )
        dirty_neg_half = -1_073_741_824 + 0x5A  # 0xC000005A signed
        dec_24 = decode_base64_audio(
            _wrap_custom_fmt(fmt_24in32, struct.pack("<2i", 0x0000007F, dirty_neg_half))
        )
        assert dec_24.stereo_frames == ((0.0, -0.5),)

    def test_ta6_biquad_extreme_cutoff_jury_stability_and_half_angle_oracle(self) -> None:
        """TA6 (kills A6): Half-angle precision & Jury stability across extreme cutoffs."""
        sr = 48_000
        for fc in (0.05, 0.1, 1.0, 23_999.9, 23_999.95):
            lpf = BiquadFilter.butterworth_lowpass(fc, sr)
            hpf = BiquadFilter.butterworth_highpass(fc, sr)
            s = math.sin(math.pi * fc / sr)
            c = math.sin(math.pi * (0.5 - fc / sr))
            a0 = 1.0 + math.sqrt(2.0) * s * c
            assert lpf._b0 == pytest.approx((s * s) / a0, rel=1e-12, abs=0.0)
            assert hpf._b0 == pytest.approx((c * c) / a0, rel=1e-12, abs=0.0)
            for flt in (lpf, hpf):
                assert (1.0 + flt._a1 + flt._a2) > 0.0
                assert (1.0 - flt._a1 + flt._a2) > 0.0
                assert abs(flt._a2) < 1.0
            dc_gain = (lpf._b0 + lpf._b1 + lpf._b2) / (1.0 + lpf._a1 + lpf._a2)
            nyq_gain = (hpf._b0 - hpf._b1 + hpf._b2) / (1.0 - hpf._a1 + hpf._a2)
            assert dc_gain == pytest.approx(1.0, abs=1e-4)
            assert nyq_gain == pytest.approx(1.0, abs=1e-4)

        for singular_fc in (
            1e-6,
            1e-5,
            1e-4,
            0.01,
            23_999.99,
            23_999.999,
            23_999.9998,
            23_999.99999,
        ):
            with pytest.raises(ValueError):
                BiquadFilter.butterworth_lowpass(singular_fc, sr)
            with pytest.raises(ValueError):
                BiquadFilter.butterworth_highpass(singular_fc, sr)
        with pytest.raises(ValueError):
            MicDspConfig(hpf_cutoff_hz=23_999.9998)

    def test_ta8_rumble_vcm_unity_ceiling_and_single_saturation_invariant(self) -> None:
        """TA8 (kills A8): No double-tanh cap on Rumble-to-VCM."""
        proc_hi = AudioToHapticsProcessor(
            HapticsConfig(audio_to_haptics_enabled=False, rumble_vcm_gain=10.0)
        )
        out_hi = proc_hi.process_to_vcm_stereo(
            [(0.0, 0.0)] * 2_400, rumble_left=255, rumble_right=255
        )
        peak_hi = max(max(abs(lv), abs(rv)) for lv, rv in out_hi)
        assert peak_hi > 0.99

        proc_mix = AudioToHapticsProcessor(
            HapticsConfig(audio_to_haptics_enabled=True, rumble_vcm_gain=1.0)
        )
        ref_synth = RumbleToVcmSynthesizer(48_000)
        got = proc_mix.process_to_vcm_stereo(
            [(0.0, 0.0)] * 1_024, rumble_left=200, rumble_right=180
        )
        exp = ref_synth.synthesize(1_024, 200, 180, gain=1.0)
        _assert_frames_approx(got, exp, abs_tol=1e-12)

        # Extreme gain never produces Inf - Inf = NaN
        out_extreme = RumbleToVcmSynthesizer(48_000).synthesize(256, 255, 255, gain=1e308)
        assert all(
            math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 and -1.0 <= b <= 1.0
            for a, b in out_extreme
        )

    def test_ta9_pack_4ch_and_render_headroom_attenuation_and_negative_gain(self) -> None:
        """TA9 (kills A9): Multiply finite s * gain BEFORE clamping; negative gain -> 0.0."""
        for inp in ([(2.0, -2.0)], [(1e308, -1e308)]):
            pcm = pack_4ch_pcm16(inp, [(0.0, 0.0)], speaker_passthrough_gain=0.5)
            assert struct.unpack("<4h", pcm) == (32_767, -32_767, 0, 0)
            r_f32 = pack_render_frames(
                inp, [(0.0, 0.0)], WasapiRenderFormat(4, 48_000, 32, "float32"), speaker_gain=0.5
            )
            assert struct.unpack("<4f", r_f32) == pytest.approx((1.0, -1.0, 0.0, 0.0))
            r_i16 = pack_render_frames(
                inp, [(0.0, 0.0)], WasapiRenderFormat(4, 48_000, 16, "pcm16"), speaker_gain=0.5
            )
            assert struct.unpack("<4h", r_i16) == (32_767, -32_767, 0, 0)

        # Negative gain sanitized to 0.0 (zero polarity inversion)
        neg_pcm = pack_4ch_pcm16([(0.5, -0.5)], [(0.25, -0.25)], speaker_passthrough_gain=-1.0)
        assert struct.unpack("<4h", neg_pcm)[:2] == (0, 0)
        neg_f32 = pack_render_frames(
            [(0.5, -0.5)], [(0.25, -0.25)], WasapiRenderFormat(4, 48_000, 32, "float32"),
            speaker_gain=-0.5,
        )
        assert struct.unpack("<4f", neg_f32)[:2] == (0.0, 0.0)

    def test_ta11_haptics_config_nyquist_safe_rate_and_negative_rumble_gain(self) -> None:
        """TA11 (kills A11): Reject rate <= 320 / > 768k / bool; negative rumble gain -> 0."""
        for bad_sr in (200, 320, 768_001, True, False):
            with pytest.raises(ValueError):
                HapticsConfig(sample_rate=bad_sr, crossover_hz=80.0)
            with pytest.raises(ValueError):
                RumbleToVcmSynthesizer(bad_sr)
        assert HapticsConfig(sample_rate=321, crossover_hz=80.0).sample_rate == 321
        assert RumbleToVcmSynthesizer(48_000).synthesize(64, 255, 255, gain=-1.0) == [
            (0.0, 0.0)
        ] * 64

    def test_ta12_resampler_coprime_1frame_chunking_and_zero_drift_lock(self) -> None:
        """TA12 (resampler lock): Co-prime 1-frame chunking & 480k-frame exact zero drift."""
        cases = (
            (47_981, 44_089, 256),
            (7, 13, 64),
            (13, 7, 64),
            (1, 97, 16),
            (97, 1, 200),
        )
        for src_r, dst_r, n_frames in cases:
            frames = [
                (math.sin(0.17 * i), math.cos(0.23 * i)) for i in range(n_frames)
            ]
            mono = resample_stereo_linear(frames, src_r, dst_r)
            res = StereoLinearResampler(src_r, dst_r)
            chunked: list[tuple[float, float]] = []
            for f in frames:
                chunked.extend(res.process([f]))
            chunked.extend(res.flush())
            _assert_frames_approx(chunked, mono, abs_tol=1e-12)

        # 10,000 x 48 = 480,000 frames @ 48 kHz -> exact 441,000 frames @ 44.1 kHz (0 drift)
        res_441 = StereoLinearResampler(48_000, 44_100)
        blk = [(0.25, -0.25)] * 48
        total_out = 0
        for _ in range(10_000):
            total_out += len(res_441.process(blk))
        total_out += len(res_441.flush())
        assert total_out == 441_000
