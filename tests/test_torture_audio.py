# ruff: noqa: N802
"""Exhaustive function-by-function torture tests for dualsense_bridge.audio/*."""

from __future__ import annotations

import base64
import ctypes
import math
import struct
import sys
import threading
import time
from ctypes import wintypes
from typing import Any

import pytest

from dualsense_bridge.audio import dsp, haptics, live_stream, playback, wasapi_com, wasapi_ctypes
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
    _clamp_int8,
    _clamp_int16,
    encode_bt_haptics_tlv,
    pack_4ch_pcm16,
    resample_16_to_15,
)
from dualsense_bridge.audio.live_stream import (
    _USB_MAX_PENDING_FRAMES,
    BT_HAPTICS_CHUNK_FRAMES,
    LiveAudioHapticsWorker,
    LiveHapticsStatus,
    MockLoopbackCapture,
    _compute_rms_peak,
    resample_stereo_linear,
)
from dualsense_bridge.audio.playback import (
    _is_dualsense_audio_name,
    build_wave_format_extensible_4ch,
    decode_base64_audio,
    detect_loopback_capability,
    enumerate_winmm_audio_devices,
    get_windows_build_number,
)
from dualsense_bridge.audio.wasapi_com import (
    AUDCLNT_BUFFERFLAGS_SILENT,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    PKEY_DEVICE_FRIENDLY_NAME,
    PKEY_DEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INTERFACE_PATH,
    VT_LPWSTR,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    PropVariant,
    WasapiEndpointDescriptor,
    WasapiRenderFormat,
    WaveFormatEx,
    WaveFormatExtensible,
    _activate_audio_client,
    _create_device_enumerator,
    _describe_imm_device,
    _get_audio_service,
    _init_wasapi_client,
    _read_prop_string,
    _vtable_func,
    build_capture_float32_format,
    com_release,
    enter_pro_audio_mmcss,
    enumerate_wasapi_render_endpoints,
    inspect_render_mix_format,
    is_dualsense_instance_id,
    leave_pro_audio_mmcss,
    make_guid,
)
from dualsense_bridge.audio.wasapi_ctypes import (
    Win32WasapiDualSenseRender,
    Win32WasapiLoopbackCapture,
    _clamp_f32,
    _clamp_i16,
    _extract_mix_format,
    pack_render_frames,
    unpack_capture_float32_stereo,
)

AUDCLNT_E_DEVICE_INVALIDATED = -2004287484  # 0x88890004
E_FAIL = -2147467259  # 0x80004005
RPC_E_CHANGED_MODE = -2147417850  # 0x80010106


def _sine(freq_hz: float, n: int, amp: float = 0.5, sr: int = 48_000) -> list[float]:
    return [amp * math.sin(2.0 * math.pi * freq_hz * i / sr) for i in range(n)]


def _rms(samples: list[float]) -> float:
    return math.sqrt(sum(s * s for s in samples) / max(1, len(samples)))


def _make_raw_wav(
    *,
    fmt_tag: int = 1,
    channels: int = 1,
    sample_rate: int = 48_000,
    bits_per_sample: int = 16,
    data: bytes = b"\x00\x00",
    data_size_override: int | None = None,
) -> bytes:
    block_align = channels * (bits_per_sample // 8)
    byte_rate = sample_rate * block_align
    fmt = struct.pack(
        "<HHIIHH", fmt_tag, channels, sample_rate, byte_rate, block_align, bits_per_sample
    )
    data_len = len(data) if data_size_override is None else data_size_override
    body = (
        b"WAVE"
        + b"fmt "
        + struct.pack("<I", len(fmt))
        + fmt
        + b"data"
        + struct.pack("<I", data_len)
        + data
    )
    return b"RIFF" + struct.pack("<I", len(body)) + body


# =============================================================================
# 1. audio/dsp.py
# =============================================================================


@pytest.mark.unit
class TestTortureDsp:
    def test_db_linear_conversions_and_nan_safety(self) -> None:
        assert db_to_linear(0.0) == pytest.approx(1.0)
        assert db_to_linear(-6.0206) == pytest.approx(0.5, rel=1e-3)
        assert db_to_linear(-120.0) == pytest.approx(1e-6)
        assert db_to_linear(-1000.0) == pytest.approx(0.0)

        assert linear_to_db(1.0) == pytest.approx(0.0)
        assert linear_to_db(-0.5) == pytest.approx(linear_to_db(0.5))
        assert linear_to_db(0.0) == pytest.approx(-120.0)
        assert linear_to_db(1e-12) == pytest.approx(-120.0)
        # Regression: NaN must clamp cleanly to -120.0 dBFS instead of returning NaN
        assert linear_to_db(float("nan")) == pytest.approx(-120.0)
        assert math.isfinite(linear_to_db(float("inf")))

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"sample_rate": 0},
            {"sample_rate": -48_000},
            {"hpf_cutoff_hz": 9.99},
            {"hpf_cutoff_hz": 0.0},
            {"hpf_cutoff_hz": 24_000.0},
            {"hpf_cutoff_hz": 30_000.0},
            {"hpf_cutoff_hz": float("nan")},
            {"hpf_cutoff_hz": float("inf")},
            {"hop_ms": 0.0},
            {"hop_ms": -1.0},
            {"hop_ms": float("nan")},
            {"hop_ms": float("inf")},
            {"lookahead_ms": -0.1},
            {"lookahead_ms": float("nan")},
            {"lookahead_ms": float("inf")},
            {"attack_open_ms": 0.0},
            {"attack_open_ms": float("nan")},
            {"release_ms": -5.0},
            {"release_ms": float("inf")},
            {"closed_floor_db": 0.1},
            {"closed_floor_db": float("nan")},
            {"closed_floor_db": float("-inf")},
            {"open_threshold_db": -50.0, "close_threshold_db": -40.0},
            {"open_threshold_db": float("nan")},
            {"close_threshold_db": float("nan")},
            {"boost_db": float("nan")},
            {"boost_db": float("inf")},
            {"boost_db": 10_000.0},
        ],
    )
    def test_mic_dsp_config_rejects_invalid_and_non_finite(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(ValueError):
            MicDspConfig(**kwargs)

    def test_mic_dsp_config_accepts_valid_boundaries(self) -> None:
        cfg = MicDspConfig(
            sample_rate=48_000,
            hpf_cutoff_hz=10.0,
            hop_ms=0.5,
            lookahead_ms=0.0,
            attack_open_ms=0.5,
            release_ms=0.5,
            open_threshold_db=-30.0,
            close_threshold_db=-30.0,
            closed_floor_db=0.0,
            boost_db=0.0,
        )
        proc = ClickProofMicDsp(cfg)
        assert proc.config == cfg
        assert proc.lookahead_samples == 0

    @pytest.mark.parametrize("cutoff_hz,sr", [
        (0.0, 48_000),
        (-50.0, 48_000),
        (24_000.0, 48_000),
        (36_000.0, 48_000),
        (100.0, 0),
        (100.0, -48_000),
        (float("nan"), 48_000),
        (float("inf"), 48_000),
    ])
    def test_biquad_rejects_invalid_cutoff_and_sample_rate(self, cutoff_hz: float, sr: int) -> None:
        with pytest.raises(ValueError):
            BiquadFilter.butterworth_highpass(cutoff_hz, sr)
        with pytest.raises(ValueError):
            BiquadFilter.butterworth_lowpass(cutoff_hz, sr)

    def test_biquad_dc_nyquist_cutoff_impulse_extreme_reset_and_nan_immunity(self) -> None:
        sr = 48_000
        # HPF blocks DC, passes Nyquist (alternating +1/-1), -3 dB at cutoff
        hpf = BiquadFilter.butterworth_highpass(1000.0, sr)
        dc_out = [hpf.process_sample(1.0) for _ in range(2000)]
        assert abs(dc_out[-1]) < 1e-4

        hpf.reset()
        nyq_in = [1.0 if i % 2 == 0 else -1.0 for i in range(512)]
        nyq_out = [hpf.process_sample(x) for x in nyq_in]
        assert abs(nyq_out[-1]) > 0.99

        hpf.reset()
        fc_in = _sine(1000.0, 4800, amp=1.0, sr=sr)
        fc_out = [hpf.process_sample(x) for x in fc_in][2400:]
        assert _rms(fc_out) / _rms(fc_in[2400:]) == pytest.approx(1.0 / math.sqrt(2.0), rel=0.05)

        # LPF passes DC (gain=1), blocks Nyquist (gain=0), -3 dB at cutoff
        lpf = BiquadFilter.butterworth_lowpass(1000.0, sr)
        lpf_dc = [lpf.process_sample(1.0) for _ in range(2000)]
        assert lpf_dc[-1] == pytest.approx(1.0, abs=1e-4)

        lpf.reset()
        lpf_nyq = [lpf.process_sample(x) for x in nyq_in]
        assert abs(lpf_nyq[-1]) < 1e-5

        # Unit impulse decays cleanly (BIBO stability) & reset makes replay identical
        lpf.reset()
        imp1 = [lpf.process_sample(1.0 if i == 0 else 0.0) for i in range(512)]
        assert abs(imp1[-1]) < 1e-6
        lpf.reset()
        imp2 = [lpf.process_sample(1.0 if i == 0 else 0.0) for i in range(512)]
        assert imp1 == imp2

        # Extreme valid cutoffs remain finite & stable
        for extremum in (1.0, 23_990.0):
            f_hi = BiquadFilter.butterworth_highpass(extremum, sr)
            f_lo = BiquadFilter.butterworth_lowpass(extremum, sr)
            assert all(math.isfinite(f_hi.process_sample(0.25)) for _ in range(128))
            assert all(math.isfinite(f_lo.process_sample(0.25)) for _ in range(128))

        # Regression: direct NaN/Inf input must NEVER poison biquad delay registers
        flt = BiquadFilter.butterworth_lowpass(200.0, sr)
        assert math.isfinite(flt.process_sample(float("nan")))
        assert math.isfinite(flt.process_sample(float("inf")))
        assert math.isfinite(flt.process_sample(-float("inf")))
        post = [flt.process_sample(0.5) for _ in range(64)]
        assert all(math.isfinite(v) for v in post) and post[-1] > 0.0

        # Arithmetic overflow inside biquad resets delay registers cleanly and returns 0.0
        overflow_flt = BiquadFilter(1e308, 0.0, 0.0, 0.0, 0.0)
        assert overflow_flt.process_sample(1e10) == 0.0
        assert overflow_flt.process_sample(0.0) == 0.0

    def test_soft_clip_boost_symmetry_and_saturation(self) -> None:
        assert soft_clip_boost(0.0, 10.0) == 0.0
        assert soft_clip_boost(-0.3, 4.0) == pytest.approx(-soft_clip_boost(0.3, 4.0))
        assert -1.0 <= soft_clip_boost(-100.0, 100.0) <= -0.9999
        assert 0.9999 <= soft_clip_boost(100.0, 100.0) <= 1.0

    def test_click_proof_mic_dsp_transitions_hysteresis_zero_lookahead_and_streaming(self) -> None:
        # 1. Zero lookahead branch + transient click rejected vs speech opens + release closes
        cfg = MicDspConfig(
            lookahead_ms=0.0,
            hop_ms=5.0,
            attack_open_ms=10.0,
            release_ms=20.0,
            open_threshold_db=-30.0,
            close_threshold_db=-40.0,
            closed_floor_db=-30.0,
            boost_db=6.0,
        )
        proc = ClickProofMicDsp(cfg)
        assert proc.lookahead_samples == 0

        # Single-sample click burst inside 240-sample hop has low RMS -> gate stays closed
        click_hop = [0.0] * 240
        click_hop[100] = 0.08
        _, tel_click = proc.process(click_hop)
        assert tel_click.gate_open is False

        # Hysteresis band (-35 dBFS, between -40 and -30): stays closed when already closed
        mid_tone = _sine(600.0, 960, amp=0.025)  # ~ -35 dBFS RMS
        _, tel_mid_closed = proc.process(mid_tone)
        assert tel_mid_closed.gate_open is False

        # Loud speech (-14 dBFS) opens gate and ramps gain to 0 dB
        speech = _sine(600.0, 2400, amp=0.25)
        _, tel_open = proc.process(speech)
        assert tel_open.gate_open is True
        assert tel_open.gate_gain_db == pytest.approx(0.0, abs=0.2)

        # Hysteresis band (-35 dBFS): stays OPEN when already open!
        _, tel_mid_open = proc.process(mid_tone)
        assert tel_mid_open.gate_open is True

        # Sustained silence closes gate and ramps smoothly back down to -30 dB floor
        _, tel_closed = proc.process([0.0] * 4800)
        assert tel_closed.gate_open is False
        assert tel_closed.gate_gain_db == pytest.approx(-30.0, abs=0.2)

        # Reset restores exact initial state
        proc.reset()
        out_a, tel_a = proc.process(speech)
        proc.reset()
        out_b, tel_b = proc.process(speech)
        assert out_a == out_b and tel_a == tel_b

        # 2. Multi-chunk streaming continuity with default look-ahead (30ms = 1440 samples)
        signal = _sine(500.0, 3000, amp=0.2) + [0.0] * 1800
        ref_proc = ClickProofMicDsp(MicDspConfig())
        ref_out, _ = ref_proc.process(signal)

        stream_proc = ClickProofMicDsp(MicDspConfig())
        chunked_out: list[float] = []
        idx = 0
        sizes = [1, 7, 13, 240, 511, 1024, 333]
        step = 0
        while idx < len(signal):
            sz = sizes[step % len(sizes)]
            part, _ = stream_proc.process(signal[idx : idx + sz])
            chunked_out.extend(part)
            idx += sz
            step += 1
        assert chunked_out == pytest.approx(ref_out, abs=1e-12)

        # 3. Bypass mode sanitizes NaN/Inf too
        bypass = ClickProofMicDsp(MicDspConfig(enabled=False))
        b_out, b_tel = bypass.process([float("nan"), float("inf"), 0.5, -0.5])
        assert b_out == [0.0, 0.0, 0.5, -0.5]
        assert math.isfinite(b_tel.input_rms_db) and b_tel.peak_level == 0.5
        assert dsp.EPSILON > 0.0


# =============================================================================
# 2. audio/haptics.py
# =============================================================================


@pytest.mark.unit
class TestTortureHaptics:
    def test_clamp_helpers_boundaries_and_non_finite(self) -> None:
        assert _clamp_int16(float("nan")) == 0
        assert _clamp_int16(float("inf")) == 0
        assert _clamp_int16(float("-inf")) == 0
        assert _clamp_int16(2.5) == 32767
        assert _clamp_int16(-2.5) == -32767
        assert _clamp_int16(0.0) == 0

        assert _clamp_int8(float("nan")) == 0
        assert _clamp_int8(float("inf")) == 0
        assert _clamp_int8(float("-inf")) == 0
        assert _clamp_int8(5.0) == 127
        assert _clamp_int8(-5.0) == -127
        assert _clamp_int8(0.0) == 0

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"crossover_hz": 39.9},
            {"crossover_hz": 500.1},
            {"crossover_hz": float("nan")},
            {"haptics_gain": -0.01},
            {"haptics_gain": 4.01},
            {"haptics_gain": float("nan")},
            {"sample_rate": 0},
            {"sample_rate": -48_000},
            {"sample_rate": 200, "crossover_hz": 160.0},
            {"speaker_passthrough_gain": -0.1},
            {"speaker_passthrough_gain": float("nan")},
            {"speaker_passthrough_gain": float("inf")},
            {"rumble_vcm_gain": -0.1},
            {"rumble_vcm_gain": float("nan")},
            {"rumble_vcm_gain": float("inf")},
        ],
    )
    def test_haptics_config_validation(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(ValueError):
            HapticsConfig(**kwargs)

    def test_rumble_to_vcm_synthesizer_edge_cases_and_asymmetry(self) -> None:
        with pytest.raises(ValueError):
            RumbleToVcmSynthesizer(sample_rate=0)
        with pytest.raises(ValueError):
            RumbleToVcmSynthesizer(sample_rate=-1)

        synth = RumbleToVcmSynthesizer(48_000)
        assert synth.synthesize(0, 255, 255) == []
        assert synth.synthesize(-5, 255, 255) == []

        # Negative motors clamp to 0; non-finite gain produces clean zeros
        assert synth.synthesize(16, -50, -10) == [(0.0, 0.0)] * 16
        assert synth.synthesize(16, 255, 255, gain=0.0) == [(0.0, 0.0)] * 16
        assert synth.synthesize(16, 255, 255, gain=float("nan")) == [(0.0, 0.0)] * 16
        assert synth.synthesize(16, 255, 255, gain=float("inf")) == [(0.0, 0.0)] * 16

        # Heavy left motor dominates L channel; light right motor dominates R channel
        synth.reset()
        heavy = synth.synthesize(800, 500, 0, gain=1.0)
        assert _rms([f[0] for f in heavy]) > _rms([f[1] for f in heavy]) * 2.0

        synth.reset()
        light = synth.synthesize(800, 0, 500, gain=1.0)
        assert _rms([f[1] for f in light]) > _rms([f[0] for f in light]) * 2.0

        # Reset determinism & continuous chunking
        synth.reset()
        whole = synth.synthesize(128, 200, 120, gain=0.85)
        synth.reset()
        part1 = synth.synthesize(50, 200, 120, gain=0.85)
        part2 = synth.synthesize(78, 200, 120, gain=0.85)
        combined = part1 + part2
        assert len(combined) == len(whole)
        for got_f, exp_f in zip(combined, whole, strict=True):
            assert got_f == pytest.approx(exp_f, abs=1e-12)

    def test_audio_to_haptics_processor_empty_odd_nan_gains_and_boundaries(self) -> None:
        for fc in (40.0, 500.0):
            cfg = HapticsConfig(crossover_hz=fc, haptics_gain=4.0)
            proc = AudioToHapticsProcessor(cfg)
            assert proc.config == cfg
            assert proc.process_to_vcm_stereo([]) == []
            assert proc.process_to_4ch_pcm16([]) == b""

        # Zero gain and both disabled -> exact silence
        off_proc = AudioToHapticsProcessor(
            HapticsConfig(audio_to_haptics_enabled=False, rumble_to_vcm_enabled=False)
        )
        off_out = off_proc.process_to_vcm_stereo(
            [(0.9, -0.9)] * 17, rumble_left=255, rumble_right=255
        )
        assert off_out == [(0.0, 0.0)] * 17

        zero_gain = AudioToHapticsProcessor(
            HapticsConfig(haptics_gain=0.0, rumble_to_vcm_enabled=False)
        )
        assert zero_gain.process_to_vcm_stereo([(0.8, -0.8)] * 13) == [(0.0, 0.0)] * 13

        # Regression: NaN/Inf/out-of-range frames must NOT poison LPF registers!
        proc = AudioToHapticsProcessor(HapticsConfig(crossover_hz=160.0, haptics_gain=1.25))
        dirty = [
            (float("nan"), float("inf")),
            (float("-inf"), float("nan")),
            (100.0, -100.0),
        ]
        vcm_dirty = proc.process_to_vcm_stereo(dirty)
        assert all(math.isfinite(l_v) and math.isfinite(r_v) for l_v, r_v in vcm_dirty)
        vcm_after = proc.process_to_vcm_stereo([(0.5, -0.5)] * 31)
        assert all(math.isfinite(l_v) and math.isfinite(r_v) for l_v, r_v in vcm_after)
        assert abs(vcm_after[-1][0]) > 0.0 and abs(vcm_after[-1][1]) > 0.0

    def test_pack_4ch_pcm16_bt_tlv_and_resample_16_to_15_torture(self) -> None:
        assert pack_4ch_pcm16([], []) == b""
        with pytest.raises(ValueError):
            pack_4ch_pcm16([(0.0, 0.0)], [])

        pcm = pack_4ch_pcm16(
            [(float("nan"), 10.0), (-10.0, float("inf"))],
            [(1.0, -1.0), (float("nan"), float("-inf"))],
            speaker_passthrough_gain=1.0,
        )
        assert struct.unpack("<8h", pcm) == (0, 32767, 32767, -32767, -32767, 0, 0, 0)

        # BT TLV 0x12 length checks, decimation accuracy, and int8 saturation [-128..127]
        for bad_len in (0, 1, 511, 513):
            with pytest.raises(ValueError, match="512"):
                encode_bt_haptics_tlv([(0.0, 0.0)] * bad_len)

        frames_512: list[tuple[float, float]] = []
        for bucket in range(32):
            if bucket == 0:
                frames_512.extend([(5.0, -5.0)] * 16)
            elif bucket == 1:
                frames_512.extend([(float("nan"), float("inf"))] * 16)
            else:
                val = (bucket - 16) / 16.0
                frames_512.extend([(val, -val)] * 16)
        tlv = encode_bt_haptics_tlv(frames_512)
        assert len(tlv) == 64
        samples = [struct.unpack_from("<2b", tlv, i * 2) for i in range(32)]
        assert samples[0] == (127, -127)
        assert samples[1] == (0, 0)
        assert all(-128 <= l_s <= 127 and -128 <= r_s <= 127 for l_s, r_s in samples)

        # resample_16_to_15 length checks, constant preservation, and non-finite safety
        for bad_len in (0, 511, 513):
            with pytest.raises(ValueError, match="512"):
                resample_16_to_15([(0.0, 0.0)] * bad_len)

        const_out = resample_16_to_15([(0.42, -0.73)] * 512)
        assert len(const_out) == 480
        assert all(
            l_v == pytest.approx(0.42) and r_v == pytest.approx(-0.73) for l_v, r_v in const_out
        )

        nonfinite_512 = [(float("inf"), float("-inf"))] * 256 + [(float("nan"), 0.5)] * 256
        res_nf = resample_16_to_15(nonfinite_512)
        assert len(res_nf) == 480
        assert all(math.isfinite(l_v) and math.isfinite(r_v) for l_v, r_v in res_nf)
        assert haptics.BT_HAPTICS_DECIMATION == 16


# =============================================================================
# 3. audio/playback.py
# =============================================================================


@pytest.mark.unit
class TestTorturePlayback:
    def test_windows_build_and_loopback_capability_matrix(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_build = get_windows_build_number()
        if sys.platform == "win32":
            assert real_build > 0
            cap_default = detect_loopback_capability()
            assert cap_default.os_build == real_build

        monkeypatch.setattr(sys, "platform", "linux")
        assert get_windows_build_number() == 0
        cap_linux = detect_loopback_capability()
        assert cap_linux.mode == "unavailable" and cap_linux.process_loopback_supported is False

        assert detect_loopback_capability(os_build=-5).mode == "unavailable"
        assert detect_loopback_capability(os_build=20347).mode == "system_loopback_fallback"
        assert detect_loopback_capability(os_build=20348).mode == "process_loopback"

    def test_decode_base64_audio_all_formats_and_corrupt_inputs(self) -> None:
        # Empty / whitespace
        for empty in ("", "   \r\n\t "):
            with pytest.raises(ValueError, match="Empty"):
                decode_base64_audio(empty)

        # Invalid limits / sample rate
        valid_pcm_b64 = base64.b64encode(b"\x00\x00\x00\x00").decode("ascii")
        with pytest.raises(ValueError):
            decode_base64_audio(valid_pcm_b64, max_bytes=0)
        with pytest.raises(ValueError):
            decode_base64_audio(valid_pcm_b64, default_sample_rate=0)

        # Hits decoded size check (passes encoded pre-check, fails len(raw) > max_bytes)
        with pytest.raises(ValueError, match="Decoded audio payload exceeds"):
            decode_base64_audio(base64.b64encode(b"\x00" * 8).decode("ascii"), max_bytes=4)

        # Raw PCM < 1 frame (2 bytes < 4 bytes stereo 16-bit) -> empty stereo_frames
        tiny = decode_base64_audio(base64.b64encode(b"\x01\x02").decode("ascii"))
        assert tiny.stereo_frames == ()

        # Raw PCM with trailing partial frame (7 bytes -> 1 frame = 4 bytes)
        odd_pcm = decode_base64_audio(
            base64.b64encode(struct.pack("<2h", 16384, -32768) + b"\xaa\xbb\xcc").decode("ascii"),
            default_sample_rate=44_100,
        )
        assert odd_pcm.sample_rate == 44_100
        assert len(odd_pcm.stereo_frames) == 1
        assert odd_pcm.stereo_frames[0] == pytest.approx((0.5, -1.0), abs=1e-4)

        # Stereo 8-bit, 16-bit, 24-bit WAV
        for bits, payload, expected in [
            (8, bytes([0, 255]), (-1.0, 127 / 128.0)),
            (16, struct.pack("<2h", -32768, 32767), (-1.0, 32767 / 32768.0)),
            (
                24,
                (-8_388_608).to_bytes(3, "little", signed=True)
                + (8_388_607).to_bytes(3, "little", signed=True),
                (-1.0, 8_388_607 / 8_388_608.0),
            ),
        ]:
            raw_wav = _make_raw_wav(channels=2, bits_per_sample=bits, data=payload)
            dec = decode_base64_audio(base64.b64encode(raw_wav).decode("ascii"))
            assert dec.channels == 2 and len(dec.stereo_frames) == 1
            assert dec.stereo_frames[0] == pytest.approx(expected, abs=1e-5)

        # Unsupported bit depth (32-bit PCM)
        wav32 = _make_raw_wav(channels=2, bits_per_sample=32, data=b"\x00" * 8)
        with pytest.raises(ValueError, match="8/16/24-bit"):
            decode_base64_audio(base64.b64encode(wav32).decode("ascii"))

        # Unsupported channel count (4-ch WAV)
        wav4ch = _make_raw_wav(channels=4, bits_per_sample=16, data=b"\x00" * 8)
        with pytest.raises(ValueError, match="mono or stereo"):
            decode_base64_audio(base64.b64encode(wav4ch).decode("ascii"))

        # Unsupported codec tags (IEEE float=3, A-law=6, extensible=0xFFFE)
        for tag in (3, 6, 0xFFFE):
            bad_codec = _make_raw_wav(fmt_tag=tag, channels=2, bits_per_sample=16, data=b"\x00" * 8)
            with pytest.raises(ValueError, match="Invalid WAV"):
                decode_base64_audio(base64.b64encode(bad_codec).decode("ascii"))

        # Truncated WAV container (RIFF..WAVE with cut-off fmt chunk)
        trunc = b"RIFF\x20\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00"
        with pytest.raises(ValueError, match="Invalid WAV"):
            decode_base64_audio(base64.b64encode(trunc).decode("ascii"))

        # Regression: WAV with sample_rate=0 must be rejected!
        wav_sr0 = _make_raw_wav(channels=1, sample_rate=0, bits_per_sample=16, data=b"\x00\x00")
        with pytest.raises(ValueError, match="sample rate"):
            decode_base64_audio(base64.b64encode(wav_sr0).decode("ascii"))

        # Crafted WAV claiming huge data size with tiny actual body doesn't OOM
        huge_hdr = _make_raw_wav(
            channels=1, sample_rate=48_000, bits_per_sample=16, data=b"\x00\x00\x00\x40",
            data_size_override=0x7FFF_FFF0,
        )
        dec_huge = decode_base64_audio(base64.b64encode(huge_hdr).decode("ascii"))
        assert len(dec_huge.stereo_frames) == 2

    def test_winmm_device_enumeration_mocked_and_platform_guard(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _is_dualsense_audio_name("Speakers (DualSense Wireless Controller)") is True
        assert _is_dualsense_audio_name("Headset Earphone (Wireless Controller)") is True
        assert _is_dualsense_audio_name("Realtek High Definition Audio") is False

        # Non-Windows returns []
        monkeypatch.setattr(sys, "platform", "linux")
        assert enumerate_winmm_audio_devices() == []
        monkeypatch.setattr(sys, "platform", "win32")

        class _FakeWinmm:
            def waveOutGetNumDevs(self) -> int:
                return 3

            def waveOutGetDevCapsW(self, dev_id: int, caps_ptr: Any, _sz: int) -> int:
                if dev_id == 1:
                    return 2  # MMSYSERR_BADDEVICEID -> skipped
                caps = caps_ptr._obj
                caps.szPname = "Speakers (DualSense)" if dev_id == 0 else "Realtek Audio"
                caps.wChannels = 4 if dev_id == 0 else 2
                return 0

            def waveInGetNumDevs(self) -> int:
                return 2

            def waveInGetDevCapsW(self, dev_id: int, caps_ptr: Any, _sz: int) -> int:
                if dev_id == 1:
                    return 2
                caps = caps_ptr._obj
                caps.szPname = "Mic (Wireless Controller)"
                caps.wChannels = 1
                return 0

        monkeypatch.setattr(playback, "_load_winmm", lambda: _FakeWinmm())
        eps = enumerate_winmm_audio_devices()
        assert len(eps) == 3
        assert eps[0].direction == "output" and eps[0].is_dualsense is True and eps[0].channels == 4
        assert eps[1].direction == "output" and eps[1].is_dualsense is False
        assert eps[2].direction == "input" and eps[2].is_dualsense is True

        # Real Win32 read-only enumeration smoke check
        monkeypatch.undo()
        if sys.platform == "win32":
            real_eps = enumerate_winmm_audio_devices()
            assert isinstance(real_eps, list)

    def test_build_wave_format_extensible_4ch_boundaries(self) -> None:
        for sr in (44_100, 48_000, 96_000):
            hdr = build_wave_format_extensible_4ch(sr)
            assert len(hdr) == 40
            tag, ch, got_sr, avg_bps, align, bits, cb, valid, mask = struct.unpack_from(
                "<HHIIHHHHI", hdr, 0
            )
            assert tag == 0xFFFE and ch == 4 and got_sr == sr and align == 8
            assert avg_bps == sr * 8 and bits == 16 and cb == 22 and valid == 16 and mask == 0x0033
            assert hdr[24:] == KSDATAFORMAT_SUBTYPE_PCM.to_bytes()

        with pytest.raises(ValueError):
            build_wave_format_extensible_4ch(0)
        with pytest.raises(ValueError):
            build_wave_format_extensible_4ch(-48_000)
        with pytest.raises(ValueError):
            build_wave_format_extensible_4ch(0x3000_0000)


# =============================================================================
# 4. audio/wasapi_com.py
# =============================================================================


@pytest.mark.unit
class TestTortureWasapiCom:
    def test_vtable_func_real_memory_null_guards_and_com_release(self) -> None:
        # Null COM pointer & negative slot
        with pytest.raises(OSError, match="Null COM interface"):
            _vtable_func(0, 2, wintypes.ULONG)
        with pytest.raises(OSError, match="Invalid COM vtable slot"):
            _vtable_func(0x1000, -1, wintypes.ULONG)

        # COM object whose vtable pointer is NULL
        null_vtable_obj = ctypes.c_void_p(0)
        with pytest.raises(OSError, match="Null COM vtable pointer"):
            _vtable_func(ctypes.addressof(null_vtable_obj), 2, wintypes.ULONG)

        # Real in-memory vtable with a NULL slot (slot 1) and a real callback (slot 2 = Release)
        released: list[int] = []
        rel_cb_type = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)

        def _fake_release(self_ptr: int) -> int:
            released.append(int(self_ptr))
            return 0

        fake_rel_cb = rel_cb_type(_fake_release)
        vtable = (ctypes.c_void_p * 4)(0, 0, ctypes.cast(fake_rel_cb, ctypes.c_void_p).value, 0)
        com_obj = ctypes.c_void_p(ctypes.addressof(vtable))
        com_addr = ctypes.addressof(com_obj)

        with pytest.raises(OSError, match="Null COM vtable slot 1"):
            _vtable_func(com_addr, 1, wintypes.ULONG)

        # com_release on None/0 is no-op; valid COM object calls slot 2; broken vtable logs safely
        com_release(None)
        com_release(0)
        com_release(com_addr)
        assert released == [com_addr]
        com_release(ctypes.addressof(null_vtable_obj))  # must not raise

        # Real Win32 ole32 + kernel32 binding hygiene
        if sys.platform == "win32":
            ole32 = wasapi_com._load_ole32()
            assert ole32.CoUninitialize.restype is None
            assert ole32.CoTaskMemFree.restype is None
            k32 = wasapi_com._bind_kernel32_events()
            assert k32.CreateEventW.restype == ctypes.c_void_p

    def test_read_prop_string_and_describe_imm_device_partial_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cleared: list[int] = []
        freed: list[int] = []
        released: list[int] = []

        class _FakeOle:
            def PropVariantClear(self, pv_ptr: Any) -> int:
                cleared.append(1)
                return 0

            def CoTaskMemFree(self, ptr: Any) -> None:
                freed.append(int(ptr.value if hasattr(ptr, "value") else ptr))

        ep_buf = ctypes.create_unicode_buffer("{ep-1}")
        friendly_buf = ctypes.create_unicode_buffer("DualSense Audio")
        inst_generic = ctypes.create_unicode_buffer(r"SWD\MMDEVAPI\GENERIC")
        inst_ds = ctypes.create_unicode_buffer(r"USB\VID_054C&PID_0DF2\EDGE")

        state: dict[str, Any] = {
            "get_id_hr": 0,
            "get_id_ptr": ctypes.addressof(ep_buf),
            "open_store_hr": 0,
            "open_store_ptr": 0x200,
            "props": {},
        }

        def _fake_vtable(ptr: int, slot: int, _restype: Any, *_argtypes: Any) -> Any:
            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    released.append(self_ptr)
                    return 0
                if self_ptr == 0x100 and slot == 5:  # GetId
                    if state["get_id_hr"] >= 0:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            state["get_id_ptr"]
                        )
                    return int(state["get_id_hr"])
                if self_ptr == 0x100 and slot == 4:  # OpenPropertyStore
                    if state["open_store_hr"] >= 0:
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            state["open_store_ptr"]
                        )
                    return int(state["open_store_hr"])
                if self_ptr == 0x200 and slot == 5:  # IPropertyStore::GetValue
                    pkey = ctypes.cast(args[0], ctypes.POINTER(wasapi_com.PropertyKey)).contents
                    pv = ctypes.cast(args[1], ctypes.POINTER(PropVariant)).contents
                    key_sig = (pkey.fmtid.to_bytes(), int(pkey.pid))
                    hr, vt, pval = state["props"].get(key_sig, (E_FAIL, 0, 0))
                    pv.vt = vt
                    pv.pwszVal = pval
                    return int(hr)
                return E_FAIL

            return _call

        monkeypatch.setattr(wasapi_com, "_vtable_func", _fake_vtable)
        ole = _FakeOle()

        # 1. _read_prop_string: bad vt, null ptr, negative HR all call PropVariantClear & return ""
        key_friendly = (
            PKEY_DEVICE_FRIENDLY_NAME.fmtid.to_bytes(),
            int(PKEY_DEVICE_FRIENDLY_NAME.pid),
        )
        key_mm = (PKEY_MMDEVICE_INSTANCE_ID.fmtid.to_bytes(), int(PKEY_MMDEVICE_INSTANCE_ID.pid))
        key_if = (
            PKEY_MMDEVICE_INTERFACE_PATH.fmtid.to_bytes(),
            int(PKEY_MMDEVICE_INTERFACE_PATH.pid),
        )
        key_dev = (PKEY_DEVICE_INSTANCE_ID.fmtid.to_bytes(), int(PKEY_DEVICE_INSTANCE_ID.pid))

        state["props"][key_friendly] = (0, 19, ctypes.addressof(friendly_buf))  # VT_UI4
        assert _read_prop_string(ole, 0x200, PKEY_DEVICE_FRIENDLY_NAME) == ""
        state["props"][key_friendly] = (0, VT_LPWSTR, 0)  # null ptr
        assert _read_prop_string(ole, 0x200, PKEY_DEVICE_FRIENDLY_NAME) == ""
        state["props"][key_friendly] = (E_FAIL, VT_LPWSTR, ctypes.addressof(friendly_buf))
        assert _read_prop_string(ole, 0x200, PKEY_DEVICE_FRIENDLY_NAME) == ""
        assert len(cleared) == 3

        # 2. _describe_imm_device: 1st pkey non-DS, 2nd pkey DS -> breaks on DS match!
        state["props"] = {
            key_friendly: (0, VT_LPWSTR, ctypes.addressof(friendly_buf)),
            key_mm: (0, VT_LPWSTR, ctypes.addressof(inst_generic)),
            key_if: (0, VT_LPWSTR, ctypes.addressof(inst_ds)),
            key_dev: (E_FAIL, 0, 0),
        }
        desc = _describe_imm_device(ole, 0x100)
        assert desc.endpoint_id == "{ep-1}"
        assert desc.friendly_name == "DualSense Audio"
        assert desc.is_dualsense is True
        assert "0DF2" in desc.instance_id
        assert len(freed) == 1 and 0x200 in released

        # 3. Partial error: GetId fails, OpenPropertyStore succeeds with non-DS instance
        state["get_id_hr"] = E_FAIL
        state["props"] = {
            key_friendly: (0, VT_LPWSTR, ctypes.addressof(friendly_buf)),
            key_mm: (0, VT_LPWSTR, ctypes.addressof(inst_generic)),
        }
        desc2 = _describe_imm_device(ole, 0x100)
        assert desc2.endpoint_id == "" and desc2.is_dualsense is False
        assert desc2.instance_id == r"SWD\MMDEVAPI\GENERIC"

        # 4. Partial error: GetId succeeds, OpenPropertyStore fails
        state["get_id_hr"] = 0
        state["open_store_hr"] = E_FAIL
        desc3 = _describe_imm_device(ole, 0x100)
        assert desc3.endpoint_id == "{ep-1}"
        assert desc3.friendly_name == "" and desc3.instance_id == ""

    def test_com_helper_error_paths_and_mmcss_guards(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # _create_device_enumerator error paths
        class _BadOle:
            def __init__(self, hr: int, ptr: int) -> None:
                self.hr = hr
                self.ptr = ptr

            def CoCreateInstance(self, *_args: Any) -> int:
                out_p = _args[-1]
                ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = self.ptr
                return self.hr

        with pytest.raises(OSError, match="CoCreateInstance"):
            _create_device_enumerator(_BadOle(E_FAIL, 0))
        with pytest.raises(OSError, match="CoCreateInstance"):
            _create_device_enumerator(_BadOle(0, 0))
        assert _create_device_enumerator(_BadOle(0, 0x555)) == 0x555

        # _activate_audio_client / _get_audio_service / _init_wasapi_client error paths
        hr_out = [E_FAIL, 0]

        def _fake_vt(_ptr: int, _slot: int, _res: Any, *_args: Any) -> Any:
            def _call(_self: int, *args: Any) -> int:
                if args and isinstance(args[-1], ctypes._Pointer):
                    pass
                return hr_out[0]

            return _call

        monkeypatch.setattr(wasapi_com, "_vtable_func", _fake_vt)
        with pytest.raises(OSError, match="Activate"):
            _activate_audio_client(0x1)
        with pytest.raises(OSError, match="GetService"):
            _get_audio_service(0x1, wasapi_com.IID_IAUDIO_RENDER_CLIENT)
        with pytest.raises(OSError, match="Initialize"):
            _init_wasapi_client(0x1, 0, None)

        # Zero out-pointer even with S_OK
        hr_out[0] = 0
        with pytest.raises(OSError, match="Activate"):
            _activate_audio_client(0x1)
        with pytest.raises(OSError, match="GetService"):
            _get_audio_service(0x1, wasapi_com.IID_IAUDIO_RENDER_CLIENT)

        # MMCSS enter/leave: non-win32, success, null handle, OSError
        monkeypatch.setattr(sys, "platform", "linux")
        assert enter_pro_audio_mmcss() is None
        leave_pro_audio_mmcss(123)
        monkeypatch.setattr(sys, "platform", "win32")
        leave_pro_audio_mmcss(None)
        leave_pro_audio_mmcss(0)

        reverted: list[int] = []

        class _FakeFn:
            def __init__(self, fn: Any) -> None:
                self._fn = fn
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, *args: Any) -> Any:
                return self._fn(*args)

        class _FakeAvrt:
            def __init__(self, ret: int, boom: bool = False) -> None:
                def _set(_name: str, _idx: Any) -> int:
                    if boom:
                        raise OSError("avrt fail")
                    return ret

                def _rev(h: int) -> bool:
                    if boom:
                        raise OSError("revert fail")
                    reverted.append(h)
                    return True

                self.AvSetMmThreadCharacteristicsW = _FakeFn(_set)
                self.AvRevertMmThreadCharacteristics = _FakeFn(_rev)

        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeAvrt(0x999))
        assert enter_pro_audio_mmcss() == 0x999
        leave_pro_audio_mmcss(0x999)
        assert reverted == [0x999]

        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeAvrt(0))
        assert enter_pro_audio_mmcss() is None

        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeAvrt(0, boom=True))
        assert enter_pro_audio_mmcss() is None
        leave_pro_audio_mmcss(0x999)  # catches OSError safely

    def test_inspect_render_mix_format_and_guid_and_capture_format(self) -> None:
        g = make_guid(1, 2, 3, (4, 5, 6, 7, 8, 9, 10, 11))
        assert len(g.to_bytes()) == 16
        assert is_dualsense_instance_id("vid_054c&pid_0ce6") is True
        assert is_dualsense_instance_id("VID_054C&PID_0DF2") is True
        assert is_dualsense_instance_id("VID_045E&PID_028E") is False

        for ch in (1, 2, 6, 8):
            cap_fmt = build_capture_float32_format(48_000, ch)
            assert cap_fmt.nChannels == ch and cap_fmt.nBlockAlign == ch * 4

        # Reject < 4ch
        for ch in (0, 1, 2, 3):
            wfx_lt4 = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, ch, 48_000, 0, 0, 32, 0)
            with pytest.raises(ValueError, match=">= 4 channels"):
                inspect_render_mix_format(wfx_lt4)

        # Regression: 0 sample rate must raise ValueError
        with pytest.raises(ValueError, match="sample rate"):
            inspect_render_mix_format(WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 0, 0, 16, 32, 0))

        # Unsupported bit depths & format tags/subtypes
        with pytest.raises(ValueError, match="IEEE float bit depth"):
            inspect_render_mix_format(WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 0, 32, 64, 0))
        with pytest.raises(ValueError, match="PCM bit depth"):
            inspect_render_mix_format(WaveFormatEx(WAVE_FORMAT_PCM, 4, 48_000, 0, 12, 24, 0))
        ext_wfx = WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 0, 16, 32, 22)
        with pytest.raises(ValueError, match="Unsupported DualSense"):
            inspect_render_mix_format(ext_wfx, None)
        with pytest.raises(ValueError, match="Unsupported DualSense"):
            inspect_render_mix_format(ext_wfx, b"\xff" * 16)
        with pytest.raises(ValueError, match="Unsupported DualSense"):
            inspect_render_mix_format(WaveFormatEx(0x0006, 4, 48_000, 0, 8, 16, 0))

        # Valid 4ch/6ch IEEE_FLOAT & PCM16
        f6 = inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 6, 96_000, 0, 24, 32, 0)
        )
        assert f6 == WasapiRenderFormat(6, 96_000, 32, "float32")
        p4 = inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 44_100, 0, 8, 16, 22),
            KSDATAFORMAT_SUBTYPE_PCM.to_bytes(),
        )
        assert p4 == WasapiRenderFormat(4, 44_100, 16, "pcm16")

    def test_enumerate_wasapi_render_endpoints_all_branches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Non-win32
        monkeypatch.setattr(sys, "platform", "linux")
        assert enumerate_wasapi_render_endpoints() == []
        monkeypatch.setattr(sys, "platform", "win32")

        events: list[str] = []
        cfg: dict[str, Any] = {
            "co_init_hr": 0,
            "co_create_hr": 0,
            "enum_hr": 0,
            "coll_ptr": 0x20,
            "count_hr": 0,
            "count": 0,
            "items": [],
        }

        class _FakeOle:
            def CoInitializeEx(self, _r: Any, _f: int) -> int:
                return int(cfg["co_init_hr"])

            def CoUninitialize(self) -> None:
                events.append("CoUninitialize")

            def CoCreateInstance(self, *_args: Any) -> int:
                if cfg["co_create_hr"] >= 0:
                    ctypes.cast(_args[-1], ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x10
                return int(cfg["co_create_hr"])

        def _fake_vtable(ptr: int, slot: int, _res: Any, *_args: Any) -> Any:
            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    events.append(f"Release:{self_ptr}")
                    return 0
                if self_ptr == 0x10 and slot == 3:  # EnumAudioEndpoints
                    if cfg["enum_hr"] >= 0:
                        ctypes.cast(args[2], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            cfg["coll_ptr"]
                        )
                    return int(cfg["enum_hr"])
                if self_ptr == 0x20 and slot == 3:  # GetCount
                    if cfg["count_hr"] >= 0:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = cfg[
                            "count"
                        ]
                    return int(cfg["count_hr"])
                if self_ptr == 0x20 and slot == 4:  # Item
                    idx = int(args[0])
                    hr, dev_p = cfg["items"][idx]
                    if hr >= 0:
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_p
                    return int(hr)
                return E_FAIL

            return _call

        monkeypatch.setattr(wasapi_com, "_load_ole32", lambda: _FakeOle())
        monkeypatch.setattr(wasapi_com, "_vtable_func", _fake_vtable)
        monkeypatch.setattr(
            wasapi_com,
            "_describe_imm_device",
            lambda _ole, dev: WasapiEndpointDescriptor(
                f"ep-{dev}",
                "DualSense" if dev == 0x31 else "Realtek",
                "VID_054C&PID_0CE6" if dev == 0x31 else "HDAUDIO",
                dev == 0x31,
            ),
        )

        # 1. CoCreateInstance fails -> OSError & CoUninitialize
        events.clear()
        cfg["co_create_hr"] = E_FAIL
        with pytest.raises(OSError, match="CoCreateInstance"):
            enumerate_wasapi_render_endpoints()
        assert events == ["CoUninitialize"]

        # 2. EnumAudioEndpoints negative HR -> []
        events.clear()
        cfg.update({"co_create_hr": 0, "enum_hr": E_FAIL})
        assert enumerate_wasapi_render_endpoints() == []
        assert events == ["Release:16", "CoUninitialize"]

        # 3. EnumAudioEndpoints null collection -> []
        events.clear()
        cfg.update({"enum_hr": 0, "coll_ptr": 0})
        assert enumerate_wasapi_render_endpoints() == []
        assert events == ["Release:16", "CoUninitialize"]

        # 4. GetCount fails -> []
        events.clear()
        cfg.update({"coll_ptr": 0x20, "count_hr": E_FAIL})
        assert enumerate_wasapi_render_endpoints() == []
        assert events == ["Release:32", "Release:16", "CoUninitialize"]

        # 5. 0 devices -> []
        events.clear()
        cfg.update({"count_hr": 0, "count": 0})
        assert enumerate_wasapi_render_endpoints() == []
        assert events == ["Release:32", "Release:16", "CoUninitialize"]

        # 6. Mixed Sony + non-Sony + failing Item + RPC_E_CHANGED_MODE (no CoUninitialize!)
        events.clear()
        cfg.update({
            "co_init_hr": RPC_E_CHANGED_MODE,
            "count": 3,
            "items": [(0, 0x31), (E_FAIL, 0), (0, 0x32)],
        })
        eps = enumerate_wasapi_render_endpoints()
        assert len(eps) == 2
        assert eps[0].is_dualsense is True and eps[1].is_dualsense is False
        assert "CoUninitialize" not in events
        assert "Release:49" in events and "Release:50" in events


# =============================================================================
# 5. audio/wasapi_ctypes.py
# =============================================================================


@pytest.mark.unit
class TestTortureWasapiCtypes:
    def test_clamps_pack_render_frames_and_unpack_capture(self) -> None:
        assert _clamp_f32(float("nan")) == 0.0
        assert _clamp_f32(float("inf")) == 0.0
        assert _clamp_f32(2.0) == 1.0
        assert _clamp_f32(-2.0) == -1.0
        assert _clamp_i16(float("nan")) == 0
        assert _clamp_i16(2.0) == 32767
        assert _clamp_i16(-2.0) == -32767

        f32_4 = WasapiRenderFormat(4, 48_000, 32, "float32")
        f32_6 = WasapiRenderFormat(6, 48_000, 32, "float32")
        pcm_4 = WasapiRenderFormat(4, 48_000, 16, "pcm16")
        bad_2 = WasapiRenderFormat(2, 48_000, 32, "float32")

        assert pack_render_frames([], [], f32_4) == b""
        assert pack_render_frames([(0.5, -0.5)], [], pcm_4) == b""
        with pytest.raises(ValueError, match=">= 4"):
            pack_render_frames([(0.1, 0.2)], [(0.3, 0.4)], bad_2)

        # 6-ch float32 leaves channels 4..5 zero-padded
        raw6 = pack_render_frames([(0.5, -0.5)], [(0.25, -0.75)], f32_6, speaker_gain=1.0)
        assert len(raw6) == 24
        assert struct.unpack("<6f", raw6) == pytest.approx((0.5, -0.5, 0.25, -0.75, 0.0, 0.0))

        # Clipping & NaN speaker_gain on PCM16
        raw_i16 = pack_render_frames([(2.0, -2.0)], [(2.0, -2.0)], pcm_4, speaker_gain=1.0)
        assert struct.unpack("<4h", raw_i16) == (32767, -32767, 32767, -32767)
        raw_nan_gain = pack_render_frames(
            [(0.5, -0.5)], [(0.5, -0.5)], f32_4, speaker_gain=float("nan")
        )
        assert struct.unpack("<4f", raw_nan_gain) == pytest.approx((0.0, 0.0, 0.5, -0.5))

        # Unpack capture with empty, short, and trailing partial bytes
        assert unpack_capture_float32_stereo(b"") == []
        assert unpack_capture_float32_stereo(b"\x00" * 7) == []
        raw_cap = struct.pack("<2f", 0.5, -0.25) + b"\xff\xee\xdd"
        unpacked = unpack_capture_float32_stereo(raw_cap)
        assert len(unpacked) == 1 and unpacked[0] == pytest.approx((0.5, -0.25))

    def test_extract_mix_format_error_paths(self, monkeypatch: pytest.MonkeyPatch) -> None:
        freed: list[int] = []

        class _Ole:
            def CoTaskMemFree(self, ptr: Any) -> None:
                freed.append(int(ptr.value if hasattr(ptr, "value") else ptr))

        ext_short = WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 0, 16, 32, 0)
        ext_good = WaveFormatExtensible(
            Format=WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22),
            wValidBitsPerSample=32,
            dwChannelMask=0x0033,
            SubFormat=KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
        )
        state = {"hr": E_FAIL, "ptr": 0}

        def _vt(_p: int, _slot: int, _r: Any, *_a: Any) -> Any:
            def _call(_s: int, out_p: Any) -> int:
                ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = state["ptr"]
                return int(state["hr"])

            return _call

        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt)
        with pytest.raises(OSError, match="GetMixFormat"):
            _extract_mix_format(0x1, _Ole())
        state["hr"] = 0
        with pytest.raises(OSError, match="GetMixFormat"):
            _extract_mix_format(0x1, _Ole())

        # Valid WAVE_FORMAT_EXTENSIBLE with cbSize=22 succeeds
        state["ptr"] = ctypes.addressof(ext_good)
        mptr, good_fmt = _extract_mix_format(0x1, _Ole())
        assert mptr == ctypes.addressof(ext_good) and good_fmt.sample_format == "float32"

        # WAVE_FORMAT_EXTENSIBLE with cbSize < 22 -> ValueError & CoTaskMemFree called!
        state["ptr"] = ctypes.addressof(ext_short)
        with pytest.raises(ValueError):
            _extract_mix_format(0x1, _Ole())
        assert freed == [ctypes.addressof(ext_short)]

    @pytest.mark.parametrize(
        "fail_step",
        [
            "co_create",
            "pick_device",
            "activate",
            "init_client",
            "create_event",
            "set_event",
            "get_service",
            "start",
        ],
    )
    def test_loopback_capture_open_failures_release_com_before_couninitialize(
        self, monkeypatch: pytest.MonkeyPatch, fail_step: str
    ) -> None:
        events: list[str] = []
        enum_ptr, dev_ptr, client_ptr, cap_ptr = 0x11, 0x12, 0x13, 0x14

        class _Ole:
            def CoInitializeEx(self, _r: Any, _f: int) -> int:
                return 0

            def CoUninitialize(self) -> None:
                events.append("CoUninitialize")

            def CoCreateInstance(self, *_args: Any) -> int:
                if fail_step == "co_create":
                    return E_FAIL
                ctypes.cast(_args[-1], ctypes.POINTER(ctypes.c_void_p)).contents.value = enum_ptr
                return 0

        class _K32:
            def CreateEventW(self, *_a: Any) -> int:
                return 0 if fail_step == "create_event" else 0x77

            def WaitForSingleObject(self, _h: int, _ms: int) -> int:
                return 0

            def CloseHandle(self, _h: int) -> bool:
                events.append("CloseHandle")
                return True

        def _vt(ptr: int, slot: int, _res: Any, *_args: Any) -> Any:
            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    events.append(f"Release:{self_ptr}")
                    return 0
                if self_ptr == enum_ptr and slot == 4:
                    if fail_step == "pick_device":
                        return E_FAIL
                    ctypes.cast(args[2], ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_ptr
                    return 0
                if self_ptr == dev_ptr and slot == 3:
                    if fail_step == "activate":
                        return E_FAIL
                    out_p = ctypes.cast(args[3], ctypes.POINTER(ctypes.c_void_p))
                    out_p.contents.value = client_ptr
                    return 0
                if self_ptr == client_ptr:
                    if slot == 3:
                        return E_FAIL if fail_step == "init_client" else 0
                    if slot == 13:
                        return E_FAIL if fail_step == "set_event" else 0
                    if slot == 14:
                        if fail_step == "get_service":
                            return E_FAIL
                        out_p = ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p))
                        out_p.contents.value = cap_ptr
                        return 0
                    if slot == 10:
                        return E_FAIL if fail_step == "start" else 0
                    if slot == 11:
                        return 0
                return E_FAIL

            return _call

        monkeypatch.setattr(wasapi_com, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_load_ole32", lambda: _Ole())
        monkeypatch.setattr(wasapi_ctypes, "_bind_kernel32_events", lambda: _K32())
        monkeypatch.setattr(
            wasapi_ctypes,
            "_describe_imm_device",
            lambda _o, _d: WasapiEndpointDescriptor("ep-spk", "Speakers", "HDAUDIO", False),
        )
        monkeypatch.setattr(wasapi_ctypes, "enumerate_wasapi_render_endpoints", lambda: [])

        cap = Win32WasapiLoopbackCapture()
        with pytest.raises(OSError):
            cap.open()
        assert "CoUninitialize" in events
        uninit_idx = events.index("CoUninitialize")
        for idx, ev in enumerate(events):
            if ev.startswith("Release:"):
                assert idx < uninit_idx, f"{ev} happened AFTER CoUninitialize: {events}"

    def test_loopback_capture_fallback_picker_read_errors_and_double_close(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events: list[str] = []
        enum_ptr, def_dev, alt_dev, client_ptr, cap_ptr = 0x21, 0x22, 0x23, 0x24, 0x25
        pcm_buf = ctypes.create_string_buffer(struct.pack("<2f", 0.5, -0.25))

        class _Ole:
            def CoInitializeEx(self, _r: Any, _f: int) -> int:
                return 0

            def CoUninitialize(self) -> None:
                events.append("CoUninitialize")

            def CoCreateInstance(self, *_args: Any) -> int:
                ctypes.cast(_args[-1], ctypes.POINTER(ctypes.c_void_p)).contents.value = enum_ptr
                return 0

        class _K32:
            def CreateEventW(self, *_a: Any) -> int:
                return 0x88

            def WaitForSingleObject(self, _h: int, _ms: int) -> int:
                return 0

            def CloseHandle(self, _h: int) -> bool:
                events.append("CloseHandle")
                return True

        pkt_queue: list[tuple[int, int, int, int, int]] = []  # (next_hr, get_hr, rel_hr, n, flags)
        stop_boom = False

        def _vt(ptr: int, slot: int, _res: Any, *_args: Any) -> Any:
            if stop_boom and ptr == client_ptr and slot == 11:
                raise OSError("Stop failed")

            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    events.append(f"Release:{self_ptr}")
                    return 0
                if self_ptr == enum_ptr and slot == 4:
                    ctypes.cast(args[2], ctypes.POINTER(ctypes.c_void_p)).contents.value = def_dev
                    return 0
                if self_ptr == enum_ptr and slot == 5:
                    if args[0] == "ep-broken":
                        return E_FAIL
                    ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = alt_dev
                    return 0
                if self_ptr == alt_dev and slot == 3:
                    out_p = ctypes.cast(args[3], ctypes.POINTER(ctypes.c_void_p))
                    out_p.contents.value = client_ptr
                    return 0
                if self_ptr == client_ptr:
                    if slot in (3, 10, 11, 13):
                        return 0
                    if slot == 14:
                        out_p = ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p))
                        out_p.contents.value = cap_ptr
                        return 0
                if self_ptr == cap_ptr:
                    if slot == 5:  # GetNextPacketSize
                        if not pkt_queue:
                            ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = 0
                            return 0
                        next_hr, _, _, n, _ = pkt_queue[0]
                        sz_p = ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint))
                        sz_p.contents.value = max(1, n)
                        return next_hr
                    if slot == 3:  # GetBuffer
                        _, get_hr, _, n, flags = pkt_queue[0]
                        if get_hr < 0:
                            pkt_queue.pop(0)
                            return get_hr
                        ptr_val = ctypes.addressof(pcm_buf) if (flags == 0 and n > 0) else 0
                        data_p = ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p))
                        data_p.contents.value = ptr_val
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_uint)).contents.value = n
                        ctypes.cast(args[2], ctypes.POINTER(ctypes.c_uint32)).contents.value = flags
                        return 0
                    if slot == 4:  # ReleaseBuffer
                        _, _, rel_hr, _, _ = pkt_queue.pop(0)
                        return rel_hr
                return 0

            return _call

        monkeypatch.setattr(wasapi_com, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_load_ole32", lambda: _Ole())
        monkeypatch.setattr(wasapi_ctypes, "_bind_kernel32_events", lambda: _K32())
        # Default endpoint is DualSense -> must be rejected & released, falling back to non-DS alt!
        ds_desc = WasapiEndpointDescriptor("ep-ds", "DualSense", "VID_054C&PID_0CE6", True)
        monkeypatch.setattr(wasapi_ctypes, "_describe_imm_device", lambda _o, _d: ds_desc)
        monkeypatch.setattr(
            wasapi_ctypes,
            "enumerate_wasapi_render_endpoints",
            lambda: [
                ds_desc,
                WasapiEndpointDescriptor("ep-broken", "Broken Alt", "HDAUDIO", False),
                WasapiEndpointDescriptor("ep-alt", "Realtek Alt", "HDAUDIO", False),
            ],
        )

        cap = Win32WasapiLoopbackCapture()
        # Read before open -> []
        assert cap.read_stereo_frames() == []
        cap._drain_packet(None, None, [])  # no-op when _capture is None

        cap.open()
        assert cap.endpoint_name == "Realtek Alt"
        assert f"Release:{def_dev}" in events

        # Normal packet + silent packet + empty (n=0) packet
        pkt_queue[:] = [
            (0, 0, 0, 1, 0),
            (0, 0, 0, 2, AUDCLNT_BUFFERFLAGS_SILENT),
            (0, 0, 0, 0, 0),
        ]
        frames = cap.read_stereo_frames(timeout_ms=1)
        assert len(frames) == 3
        assert frames[0] == pytest.approx((0.5, -0.25))
        assert frames[1:] == [(0.0, 0.0), (0.0, 0.0)]

        # GetNextPacketSize negative HR (AUDCLNT_E_DEVICE_INVALIDATED)
        pkt_queue[:] = [(AUDCLNT_E_DEVICE_INVALIDATED, 0, 0, 1, 0)]
        with pytest.raises(OSError, match="GetNextPacketSize"):
            cap.read_stereo_frames()

        # GetBuffer negative HR
        pkt_queue[:] = [(0, AUDCLNT_E_DEVICE_INVALIDATED, 0, 1, 0)]
        with pytest.raises(OSError, match="GetBuffer"):
            cap.read_stereo_frames()

        # Regression: ReleaseBuffer negative HR must raise OSError!
        pkt_queue[:] = [(0, 0, AUDCLNT_E_DEVICE_INVALIDATED, 1, 0)]
        with pytest.raises(OSError, match="ReleaseBuffer"):
            cap.read_stereo_frames()

        # Close with Stop raising OSError, then double close must be idempotent
        events.clear()
        stop_boom = True
        cap.close()
        cap.close()
        assert events.count("CloseHandle") == 1
        assert events.count("CoUninitialize") == 1

    @pytest.mark.parametrize(
        "fail_step",
        [
            "co_create",
            "no_ds_endpoint",
            "get_device",
            "activate",
            "get_mix_fail",
            "mix_invalid_2ch",
            "init_client",
            "buf_size_hr",
            "buf_size_zero",
            "get_service",
            "start",
        ],
    )
    def test_dualsense_render_open_failures_cleanup_order_and_reset_format(
        self, monkeypatch: pytest.MonkeyPatch, fail_step: str
    ) -> None:
        events: list[str] = []
        enum_ptr, dev_ptr, client_ptr, render_ptr = 0x31, 0x32, 0x33, 0x34
        mix_good = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 768_000, 16, 32, 0)
        mix_bad = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 384_000, 8, 32, 0)

        class _Ole:
            def CoInitializeEx(self, _r: Any, _f: int) -> int:
                return 0

            def CoUninitialize(self) -> None:
                events.append("CoUninitialize")

            def CoCreateInstance(self, *_args: Any) -> int:
                if fail_step == "co_create":
                    return E_FAIL
                ctypes.cast(_args[-1], ctypes.POINTER(ctypes.c_void_p)).contents.value = enum_ptr
                return 0

            def CoTaskMemFree(self, ptr: Any) -> None:
                events.append(f"CoTaskMemFree:{ptr}")

        def _vt(ptr: int, slot: int, _res: Any, *_args: Any) -> Any:
            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    events.append(f"Release:{self_ptr}")
                    return 0
                if self_ptr == enum_ptr and slot == 5:
                    if fail_step == "get_device":
                        return E_FAIL
                    ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_ptr
                    return 0
                if self_ptr == dev_ptr and slot == 3:
                    if fail_step == "activate":
                        return E_FAIL
                    out_p = ctypes.cast(args[3], ctypes.POINTER(ctypes.c_void_p))
                    out_p.contents.value = client_ptr
                    return 0
                if self_ptr == client_ptr:
                    if slot == 8:
                        if fail_step == "get_mix_fail":
                            return E_FAIL
                        addr = ctypes.addressof(
                            mix_bad if fail_step == "mix_invalid_2ch" else mix_good
                        )
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
                        return 0
                    if slot == 3:
                        return E_FAIL if fail_step == "init_client" else 0
                    if slot == 4:
                        if fail_step == "buf_size_hr":
                            return E_FAIL
                        sz = 0 if fail_step == "buf_size_zero" else 16
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = sz
                        return 0
                    if slot == 14:
                        if fail_step == "get_service":
                            return E_FAIL
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            render_ptr
                        )
                        return 0
                    if slot == 10:
                        return E_FAIL if fail_step == "start" else 0
                    if slot == 11:
                        return 0
                return E_FAIL

            return _call

        monkeypatch.setattr(wasapi_com, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_load_ole32", lambda: _Ole())
        monkeypatch.setattr(
            wasapi_ctypes,
            "enumerate_wasapi_render_endpoints",
            lambda: (
                []
                if fail_step == "no_ds_endpoint"
                else [WasapiEndpointDescriptor("ep-ds", "DS5", "VID_054C&PID_0CE6", True)]
            ),
        )

        render = Win32WasapiDualSenseRender()
        expected_exc = ValueError if fail_step == "mix_invalid_2ch" else OSError
        with pytest.raises(expected_exc):
            render.open()

        assert render.render_format is None
        assert "CoUninitialize" in events
        uninit_idx = events.index("CoUninitialize")
        for idx, ev in enumerate(events):
            if ev.startswith(("Release:", "CoTaskMemFree:")):
                assert idx < uninit_idx, f"{ev} happened AFTER CoUninitialize: {events}"

    def test_dualsense_render_write_frames_edge_cases_and_double_close(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events: list[str] = []
        render_buf = ctypes.create_string_buffer(64)
        mix_pcm16 = WaveFormatEx(WAVE_FORMAT_PCM, 4, 48_000, 384_000, 8, 16, 0)
        enum_ptr, dev_ptr, client_ptr, render_ptr = 0x41, 0x42, 0x43, 0x44
        state: dict[str, Any] = {
            "pad_hr": 0,
            "padding": 0,
            "get_buf_hr": 0,
            "get_buf_ptr": ctypes.addressof(render_buf),
            "rel_hr": 0,
            "stop_boom": False,
        }
        released_counts: list[int] = []

        class _Ole:
            def CoInitializeEx(self, _r: Any, _f: int) -> int:
                return 0

            def CoUninitialize(self) -> None:
                events.append("CoUninitialize")

            def CoCreateInstance(self, *_args: Any) -> int:
                ctypes.cast(_args[-1], ctypes.POINTER(ctypes.c_void_p)).contents.value = enum_ptr
                return 0

            def CoTaskMemFree(self, _ptr: Any) -> None:
                return None

        def _vt(ptr: int, slot: int, _res: Any, *_args: Any) -> Any:
            if state["stop_boom"] and ptr == client_ptr and slot == 11:
                raise OSError("Stop failed")

            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    events.append(f"Release:{self_ptr}")
                    return 0
                if self_ptr == enum_ptr and slot == 5:
                    ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_ptr
                    return 0
                if self_ptr == dev_ptr and slot == 3:
                    out_p = ctypes.cast(args[3], ctypes.POINTER(ctypes.c_void_p))
                    out_p.contents.value = client_ptr
                    return 0
                if self_ptr == client_ptr:
                    if slot == 8:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            ctypes.addressof(mix_pcm16)
                        )
                        return 0
                    if slot in (3, 10, 11):
                        return 0
                    if slot == 4:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = 8
                        return 0
                    if slot == 6:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = state[
                            "padding"
                        ]
                        return int(state["pad_hr"])
                    if slot == 14:
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            render_ptr
                        )
                        return 0
                if self_ptr == render_ptr:
                    if slot == 3:
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            state["get_buf_ptr"]
                        )
                        return int(state["get_buf_hr"])
                    if slot == 4:
                        released_counts.append(int(args[0]))
                        return int(state["rel_hr"])
                return 0

            return _call

        monkeypatch.setattr(wasapi_com, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt)
        monkeypatch.setattr(wasapi_ctypes, "_load_ole32", lambda: _Ole())
        monkeypatch.setattr(
            wasapi_ctypes,
            "enumerate_wasapi_render_endpoints",
            lambda: [WasapiEndpointDescriptor("ep-ds", "", "VID_054C&PID_0CE6", True)],
        )

        render = Win32WasapiDualSenseRender()
        assert render.write_frames([(0.1, 0.1)], [(0.1, 0.1)]) == 0

        fmt = render.open()
        assert fmt.sample_format == "pcm16" and render.endpoint_name == "ep-ds"
        assert render.render_format == fmt

        # 0 frames -> 0
        assert render.write_frames([], []) == 0
        assert render.write_frames([], [(0.1, 0.1)]) == 0

        # Full buffer (padding == 8 == buf_frames) -> 0
        state["padding"] = 8
        assert render.write_frames([(0.1, 0.1)], [(0.2, 0.2)]) == 0

        # Partial write (padding == 6 -> avail == 2 out of 4 frames)
        state["padding"] = 6
        wrote = render.write_frames([(0.5, -0.5)] * 4, [(0.25, -0.25)] * 4)
        assert wrote == 2 and released_counts[-1] == 2

        # GetCurrentPadding fail
        state["pad_hr"] = AUDCLNT_E_DEVICE_INVALIDATED
        with pytest.raises(OSError, match="GetCurrentPadding"):
            render.write_frames([(0.0, 0.0)], [(0.1, 0.1)])
        state["pad_hr"] = 0

        # GetBuffer fail (negative HR and null ptr)
        state["get_buf_hr"] = E_FAIL
        with pytest.raises(OSError, match="GetBuffer"):
            render.write_frames([(0.0, 0.0)], [(0.1, 0.1)])
        state["get_buf_hr"] = 0
        state["get_buf_ptr"] = 0
        with pytest.raises(OSError, match="GetBuffer"):
            render.write_frames([(0.0, 0.0)], [(0.1, 0.1)])
        state["get_buf_ptr"] = ctypes.addressof(render_buf)

        # pack_render_frames error -> ReleaseBuffer(0, 0)
        orig_pack = wasapi_ctypes.pack_render_frames
        monkeypatch.setattr(wasapi_ctypes, "pack_render_frames", lambda *_a, **_kw: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            render.write_frames([(0.0, 0.0)], [(0.1, 0.1)])
        assert released_counts[-1] == 0
        monkeypatch.setattr(wasapi_ctypes, "pack_render_frames", orig_pack)

        # ReleaseBuffer negative HR -> OSError
        state["rel_hr"] = AUDCLNT_E_DEVICE_INVALIDATED
        with pytest.raises(OSError, match="ReleaseBuffer"):
            render.write_frames([(0.0, 0.0)], [(0.1, 0.1)])

        # Close with Stop error + double close idempotent + format cleared
        events.clear()
        state["stop_boom"] = True
        render.close()
        render.close()
        assert render.render_format is None
        assert events.count("CoUninitialize") == 1


# =============================================================================
# 6. audio/live_stream.py
# =============================================================================


class _StubCapture:
    def __init__(
        self,
        batches: list[list[tuple[float, float]] | Exception] | None = None,
        *,
        fail_open: bool = False,
        fail_close: bool = False,
    ) -> None:
        self._batches = list(batches) if batches is not None else []
        self._fail_open = fail_open
        self._fail_close = fail_close
        self.open_count = 0
        self.close_count = 0

    @property
    def endpoint_name(self) -> str:
        return "Stub Loopback"

    def open(self) -> None:
        self.open_count += 1
        if self._fail_open:
            raise OSError("capture open failed")

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        del timeout_ms
        if self._batches:
            nxt = self._batches.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt
        time.sleep(0.004)
        return []

    def close(self) -> None:
        self.close_count += 1
        if self._fail_close:
            raise OSError("capture close failed")


class _StubUsbRender:
    def __init__(
        self,
        *,
        sample_rate: int = 48_000,
        max_per_write: int | None = None,
        fail_open: bool = False,
        fail_close: bool = False,
        fail_write: bool = False,
    ) -> None:
        self.render_format = WasapiRenderFormat(4, sample_rate, 32, "float32")
        self._max_per_write = max_per_write
        self._fail_open = fail_open
        self._fail_close = fail_close
        self._fail_write = fail_write
        self.open_count = 0
        self.close_count = 0
        self.written_vcm: list[tuple[float, float]] = []

    @property
    def endpoint_name(self) -> str:
        return "Stub DualSense 4-ch"

    def open(self) -> object:
        self.open_count += 1
        if self._fail_open:
            raise OSError("render open failed")
        return self.render_format

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        del stereo_frames, speaker_gain
        if self._fail_write:
            raise OSError("render write failed")
        if self._max_per_write == 0:
            return 0
        if self._max_per_write is None:
            take = len(vcm_frames)
        else:
            take = min(self._max_per_write, len(vcm_frames))
        self.written_vcm.extend(vcm_frames[:take])
        return take

    def close(self) -> None:
        self.close_count += 1
        if self._fail_close:
            raise OSError("render close failed")


class _StubBtSink:
    def __init__(self, *, on_prime: Any = None, fail_send: bool = False) -> None:
        self.prime_count = 0
        self.packets: list[bytes] = []
        self._on_prime = on_prime
        self._fail_send = fail_send

    def prime_bt_audio(self) -> bytes:
        self.prime_count += 1
        if self._on_prime is not None:
            self._on_prime()
        return b"\x32"

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        if self._fail_send:
            raise OSError("bt send failed")
        self.packets.append(tlv_64b)
        return tlv_64b


@pytest.mark.unit
class TestTortureLiveStream:
    def test_status_dict_mock_capture_rms_peak_and_linear_resampler(self) -> None:
        d = LiveHapticsStatus(running=True, sink_mode="usb_4ch", frames_processed=42).to_dict()
        assert d["running"] is True and d["sink_mode"] == "usb_4ch" and d["frames_processed"] == 42

        mock_cap = MockLoopbackCapture(frame_count=16)
        assert "Mock" in mock_cap.endpoint_name
        assert mock_cap.read_stereo_frames(timeout_ms=1) == []
        mock_cap.open()
        got = mock_cap.read_stereo_frames(timeout_ms=1)
        assert len(got) == 16 and all(math.isfinite(a) and math.isfinite(b) for a, b in got)
        mock_cap.close()
        assert mock_cap.read_stereo_frames(timeout_ms=1) == []

        assert _compute_rms_peak([]) == (0.0, 0.0, 0.0, 0.0)
        assert _compute_rms_peak([(0.5, -1.0), (-0.5, 1.0)]) == (0.5, 1.0, 0.5, 1.0)
        # Regression: non-finite samples sanitized in _compute_rms_peak
        rms_nf = _compute_rms_peak([(float("nan"), float("inf")), (0.5, -0.5)])
        assert all(math.isfinite(x) for x in rms_nf)

        # Resampler edge cases: empty, invalid rates, identity, 44.1k, 96k, 1-frame, non-finite
        assert resample_stereo_linear([], 48_000, 44_100) == []
        sample = [(0.0, 1.0), (1.0, 0.0)]
        assert resample_stereo_linear(sample, 0, 48_000) == sample
        assert resample_stereo_linear(sample, 48_000, 0) == sample
        assert resample_stereo_linear(sample, 48_000, 48_000) == sample
        assert len(resample_stereo_linear([(0.2, -0.2)] * 480, 48_000, 44_100)) == 441
        up = resample_stereo_linear([(0.0, 1.0), (1.0, 0.0)], 48_000, 96_000)
        assert len(up) == 4 and up[1] == pytest.approx((0.5, 0.5))
        assert len(resample_stereo_linear([(0.5, -0.5)], 48_000, 96_000)) == 2
        assert len(resample_stereo_linear([(0.5, -0.5)], 96_000, 44_100)) == 1
        nf_frames = [(float("inf"), float("-inf")), (float("nan"), 0.5)]
        nf_up = resample_stereo_linear(nf_frames, 48_000, 96_000)
        assert all(math.isfinite(a) and math.isfinite(b) for a, b in nf_up)

    def test_resolve_sink_mode_all_combinations(self, monkeypatch: pytest.MonkeyPatch) -> None:
        bt = _StubBtSink()
        worker_no_factory = LiveAudioHapticsWorker()
        assert worker_no_factory._resolve_sink_mode("mock", "usb", bt) == "mock"
        assert worker_no_factory._resolve_sink_mode("auto", "bluetooth", bt) == "bt_0x32"
        assert worker_no_factory._resolve_sink_mode("auto", "bluetooth", None) == "mock"
        assert worker_no_factory._resolve_sink_mode("auto", "mock", None) == "mock"

        monkeypatch.setattr(
            live_stream,
            "enumerate_wasapi_render_endpoints",
            lambda: [WasapiEndpointDescriptor("ep", "DS5", "VID_054C&PID_0CE6", True)],
        )
        assert worker_no_factory._resolve_sink_mode("auto", "usb", None) == "usb_4ch"

        monkeypatch.setattr(live_stream, "enumerate_wasapi_render_endpoints", lambda: [])
        assert worker_no_factory._resolve_sink_mode("auto", "usb", None) == "mock"

        def _boom() -> list[WasapiEndpointDescriptor]:
            raise OSError("enum failed")

        monkeypatch.setattr(live_stream, "enumerate_wasapi_render_endpoints", _boom)
        assert worker_no_factory._resolve_sink_mode("auto", "usb", None) == "mock"

        worker_with_factory = LiveAudioHapticsWorker(usb_render_factory=_StubUsbRender)
        assert worker_with_factory._resolve_sink_mode("auto", "usb", None) == "usb_4ch"

    def test_worker_lifecycle_double_start_stop_when_stopped_and_errors(self) -> None:
        # Stop before start is safe
        worker = LiveAudioHapticsWorker()
        st0 = worker.stop()
        assert st0.running is False

        # bt_0x32 without bt_sink raises ValueError
        with pytest.raises(ValueError, match="Bluetooth"):
            worker.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=None)

        # Mock mode start + double start + stop
        worker.start(sink_mode="mock")
        time.sleep(0.03)
        assert worker.get_status().running is True
        worker.start(sink_mode="mock")  # double-start cleanly restarts
        time.sleep(0.03)
        st_run = worker.get_status()
        assert st_run.running is True and st_run.frames_processed > 0
        st_stop = worker.stop()
        assert st_stop.running is False

        # _open_backends("bt_0x32") without _bt_sink raises RuntimeError and closes capture
        cap_close_err = _StubCapture(fail_close=True)
        w_err = LiveAudioHapticsWorker(capture_factory=lambda: cap_close_err)
        with pytest.raises(RuntimeError, match="Bluetooth"):
            w_err._open_backends("bt_0x32")
        assert cap_close_err.close_count == 1

        # Capture open OSError leaves cap=None in finally and records last_error
        w_open_err = LiveAudioHapticsWorker(capture_factory=lambda: _StubCapture(fail_open=True))
        w_open_err.start(sink_mode="mock")
        time.sleep(0.04)
        st_open_err = w_open_err.get_status()
        w_open_err.stop()
        assert st_open_err.running is False and st_open_err.last_error == "capture open failed"

        # Capture read OSError + render/capture close errors handled cleanly in worker finally
        cap_read_err = _StubCapture(batches=[OSError("device unplugged")], fail_close=True)
        sink_close_err = _StubUsbRender(fail_close=True)
        w_fail = LiveAudioHapticsWorker(
            capture_factory=lambda: cap_read_err, usb_render_factory=lambda: sink_close_err
        )
        w_fail.start(sink_mode="usb_4ch", connection_mode="usb")
        time.sleep(0.05)
        st_fail = w_fail.get_status()
        w_fail.stop()
        assert st_fail.running is False and st_fail.last_error == "device unplugged"
        assert cap_read_err.close_count == 1 and sink_close_err.close_count == 1

    def test_usb_pending_cap_resampling_and_paused_start_endpoint_update(self) -> None:
        # 1. Stalled USB render bounds pending queue to _USB_MAX_PENDING_FRAMES (4800)
        stalled_sink = _StubUsbRender(sample_rate=96_000, max_per_write=0)
        worker = LiveAudioHapticsWorker(usb_render_factory=lambda: stalled_sink)
        big_stereo = [(0.2, -0.2)] * 3000  # resamples 48k -> 96k = 6000 frames > 4800 cap
        big_vcm = [(0.3, -0.3)] * 3000
        wrote = worker._write_usb_render(stalled_sink, big_stereo, big_vcm, 0.0)
        assert wrote == 0
        assert len(worker._usb_pending_vcm) == _USB_MAX_PENDING_FRAMES
        assert len(worker._usb_pending_stereo) == _USB_MAX_PENDING_FRAMES

        # Once sink recovers, pending frames drain first!
        stalled_sink._max_per_write = None
        wrote2 = worker._write_usb_render(stalled_sink, [(0.1, -0.1)] * 10, [(0.1, -0.1)] * 10, 0.0)
        assert wrote2 == _USB_MAX_PENDING_FRAMES + 20
        assert worker._usb_pending_vcm == []

        # Pausing mid-write does not save remaining frames into _usb_pending
        worker.set_paused(True, reason="mid_write")
        short_batch = [(0.1, -0.1)] * 10
        assert worker._write_usb_render(stalled_sink, short_batch, short_batch, 0.0) == 0
        assert worker._usb_pending_vcm == []
        worker.set_paused(False)

        # 2. USB worker started while paused skips render.open() & updates endpoint on resume
        sink = _StubUsbRender(fail_close=True)
        cap = _StubCapture(batches=[[(0.4, -0.4)] * 64] * 20)
        w_pause = LiveAudioHapticsWorker(
            capture_factory=lambda: cap, usb_render_factory=lambda: sink
        )
        w_pause.set_paused(True, reason="native_usb_yield")
        w_pause.start(sink_mode="usb_4ch", connection_mode="usb")
        time.sleep(0.04)
        assert sink.open_count == 0
        assert "Yielded" in w_pause.get_status().render_endpoint

        w_pause.set_paused(False)
        time.sleep(0.05)
        assert sink.open_count == 1
        assert w_pause.get_status().render_endpoint == "Stub DualSense 4-ch"
        # Pausing again closes sink even if close() raises OSError
        w_pause.set_paused(True, reason="yield_again")
        time.sleep(0.05)
        assert sink.close_count >= 1
        w_pause.stop()

    def test_bt_lazy_prime_reprime_cadence_and_pause_races(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. _emit_bt_chunks with None sink or while paused returns 0
        worker = LiveAudioHapticsWorker()
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 512) == 0
        worker._bt_sink = _StubBtSink()
        worker.set_paused(True, reason="paused_before_emit")
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 512) == 0
        worker.set_paused(False)

        # 2. Pause mid-prime race: if set_paused(True) happens during prime_bt_audio(),
        #    _bt_primed must remain False so next resume re-primes!
        def _pause_during_prime() -> None:
            worker.set_paused(True, reason="mid_prime_yield")

        bt_race = _StubBtSink(on_prime=_pause_during_prime)
        worker._bt_sink = bt_race
        sent = worker._emit_bt_chunks([(0.2, -0.2)] * BT_HAPTICS_CHUNK_FRAMES)
        assert sent == 0
        assert bt_race.prime_count == 1
        assert worker._bt_primed is False  # Regression check!

        # 3. Normal unpaused BT flow: accumulates chunks, primes once, sends 2 pkts w/ cadence
        bt_ok = _StubBtSink()
        worker.set_paused(False)
        worker._bt_sink = bt_ok
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 256) == 0
        assert bt_ok.prime_count == 1
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 768) == 2
        assert bt_ok.prime_count == 1 and len(bt_ok.packets) == 2

        # Re-prime after pause -> unpause cycle
        worker.set_paused(True, reason="yield")
        worker.set_paused(False)
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 512) == 1
        assert bt_ok.prime_count == 2

        # Stop event cancels _emit_bt_chunks immediately (loop entry & post-sleep guard)
        worker._stop_event.set()
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 512) == 0
        worker._stop_event.clear()
        worker._next_bt_tick = time.perf_counter() + 0.01

        def _pause_on_sleep(_dt: float) -> None:
            worker.set_paused(True, reason="cancel_during_cadence")

        monkeypatch.setattr(time, "sleep", _pause_on_sleep)
        assert worker._emit_bt_chunks([(0.1, -0.1)] * 512) == 0
        monkeypatch.undo()
        worker.set_paused(False)

        # Live BT worker: active start primes immediately and delivers packets via _process_batch
        bt_live = _StubBtSink()
        w_bt = LiveAudioHapticsWorker(
            capture_factory=lambda: _StubCapture(batches=[[(0.4, -0.4)] * 512] * 3)
        )
        w_bt.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_live)
        time.sleep(0.06)
        st_bt = w_bt.get_status()
        w_bt.stop()
        assert bt_live.prime_count == 1
        assert len(bt_live.packets) >= 1 and st_bt.bt_packets_sent >= 1

        # Live BT worker started paused skips initial prime until resumed
        bt_lazy = _StubBtSink()
        w_bt_paused = LiveAudioHapticsWorker(
            capture_factory=lambda: _StubCapture(batches=[[(0.4, -0.4)] * 512] * 2)
        )
        w_bt_paused.set_paused(True, reason="direct_hid_mod_yield")
        w_bt_paused.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_lazy)
        time.sleep(0.04)
        assert bt_lazy.prime_count == 0
        w_bt_paused.set_paused(False)
        time.sleep(0.06)
        w_bt_paused.stop()
        assert bt_lazy.prime_count == 1 and len(bt_lazy.packets) >= 1

        # 4. Regression: _process_batch pause race must keep meters at 0.0 while paused!
        w_meter = LiveAudioHapticsWorker()

        class _PausingProc(AudioToHapticsProcessor):
            def process_to_vcm_stereo(
                self, stereo_frames: Any, *, rumble_left: int = 0, rumble_right: int = 0
            ) -> list[tuple[float, float]]:
                w_meter.set_paused(True, reason="mid_batch_yield")
                return [(0.8, -0.8)] * len(stereo_frames)

        w_meter._processor = _PausingProc()
        w_meter._process_batch([(0.8, -0.8)] * 16, "mock", None)
        st = w_meter.get_status()
        assert st.paused is True
        assert st.rms_left == 0.0 and st.rms_right == 0.0
        assert st.peak_left == 0.0 and st.peak_right == 0.0

    def test_concurrent_update_config_pause_status_stress(self) -> None:
        sink = _StubUsbRender()
        worker = LiveAudioHapticsWorker(
            capture_factory=lambda: MockLoopbackCapture(frame_count=64),
            usb_render_factory=lambda: sink,
        )
        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        errors: list[Exception] = []
        stop_stress = threading.Event()

        def _spam_config() -> None:
            try:
                i = 0
                while not stop_stress.is_set():
                    fc = 60.0 + (i % 10) * 30.0
                    worker.update_config(HapticsConfig(crossover_hz=fc, haptics_gain=1.0))
                    i += 1
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def _spam_pause() -> None:
            try:
                paused = False
                while not stop_stress.is_set():
                    paused = not paused
                    worker.set_paused(paused, reason="stress" if paused else "")
                    time.sleep(0.002)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def _spam_status() -> None:
            try:
                while not stop_stress.is_set():
                    st = worker.get_status()
                    assert math.isfinite(st.rms_left) and math.isfinite(st.peak_right)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            threading.Thread(target=_spam_config),
            threading.Thread(target=_spam_pause),
            threading.Thread(target=_spam_status),
        ]
        for t in threads:
            t.start()
        time.sleep(0.15)
        stop_stress.set()
        for t in threads:
            t.join(timeout=2.0)
        worker.stop()
        assert not errors
        assert worker.get_status().running is False

    def test_hardening_regressions_wav_resamplers_dsp_and_wasapi_cleanup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Crafted RIFF/WAVE chunk triggering wave.py RuntimeError -> ValueError
        with pytest.raises(ValueError, match="Invalid WAV audio payload"):
            decode_base64_audio("UklGRhAAAABXQVZFYWJjZP///38=")

        # 2. Extreme finite floats in resample_16_to_15 and resample_stereo_linear stay in [-1, 1]
        ext_512 = [(-1e308, -1e308), (1e308, 1e308)] + [(0.0, 0.0)] * 510
        res15 = resample_16_to_15(ext_512)
        assert all(math.isfinite(lv) and math.isfinite(rv) for lv, rv in res15)
        assert all(-1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0 for lv, rv in res15)

        res_lin = resample_stereo_linear([(-1e308, 1e308), (1e308, -1e308)], 48_000, 96_000)
        assert all(math.isfinite(lv) and math.isfinite(rv) for lv, rv in res_lin)
        assert all(-1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0 for lv, rv in res_lin)

        # 3. resample_stereo_linear fast-path (same rate / non-positive rate) sanitizes NaN/Inf
        fast_same = resample_stereo_linear(
            [(float("nan"), float("inf")), (2.5, -2.5)], 48_000, 48_000
        )
        assert fast_same == [(0.0, 0.0), (1.0, -1.0)]
        fast_zero = resample_stereo_linear([(float("-inf"), 5.0)], 0, 48_000)
        assert fast_zero == [(0.0, 1.0)]

        # 4. ClickProofMicDsp clamps finite out-of-range inputs on BOTH bypass and enabled paths
        bypass = ClickProofMicDsp(MicDspConfig(enabled=False))
        b_out, b_tel = bypass.process([1e200, -1e200])
        assert b_out == [1.0, -1.0]
        assert b_tel.input_rms_db == pytest.approx(0.0) and b_tel.peak_level == 1.0

        active = ClickProofMicDsp(MicDspConfig(enabled=True, lookahead_ms=0.0))
        a_out, a_tel = active.process([1e200 if i % 2 == 0 else -1e200 for i in range(480)])
        assert all(math.isfinite(v) and -1.0 <= v <= 1.0 for v in a_out)
        assert a_tel.input_rms_db == pytest.approx(0.0)
        assert a_tel.gate_open is True

        # 5. WASAPI _extract_mix_format frees mix_ptr on unexpected Exception & __all__ clean
        assert "_read_prop_string" not in wasapi_ctypes.__all__
        freed_mix: list[int] = []
        mix_buf = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 768_000, 16, 32, 0)

        class _OleFree:
            def CoTaskMemFree(self, ptr: Any) -> None:
                freed_mix.append(int(ptr.value if hasattr(ptr, "value") else ptr))

        def _vt_mix(_ptr: int, _slot: int, _res: Any, *_args: Any) -> Any:
            def _call(_self: int, out_p: Any) -> int:
                ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                    ctypes.addressof(mix_buf)
                )
                return 0

            return _call

        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt_mix)
        monkeypatch.setattr(
            wasapi_ctypes,
            "inspect_render_mix_format",
            lambda *_a: (_ for _ in ()).throw(RuntimeError("unexpected inspect error")),
        )
        with pytest.raises(RuntimeError, match="unexpected inspect error"):
            _extract_mix_format(0x1, _OleFree())
        assert freed_mix == [ctypes.addressof(mix_buf)]

        # 6. _pick_capture_device releases dev_ptr when _describe_imm_device raises OSError
        released_devs: list[int] = []

        def _vt_pick(_ptr: int, _slot: int, _res: Any, *_args: Any) -> Any:
            def _call(_self: int, _flow: int, _role: int, out_p: Any) -> int:
                ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x999
                return 0

            return _call

        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _vt_pick)
        monkeypatch.setattr(
            wasapi_ctypes,
            "_describe_imm_device",
            lambda *_a: (_ for _ in ()).throw(OSError("describe boom")),
        )
        monkeypatch.setattr(
            wasapi_ctypes, "com_release", lambda p: released_devs.append(int(p or 0))
        )
        cap = Win32WasapiLoopbackCapture()
        with pytest.raises(OSError, match="describe boom"):
            cap._pick_capture_device(_OleFree(), 0x10)
        assert released_devs == [0x999]

    def test_high_res_timer_bt_pending_cap_vtable_cache_and_device_reconnect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.audio.live_stream import (
            _BT_MAX_PENDING_FRAMES,
            _high_res_timer_scope,
            _is_recoverable_device_error,
        )
        from dualsense_bridge.audio.wasapi_ctypes import (
            AUDCLNT_E_SERVICE_NOT_RUNNING,
            WasapiDeviceInvalidatedError,
            _raise_wasapi_hr,
        )

        # 1. _high_res_timer_scope pairs timeBeginPeriod(1)/timeEndPeriod(1) & handles non-win32/err
        calls: list[tuple[str, int]] = []

        class _FakeFn:
            def __init__(self, cb: Any) -> None:
                self._cb = cb
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, p: int) -> int:
                return int(self._cb(p))

        class _FakeWinmm:
            def __init__(self, fail: bool = False) -> None:
                def _begin(p: int) -> int:
                    if fail:
                        raise OSError("no winmm")
                    calls.append(("begin", p))
                    return 0

                def _end(p: int) -> int:
                    calls.append(("end", p))
                    return 0

                self.timeBeginPeriod = _FakeFn(_begin)
                self.timeEndPeriod = _FakeFn(_end)

        monkeypatch.setattr(sys, "platform", "linux")
        with _high_res_timer_scope(1) as ok_lin:
            assert ok_lin is False
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeWinmm(False))
        with _high_res_timer_scope(1) as ok_win:
            assert ok_win is True
        assert calls == [("begin", 1), ("end", 1)]
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeWinmm(True))
        with _high_res_timer_scope(1) as ok_err:
            assert ok_err is False
        monkeypatch.undo()

        # 2. WasapiDeviceInvalidatedError for 0x88890004 & 0x88890010 + recoverable classifier
        with pytest.raises(WasapiDeviceInvalidatedError) as ei1:
            _raise_wasapi_hr("Test", AUDCLNT_E_DEVICE_INVALIDATED)
        assert ei1.value.hresult == 0x88890004
        with pytest.raises(WasapiDeviceInvalidatedError) as ei2:
            _raise_wasapi_hr("Test", AUDCLNT_E_SERVICE_NOT_RUNNING)
        assert ei2.value.hresult == 0x88890010
        assert _is_recoverable_device_error(ei1.value) is True
        hid_err = OSError("HID WriteFile failed (Win32 error 1167)")
        assert _is_recoverable_device_error(hid_err) is True
        assert _is_recoverable_device_error(ValueError("bad")) is False
        assert _is_recoverable_device_error(OSError("unrelated")) is False

        # 3. _bt_pending capped at _BT_MAX_PENDING_FRAMES (2048) + deadline pacing resync
        bt_sink = _StubBtSink()
        w_bt = LiveAudioHapticsWorker()
        w_bt._bt_sink = bt_sink
        w_bt._bt_primed = True
        w_bt._next_bt_tick = time.perf_counter() - 1.0  # > 3 ticks behind -> resync
        sent = w_bt._emit_bt_chunks([(0.2, -0.2)] * (_BT_MAX_PENDING_FRAMES + 1024))
        assert sent == _BT_MAX_PENDING_FRAMES // BT_HAPTICS_CHUNK_FRAMES
        assert w_bt._next_bt_tick >= time.perf_counter()

        # 4. LiveAudioHapticsWorker recovers from WasapiDeviceInvalidatedError with backoff
        attempts = {"render": 0}

        class _FlakyRender(_StubUsbRender):
            def write_frames(
                self,
                stereo_frames: list[tuple[float, float]],
                vcm_frames: list[tuple[float, float]],
                *,
                speaker_gain: float = 0.0,
            ) -> int:
                attempts["render"] += 1
                if attempts["render"] == 1:
                    raise WasapiDeviceInvalidatedError("invalidated", hresult=0x88890004)
                return super().write_frames(stereo_frames, vcm_frames, speaker_gain=speaker_gain)

        flaky_sink = _FlakyRender()
        w_rec = LiveAudioHapticsWorker(
            capture_factory=lambda: _StubCapture(batches=[[(0.5, -0.5)] * 128] * 8),
            usb_render_factory=lambda: flaky_sink,
        )
        w_rec._reconnect_backoff_min_s = 0.01
        w_rec._reconnect_backoff_max_s = 0.02
        w_rec.start(sink_mode="usb_4ch", connection_mode="usb")
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and flaky_sink.open_count < 2:
            time.sleep(0.01)
        time.sleep(0.03)
        st_rec = w_rec.get_status()
        w_rec.stop()
        assert flaky_sink.open_count >= 2
        assert st_rec.running is True and st_rec.reconnecting is False
        assert st_rec.frames_processed > 0

        # 5. reconfigure_transport: disconnect -> reconnect + USB <-> BT handoff + auto upgrade
        bt_handoff = _StubBtSink()
        usb_handoff = _StubUsbRender()
        w_hand = LiveAudioHapticsWorker(
            capture_factory=lambda: _StubCapture(batches=[[(0.4, -0.4)] * 512] * 20),
            usb_render_factory=lambda: usb_handoff,
        )
        w_hand._reconnect_backoff_min_s = 0.01
        w_hand._reconnect_backoff_max_s = 0.02
        # Stopped worker reconfigure is safe no-op
        st_stopped = w_hand.reconfigure_transport(
            connection_mode="usb", bt_sink=None, connected=True
        )
        assert st_stopped.running is False

        w_hand.start(sink_mode="auto", connection_mode="usb")
        time.sleep(0.04)
        assert w_hand.get_status().sink_mode == "usb_4ch"

        # Disconnect enters reconnecting state without killing worker
        st_disc = w_hand.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        assert st_disc.running is True and st_disc.reconnecting is True
        assert st_disc.pause_reason == "device_reconnecting"
        time.sleep(0.03)

        # Reconnect over Bluetooth transitions usb_4ch -> bt_0x32 seamlessly!
        w_hand.reconfigure_transport(
            connection_mode="bluetooth", bt_sink=bt_handoff, connected=True
        )
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and len(bt_handoff.packets) == 0:
            time.sleep(0.01)
        st_bt = w_hand.get_status()
        assert st_bt.running is True and st_bt.sink_mode == "bt_0x32"
        assert st_bt.reconnecting is False and bt_handoff.prime_count >= 1
        w_hand.stop()

        # 6. Extreme 1e308 biquad fallback safety & rumble zero-amp fast path & dsp -120dB floor
        proc = AudioToHapticsProcessor(HapticsConfig(crossover_hz=500.0, haptics_gain=1.0))
        out_ext = proc.process_to_vcm_stereo([(1e308, -1e308), (0.5, -0.5)])
        assert all(math.isfinite(a) and math.isfinite(b) for a, b in out_ext)
        out_ext_r = proc.process_to_vcm_stereo(
            [(1e308, -1e308), (0.5, -0.5)], rumble_left=120, rumble_right=80
        )
        assert all(math.isfinite(a) and math.isfinite(b) for a, b in out_ext_r)
        assert RumbleToVcmSynthesizer().synthesize(8, 0, 0) == [(0.0, 0.0)] * 8
        dsp_floor = ClickProofMicDsp(
            MicDspConfig(open_threshold_db=-120.0, close_threshold_db=-120.0)
        )
        _, tel_fl = dsp_floor.process([0.0] * 480)
        assert tel_fl.gate_open is True
