"""Unit tests for Layer 1: Click-Proof Mic DSP, Audio-to-Haptics 4-ch 0x0033, BT TLV & loopback."""

from __future__ import annotations

import base64
import io
import math
import struct
import wave

import pytest

from dualsense_bridge.audio.dsp import (
    BiquadFilter,
    ClickProofMicDsp,
    MicDspConfig,
    db_to_linear,
    soft_clip_boost,
)
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv,
    resample_16_to_15,
)
from dualsense_bridge.audio.playback import (
    build_wave_format_extensible_4ch,
    decode_base64_audio,
    detect_loopback_capability,
)


def _sine(freq_hz: float, n: int, amp: float = 0.5, sr: int = 48_000) -> list[float]:
    return [amp * math.sin(2.0 * math.pi * freq_hz * i / sr) for i in range(n)]


def _rms(samples: list[float]) -> float:
    return math.sqrt(sum(s * s for s in samples) / max(1, len(samples)))


@pytest.mark.unit
class TestClickProofMicDsp:
    def test_100hz_butterworth_hpf_attenuates_rumble_and_passes_voice(self) -> None:
        hpf_low = BiquadFilter.butterworth_highpass(100.0, 48_000)
        low_in = _sine(25.0, 9600, amp=0.5)
        low_out = [hpf_low.process_sample(s) for s in low_in][4800:]

        hpf_voice = BiquadFilter.butterworth_highpass(100.0, 48_000)
        voice_in = _sine(1000.0, 9600, amp=0.5)
        voice_out = [hpf_voice.process_sample(s) for s in voice_in][4800:]

        # 25 Hz is 2 octaves below 100 Hz -> >20 dB attenuation (~<10% amplitude)
        assert _rms(low_out) < _rms(low_in[4800:]) * 0.12
        # 1 kHz voice passes at >95%
        assert _rms(voice_out) > _rms(voice_in[4800:]) * 0.95

    def test_rms_gate_stays_closed_at_minus30db_floor_on_silence_and_opens_on_speech(self) -> None:
        dsp = ClickProofMicDsp(MicDspConfig())
        assert dsp.lookahead_samples == 1440  # 30 ms @ 48 kHz

        # Quiet noise (-60 dBFS) stays below -38 dBFS open threshold -> gate closed
        quiet = _sine(500.0, 4800, amp=0.001)
        out_q, tel_q = dsp.process(quiet)
        assert len(out_q) == 4800
        assert tel_q.gate_open is False
        assert tel_q.gate_gain_db == pytest.approx(-30.0, abs=0.5)

        # Speech burst (440 Hz @ -14 dBFS) opens gate smoothly with look-ahead intact
        speech = _sine(440.0, 4800, amp=0.2)
        out_s, tel_s = dsp.process(speech)
        assert tel_s.gate_open is True
        assert tel_s.gate_gain_db == pytest.approx(0.0, abs=0.5)
        assert tel_s.peak_level < 1.0  # tanh soft-clip strictly below 1.0

    def test_soft_clip_boost_prevents_hard_clipping(self) -> None:
        gain_12db = db_to_linear(12.0)
        assert gain_12db == pytest.approx(3.981, rel=1e-2)
        # Quiet signal gets near-linear +12 dB boost
        assert soft_clip_boost(0.01, gain_12db) == pytest.approx(0.0398, rel=2e-2)
        # Huge peak saturates smoothly strictly below 1.0
        assert 0.95 < soft_clip_boost(1.0, gain_12db) < 1.0
        assert -1.0 < soft_clip_boost(-1.0, gain_12db) < -0.95

    def test_empty_and_bypass_and_invalid_config(self) -> None:
        dsp = ClickProofMicDsp(MicDspConfig(enabled=False))
        samples = [0.1, -0.1, 0.2]
        out, tel = dsp.process(samples)
        assert out == samples and tel.gate_open is True

        empty_out, empty_tel = dsp.process([])
        assert empty_out == [] and empty_tel.peak_level == 0.0

        with pytest.raises(ValueError):
            MicDspConfig(open_threshold_db=-45.0, close_threshold_db=-30.0)
        with pytest.raises(ValueError):
            MicDspConfig(release_ms=0.0)
        with pytest.raises(ValueError):
            MicDspConfig(closed_floor_db=3.0)

    def test_nan_samples_sanitized_and_empty_block_preserves_gate_state(self) -> None:
        dsp = ClickProofMicDsp(MicDspConfig())
        _, tel_open = dsp.process(_sine(440.0, 4800, amp=0.2))
        assert tel_open.gate_open is True
        # Empty block must preserve current gate_open state
        _, tel_empty = dsp.process([])
        assert tel_empty.gate_open is True
        # NaN/Inf must not poison biquad registers
        out_nan, tel_nan = dsp.process([float("nan"), float("inf"), -float("inf"), 0.1, -0.1])
        assert all(math.isfinite(x) for x in out_nan)
        assert math.isfinite(tel_nan.output_rms_db)


@pytest.mark.unit
class TestAudioToHapticsAndBtTlv:
    def test_crossover_extracts_bass_and_rejects_treble(self) -> None:
        proc = AudioToHapticsProcessor(HapticsConfig(crossover_hz=150.0, haptics_gain=1.0))
        bass = [(s, s) for s in _sine(60.0, 4800, amp=0.5)]
        vcm_bass = proc.process_to_vcm_stereo(bass)[2400:]

        proc.reset()
        treble = [(s, s) for s in _sine(4000.0, 4800, amp=0.5)]
        vcm_treble = proc.process_to_vcm_stereo(treble)[2400:]

        bass_rms = _rms([f[0] for f in vcm_bass])
        treble_rms = _rms([f[0] for f in vcm_treble])
        assert bass_rms > 0.25
        assert treble_rms < 0.02

    def test_4ch_pcm16_interleaved_layout_and_rumble_vcm(self) -> None:
        proc = AudioToHapticsProcessor(
            HapticsConfig(audio_to_haptics_enabled=False, rumble_to_vcm_enabled=True)
        )
        silent_stereo = [(0.25, -0.25)] * 256
        pcm = proc.process_to_4ch_pcm16(silent_stereo, rumble_left=255, rumble_right=0)
        assert len(pcm) == 256 * 8  # 4 channels * 2 bytes/sample

        # First sample has passthrough speaker channels and non-zero VCM over block
        fl, fr, _, _ = struct.unpack_from("<4h", pcm, 0)
        assert fl > 7000 and fr < -7000
        vcm_samples = [struct.unpack_from("<4h", pcm, i * 8)[2] for i in range(256)]
        assert max(abs(x) for x in vcm_samples) > 15000

        synth = RumbleToVcmSynthesizer()
        assert synth.synthesize(0, 255, 255) == []

    def test_bt_haptics_tlv_0x12_and_16_to_15_resampler(self) -> None:
        frames_512 = [(0.5, -0.5)] * 512
        tlv = encode_bt_haptics_tlv(frames_512)
        assert len(tlv) == 64
        s_l, s_r = struct.unpack_from("<2b", tlv, 0)
        assert 60 <= s_l <= 66 and -66 <= s_r <= -60

        with pytest.raises(ValueError, match="512"):
            encode_bt_haptics_tlv([(0.0, 0.0)] * 100)

        ramp = [(i / 511.0, 1.0 - i / 511.0) for i in range(512)]
        resamp = resample_16_to_15(ramp)
        assert len(resamp) == 480
        assert resamp[0] == pytest.approx((0.0, 1.0), abs=1e-6)
        # Exact 16:15 = 512/480 uniform grid (idx=479 -> pos=510.933333 / 511.0)
        expected_last = (479.0 * (512.0 / 480.0)) / 511.0
        assert resamp[-1] == pytest.approx((expected_last, 1.0 - expected_last), abs=1e-6)

        # Single-pass process_to_vcm_and_4ch_pcm16 consistency check
        proc = AudioToHapticsProcessor(HapticsConfig())
        vcm, pcm = proc.process_to_vcm_and_4ch_pcm16([(0.2, -0.2)] * 64, rumble_left=150)
        v_l_pcm = struct.unpack_from("<4h", pcm, 32 * 8)[2] / 32767.0
        assert v_l_pcm == pytest.approx(vcm[32][0], abs=1e-3)

        with pytest.raises(ValueError, match="512"):
            resample_16_to_15([(0.0, 0.0)] * 480)

    def test_biquad_slots_sorted_and_pack_render_frames_sanitizes_non_finite(self) -> None:
        from dualsense_bridge.audio.wasapi_ctypes import WasapiRenderFormat, pack_render_frames

        assert list(BiquadFilter.__slots__) == sorted(BiquadFilter.__slots__)
        f32_fmt = WasapiRenderFormat(4, 48_000, 32, "float32")
        pcm_fmt = WasapiRenderFormat(4, 48_000, 16, "pcm16")

        bad_stereo = [(math.nan, math.inf)]
        bad_vcm = [(-math.inf, math.nan)]
        raw_f32 = pack_render_frames(bad_stereo, bad_vcm, f32_fmt, speaker_gain=math.nan)
        vals_f32 = struct.unpack("<4f", raw_f32)
        assert all(math.isfinite(v) and v == 0.0 for v in vals_f32)

        raw_i16 = pack_render_frames(bad_stereo, bad_vcm, pcm_fmt, speaker_gain=math.inf)
        assert struct.unpack("<4h", raw_i16) == (0, 0, 0, 0)

        # Empty input, 6-ch stride, and non-zero speaker_gain paths
        assert pack_render_frames([], [], f32_fmt) == b""
        fmt6_f32 = WasapiRenderFormat(6, 48_000, 32, "float32")
        fmt6_i16 = WasapiRenderFormat(6, 48_000, 16, "pcm16")
        raw6_f32 = pack_render_frames([(0.5, -0.5)], [(0.25, -0.25)], fmt6_f32, speaker_gain=0.5)
        assert struct.unpack("<6f", raw6_f32) == pytest.approx((0.25, -0.25, 0.25, -0.25, 0.0, 0.0))
        raw6_i16 = pack_render_frames([(0.5, -0.5)], [(0.25, -0.25)], fmt6_i16, speaker_gain=0.5)
        v6 = struct.unpack("<6h", raw6_i16)
        assert v6[4:] == (0, 0) and v6[0] > 8000 and v6[1] < -8000


@pytest.mark.unit
class TestLoopbackAndBase64Audio:
    def test_win10_19045_falls_back_and_win11_supports_process_loopback(self) -> None:
        win10 = detect_loopback_capability(os_build=19045)
        assert win10.process_loopback_supported is False
        assert win10.mode == "system_loopback_fallback"
        assert win10.warning is not None and "19045" in win10.warning

        win11 = detect_loopback_capability(os_build=22631)
        assert win11.process_loopback_supported is True
        assert win11.mode == "process_loopback"
        assert win11.warning is None

        linux = detect_loopback_capability(os_build=0)
        assert linux.mode == "unavailable"

    def test_decode_base64_wav_and_limits(self) -> None:
        buf = io.BytesIO()
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(48_000)
            wf.writeframes(struct.pack("<4h", 0, 16384, -16384, 32767))
        b64_wav = base64.b64encode(buf.getvalue()).decode("ascii")
        decoded = decode_base64_audio(b64_wav)
        assert decoded.sample_rate == 48_000
        assert decoded.channels == 1
        assert len(decoded.stereo_frames) == 4
        assert decoded.stereo_frames[1][0] == pytest.approx(0.5, abs=1e-3)

        # Raw stereo PCM
        raw_pcm = base64.b64encode(struct.pack("<4h", 16384, -16384, 0, 0)).decode("ascii")
        dec_raw = decode_base64_audio(raw_pcm)
        assert len(dec_raw.stereo_frames) == 2

        # Reject malformed & oversized
        with pytest.raises(ValueError, match="Malformed"):
            decode_base64_audio("!!!not-base64!!!")
        with pytest.raises(ValueError, match="safety limit"):
            decode_base64_audio(base64.b64encode(b"\x00" * 1024).decode("ascii"), max_bytes=128)

    def test_decode_8bit_24bit_mime_wrapped_and_corrupt_wav(self) -> None:
        # 8-bit unsigned mono WAV with MIME line breaks
        buf8 = io.BytesIO()
        with wave.open(buf8, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(1)
            wf.setframerate(48_000)
            wf.writeframes(bytes([0, 128, 255]))
        b64_8 = base64.b64encode(buf8.getvalue()).decode("ascii")
        wrapped = b64_8[:16] + "\r\n" + b64_8[16:]
        dec8 = decode_base64_audio(wrapped)
        assert len(dec8.stereo_frames) == 3
        assert dec8.stereo_frames[0][0] == pytest.approx(-1.0, abs=1e-2)
        assert dec8.stereo_frames[1][0] == pytest.approx(0.0, abs=1e-2)

        # 24-bit signed stereo WAV
        buf24 = io.BytesIO()
        with wave.open(buf24, "wb") as wf:
            wf.setnchannels(2)
            wf.setsampwidth(3)
            wf.setframerate(48_000)
            pos_half = (4_194_304).to_bytes(3, "little", signed=True)
            neg_half = (-4_194_304).to_bytes(3, "little", signed=True)
            wf.writeframes(pos_half + neg_half)
        dec24 = decode_base64_audio(base64.b64encode(buf24.getvalue()).decode("ascii"))
        assert len(dec24.stereo_frames) == 1
        assert dec24.stereo_frames[0][0] == pytest.approx(0.5, abs=1e-4)
        assert dec24.stereo_frames[0][1] == pytest.approx(-0.5, abs=1e-4)

        # Corrupt RIFF/WAVE header rejected cleanly
        corrupt = base64.b64encode(b"RIFF\x10\x00\x00\x00WAVEbad!").decode("ascii")
        with pytest.raises(ValueError, match="Invalid WAV"):
            decode_base64_audio(corrupt)

        # 8-bit stereo WAV & 24-bit mono WAV fast paths
        buf8s = io.BytesIO()
        with wave.open(buf8s, "wb") as wf:
            wf.setnchannels(2)
            wf.setsampwidth(1)
            wf.setframerate(48_000)
            wf.writeframes(bytes([0, 255, 128, 128]))
        dec8s = decode_base64_audio(base64.b64encode(buf8s.getvalue()).decode("ascii"))
        assert len(dec8s.stereo_frames) == 2
        assert dec8s.stereo_frames[0][0] == pytest.approx(-1.0, abs=1e-2)
        assert dec8s.stereo_frames[0][1] == pytest.approx(1.0, abs=1e-2)

        buf24m = io.BytesIO()
        with wave.open(buf24m, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(3)
            wf.setframerate(48_000)
            wf.writeframes((4_194_304).to_bytes(3, "little", signed=True))
        dec24m = decode_base64_audio(base64.b64encode(buf24m.getvalue()).decode("ascii"))
        assert len(dec24m.stereo_frames) == 1
        assert dec24m.stereo_frames[0] == pytest.approx((0.5, 0.5), abs=1e-4)

    def test_wave_format_extensible_4ch_header(self) -> None:
        hdr = build_wave_format_extensible_4ch(48_000)
        assert len(hdr) == 40
        fmt_tag, ch, sr, _, _, bits, cb_size, valid_bits, mask = struct.unpack_from(
            "<HHIIHHHHI", hdr, 0
        )
        assert fmt_tag == 0xFFFE
        assert ch == 4 and sr == 48_000 and bits == 16 and cb_size == 22 and valid_bits == 16
        assert mask == 0x0033
