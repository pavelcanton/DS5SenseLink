# ruff: noqa: N802
"""Adversarial DSP torture & real-memory WASAPI COM ctypes ABI/refcount verification."""

from __future__ import annotations

import base64
import ctypes
import math
import struct
import sys
import threading
import uuid
from collections.abc import Callable
from ctypes import wintypes
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import wasapi_com, wasapi_ctypes
from dualsense_bridge.audio.dsp import (
    BiquadFilter,
    ClickProofMicDsp,
    MicDspConfig,
    _clamp_unit_sample,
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
from dualsense_bridge.audio.haptics import (
    _clamp_unit_sample as haptics_clamp_unit_sample,
)
from dualsense_bridge.audio.live_stream import StereoLinearResampler, _compute_rms_peak
from dualsense_bridge.audio.playback import decode_base64_audio
from dualsense_bridge.audio.wasapi_com import (
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
    AUDCLNT_STREAMFLAGS_LOOPBACK,
    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
    CLSID_MMDEVICE_ENUMERATOR,
    IID_IAUDIO_CAPTURE_CLIENT,
    IID_IAUDIO_CLIENT,
    IID_IAUDIO_RENDER_CLIENT,
    IID_IMMDEVICE_ENUMERATOR,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    PKEY_DEVICE_FRIENDLY_NAME,
    PKEY_DEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INTERFACE_PATH,
    VT_LPWSTR,
    WASAPI_LOOPBACK_CAPTURE_FLAGS,
    WASAPI_RENDER_FLAGS,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    ComGuid,
    PropertyKey,
    PropVariant,
    WasapiRenderFormat,
    WaveFormatEx,
    WaveFormatExtensible,
    _vtable_func,
    build_capture_float32_format,
    com_release,
    enter_pro_audio_mmcss,
    enumerate_wasapi_render_endpoints,
    inspect_render_mix_format,
    is_dualsense_instance_id,
    leave_pro_audio_mmcss,
)
from dualsense_bridge.audio.wasapi_ctypes import (
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_E_RESOURCES_INVALIDATED,
    AUDCLNT_E_SERVICE_NOT_RUNNING,
    AUDCLNT_S_BUFFER_EMPTY,
    WasapiDeviceInvalidatedError,
    Win32WasapiDualSenseRender,
    Win32WasapiLoopbackCapture,
    _clamp_f32,
    _clamp_i16,
    _extract_mix_format,
    pack_render_frames,
    unpack_capture_float32_stereo,
)

# Standard Win32/WASAPI signed 32-bit HRESULTs (from winerror.h / audioclient.h)
S_OK = 0
S_FALSE = 1
E_FAIL = -0x7FFF_BFFB  # 0x80004005
E_ACCESSDENIED = -0x7FF8_FFFB  # 0x80070005
RPC_E_CHANGED_MODE = -0x7FFE_FEFA  # 0x80010106
HR_DEVICE_INVALIDATED = -0x7776_FFFC  # 0x88890004
HR_OUT_OF_ORDER = -0x7776_FFF9  # 0x88890007
HR_SERVICE_NOT_RUNNING = -0x7776_FFF0  # 0x88890010
HR_RESOURCES_INVALIDATED = -0x7776_FFDA  # 0x88890026


def _raw_wav(
    *,
    fmt_tag: int = 1,
    channels: int = 1,
    sample_rate: int = 48_000,
    bits_per_sample: int = 16,
    data: bytes = b"\x00\x00",
    data_size_override: int | None = None,
) -> bytes:
    block_align = max(0, channels * (bits_per_sample // 8))
    byte_rate = sample_rate * block_align
    fmt = struct.pack(
        "<HHIIHH", fmt_tag, channels, sample_rate, byte_rate, block_align, bits_per_sample
    )
    dlen = len(data) if data_size_override is None else data_size_override
    body = (
        b"WAVE"
        + b"fmt "
        + struct.pack("<I", len(fmt))
        + fmt
        + b"data"
        + struct.pack("<I", dlen)
        + data
    )
    return b"RIFF" + struct.pack("<I", len(body)) + body


# =============================================================================
# 1. Adversarial DSP, Subnormal, Overflow, Impulse & Corrupt-WAV Torture
# =============================================================================


@pytest.mark.unit
class TestAdversarialDspTorture:
    def test_biquad_nan_inf_huge_subnormal_impulse_nyquist_and_validation(self) -> None:
        for cutoff, sr in (
            (0.0, 48_000),
            (-10.0, 48_000),
            (24_000.0, 48_000),
            (50_000.0, 48_000),
            (100.0, 0),
            (100.0, -48_000),
            (float("nan"), 48_000),
            (float("inf"), 48_000),
        ):
            with pytest.raises(ValueError):
                BiquadFilter.butterworth_highpass(cutoff, sr)
            with pytest.raises(ValueError):
                BiquadFilter.butterworth_lowpass(cutoff, sr)

        adversarial: list[float] = [
            float("nan"),
            float("inf"),
            float("-inf"),
            1e308,
            -1e308,
            1e-320,
            -1e-320,
            0.0,
            1.0,
            -1.0,
        ]
        for flt in (
            BiquadFilter.butterworth_highpass(100.0, 48_000),
            BiquadFilter.butterworth_lowpass(160.0, 48_000),
        ):
            for x in adversarial:
                y = flt.process_sample(x)
                assert math.isfinite(y)
            # Filter recovers cleanly to finite output on normal samples after toxic burst
            flt.reset()
            for x in (float("nan"), float("inf"), float("-inf"), 1e-320, -1e-320):
                assert math.isfinite(flt.process_sample(x))
            post = [flt.process_sample(0.5) for _ in range(128)]
            assert all(math.isfinite(v) for v in post) and any(abs(v) > 0.0 for v in post)

            # Unit impulse response decays to ~0 (BIBO stability)
            flt.reset()
            imp = [flt.process_sample(1.0 if i == 0 else 0.0) for i in range(4_096)]
            assert all(math.isfinite(v) for v in imp)
            assert abs(imp[-1]) < 1e-6

            # Nyquist alternation [+1, -1, ...] stays finite & bounded
            flt.reset()
            nyq = [flt.process_sample(1.0 if i % 2 == 0 else -1.0) for i in range(1_024)]
            assert all(math.isfinite(v) and abs(v) <= 2.0 for v in nyq)

        # Arithmetic overflow inside custom biquad triggers clean state reset
        overflow_bq = BiquadFilter(1e308, 0.0, 0.0, 0.0, 0.0)
        assert overflow_bq.process_sample(1e10) == 0.0
        assert overflow_bq.process_sample(0.0) == 0.0

    def test_mic_dsp_config_validation_and_adversarial_block_processing(self) -> None:
        bad_configs: list[dict[str, Any]] = [
            {"sample_rate": 0},
            {"sample_rate": -1},
            {"hpf_cutoff_hz": 9.9},
            {"hpf_cutoff_hz": 24_000.0},
            {"hpf_cutoff_hz": float("nan")},
            {"hop_ms": 0.0},
            {"lookahead_ms": -1.0},
            {"attack_open_ms": 0.0},
            {"release_ms": 0.0},
            {"closed_floor_db": 0.1},
            {"open_threshold_db": -50.0, "close_threshold_db": -40.0},
            {"boost_db": 121.0},
            {"boost_db": -121.0},
            {"boost_db": float("inf")},
        ]
        for kwargs in bad_configs:
            with pytest.raises(ValueError):
                MicDspConfig(**kwargs)

        toxic = [
            float("nan"),
            float("inf"),
            float("-inf"),
            1e308,
            -1e308,
            1e-320,
            -1e-320,
            1.0,
            -1.0,
        ] * 40
        for enabled in (True, False):
            proc = ClickProofMicDsp(MicDspConfig(enabled=enabled))
            out, tel = proc.process(toxic)
            assert len(out) == len(toxic)
            assert all(math.isfinite(y) and -1.0 <= y <= 1.0 for y in out)
            assert math.isfinite(tel.input_rms_db) and math.isfinite(tel.output_rms_db)
            assert math.isfinite(tel.peak_level)

        # Force _commit_block_state overflow guard directly with poisoned biquad state
        proc = ClickProofMicDsp(MicDspConfig())
        proc._hpf._z1 = 1e305
        out_rec, _ = proc.process([0.0, 0.0])
        assert len(out_rec) == 2
        assert proc._hpf._z1 == 0.0 and proc._hpf._z2 == 0.0

        # linear_to_db & db_to_linear boundary hygiene
        assert linear_to_db(float("nan")) == -120.0
        assert linear_to_db(float("inf")) == -120.0
        assert linear_to_db(float("-inf")) == -120.0
        assert linear_to_db(0.0) == -120.0
        assert db_to_linear(-1000.0) == pytest.approx(0.0)

    def test_soft_clip_boost_sanitizes_nan_and_zero_times_inf(self) -> None:
        """STRICT DSP INVARIANT: soft_clip_boost MUST NEVER return NaN on adversarial input.

        Exposes real bug in dsp.py:178-180 where math.tanh(sample * boost_linear) propagates NaN.
        """
        for s, g in (
            (float("nan"), 4.0),
            (0.0, float("inf")),
            (0.5, float("nan")),
        ):
            y = soft_clip_boost(s, g)
            assert math.isfinite(y) and -1.0 <= y <= 1.0

    def test_clamp_unit_sample_clamps_valid_huge_finite_float_to_plus_one(self) -> None:
        """STRICT FINITE-FLOAT INVARIANT: 1.795e308 is finite (> 1.0) and MUST clamp to +1.0.

        Exposes real bug in dsp.py:19,172-175 where _FINITE_BOUND=1.79e308 < sys.float_info.max
        misclassifies valid finite floats in [1.79e308, 1.797693e308] as non-finite (0.0).
        """
        val = 1.795e308
        assert math.isfinite(val)
        assert _clamp_unit_sample(val) == 1.0
        assert _clamp_unit_sample(-val) == -1.0

    def test_compute_rms_peak_remains_finite_for_huge_finite_samples(self) -> None:
        """STRICT METER INVARIANT: finite inputs MUST produce finite RMS (never Inf).

        Exposes real bug in live_stream.py:191-213 where lv * lv overflows to Inf for 1e200.
        """
        rms_l, rms_r, peak_l, peak_r = _compute_rms_peak([(1e200, -1e200)])
        assert math.isfinite(rms_l) and math.isfinite(rms_r)
        assert math.isfinite(peak_l) and math.isfinite(peak_r)

    def test_haptics_overflow_fallback_rumble_validation_and_saturation_bugs(self) -> None:
        for bad_kw in (
            {"sample_rate": 0},
            {"crossover_hz": 39.9},
            {"crossover_hz": 500.1},
            {"crossover_hz": float("nan")},
            {"sample_rate": 200, "crossover_hz": 160.0},
            {"haptics_gain": -0.1},
            {"haptics_gain": 4.1},
            {"haptics_gain": float("nan")},
            {"speaker_passthrough_gain": -0.1},
            {"speaker_passthrough_gain": float("inf")},
            {"rumble_vcm_gain": -0.1},
            {"rumble_vcm_gain": float("nan")},
        ):
            with pytest.raises(ValueError):
                HapticsConfig(**bad_kw)

        with pytest.raises(ValueError):
            RumbleToVcmSynthesizer(0)

        synth = RumbleToVcmSynthesizer(48_000)
        assert synth.synthesize(0, 255, 255) == []
        assert synth.synthesize(8, 0, 0) == [(0.0, 0.0)] * 8
        assert synth.synthesize(8, 255, 255, gain=float("nan")) == [(0.0, 0.0)] * 8

        # Exercise BOTH _process_audio_only AND _process_audio_with_rumble overflow fallbacks
        proc = AudioToHapticsProcessor(HapticsConfig(crossover_hz=160.0, haptics_gain=1.25))
        assert proc.config.crossover_hz == 160.0
        assert proc.process_to_vcm_stereo([]) == []
        huge_batch = [(1e308, -1e308)] * 4 + [(float("nan"), float("inf")), (1e-320, -1e-320)]
        v_only = proc.process_to_vcm_stereo(huge_batch)
        assert all(math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 for a, b in v_only)

        proc.reset()
        v_rum = proc.process_to_vcm_stereo(huge_batch, rumble_left=200, rumble_right=100)
        assert all(math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 for a, b in v_rum)

        # Audio disabled + rumble disabled / rumble enabled paths
        off_p = AudioToHapticsProcessor(
            HapticsConfig(audio_to_haptics_enabled=False, rumble_to_vcm_enabled=False)
        )
        assert off_p.process_to_vcm_stereo([(0.5, -0.5)] * 4, rumble_left=255) == [(0.0, 0.0)] * 4
        rum_only = AudioToHapticsProcessor(
            HapticsConfig(audio_to_haptics_enabled=False, rumble_to_vcm_enabled=True)
        )
        r_out = rum_only.process_to_vcm_stereo([(0.5, -0.5)] * 16, rumble_left=200, rumble_right=50)
        assert any(abs(a) > 0.0 for a, _ in r_out)

        # Length mismatches & clamp helpers
        assert pack_4ch_pcm16([], []) == b""
        with pytest.raises(ValueError, match="equal length"):
            pack_4ch_pcm16([(0.0, 0.0)], [])
        for bad_n in (0, 511, 513):
            with pytest.raises(ValueError, match="512"):
                encode_bt_haptics_tlv([(0.0, 0.0)] * bad_n)
            with pytest.raises(ValueError, match="512"):
                resample_16_to_15([(0.0, 0.0)] * bad_n)

        for fn, lo, hi in (
            (_clamp_int16, -32_767, 32_767),
            (_clamp_int8, -127, 127),
            (_clamp_i16, -32_767, 32_767),
            (_clamp_f32, -1.0, 1.0),
            (haptics_clamp_unit_sample, -1.0, 1.0),
        ):
            assert fn(float("nan")) == 0
            assert fn(float("inf")) == 0
            assert fn(float("-inf")) == 0
            assert fn(2.0) == hi
            assert fn(-2.0) == lo
            assert fn(0.5) == pytest.approx(0.5 * hi if hi > 1 else 0.5, abs=1.0)

        # Normal (non-overflow) audio+rumble mix path
        proc.reset()
        v_normal = proc.process_to_vcm_stereo([(0.2, -0.2)] * 32, rumble_left=120, rumble_right=80)
        assert len(v_normal) == 32
        assert all(math.isfinite(a) and math.isfinite(b) for a, b in v_normal)

        # Non-finite pack_render_frames & length-slice / gain paths & unpack edge cases
        f32_fmt = WasapiRenderFormat(4, 48_000, 32, "float32")
        i16_fmt = WasapiRenderFormat(4, 48_000, 16, "pcm16")
        assert pack_render_frames([], [], f32_fmt) == b""
        bad_2ch = WasapiRenderFormat(2, 48_000, 32, "float32")
        with pytest.raises(ValueError, match=">= 4 channels"):
            pack_render_frames([(0.0, 0.0)], [(0.0, 0.0)], bad_2ch)
        raw_nan_f32 = pack_render_frames(
            [(float("nan"), float("inf"))],
            [(float("-inf"), float("nan"))],
            f32_fmt,
            speaker_gain=float("nan"),
        )
        assert struct.unpack("<4f", raw_nan_f32) == (0.0, 0.0, 0.0, 0.0)
        # Mismatched stereo/vcm lengths truncate to min(len) with non-1.0 speaker_gain
        raw_slice_f32 = pack_render_frames(
            [(0.5, -0.5), (0.9, -0.9)], [(0.25, -0.25)], f32_fmt, speaker_gain=0.5
        )
        assert struct.unpack("<4f", raw_slice_f32) == pytest.approx((0.25, -0.25, 0.25, -0.25))
        raw_slice_i16 = pack_render_frames(
            [(0.5, -0.5), (0.9, -0.9)], [(0.25, -0.25)], i16_fmt, speaker_gain=0.5
        )
        assert len(raw_slice_i16) == 8
        raw_mute_i16 = pack_render_frames([(0.5, -0.5)], [(0.25, -0.25)], i16_fmt, speaker_gain=0.0)
        assert struct.unpack("<4h", raw_mute_i16)[:2] == (0, 0)
        assert unpack_capture_float32_stereo(b"\x01\x02\x03") == []
        assert unpack_capture_float32_stereo(struct.pack("<2f", 0.25, -0.75) + b"\xff") == [
            (0.25, -0.75)
        ]

        # Non-finite resample_16_to_15
        res_nf = resample_16_to_15([(float("nan"), float("inf"))] * 256 + [(2.0, -2.0)] * 256)
        assert len(res_nf) == 480 and all(
            math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 for a, b in res_nf
        )
        assert pack_render_frames([(0.5, -0.5)], [(0.25, -0.25)], i16_fmt, speaker_gain=1.0) != b""

    @pytest.mark.parametrize("target", ["bt_tlv", "pack_4ch_pcm16", "render_f32", "render_i16"])
    def test_finite_huge_sample_saturation_in_tlv_and_4ch_packers(self, target: str) -> None:
        """STRICT SATURATION ORACLE: finite +1e308 / -1e308 MUST saturate to full-scale, NOT 0!

        Exposes real overflow-to-zero bugs in:
        - haptics.py:358-367 (encode_bt_haptics_tlv sums unclamped samples -> Inf -> 0)
        - haptics.py:307-310 (pack_4ch_pcm16 multiplies before clamp -> Inf -> 0)
        - wasapi_ctypes.py:135-147,187-190 (pack_render_frames multiplies before clamp -> Inf -> 0)
        """
        if target == "bt_tlv":
            tlv = encode_bt_haptics_tlv([(1e308, -1e308)] * 16 + [(0.0, 0.0)] * 496)
            assert struct.unpack_from("<2b", tlv, 0) == (127, -127)
        elif target == "pack_4ch_pcm16":
            pcm = pack_4ch_pcm16([(1e308, -1e308)], [(1.0, -1.0)], speaker_passthrough_gain=2.0)
            assert struct.unpack("<4h", pcm) == (32_767, -32_767, 32_767, -32_767)
        elif target == "render_f32":
            f32 = pack_render_frames(
                [(1e308, -1e308)],
                [(1.0, -1.0)],
                WasapiRenderFormat(4, 48_000, 32, "float32"),
                speaker_gain=2.0,
            )
            assert struct.unpack("<4f", f32) == pytest.approx((1.0, -1.0, 1.0, -1.0))
        else:
            i16 = pack_render_frames(
                [(1e308, -1e308)],
                [(1.0, -1.0)],
                WasapiRenderFormat(4, 48_000, 16, "pcm16"),
                speaker_gain=2.0,
            )
            assert struct.unpack("<4h", i16) == (32_767, -32_767, 32_767, -32_767)

    def test_corrupt_truncated_wav_and_base64_bomb_torture(self) -> None:
        # Empty / whitespace / bad params / malformed base64
        for empty in ("", "   \r\n\t "):
            with pytest.raises(ValueError, match="Empty"):
                decode_base64_audio(empty)
        valid_b64 = base64.b64encode(b"\x00\x00\x00\x00").decode("ascii")
        with pytest.raises(ValueError, match="max_bytes"):
            decode_base64_audio(valid_b64, max_bytes=0)
        with pytest.raises(ValueError, match="default_sample_rate"):
            decode_base64_audio(valid_b64, default_sample_rate=0)
        for bad_b64 in ("!!!invalid!!!", "abc", "AA=A", "A===", "AAAA$"):
            with pytest.raises(ValueError, match="Malformed"):
                decode_base64_audio(bad_b64)

        # Base64 bomb: pre-check rejects huge encoded length BEFORE decode allocation,
        # and exact post-decode check catches len(raw) == max_bytes + 1
        with pytest.raises(ValueError, match="safety limit"):
            decode_base64_audio("A" * 200_000, max_bytes=128)
        with pytest.raises(ValueError, match="Decoded audio payload exceeds"):
            decode_base64_audio(base64.b64encode(b"\x00" * 9).decode("ascii"), max_bytes=8)

        # MIME whitespace & padding acceptance
        raw_pcm = struct.pack("<2h", 16_384, -32_768) + b"\xaa\xbb"  # trailing partial frame
        b64_pcm = base64.b64encode(raw_pcm).decode("ascii")
        wrapped = f" \r\n {b64_pcm[:4]}\t\n{b64_pcm[4:]} \n"
        dec_pcm = decode_base64_audio(wrapped, default_sample_rate=44_100)
        assert dec_pcm.sample_rate == 44_100 and len(dec_pcm.stereo_frames) == 1
        assert dec_pcm.stereo_frames[0] == pytest.approx((0.5, -1.0), abs=1e-12)
        # Raw PCM < 1 stereo 16-bit frame -> empty tuple
        tiny = decode_base64_audio(base64.b64encode(b"\x01\x02").decode("ascii"))
        assert tiny.stereo_frames == ()

        # Truncated WAV at EVERY header cut length from 12..43 bytes -> clean ValueError
        good_wav = _raw_wav(channels=2, sample_rate=48_000, bits_per_sample=16, data=b"\x00" * 8)
        for cut in range(12, 44):
            with pytest.raises(ValueError, match="Invalid WAV"):
                decode_base64_audio(base64.b64encode(good_wav[:cut]).decode("ascii"))

        # Zero sample rate, zero channels, zero bits, unsupported A-law codec (0x0006)
        for bad_wav in (
            _raw_wav(sample_rate=0),
            _raw_wav(channels=0),
            _raw_wav(bits_per_sample=0),
            _raw_wav(fmt_tag=6, bits_per_sample=8, data=b"\x00\x00"),
        ):
            with pytest.raises(ValueError):
                decode_base64_audio(base64.b64encode(bad_wav).decode("ascii"))

        # Crafted huge data chunk header (0x7FFFFFF0) with 4 actual bytes does NOT OOM
        huge_chunk = _raw_wav(
            channels=1, sample_rate=48_000, bits_per_sample=16, data=b"\x00\x00\x00\x40",
            data_size_override=0x7FFF_FFF0,
        )
        dec_huge = decode_base64_audio(base64.b64encode(huge_chunk).decode("ascii"))
        assert len(dec_huge.stereo_frames) == 2


# =============================================================================
# 2. Real-Memory Instrumented Fake COM Vtable Harness
# =============================================================================


class _FakeComObject:
    """Real in-memory COM object backed by a genuine ctypes WINFUNCTYPE vtable."""

    def __init__(
        self,
        runtime: _InstrumentedComRuntime,
        name: str,
        slots: dict[int, tuple[Any, Callable[..., int]]],
    ) -> None:
        self.runtime = runtime
        self.name = name
        self.refcount = 1
        self._callbacks: list[Any] = []
        self._vtable = (ctypes.c_void_p * 16)()

        # Slot 0: QueryInterface (stub E_NOINTERFACE)
        qi_type = ctypes.WINFUNCTYPE(
            ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
        )
        qi_cb = qi_type(lambda _s, _riid, _out: -0x7FFF_BFFE)
        self._callbacks.append(qi_cb)
        self._vtable[0] = ctypes.cast(qi_cb, ctypes.c_void_p).value

        # Slot 1: IUnknown::AddRef
        addref_type = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)

        def _addref(_self_ptr: int) -> int:
            self.runtime.assert_com_active(f"{self.name}::AddRef")
            self.refcount += 1
            return self.refcount

        addref_cb = addref_type(_addref)
        self._callbacks.append(addref_cb)
        self._vtable[1] = ctypes.cast(addref_cb, ctypes.c_void_p).value

        # Slot 2: IUnknown::Release
        rel_type = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)

        def _release(_self_ptr: int) -> int:
            self.runtime.assert_com_active(f"{self.name}::Release")
            self.refcount -= 1
            if self.refcount < 0:
                msg = f"Double Release on {self.name} (rc={self.refcount})"
                self.runtime.violations.append(msg)
            return max(0, self.refcount)

        rel_cb = rel_type(_release)
        self._callbacks.append(rel_cb)
        self._vtable[2] = ctypes.cast(rel_cb, ctypes.c_void_p).value

        for slot_idx, (cb_type, fn) in slots.items():
            cb = cb_type(fn)
            self._callbacks.append(cb)
            self._vtable[slot_idx] = ctypes.cast(cb, ctypes.c_void_p).value

        self._obj_cell = ctypes.c_void_p(ctypes.addressof(self._vtable))
        self.ptr: int = ctypes.addressof(self._obj_cell)
        runtime.objects.append(self)


class _InstrumentedComRuntime:
    """Tracks COM refcounts, CoInit/CoUninit balance, CoTaskMem, PropVariant, and Win32 events."""

    def __init__(self) -> None:
        self.objects: list[_FakeComObject] = []
        self.violations: list[str] = []
        self._co_depth_by_tid: dict[int, int] = {}
        self.co_init_calls = 0
        self.co_uninit_calls = 0
        self.allocated_mem: set[int] = set()
        self.open_events: set[int] = set()
        self.propvariant_clears = 0
        self._keepalive: list[Any] = []
        self._next_evt = 0x5000

        # Programmable fault injection & scenario config
        self.co_init_hr: int = S_OK
        self.create_enum_hr: int = S_OK
        self.create_enum_null: bool = False
        self.enum_endpoints_hr: int = S_OK
        self.enum_endpoints_null: bool = False
        self.get_count_hr: int = S_OK
        self.item_fail_indices: set[int] = set()
        self.default_device_hr: int = S_OK
        self.default_device_index: int = 0
        self.get_device_hr: int = S_OK
        self.get_device_null: bool = False
        self.activate_hr: int = S_OK
        self.get_mix_hr: int = S_OK
        self.get_mix_null: bool = False
        self.init_hr: int = S_OK
        self.get_buf_size_hr: int = S_OK
        self.buf_size_frames: int = 16
        self.get_padding_hr: int = S_OK
        self.padding_frames: int = 4
        self.create_event_null: bool = False
        self.set_event_hr: int = S_OK
        self.get_service_hr: int = S_OK
        self.start_hr: int = S_OK
        self.stop_hr: int = S_OK
        self.cap_next_pkt_hr: int = S_OK
        self.cap_get_buf_hr: int = S_OK
        self.cap_rel_buf_hr: int = S_OK
        self.cap_empty_race: bool = False
        self.enforce_capture_release_abi: bool = False
        self._cap_buffer_acquired: bool = False
        self.fail_close_handle: bool = False
        self.ren_get_buf_hr: int = S_OK
        self.ren_get_buf_null: bool = False
        self.ren_rel_buf_hr: int = S_OK

        self.devices: list[dict[str, Any]] = [
            {
                "id": "{ep-spk}",
                "friendly": "Speakers (Realtek)",
                "mm_inst": r"{1}.HDAUDIO\FUNC_01&VEN_10EC",
                "iface": "",
                "dev_inst": "",
            },
            {
                "id": "{ep-ds5}",
                "friendly": "Speakers (DualSense)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6&MI_00\1",
                "iface": "",
                "dev_inst": "",
            },
        ]
        self.mix_format: WaveFormatEx | WaveFormatExtensible = WaveFormatExtensible(
            Format=WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22),
            wValidBitsPerSample=32,
            dwChannelMask=0x0033,
            SubFormat=KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
        )
        self.render_buffer = ctypes.create_string_buffer(4_096)
        self.capture_packets: list[tuple[int, int, bytes | None]] = []
        self.cap_released: list[int] = []
        self.ren_released: list[tuple[int, int]] = []
        self.init_flags_seen: list[int] = []

    def assert_com_active(self, op: str) -> None:
        tid = threading.get_ident()
        depth = self._co_depth_by_tid.get(tid, 0)
        if depth <= 0 and self.co_init_hr != RPC_E_CHANGED_MODE:
            self.violations.append(f"Use-after-CoUninitialize or uninitialized COM in {op}")

    def alloc_wstr(self, text: str) -> int:
        buf = ctypes.create_unicode_buffer(text)
        self._keepalive.append(buf)
        addr = ctypes.addressof(buf)
        self.allocated_mem.add(addr)
        return addr

    def alloc_struct_copy(self, struct_obj: ctypes.Structure) -> int:
        raw = bytes(struct_obj)
        buf = ctypes.create_string_buffer(raw, len(raw))
        self._keepalive.append(buf)
        addr = ctypes.addressof(buf)
        self.allocated_mem.add(addr)
        return addr

    def assert_zero_leaks(self) -> None:
        assert not self.violations, f"COM ABI violations: {self.violations}"
        leaked_objs = [(o.name, o.refcount) for o in self.objects if o.refcount != 0]
        assert not leaked_objs, f"Leaked COM refcounts: {leaked_objs}"
        assert not self.allocated_mem, f"Leaked CoTaskMem pointers: {self.allocated_mem}"
        assert not self.open_events, f"Leaked Win32 event handles: {self.open_events}"
        unbalanced = {tid: d for tid, d in self._co_depth_by_tid.items() if d != 0}
        assert not unbalanced, f"Unbalanced CoInitializeEx/CoUninitialize: {unbalanced}"

    # --- Fake ole32 & kernel32 facades ---
    def CoInitializeEx(self, _reserved: Any, _coinit: int) -> int:
        self.co_init_calls += 1
        if self.co_init_hr >= 0:
            tid = threading.get_ident()
            self._co_depth_by_tid[tid] = self._co_depth_by_tid.get(tid, 0) + 1
        return self.co_init_hr

    def CoUninitialize(self) -> None:
        self.co_uninit_calls += 1
        tid = threading.get_ident()
        depth = self._co_depth_by_tid.get(tid, 0)
        if depth <= 0:
            self.violations.append("CoUninitialize called without matching CoInitializeEx")
            return
        self._co_depth_by_tid[tid] = depth - 1

    def CoTaskMemFree(self, ptr: Any) -> None:
        addr = int(ptr.value if hasattr(ptr, "value") else ptr)
        if addr == 0:
            return
        self.assert_com_active("CoTaskMemFree")
        if addr not in self.allocated_mem:
            self.violations.append(f"Invalid or double CoTaskMemFree({addr:#x})")
        else:
            self.allocated_mem.remove(addr)

    def PropVariantClear(self, pv_ptr: Any) -> int:
        self.propvariant_clears += 1
        pv = ctypes.cast(pv_ptr, ctypes.POINTER(PropVariant)).contents
        pv.vt = 0
        pv.pwszVal = 0
        return S_OK

    def CoCreateInstance(
        self, _clsid: Any, _outer: Any, _ctx: int, _iid: Any, out_pp: Any
    ) -> int:
        self.assert_com_active("CoCreateInstance")
        if self.create_enum_hr < 0:
            return self.create_enum_hr
        if self.create_enum_null:
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
            return S_OK
        enum_obj = self._make_enumerator()
        ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = enum_obj.ptr
        return S_OK

    def CreateEventW(self, *_args: Any) -> int:
        if self.create_event_null:
            return 0
        self._next_evt += 1
        handle = self._next_evt
        self.open_events.add(handle)
        return handle

    def WaitForSingleObject(self, handle: int, _ms: int) -> int:
        if handle not in self.open_events:
            self.violations.append(f"WaitForSingleObject on closed handle {handle}")
        return 0

    def CloseHandle(self, handle: int) -> bool:
        if handle not in self.open_events:
            self.violations.append(f"CloseHandle on unknown/closed handle {handle}")
            return False
        self.open_events.remove(handle)
        if self.fail_close_handle:
            raise OSError("CloseHandle injected failure")
        return True

    # --- Real-vtable COM object factories ---
    def _make_prop_store(self, dev: dict[str, Any]) -> _FakeComObject:
        def _get_value(_self: int, pkey_p: Any, pv_p: Any) -> int:
            self.assert_com_active("IPropertyStore::GetValue")
            if dev.get("get_val_hr", S_OK) < 0:
                return int(dev["get_val_hr"])
            pkey = ctypes.cast(pkey_p, ctypes.POINTER(PropertyKey)).contents
            pv = ctypes.cast(pv_p, ctypes.POINTER(PropVariant)).contents
            sig = (pkey.fmtid.to_bytes(), int(pkey.pid))
            pk_fn = (PKEY_DEVICE_FRIENDLY_NAME.fmtid.to_bytes(), int(PKEY_DEVICE_FRIENDLY_NAME.pid))
            pk_mm = (PKEY_MMDEVICE_INSTANCE_ID.fmtid.to_bytes(), int(PKEY_MMDEVICE_INSTANCE_ID.pid))
            pk_if = (
                PKEY_MMDEVICE_INTERFACE_PATH.fmtid.to_bytes(),
                int(PKEY_MMDEVICE_INTERFACE_PATH.pid),
            )
            pk_di = (PKEY_DEVICE_INSTANCE_ID.fmtid.to_bytes(), int(PKEY_DEVICE_INSTANCE_ID.pid))
            mapping: dict[tuple[bytes, int], str] = {
                pk_fn: dev.get("friendly", ""),
                pk_mm: dev.get("mm_inst", ""),
                pk_if: dev.get("iface", ""),
                pk_di: dev.get("dev_inst", ""),
            }
            val = mapping.get(sig, "")
            if dev.get("non_string_vt"):
                pv.vt = 19  # VT_UI4
                pv.pwszVal = 123
                return S_OK
            if val:
                buf = ctypes.create_unicode_buffer(val)
                self._keepalive.append(buf)
                pv.vt = VT_LPWSTR
                pv.pwszVal = ctypes.addressof(buf)
            return S_OK

        return _FakeComObject(
            self,
            f"IPropertyStore({dev['id']})",
            {
                5: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(PropertyKey),
                        ctypes.POINTER(PropVariant),
                    ),
                    _get_value,
                )
            },
        )

    def _make_capture_client(self) -> _FakeComObject:
        def _get_buffer(
            _self: int,
            data_pp: Any,
            frames_p: Any,
            flags_p: Any,
            _dev_pos: Any,
            _qpc_pos: Any,
        ) -> int:
            self.assert_com_active("IAudioCaptureClient::GetBuffer")
            if self.cap_get_buf_hr < 0:
                return self.cap_get_buf_hr
            if not self.capture_packets and self.cap_empty_race:
                ctypes.cast(data_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
                ctypes.cast(frames_p, ctypes.POINTER(wintypes.UINT)).contents.value = 0
                ctypes.cast(flags_p, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
                self._cap_buffer_acquired = False
                return AUDCLNT_S_BUFFER_EMPTY
            n_frames, flags, payload = self.capture_packets.pop(0)
            if payload is not None:
                buf = ctypes.create_string_buffer(payload, len(payload))
                self._keepalive.append(buf)
                addr = ctypes.addressof(buf)
            else:
                addr = 0
            ctypes.cast(data_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
            ctypes.cast(frames_p, ctypes.POINTER(wintypes.UINT)).contents.value = n_frames
            ctypes.cast(flags_p, ctypes.POINTER(wintypes.DWORD)).contents.value = flags
            self._cap_buffer_acquired = True
            return S_OK

        def _rel_buffer(_self: int, n_frames: int) -> int:
            self.assert_com_active("IAudioCaptureClient::ReleaseBuffer")
            if self.enforce_capture_release_abi and not self._cap_buffer_acquired:
                self.violations.append(
                    "IAudioCaptureClient::ReleaseBuffer called without acquired packet"
                )
                return HR_OUT_OF_ORDER
            self._cap_buffer_acquired = False
            self.cap_released.append(int(n_frames))
            return self.cap_rel_buf_hr

        def _get_next(_self: int, pkt_p: Any) -> int:
            self.assert_com_active("IAudioCaptureClient::GetNextPacketSize")
            if self.cap_next_pkt_hr < 0:
                return self.cap_next_pkt_hr
            n_frames = (
                self.capture_packets[0][0]
                if self.capture_packets
                else (1 if self.cap_empty_race else 0)
            )
            ctypes.cast(pkt_p, ctypes.POINTER(wintypes.UINT)).contents.value = n_frames
            return S_OK

        return _FakeComObject(
            self,
            "IAudioCaptureClient",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_void_p),
                        ctypes.POINTER(wintypes.UINT),
                        ctypes.POINTER(wintypes.DWORD),
                        ctypes.POINTER(ctypes.c_uint64),
                        ctypes.POINTER(ctypes.c_uint64),
                    ),
                    _get_buffer,
                ),
                4: (ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.UINT), _rel_buffer),
                5: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)
                    ),
                    _get_next,
                ),
            },
        )

    def _make_render_client(self) -> _FakeComObject:
        def _get_buffer(_self: int, _req: int, data_pp: Any) -> int:
            self.assert_com_active("IAudioRenderClient::GetBuffer")
            if self.ren_get_buf_hr < 0:
                return self.ren_get_buf_hr
            addr = 0 if self.ren_get_buf_null else ctypes.addressof(self.render_buffer)
            ctypes.cast(data_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
            return S_OK

        def _rel_buffer(_self: int, written: int, flags: int) -> int:
            self.assert_com_active("IAudioRenderClient::ReleaseBuffer")
            self.ren_released.append((int(written), int(flags)))
            return self.ren_rel_buf_hr

        return _FakeComObject(
            self,
            "IAudioRenderClient",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        wintypes.UINT,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _get_buffer,
                ),
                4: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, wintypes.UINT, wintypes.DWORD
                    ),
                    _rel_buffer,
                ),
            },
        )

    def _make_audio_client(
        self,
        mix_format_override: WaveFormatEx | WaveFormatExtensible | None = None,
        *,
        start_hr_override: int | None = None,
        null_padding_slot: bool = False,
    ) -> _FakeComObject:
        def _initialize(
            _self: int,
            _share: int,
            flags: int,
            _dur: int,
            _per: int,
            _fmt: Any,
            _guid: Any,
        ) -> int:
            self.assert_com_active("IAudioClient::Initialize")
            self.init_flags_seen.append(int(flags))
            return self.init_hr

        def _get_buf_size(_self: int, sz_p: Any) -> int:
            self.assert_com_active("IAudioClient::GetBufferSize")
            if self.get_buf_size_hr < 0:
                return self.get_buf_size_hr
            ctypes.cast(sz_p, ctypes.POINTER(wintypes.UINT)).contents.value = self.buf_size_frames
            return S_OK

        def _get_padding(_self: int, pad_p: Any) -> int:
            self.assert_com_active("IAudioClient::GetCurrentPadding")
            if self.get_padding_hr < 0:
                return self.get_padding_hr
            ctypes.cast(pad_p, ctypes.POINTER(wintypes.UINT)).contents.value = self.padding_frames
            return S_OK

        def _get_mix(_self: int, out_pp: Any) -> int:
            self.assert_com_active("IAudioClient::GetMixFormat")
            if self.get_mix_hr < 0:
                return self.get_mix_hr
            fmt_obj = self.mix_format if mix_format_override is None else mix_format_override
            addr = 0 if self.get_mix_null else self.alloc_struct_copy(fmt_obj)
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
            return S_OK

        def _start(_self: int) -> int:
            self.assert_com_active("IAudioClient::Start")
            return self.start_hr if start_hr_override is None else start_hr_override

        def _stop(_self: int) -> int:
            self.assert_com_active("IAudioClient::Stop")
            return self.stop_hr

        def _set_event(_self: int, _evt: Any) -> int:
            self.assert_com_active("IAudioClient::SetEventHandle")
            return self.set_event_hr

        def _get_service(_self: int, riid_p: Any, out_pp: Any) -> int:
            self.assert_com_active("IAudioClient::GetService")
            if self.get_service_hr < 0:
                return self.get_service_hr
            riid = ctypes.cast(riid_p, ctypes.POINTER(ComGuid)).contents.to_bytes()
            if riid == IID_IAUDIO_CAPTURE_CLIENT.to_bytes():
                svc = self._make_capture_client()
            elif riid == IID_IAUDIO_RENDER_CLIENT.to_bytes():
                svc = self._make_render_client()
            else:
                return E_FAIL
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = svc.ptr
            return S_OK

        obj = _FakeComObject(
            self,
            "IAudioClient",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.c_int,
                        wintypes.DWORD,
                        ctypes.c_int64,
                        ctypes.c_int64,
                        ctypes.c_void_p,
                        ctypes.c_void_p,
                    ),
                    _initialize,
                ),
                4: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)
                    ),
                    _get_buf_size,
                ),
                6: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)
                    ),
                    _get_padding,
                ),
                8: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
                    ),
                    _get_mix,
                ),
                10: (ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p), _start),
                11: (ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p), _stop),
                13: (
                    ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p),
                    _set_event,
                ),
                14: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ComGuid),
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _get_service,
                ),
            },
        )
        if null_padding_slot:
            obj._vtable[6] = 0
        return obj

    def _make_device(self, dev: dict[str, Any]) -> _FakeComObject:
        def _activate(
            _self: int, _iid: Any, _ctx: int, _params: Any, out_pp: Any
        ) -> int:
            self.assert_com_active("IMMDevice::Activate")
            if self.activate_hr < 0:
                return self.activate_hr
            client = self._make_audio_client(
                dev.get("mix_format"),
                start_hr_override=dev.get("start_hr"),
                null_padding_slot=bool(dev.get("null_padding_slot", False)),
            )
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = client.ptr
            return S_OK

        def _open_store(_self: int, _stgm: int, out_pp: Any) -> int:
            self.assert_com_active("IMMDevice::OpenPropertyStore")
            if dev.get("open_store_hr", S_OK) < 0:
                return int(dev["open_store_hr"])
            store = self._make_prop_store(dev)
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = store.ptr
            return S_OK

        def _get_id(_self: int, out_pp: Any) -> int:
            self.assert_com_active("IMMDevice::GetId")
            if dev.get("get_id_hr", S_OK) < 0:
                return int(dev["get_id_hr"])
            addr = self.alloc_wstr(str(dev["id"]))
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
            return S_OK

        return _FakeComObject(
            self,
            f"IMMDevice({dev['id']})",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ComGuid),
                        wintypes.DWORD,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _activate,
                ),
                4: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        wintypes.DWORD,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _open_store,
                ),
                5: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
                    ),
                    _get_id,
                ),
            },
        )

    def _make_collection(self) -> _FakeComObject:
        def _get_count(_self: int, out_p: Any) -> int:
            self.assert_com_active("IMMDeviceCollection::GetCount")
            if self.get_count_hr < 0:
                return self.get_count_hr
            ctypes.cast(out_p, ctypes.POINTER(wintypes.UINT)).contents.value = len(self.devices)
            return S_OK

        def _item(_self: int, idx: int, out_pp: Any) -> int:
            self.assert_com_active("IMMDeviceCollection::Item")
            if idx in self.item_fail_indices:
                return E_FAIL
            dev_obj = self._make_device(self.devices[idx])
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_obj.ptr
            return S_OK

        return _FakeComObject(
            self,
            "IMMDeviceCollection",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)
                    ),
                    _get_count,
                ),
                4: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        wintypes.UINT,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _item,
                ),
            },
        )

    def _make_enumerator(self) -> _FakeComObject:
        def _enum_endpoints(_self: int, _flow: int, _mask: int, out_pp: Any) -> int:
            self.assert_com_active("IMMDeviceEnumerator::EnumAudioEndpoints")
            if self.enum_endpoints_hr < 0:
                return self.enum_endpoints_hr
            if self.enum_endpoints_null:
                ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
                return S_OK
            coll = self._make_collection()
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = coll.ptr
            return S_OK

        def _get_default(_self: int, _flow: int, _role: int, out_pp: Any) -> int:
            self.assert_com_active("IMMDeviceEnumerator::GetDefaultAudioEndpoint")
            if self.default_device_hr < 0 or self.default_device_index >= len(self.devices):
                return self.default_device_hr if self.default_device_hr < 0 else E_FAIL
            dev_obj = self._make_device(self.devices[self.default_device_index])
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_obj.ptr
            return S_OK

        def _get_device(_self: int, dev_id: str, out_pp: Any) -> int:
            self.assert_com_active("IMMDeviceEnumerator::GetDevice")
            if self.get_device_hr < 0:
                return self.get_device_hr
            if self.get_device_null:
                ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
                return S_OK
            for d in self.devices:
                if d["id"] == dev_id:
                    dev_obj = self._make_device(d)
                    out_ptr = ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p))
                    out_ptr.contents.value = dev_obj.ptr
                    return S_OK
            return E_FAIL

        return _FakeComObject(
            self,
            "IMMDeviceEnumerator",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.c_int,
                        wintypes.DWORD,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _enum_endpoints,
                ),
                4: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.c_int,
                        ctypes.c_int,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _get_default,
                ),
                5: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        wintypes.LPCWSTR,
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _get_device,
                ),
            },
        )


@allow_mock("WAIVER-056")
def _bind_runtime(monkeypatch: pytest.MonkeyPatch, rt: _InstrumentedComRuntime) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(wasapi_com, "_load_ole32", lambda: rt)
    monkeypatch.setattr(wasapi_ctypes, "_load_ole32", lambda: rt)
    monkeypatch.setattr(wasapi_ctypes, "_bind_kernel32_events", lambda: rt)


# =============================================================================
# 3. WASAPI COM GUIDs, Struct ABI, Refcount Leak & Fault-Injection Tests
# =============================================================================


@pytest.mark.unit
class TestWasapiComAbiAndRefcounts:
    def test_windows_sdk_guid_byte_layouts_and_packed_struct_abi(self) -> None:
        # Independent Windows SDK GUID oracle via uuid.UUID(...).bytes_le (mixed-endian ABI)
        expected_guids: list[tuple[ComGuid, str]] = [
            (CLSID_MMDEVICE_ENUMERATOR, "BCDE0395-E52F-467C-8E3D-C4579291692E"),
            (IID_IMMDEVICE_ENUMERATOR, "A95664D2-9614-4F35-A746-DE8DB63617E6"),
            (IID_IAUDIO_CLIENT, "1CB9AD4C-DBFA-4C32-B178-C2F568A703B2"),
            (IID_IAUDIO_CAPTURE_CLIENT, "C8ADBD64-E71E-48A0-A4DE-185C395CD317"),
            (IID_IAUDIO_RENDER_CLIENT, "F294ACFC-3146-4483-A7BF-ADDCA7C260E2"),
            (KSDATAFORMAT_SUBTYPE_PCM, "00000001-0000-0010-8000-00AA00389B71"),
            (KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, "00000003-0000-0010-8000-00AA00389B71"),
        ]
        for guid, canonical in expected_guids:
            assert ctypes.sizeof(guid) == 16
            assert guid.to_bytes() == uuid.UUID(canonical).bytes_le

        # Exact PKEY fmtid + pid checks
        assert PKEY_DEVICE_FRIENDLY_NAME.fmtid.to_bytes() == uuid.UUID(
            "A45C254E-DF1C-4EFD-8020-67D146A850E0"
        ).bytes_le
        assert PKEY_DEVICE_FRIENDLY_NAME.pid == 14
        assert PKEY_DEVICE_INSTANCE_ID.fmtid.to_bytes() == uuid.UUID(
            "78C34FC8-104A-4ACA-9EA4-524D52996E57"
        ).bytes_le
        assert PKEY_DEVICE_INSTANCE_ID.pid == 256
        assert ctypes.sizeof(PropertyKey) == 20

        # Packed ABI sizes & field offsets (_pack_ = 1 mandatory for Windows WASAPI)
        assert ctypes.sizeof(WaveFormatEx) == 18
        assert ctypes.sizeof(WaveFormatExtensible) == 40
        assert WaveFormatEx.wFormatTag.offset == 0
        assert WaveFormatEx.nSamplesPerSec.offset == 4
        assert WaveFormatEx.cbSize.offset == 16
        assert WaveFormatExtensible.wValidBitsPerSample.offset == 18
        assert WaveFormatExtensible.dwChannelMask.offset == 20
        assert WaveFormatExtensible.SubFormat.offset == 24
        assert ctypes.sizeof(PropVariant) == 24 if ctypes.sizeof(ctypes.c_void_p) == 8 else 16

        # Flag bitmasks & SPEAKER_QUAD=0x0033
        assert WASAPI_LOOPBACK_CAPTURE_FLAGS == (
            AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY
            | AUDCLNT_STREAMFLAGS_EVENTCALLBACK
            | AUDCLNT_STREAMFLAGS_LOOPBACK
        )
        assert WASAPI_LOOPBACK_CAPTURE_FLAGS == 0x88060000
        assert (WASAPI_RENDER_FLAGS & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM) == 0

        cap_fmt = build_capture_float32_format(48_000, 2)
        assert (cap_fmt.wFormatTag, cap_fmt.nChannels, cap_fmt.nSamplesPerSec) == (
            WAVE_FORMAT_IEEE_FLOAT,
            2,
            48_000,
        )
        assert cap_fmt.nBlockAlign == 8 and cap_fmt.nAvgBytesPerSec == 384_000

        # Instance ID strict matching
        assert is_dualsense_instance_id(r"USB\VID_054C&PID_0CE6&MI_00\1") is True
        assert is_dualsense_instance_id(r"usb\vid_054c&pid_0df2\edge") is True
        assert is_dualsense_instance_id(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892") is False

        # inspect_render_mix_format exhaustive matrix
        assert inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 768_000, 16, 32, 0)
        ) == WasapiRenderFormat(4, 48_000, 32, "float32")
        assert inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_PCM, 4, 48_000, 384_000, 8, 16, 0)
        ) == WasapiRenderFormat(4, 48_000, 16, "pcm16")
        assert inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 6, 44_100, 1_058_400, 24, 32, 22),
            KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.to_bytes(),
        ) == WasapiRenderFormat(6, 44_100, 32, "float32")
        assert inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 384_000, 8, 16, 22),
            KSDATAFORMAT_SUBTYPE_PCM.to_bytes(),
        ) == WasapiRenderFormat(4, 48_000, 16, "pcm16")

        for bad_wfx, bad_sub in (
            (WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 384_000, 8, 32, 0), None),
            (WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 0, 0, 16, 32, 0), None),
            (WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 384_000, 8, 16, 0), None),
            (WaveFormatEx(WAVE_FORMAT_PCM, 4, 48_000, 576_000, 12, 24, 0), None),
            (WaveFormatEx(0x0006, 4, 48_000, 192_000, 4, 8, 0), None),
            (WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22), b"\x00" * 16),
        ):
            with pytest.raises(ValueError):
                inspect_render_mix_format(bad_wfx, bad_sub)

    def test_vtable_null_negative_guards_and_com_release(self) -> None:
        with pytest.raises(OSError, match="Null COM interface"):
            _vtable_func(0, 2, wintypes.ULONG)
        for neg in (-1, -42):
            with pytest.raises(OSError, match="Invalid COM vtable slot"):
                _vtable_func(0x1000, neg, wintypes.ULONG)

        null_vt = ctypes.c_void_p(0)
        with pytest.raises(OSError, match="Null COM vtable pointer"):
            _vtable_func(ctypes.addressof(null_vt), 2, wintypes.ULONG)

        vt_small = (ctypes.c_void_p * 4)(0, 0, 0, 0)
        obj_small = ctypes.c_void_p(ctypes.addressof(vt_small))
        with pytest.raises(OSError, match="Null COM vtable slot 1"):
            _vtable_func(ctypes.addressof(obj_small), 1, wintypes.ULONG)

        # com_release on None/0/broken vtable never raises
        com_release(None)
        com_release(0)
        com_release(ctypes.addressof(null_vt))

    def test_vtable_oob_positive_slot_must_be_rejected(self) -> None:
        """STRICT COM ABI ORACLE: absurd OOB vtable slot (1024) MUST be rejected cleanly!

        Uses a safe allocated 1025-entry ctypes array (zero segfault risk). Exposes real bug
        in wasapi_com.py:180-195 where _vtable_func has no upper-bound slot validation.
        """
        sentinel_cb = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p)(lambda _p: 0)
        vt_huge = (ctypes.c_void_p * 1025)()
        vt_huge[1024] = ctypes.cast(sentinel_cb, ctypes.c_void_p).value
        obj_huge = ctypes.c_void_p(ctypes.addressof(vt_huge))
        with pytest.raises(OSError, match="slot"):
            _vtable_func(ctypes.addressof(obj_huge), 1024, ctypes.c_long)

    @allow_mock("WAIVER-056")
    def test_enumerate_endpoints_refcounts_coinit_and_fault_injection(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Non-Windows returns [] without loading ole32
        monkeypatch.setattr(sys, "platform", "linux")
        assert enumerate_wasapi_render_endpoints() == []

        # 2. Happy path covering all 3 PKEY fallbacks, non-string VT, and partial store failures
        rt = _InstrumentedComRuntime()
        rt.devices = [
            {
                "id": "{ep-1}",
                "friendly": "Speakers (DualSense)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6",
            },
            {
                "id": "{ep-2}",
                "friendly": "Edge Headset",
                "mm_inst": "SWD\\GENERIC",
                "iface": r"{2}.\\?\usb#vid_054c&pid_0df2",
            },
            {
                "id": "{ep-3}",
                "friendly": "Realtek",
                "mm_inst": "",
                "iface": "",
                "dev_inst": r"HDAUDIO\FUNC_01",
            },
            {
                "id": "{ep-4}",
                "get_id_hr": E_FAIL,
                "open_store_hr": E_FAIL,
            },
            {
                "id": "{ep-5}",
                "non_string_vt": True,
            },
            {
                "id": "{ep-6}",
                "get_val_hr": E_FAIL,
            },
        ]
        _bind_runtime(monkeypatch, rt)
        eps = enumerate_wasapi_render_endpoints()
        assert len(eps) == 6
        assert eps[0].is_dualsense is True and eps[1].is_dualsense is True
        assert eps[2].is_dualsense is False and eps[2].instance_id == r"HDAUDIO\FUNC_01"
        assert eps[3].endpoint_id == "" and eps[3].friendly_name == ""
        assert eps[4].friendly_name == "" and eps[5].friendly_name == ""
        assert rt.propvariant_clears > 0
        rt.assert_zero_leaks()

        # 3. RPC_E_CHANGED_MODE (STA thread) MUST NOT call CoUninitialize; S_FALSE MUST call it
        for hr_co, exp_uninit in ((S_FALSE, 1), (RPC_E_CHANGED_MODE, 0)):
            rt_co = _InstrumentedComRuntime()
            rt_co.co_init_hr = hr_co
            _bind_runtime(monkeypatch, rt_co)
            assert len(enumerate_wasapi_render_endpoints()) == 2
            assert rt_co.co_uninit_calls == exp_uninit
            rt_co.assert_zero_leaks()

        # 4. Exhaustive fault injection across every enumeration COM call -> ZERO leaks!
        for cfg in (
            {"create_enum_hr": E_FAIL},
            {"create_enum_null": True},
            {"enum_endpoints_hr": E_FAIL},
            {"enum_endpoints_null": True},
            {"get_count_hr": E_FAIL},
            {"item_fail_indices": {0}},
        ):
            rt_f = _InstrumentedComRuntime()
            for k, v in cfg.items():
                setattr(rt_f, k, v)
            _bind_runtime(monkeypatch, rt_f)
            if "create_enum_hr" in cfg or "create_enum_null" in cfg:
                with pytest.raises(OSError):
                    enumerate_wasapi_render_endpoints()
            else:
                res = enumerate_wasapi_render_endpoints()
                assert isinstance(res, list)
            rt_f.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    def test_loopback_capture_happy_silent_errors_refcounts_and_worker_thread(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Happy path: default is DualSense -> loop guard skips it & opens non-DualSense alt!
        rt = _InstrumentedComRuntime()
        rt.default_device_index = 1  # DualSense is default -> MUST fall back to {ep-spk}!
        loud_garbage = struct.pack("<4f", 0.99, -0.99, 0.88, -0.88)
        real_pcm = struct.pack("<4f", 0.25, -0.5, 0.75, -0.25)
        rt.capture_packets = [
            (2, 0, real_pcm),
            (2, AUDCLNT_BUFFERFLAGS_SILENT, loud_garbage),  # SILENT flag MUST zero despite garbage!
            (1, 0, None),  # NULL data_ptr MUST zero cleanly!
            (0, 0, None),  # 0-frame packet edge
        ]
        _bind_runtime(monkeypatch, rt)

        cap = Win32WasapiLoopbackCapture()
        # Closed read & empty private guard branches return cleanly
        assert cap.read_stereo_frames() == []
        cap._bind_capture_vtable()
        cap._drain_packet(None, None, [])
        cap.open()
        assert cap.endpoint_name == "Speakers (Realtek)"
        assert rt.init_flags_seen == [WASAPI_LOOPBACK_CAPTURE_FLAGS]
        frames = cap.read_stereo_frames(timeout_ms=5)
        assert len(frames) == 5
        assert frames[0] == pytest.approx((0.25, -0.5))
        assert frames[1] == pytest.approx((0.75, -0.25))
        assert frames[2:] == [(0.0, 0.0), (0.0, 0.0), (0.0, 0.0)]
        assert rt.cap_released == [2, 2, 1]
        cap.close()
        rt.assert_zero_leaks()

        # 2. Direct non-DualSense default, 0-frame packet, Stop OSError suppressed & lazy rebind
        rt2 = _InstrumentedComRuntime()
        rt2.default_device_index = 0
        rt2.capture_packets = [(1, 0, struct.pack("<2f", 0.1, -0.1))]
        _bind_runtime(monkeypatch, rt2)
        cap2 = Win32WasapiLoopbackCapture()
        cap2.open()
        cap2._fn_get_next = None  # force lazy re-bind path
        assert len(cap2.read_stereo_frames()) == 1
        # Direct 0-frame _drain_packet branch
        rt2.capture_packets = [(0, 0, None)]
        zero_out: list[tuple[float, float]] = []
        cap2._drain_packet(cap2._fn_get_buf, cap2._fn_rel_buf, zero_out)
        assert zero_out == []
        # Nullify vtable slot 11 (Stop) on client to exercise close() OSError suppression
        cli_obj = next(o for o in rt2.objects if o.name == "IAudioClient")
        cli_obj._vtable[11] = 0
        cap2.close()
        rt2.assert_zero_leaks()

        # 2b. Exception inside _describe_imm_device releases dev_addr cleanly (zero leak!)
        rt_desc = _InstrumentedComRuntime()
        _bind_runtime(monkeypatch, rt_desc)

        def _boom_desc(_ole: Any, _dev: int) -> Any:
            raise RuntimeError("describe boom")

        with monkeypatch.context() as mp_ctx:
            mp_ctx.setattr(wasapi_ctypes, "_describe_imm_device", _boom_desc)
            with pytest.raises(RuntimeError, match="describe boom"):
                Win32WasapiLoopbackCapture().open()
        rt_desc.assert_zero_leaks()

        # 3. Exhaustive HRESULT failure injection at EVERY open() step -> ZERO leaks
        ds5_only = [{"id": "{ep-ds5}", "friendly": "DS5", "mm_inst": "VID_054C&PID_0CE6"}]
        open_faults: list[dict[str, Any]] = [
            {"create_enum_hr": E_FAIL},
            {"default_device_hr": E_FAIL, "devices": ds5_only},
            {"default_device_index": 1, "get_device_hr": E_FAIL},
            {"activate_hr": E_FAIL},
            {"init_hr": E_FAIL},
            {"create_event_null": True},
            {"set_event_hr": E_FAIL},
            {"get_service_hr": E_FAIL},
            {"start_hr": E_FAIL},
        ]
        for fault in open_faults:
            rt_f = _InstrumentedComRuntime()
            for k, v in fault.items():
                setattr(rt_f, k, v)
            _bind_runtime(monkeypatch, rt_f)
            bad = Win32WasapiLoopbackCapture()
            with pytest.raises(OSError):
                bad.open()
            rt_f.assert_zero_leaks()

        # 4. Stream-time HRESULTs: GetNextPacketSize, GetBuffer, ReleaseBuffer
        for field_name in ("cap_next_pkt_hr", "cap_get_buf_hr", "cap_rel_buf_hr"):
            for hr_code, expected_u32 in (
                (HR_DEVICE_INVALIDATED, AUDCLNT_E_DEVICE_INVALIDATED),
                (HR_SERVICE_NOT_RUNNING, AUDCLNT_E_SERVICE_NOT_RUNNING),
            ):
                rt_err = _InstrumentedComRuntime()
                rt_err.capture_packets = [(1, 0, struct.pack("<2f", 0.1, -0.1))]
                setattr(rt_err, field_name, hr_code)
                _bind_runtime(monkeypatch, rt_err)
                c = Win32WasapiLoopbackCapture()
                c.open()
                with pytest.raises(WasapiDeviceInvalidatedError) as exc_info:
                    c.read_stereo_frames()
                assert exc_info.value.hresult == expected_u32
                c.close()
                rt_err.assert_zero_leaks()

        # 5. Worker-thread CoInitializeEx/CoUninitialize exact pairing
        rt_thr = _InstrumentedComRuntime()
        _bind_runtime(monkeypatch, rt_thr)
        thread_errors: list[BaseException] = []

        def _worker() -> None:
            try:
                wc = Win32WasapiLoopbackCapture()
                wc.open()
                wc.read_stereo_frames()
                wc.close()
            except BaseException as exc:  # pragma: no cover
                thread_errors.append(exc)

        t = threading.Thread(target=_worker)
        t.start()
        t.join(timeout=5.0)
        assert not t.is_alive() and not thread_errors
        rt_thr.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    def test_dualsense_render_happy_errors_refcounts_and_release_buffer_guard(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Happy path open + write + full padding + pack exception -> ReleaseBuffer(0, 0)
        rt = _InstrumentedComRuntime()
        _bind_runtime(monkeypatch, rt)

        ren = Win32WasapiDualSenseRender()
        assert ren.render_format is None
        ren._bind_render_vtable()  # guard when closed
        assert ren.write_frames([(0.0, 0.0)], [(0.1, -0.1)]) == 0
        fmt = ren.open()
        assert fmt == WasapiRenderFormat(4, 48_000, 32, "float32")
        assert ren.endpoint_name == "Speakers (DualSense)"
        assert rt.init_flags_seen == [WASAPI_RENDER_FLAGS]

        # Lazy vtable rebind + normal write
        ren._fn_get_pad = None
        wrote = ren.write_frames([(0.5, -0.5), (0.1, -0.1)], [(0.25, -0.75), (0.5, -0.5)])
        assert wrote == 2 and rt.ren_released[-1] == (2, 0)
        assert struct.unpack_from("<4f", rt.render_buffer.raw, 0) == pytest.approx(
            (0.0, 0.0, 0.25, -0.75)
        )

        # Full buffer (padding == buf_frames) -> writes 0 without calling GetBuffer
        rt.padding_frames = rt.buf_size_frames
        assert ren.write_frames([(0.0, 0.0)], [(0.2, -0.2)]) == 0
        rt.padding_frames = 4

        # Exception inside pack_render_frames MUST still call ReleaseBuffer(0, 0)!
        orig_pack = wasapi_ctypes.pack_render_frames

        def _boom(*_a: Any, **_kw: Any) -> bytes:
            raise RuntimeError("pack failed")

        monkeypatch.setattr(wasapi_ctypes, "pack_render_frames", _boom)
        with pytest.raises(RuntimeError, match="pack failed"):
            ren.write_frames([(0.0, 0.0)], [(0.2, -0.2)])
        assert rt.ren_released[-1] == (0, 0)
        monkeypatch.setattr(wasapi_ctypes, "pack_render_frames", orig_pack)

        # ReleaseBuffer / GetCurrentPadding / GetBuffer HRESULT -> WasapiDeviceInvalidatedError
        for field_name in ("get_padding_hr", "ren_get_buf_hr", "ren_rel_buf_hr"):
            setattr(rt, field_name, HR_DEVICE_INVALIDATED)
            with pytest.raises(WasapiDeviceInvalidatedError) as exc_info:
                ren.write_frames([(0.0, 0.0)], [(0.2, -0.2)])
            assert exc_info.value.hresult == AUDCLNT_E_DEVICE_INVALIDATED
            setattr(rt, field_name, S_OK)

        # NULL GetBuffer pointer raises OSError cleanly
        rt.ren_get_buf_null = True
        with pytest.raises(OSError, match="GetBuffer"):
            ren.write_frames([(0.0, 0.0)], [(0.2, -0.2)])
        rt.ren_get_buf_null = False

        # Nullify vtable slot 11 (Stop) to exercise close() OSError suppression
        cli_ren = next(o for o in rt.objects if o.name == "IAudioClient")
        cli_ren._vtable[11] = 0
        ren.close()
        rt.assert_zero_leaks()

        # 2. Exhaustive open() fault injection -> ZERO leaked COM objects or CoTaskMem!
        bad_stereo = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 384_000, 8, 32, 0)
        render_faults: list[tuple[dict[str, Any], type[Exception]]] = [
            ({"create_enum_hr": E_FAIL}, OSError),
            ({"devices": [{"id": "{ep-spk}", "friendly": "Spk", "mm_inst": "HDAUDIO"}]}, OSError),
            ({"get_device_hr": E_FAIL}, OSError),
            ({"get_device_null": True}, OSError),
            ({"activate_hr": E_FAIL}, OSError),
            ({"get_mix_hr": E_FAIL}, OSError),
            ({"get_mix_null": True}, OSError),
            ({"mix_format": bad_stereo}, ValueError),
            ({"init_hr": E_FAIL}, OSError),
            ({"get_buf_size_hr": E_FAIL}, OSError),
            ({"buf_size_frames": 0}, OSError),
            ({"get_service_hr": E_FAIL}, OSError),
            ({"start_hr": E_FAIL}, OSError),
        ]
        for fault, exc_cls in render_faults:
            rt_f = _InstrumentedComRuntime()
            for k, v in fault.items():
                setattr(rt_f, k, v)
            _bind_runtime(monkeypatch, rt_f)
            bad_ren = Win32WasapiDualSenseRender()
            with pytest.raises(exc_cls):
                bad_ren.open()
            rt_f.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    @pytest.mark.parametrize(
        ("target", "fault_field"),
        [
            ("render", "get_device_hr"),
            ("render", "get_mix_hr"),
            ("render", "start_hr"),
            ("capture", "set_event_hr"),
            ("capture", "start_hr"),
        ],
    )
    def test_open_paths_classify_audclnt_e_device_invalidated(
        self, monkeypatch: pytest.MonkeyPatch, target: str, fault_field: str
    ) -> None:
        """STRICT WASAPI ORACLE: 0x88890004 during open() MUST raise WasapiDeviceInvalidatedError!

        Exposes real bug in wasapi_ctypes.py:251-252, 352-353, 356-357, 487-488, 516-517
        where AUDCLNT_E_DEVICE_INVALIDATED is swallowed into a generic OSError without HRESULT,
        breaking automatic reconnect in LiveAudioHapticsWorker.
        """
        rt = _InstrumentedComRuntime()
        setattr(rt, fault_field, HR_DEVICE_INVALIDATED)
        _bind_runtime(monkeypatch, rt)
        if target == "render":
            obj: Any = Win32WasapiDualSenseRender()
        else:
            obj = Win32WasapiLoopbackCapture()
        with pytest.raises(WasapiDeviceInvalidatedError) as exc_info:
            obj.open()
        assert exc_info.value.hresult == AUDCLNT_E_DEVICE_INVALIDATED
        rt.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    def test_mmcss_pro_audio_and_real_ole32_prototypes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if sys.platform == "win32":
            ole32 = wasapi_com._load_ole32()
            assert ole32.CoUninitialize.restype is None
            assert ole32.CoTaskMemFree.restype is None
            k32 = wasapi_com._bind_kernel32_events()
            assert k32.CreateEventW.restype == ctypes.c_void_p
            # Read-only real MMCSS smoke
            h = enter_pro_audio_mmcss()
            leave_pro_audio_mmcss(h)

        # Mocked avrt.dll success, NULL handle, and OSError paths
        monkeypatch.setattr(sys, "platform", "win32")
        reverted: list[int] = []

        class _FakeDllFn:
            def __init__(self, fn: Callable[..., Any]) -> None:
                self._fn = fn
                self.argtypes: list[Any] = []
                self.restype: Any = None

            def __call__(self, *args: Any) -> Any:
                return self._fn(*args)

        class _FakeAvrt:
            def __init__(self, handle_ret: int, fail_revert: bool = False) -> None:
                def _set(_task: str, _idx: Any) -> int:
                    return handle_ret

                def _rev(handle: int) -> bool:
                    if fail_revert:
                        raise OSError("revert fail")
                    reverted.append(handle)
                    return True

                self.AvSetMmThreadCharacteristicsW = _FakeDllFn(_set)
                self.AvRevertMmThreadCharacteristics = _FakeDllFn(_rev)

        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: _FakeAvrt(0x999))
        assert enter_pro_audio_mmcss() == 0x999
        leave_pro_audio_mmcss(0x999)
        assert reverted == [0x999]
        leave_pro_audio_mmcss(None)

        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: _FakeAvrt(0, True))
        assert enter_pro_audio_mmcss() is None
        leave_pro_audio_mmcss(0x111)  # suppresses OSError

        def _fail_dll(*_a: Any, **_k: Any) -> Any:
            raise OSError("no avrt")

        monkeypatch.setattr(ctypes, "WinDLL", _fail_dll)
        assert enter_pro_audio_mmcss() is None

        monkeypatch.setattr(sys, "platform", "linux")
        assert enter_pro_audio_mmcss() is None
        leave_pro_audio_mmcss(0x999)

        # Direct _extract_mix_format error check
        rt_mix = _InstrumentedComRuntime()
        rt_mix.get_mix_hr = E_FAIL
        _bind_runtime(monkeypatch, rt_mix)
        rt_mix.CoInitializeEx(None, 0)
        cli = rt_mix._make_audio_client()
        with pytest.raises(OSError, match="GetMixFormat"):
            _extract_mix_format(cli.ptr, rt_mix)
        com_release(cli.ptr)
        rt_mix.CoUninitialize()
        rt_mix.assert_zero_leaks()


# =============================================================================
# 4. Arbitrated DSP Torture & WASAPI COM ABI Regression Suite (TA1-3,7,10 & TB4,5,7,9)
# =============================================================================


@pytest.mark.unit
class TestArbitratedDspAndComTorture:
    def test_ta1_stereo_linear_resampler_rate_validation(self) -> None:
        """TA1 (kills A1): StereoLinearResampler rejects non-positive and bool rates."""
        for bad_src, bad_dst in (
            (0, 48_000),
            (48_000, 0),
            (0, 0),
            (-48_000, 44_100),
            (48_000, -44_100),
            (True, 48_000),
            (48_000, True),
            (False, 48_000),
        ):
            with pytest.raises(ValueError):
                StereoLinearResampler(bad_src, bad_dst)

    @pytest.mark.parametrize("lookahead_ms", [0.0, 30.0])
    @pytest.mark.parametrize("poison_val", [1e308, 1e305])
    def test_ta2_mic_dsp_state_poisoning_and_lookahead_recovery(
        self, lookahead_ms: float, poison_val: float
    ) -> None:
        """TA2 (kills A2): Per-sample safe bound prevents NaN/Inf/spike leakage into delay buf."""
        proc = ClickProofMicDsp(MicDspConfig(lookahead_ms=lookahead_ms))
        proc._hpf._z1 = poison_val
        out1, _ = proc.process([0.0] * 10)
        assert len(out1) == 10
        assert all(math.isfinite(y) and -1.0 <= y <= 1.0 for y in out1)
        assert proc._hop_sq == 0.0 and math.isfinite(proc._hop_sq)
        assert proc._hpf._z1 == 0.0 and proc._hpf._z2 == 0.0
        assert all(math.isfinite(v) and v == 0.0 for v in proc._delay_buf)

        out2, _ = proc.process([0.0] * 1_600)
        assert all(math.isfinite(y) and -1.0 <= y <= 1.0 for y in out2)
        assert max(abs(y) for y in out2) < 1e-6

    def test_ta3_mic_dsp_config_upper_bounds_and_db_to_linear_totality(self) -> None:
        """TA3 (kills A3): Upper bounds stop OOM/OverflowError; db_to_linear is total."""
        for bad_kw in (
            {"open_threshold_db": 3100.0},
            {"close_threshold_db": 3100.0, "open_threshold_db": 3100.0},
            {"open_threshold_db": 120.1},
            {"lookahead_ms": 1e12},
            {"lookahead_ms": 1000.1},
            {"attack_open_ms": 1e308},
            {"attack_open_ms": 10_000.1},
            {"hop_ms": 1e308},
            {"hop_ms": 1000.1},
            {"release_ms": 1e308},
            {"release_ms": 60_000.1},
            {"sample_rate": 768_001},
            {"sample_rate": True},
        ):
            with pytest.raises(ValueError):
                MicDspConfig(**bad_kw)

        assert math.isfinite(db_to_linear(7000.0)) and db_to_linear(7000.0) == 1e300
        assert db_to_linear(-1e9) == 0.0
        assert db_to_linear(float("nan")) == 0.0
        assert db_to_linear(float("inf")) == 0.0
        assert db_to_linear(float("-inf")) == 0.0

    def test_ta7_haptics_post_spike_silence_recovery_oracle(self) -> None:
        """TA7 (kills A7): Pre-LPF clamp prevents 1e308/3.4e38 spikes pinning VCM motors."""
        for spike_block in ([(1e308, -1e308)] * 4, [(3.4e38, -3.4e38)]):
            proc = AudioToHapticsProcessor(HapticsConfig())
            _ = proc.process_to_vcm_stereo(spike_block)
            for z in (
                proc._lpf_left._z1,
                proc._lpf_left._z2,
                proc._lpf_right._z1,
                proc._lpf_right._z2,
            ):
                assert abs(z) < 10.0
            silence = proc.process_to_vcm_stereo([(0.0, 0.0)] * 4_800)
            assert max(max(abs(a), abs(b)) for a, b in silence[2_400:]) < 1e-3

        proc_mid = AudioToHapticsProcessor(HapticsConfig())
        mid_out = proc_mid.process_to_vcm_stereo([(1e308, 0.0)] + [(0.0, 0.0)] * 5_000)
        assert abs(proc_mid._lpf_left._z1) < 10.0
        assert max(max(abs(a), abs(b)) for a, b in mid_out[2_400:]) < 1e-3

        # Direct register poison recovers immediately via per-sample bound guard
        proc_mid._lpf_left._z1 = 1e308
        rec = proc_mid.process_to_vcm_stereo([(0.0, 0.0)] * 8)
        assert all(math.isfinite(a) and math.isfinite(b) for a, b in rec)
        assert proc_mid._lpf_left._z1 == 0.0 and proc_mid._lpf_left._z2 == 0.0

    def test_ta10_biquad_subnormal_freedom_and_silence_decay_oracle(self) -> None:
        """TA10 (kills A10): Flush subnormals to exact 0.0 after impulse + 100k silence."""
        fmin = sys.float_info.min
        for flt in (
            BiquadFilter.butterworth_lowpass(160.0, 48_000),
            BiquadFilter.butterworth_highpass(100.0, 48_000),
        ):
            flt.process_sample(1.0)
            for _ in range(100_000):
                flt.process_sample(0.0)
            assert flt._z1 == 0.0 and flt._z2 == 0.0
            assert not (0.0 < abs(flt._z1) < fmin) and not (0.0 < abs(flt._z2) < fmin)

        mic = ClickProofMicDsp(MicDspConfig())
        mic.process([1.0] + [0.0] * 100_000)
        assert mic._hpf._z1 == 0.0 and mic._hpf._z2 == 0.0

        hap = AudioToHapticsProcessor(HapticsConfig())
        hap.process_to_vcm_stereo([(1.0, -1.0)] + [(0.0, 0.0)] * 100_000)
        assert (
            hap._lpf_left._z1 == 0.0
            and hap._lpf_left._z2 == 0.0
            and hap._lpf_right._z1 == 0.0
            and hap._lpf_right._z2 == 0.0
        )

    @allow_mock("WAIVER-056")
    def test_tb4_capture_buffer_empty_skips_release_buffer_and_breaks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB4 (kills B4): AUDCLNT_S_BUFFER_EMPTY must NOT call ReleaseBuffer and must break."""
        rt = _InstrumentedComRuntime()
        rt.default_device_index = 0
        rt.cap_empty_race = True
        rt.enforce_capture_release_abi = True
        rt.capture_packets = [(2, 0, struct.pack("<4f", 0.25, -0.25, 0.5, -0.5))]
        _bind_runtime(monkeypatch, rt)

        cap = Win32WasapiLoopbackCapture()
        cap.open()
        frames = cap.read_stereo_frames(timeout_ms=5)
        assert len(frames) == 2
        assert frames[0] == pytest.approx((0.25, -0.25))
        assert frames[1] == pytest.approx((0.5, -0.5))
        assert rt.cap_released == [2]
        cap.close()
        rt.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    def test_tb5_resources_invalidated_hresult_classification_and_zero_leaks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB5 (kills B5 COM): 0x88890026 maps to WasapiDeviceInvalidatedError everywhere."""
        for target, field in (
            ("capture_open", "start_hr"),
            ("capture_read", "cap_next_pkt_hr"),
            ("capture_read", "cap_get_buf_hr"),
            ("capture_read", "cap_rel_buf_hr"),
            ("render_open", "get_mix_hr"),
            ("render_open", "start_hr"),
            ("render_write", "get_padding_hr"),
            ("render_write", "ren_get_buf_hr"),
            ("render_write", "ren_rel_buf_hr"),
        ):
            rt = _InstrumentedComRuntime()
            rt.capture_packets = [(1, 0, struct.pack("<2f", 0.1, -0.1))]
            _bind_runtime(monkeypatch, rt)
            if target == "capture_open":
                setattr(rt, field, HR_RESOURCES_INVALIDATED)
                with pytest.raises(WasapiDeviceInvalidatedError) as ei:
                    Win32WasapiLoopbackCapture().open()
                assert ei.value.hresult == AUDCLNT_E_RESOURCES_INVALIDATED
            elif target == "capture_read":
                c = Win32WasapiLoopbackCapture()
                c.open()
                setattr(rt, field, HR_RESOURCES_INVALIDATED)
                with pytest.raises(WasapiDeviceInvalidatedError) as ei:
                    c.read_stereo_frames()
                assert ei.value.hresult == AUDCLNT_E_RESOURCES_INVALIDATED
                c.close()
            elif target == "render_open":
                setattr(rt, field, HR_RESOURCES_INVALIDATED)
                with pytest.raises(WasapiDeviceInvalidatedError) as ei:
                    Win32WasapiDualSenseRender().open()
                assert ei.value.hresult == AUDCLNT_E_RESOURCES_INVALIDATED
            else:
                r = Win32WasapiDualSenseRender()
                r.open()
                setattr(rt, field, HR_RESOURCES_INVALIDATED)
                with pytest.raises(WasapiDeviceInvalidatedError) as ei:
                    r.write_frames([(0.0, 0.0)], [(0.2, -0.2)])
                assert ei.value.hresult == AUDCLNT_E_RESOURCES_INVALIDATED
                r.close()
            rt.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    def test_tb7_dualsense_render_probes_all_candidates_skipping_2ch_and_empty_id(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB7 (kills B7): Probes past 2-ch and empty-ID DualSense endpoints with zero leaks."""
        stereo_2ch = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 384_000, 8, 32, 0)
        quad_4ch = WaveFormatExtensible(
            Format=WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22),
            wValidBitsPerSample=32,
            dwChannelMask=0x0033,
            SubFormat=KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
        )

        # Scenario A: 2-ch DualSense Headset precedes 4-ch DualSense Speakers
        rt_a = _InstrumentedComRuntime()
        rt_a.devices = [
            {
                "id": "{ds5-2ch}",
                "friendly": "Headset (DualSense 2-ch)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6&MI_00\1",
                "mix_format": stereo_2ch,
            },
            {
                "id": "{ds5-4ch}",
                "friendly": "Speakers (DualSense 4-ch)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6&MI_00\2",
                "mix_format": quad_4ch,
            },
        ]
        _bind_runtime(monkeypatch, rt_a)
        ren_a = Win32WasapiDualSenseRender()
        fmt_a = ren_a.open()
        assert fmt_a.channels == 4 and ren_a.endpoint_name == "Speakers (DualSense 4-ch)"
        ren_a.close()
        rt_a.assert_zero_leaks()

        # Scenario B: Empty endpoint_id precedes valid 4-ch DualSense Speakers
        rt_b = _InstrumentedComRuntime()
        rt_b.devices = [
            {
                "id": "",
                "friendly": "Broken DualSense",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6&MI_00\0",
                "mix_format": quad_4ch,
            },
            {
                "id": "{ds5-4ch}",
                "friendly": "Speakers (DualSense 4-ch)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6&MI_00\2",
                "mix_format": quad_4ch,
            },
        ]
        _bind_runtime(monkeypatch, rt_b)
        ren_b = Win32WasapiDualSenseRender()
        assert ren_b.open().channels == 4
        ren_b.close()
        rt_b.assert_zero_leaks()

        # Scenario C: All DualSense candidates are 2-ch -> re-raises ValueError with zero leaks
        rt_c = _InstrumentedComRuntime()
        rt_c.devices = [
            {
                "id": "{ds5-2a}",
                "friendly": "DS5 2ch A",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6\1",
                "mix_format": stereo_2ch,
            },
            {
                "id": "{ds5-2b}",
                "friendly": "DS5 2ch B",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6\2",
                "mix_format": stereo_2ch,
            },
        ]
        _bind_runtime(monkeypatch, rt_c)
        with pytest.raises(ValueError, match=">= 4 channels"):
            Win32WasapiDualSenseRender().open()
        rt_c.assert_zero_leaks()

        # Scenario D: Candidate #1 fails vtable bind (null slot 6) -> releases cleanly & opens #2
        rt_d = _InstrumentedComRuntime()
        rt_d.devices = [
            {
                "id": "{ds5-bad-vt}",
                "friendly": "DS5 Broken Vtable",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6\1",
                "mix_format": quad_4ch,
                "null_padding_slot": True,
            },
            {
                "id": "{ds5-good}",
                "friendly": "Speakers (DualSense 4-ch)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6\2",
                "mix_format": quad_4ch,
            },
        ]
        _bind_runtime(monkeypatch, rt_d)
        ren_d = Win32WasapiDualSenseRender()
        assert ren_d.open().channels == 4 and ren_d.endpoint_name == "Speakers (DualSense 4-ch)"
        ren_d.close()
        rt_d.assert_zero_leaks()

        # Scenario E: 4-ch invalidated + later 2-ch sibling ValueError preserves invalidated error!
        rt_e = _InstrumentedComRuntime()
        rt_e.devices = [
            {
                "id": "{ds5-4ch-inv}",
                "friendly": "Speakers (DualSense 4-ch)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6\1",
                "mix_format": quad_4ch,
                "start_hr": HR_RESOURCES_INVALIDATED,
            },
            {
                "id": "{ds5-2ch-sib}",
                "friendly": "Headset (DualSense 2-ch)",
                "mm_inst": r"{1}.USB\VID_054C&PID_0CE6\2",
                "mix_format": stereo_2ch,
            },
        ]
        _bind_runtime(monkeypatch, rt_e)
        with pytest.raises(WasapiDeviceInvalidatedError) as ei:
            Win32WasapiDualSenseRender().open()
        assert ei.value.hresult == AUDCLNT_E_RESOURCES_INVALIDATED
        rt_e.assert_zero_leaks()

    @allow_mock("WAIVER-056")
    def test_tb9_rpc_changed_mode_fail_closed_loop_guard_abi_offsets_and_close_cleanup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB9 (kills B10, B11 & ABI gaps): RPC_E_CHANGED_MODE, fail-closed guard, ABI, cleanup."""
        # (a) RPC_E_CHANGED_MODE on both capture and render (happy + fault paths) -> 0 CoUninit
        for cls, fault_attr in (
            (Win32WasapiLoopbackCapture, "start_hr"),
            (Win32WasapiDualSenseRender, "start_hr"),
        ):
            rt_ok = _InstrumentedComRuntime()
            rt_ok.co_init_hr = RPC_E_CHANGED_MODE
            _bind_runtime(monkeypatch, rt_ok)
            obj: Any = cls()
            obj.open()
            obj.close()
            assert rt_ok.co_uninit_calls == 0
            rt_ok.assert_zero_leaks()

            rt_err = _InstrumentedComRuntime()
            rt_err.co_init_hr = RPC_E_CHANGED_MODE
            setattr(rt_err, fault_attr, E_FAIL)
            _bind_runtime(monkeypatch, rt_err)
            with pytest.raises(OSError):
                cls().open()
            assert rt_err.co_uninit_calls == 0
            rt_err.assert_zero_leaks()

        # (b) Failing OpenPropertyStore on default endpoint fails CLOSED -> picks verified Realtek
        rt_guard = _InstrumentedComRuntime()
        rt_guard.default_device_index = 0
        rt_guard.devices = [
            {
                "id": "{ep-mystery}",
                "friendly": "Unknown Default",
                "open_store_hr": E_ACCESSDENIED,
            },
            {
                "id": "{ep-realtek}",
                "friendly": "Speakers (Verified Realtek)",
                "mm_inst": r"{1}.HDAUDIO\FUNC_01&VEN_10EC",
            },
        ]
        _bind_runtime(monkeypatch, rt_guard)
        cap = Win32WasapiLoopbackCapture()
        cap.open()
        assert cap.endpoint_name == "Speakers (Verified Realtek)"
        cap.close()
        rt_guard.assert_zero_leaks()

        # All endpoints unverified -> fails closed with OSError
        rt_none = _InstrumentedComRuntime()
        rt_none.devices = [{"id": "{ep-mystery}", "open_store_hr": E_ACCESSDENIED}]
        _bind_runtime(monkeypatch, rt_none)
        with pytest.raises(OSError, match="loop guard"):
            Win32WasapiLoopbackCapture().open()
        rt_none.assert_zero_leaks()

        # (c) Explicit byte-offset & UUID/PID assertions for PKEYs, PropVariant, WaveFormat*
        assert PKEY_MMDEVICE_INSTANCE_ID.fmtid.to_bytes() == uuid.UUID(
            "B3F8FA53-0004-438E-9003-51A46E139BFC"
        ).bytes_le
        assert PKEY_MMDEVICE_INSTANCE_ID.pid == 2
        assert PKEY_MMDEVICE_INTERFACE_PATH.fmtid.to_bytes() == uuid.UUID(
            "233164C8-1B2C-4C7D-BC68-B671687A2567"
        ).bytes_le
        assert PKEY_MMDEVICE_INTERFACE_PATH.pid == 1
        assert PropVariant.pwszVal.offset == 8
        assert (
            WaveFormatEx.wFormatTag.offset,
            WaveFormatEx.nChannels.offset,
            WaveFormatEx.nSamplesPerSec.offset,
            WaveFormatEx.nAvgBytesPerSec.offset,
            WaveFormatEx.nBlockAlign.offset,
            WaveFormatEx.wBitsPerSample.offset,
            WaveFormatEx.cbSize.offset,
        ) == (0, 2, 4, 8, 12, 14, 16)
        assert (
            WaveFormatExtensible.Format.offset,
            WaveFormatExtensible.wValidBitsPerSample.offset,
            WaveFormatExtensible.dwChannelMask.offset,
            WaveFormatExtensible.SubFormat.offset,
        ) == (0, 18, 20, 24)

        # (d) B11: CloseHandle failure still calls CoUninitialize() + BaseException rollback
        rt_ch = _InstrumentedComRuntime()
        rt_ch.fail_close_handle = True
        _bind_runtime(monkeypatch, rt_ch)
        cap_ch = Win32WasapiLoopbackCapture()
        cap_ch.open()
        with pytest.raises(OSError, match="CloseHandle"):
            cap_ch.close()
        assert rt_ch.co_uninit_calls == 1
        rt_ch.assert_zero_leaks()

        rt_kb = _InstrumentedComRuntime()
        _bind_runtime(monkeypatch, rt_kb)

        def _kb_interrupt(*_a: Any, **_k: Any) -> Any:
            raise KeyboardInterrupt("injected interrupt")

        with monkeypatch.context() as mp:
            mp.setattr(wasapi_ctypes, "_init_wasapi_client", _kb_interrupt)
            with pytest.raises(KeyboardInterrupt):
                Win32WasapiLoopbackCapture().open()
            with pytest.raises(KeyboardInterrupt):
                Win32WasapiDualSenseRender().open()
        rt_kb.assert_zero_leaks()
