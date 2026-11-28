"""Audio-to-Haptics crossover (4-ch 0x0033), Rumble-to-VCM 60/160Hz, and BT 3kHz TLV-0x12."""

from __future__ import annotations

import array
import math
import struct
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from dualsense_bridge.audio.dsp import BiquadFilter
from dualsense_bridge.protocol.constants import (
    USB_AUDIO_SAMPLE_RATE,
)

HEAVY_RUMBLE_HZ: float = 60.0
LIGHT_RUMBLE_HZ: float = 160.0
BT_HAPTICS_DECIMATION: int = 16  # 48 kHz -> 3 kHz
BT_HAPTICS_STEREO_SAMPLES: int = 32  # 32 stereo int8 = 64 bytes per TLV 0x12

_FINITE_BOUND: float = 1.79e308
_STATE_SAFE_BOUND: float = 1e300
_BT_TLV_STRUCT = struct.Struct("<64b")
_RESAMPLE_16_TO_15_TABLE: tuple[tuple[int, int, float], ...] = tuple(
    (
        int(idx * (512.0 / 480.0)),
        min(int(idx * (512.0 / 480.0)) + 1, 511),
        (idx * (512.0 / 480.0)) - int(idx * (512.0 / 480.0)),
    )
    for idx in range(480)
)


def _clamp_int16(value: float) -> int:
    if not (-_FINITE_BOUND < value < _FINITE_BOUND):
        return 0
    clamped = 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    scaled = round(clamped * 32767.0)
    return 32767 if scaled > 32767 else (-32768 if scaled < -32768 else scaled)


def _clamp_int8(value: float) -> int:
    if not (-_FINITE_BOUND < value < _FINITE_BOUND):
        return 0
    clamped = 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    scaled = round(clamped * 127.0)
    return 127 if scaled > 127 else (-128 if scaled < -128 else scaled)


@dataclass(frozen=True, slots=True)
class HapticsConfig:
    """Immutable configuration for Audio-to-Haptics and Rumble-to-VCM synthesis."""

    sample_rate: int = USB_AUDIO_SAMPLE_RATE
    crossover_hz: float = 160.0
    haptics_gain: float = 1.25
    speaker_passthrough_gain: float = 1.0
    rumble_vcm_gain: float = 0.85
    audio_to_haptics_enabled: bool = True
    rumble_to_vcm_enabled: bool = True

    def __post_init__(self) -> None:
        if self.sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {self.sample_rate}")
        if not math.isfinite(self.crossover_hz) or not 40.0 <= self.crossover_hz <= 500.0:
            raise ValueError(f"crossover_hz must be in [40, 500], got {self.crossover_hz}")
        if self.crossover_hz >= self.sample_rate / 2.0:
            raise ValueError(
                f"crossover_hz ({self.crossover_hz}) must be < Nyquist ({self.sample_rate / 2.0})"
            )
        if not math.isfinite(self.haptics_gain) or not 0.0 <= self.haptics_gain <= 4.0:
            raise ValueError(f"haptics_gain must be in [0.0, 4.0], got {self.haptics_gain}")
        if not math.isfinite(self.speaker_passthrough_gain) or self.speaker_passthrough_gain < 0.0:
            raise ValueError(
                f"speaker_passthrough_gain must be finite >= 0, got {self.speaker_passthrough_gain}"
            )
        if not math.isfinite(self.rumble_vcm_gain) or self.rumble_vcm_gain < 0.0:
            raise ValueError(f"rumble_vcm_gain must be finite >= 0, got {self.rumble_vcm_gain}")


class RumbleToVcmSynthesizer:
    """Synthesizes smooth 60 Hz (heavy) + 160 Hz (light) dual-band VCM audio from rumble."""

    def __init__(self, sample_rate: int = USB_AUDIO_SAMPLE_RATE) -> None:
        if sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {sample_rate}")
        self._sample_rate = sample_rate
        self._phase_heavy: float = 0.0
        self._phase_light: float = 0.0

    def reset(self) -> None:
        """Reset oscillator phase."""
        self._phase_heavy = 0.0
        self._phase_light = 0.0

    def synthesize(
        self,
        num_frames: int,
        left_motor: int,
        right_motor: int,
        gain: float = 0.85,
    ) -> list[tuple[float, float]]:
        """Generate stereo VCM float frames in [-1.0, 1.0] for (left_heavy, right_light)."""
        if num_frames <= 0:
            return []
        safe_gain = gain if math.isfinite(gain) else 0.0
        amp_heavy = (max(0, min(255, left_motor)) / 255.0) * safe_gain
        amp_light = (max(0, min(255, right_motor)) / 255.0) * safe_gain
        two_pi = 2.0 * math.pi
        inc_h = two_pi * HEAVY_RUMBLE_HZ / self._sample_rate
        inc_l = two_pi * LIGHT_RUMBLE_HZ / self._sample_rate
        ph_h = self._phase_heavy
        ph_l = self._phase_light
        self._phase_heavy = (ph_h + num_frames * inc_h) % two_pi
        self._phase_light = (ph_l + num_frames * inc_l) % two_pi
        if amp_heavy == 0.0 and amp_light == 0.0:
            return [(0.0, 0.0)] * num_frames

        sh, ch = math.sin(ph_h), math.cos(ph_h)
        sl, cl = math.sin(ph_l), math.cos(ph_l)
        dsh, dch = math.sin(inc_h), math.cos(inc_h)
        dsl, dcl = math.sin(inc_l), math.cos(inc_l)
        tanh = math.tanh

        frames: list[tuple[float, float]] = []
        append_f = frames.append
        for _ in range(num_frames):
            heavy = sh * amp_heavy
            light = sl * amp_light
            # Asymmetric blend gives distinct heavy-left / crisp-right VCM feel
            append_f((tanh(heavy * 0.90 + light * 0.25), tanh(heavy * 0.35 + light * 0.90)))
            sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
            sl, cl = sl * dcl + cl * dsl, cl * dcl - sl * dsl
        return frames


class AudioToHapticsProcessor:
    """Converts stereo 48 kHz audio + rumble into 4-ch 0x0033 (Speaker L/R + VCM L/R) PCM."""

    def __init__(self, config: HapticsConfig | None = None) -> None:
        self._config = config or HapticsConfig()
        self._lpf_left = BiquadFilter.butterworth_lowpass(
            self._config.crossover_hz, self._config.sample_rate
        )
        self._lpf_right = BiquadFilter.butterworth_lowpass(
            self._config.crossover_hz, self._config.sample_rate
        )
        self._rumble_synth = RumbleToVcmSynthesizer(self._config.sample_rate)

    @property
    def config(self) -> HapticsConfig:
        """Return immutable haptics configuration."""
        return self._config

    def reset(self) -> None:
        """Reset crossover filters and VCM oscillators."""
        self._lpf_left.reset()
        self._lpf_right.reset()
        self._rumble_synth.reset()

    def _process_audio_only(
        self, stereo_frames: Sequence[tuple[float, float]]
    ) -> list[tuple[float, float]]:
        lpf_l, lpf_r = self._lpf_left, self._lpf_right
        b0, b1, b2, a1, a2 = lpf_l._b0, lpf_l._b1, lpf_l._b2, lpf_l._a1, lpf_l._a2
        lz1_0, lz2_0, rz1_0, rz2_0 = lpf_l._z1, lpf_l._z2, lpf_r._z1, lpf_r._z2
        lz1, lz2, rz1, rz2 = lz1_0, lz2_0, rz1_0, rz2_0
        gain, tanh, bound = self._config.haptics_gain, math.tanh, _FINITE_BOUND

        vcm_out: list[tuple[float, float]] = []
        append_v = vcm_out.append
        for raw_l, raw_r in stereo_frames:
            in_l = raw_l if -bound < raw_l < bound else 0.0
            in_r = raw_r if -bound < raw_r < bound else 0.0
            yl = b0 * in_l + lz1
            lz1 = b1 * in_l - a1 * yl + lz2
            lz2 = b2 * in_l - a2 * yl
            yr = b0 * in_r + rz1
            rz1 = b1 * in_r - a1 * yr + rz2
            rz2 = b2 * in_r - a2 * yr
            append_v((tanh(yl * gain), tanh(yr * gain)))

        sb = _STATE_SAFE_BOUND
        if not (-sb < lz1 < sb and -sb < lz2 < sb and -sb < rz1 < sb and -sb < rz2 < sb):
            lpf_l._z1, lpf_l._z2, lpf_r._z1, lpf_r._z2 = lz1_0, lz2_0, rz1_0, rz2_0
            return [
                (
                    tanh(lpf_l.process_sample(rl) * gain),
                    tanh(lpf_r.process_sample(rr) * gain),
                )
                for rl, rr in stereo_frames
            ]
        lpf_l._z1, lpf_l._z2, lpf_r._z1, lpf_r._z2 = lz1, lz2, rz1, rz2
        return vcm_out

    def _process_audio_with_rumble(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        rumble_frames: list[tuple[float, float]],
    ) -> list[tuple[float, float]]:
        lpf_l, lpf_r = self._lpf_left, self._lpf_right
        b0, b1, b2, a1, a2 = lpf_l._b0, lpf_l._b1, lpf_l._b2, lpf_l._a1, lpf_l._a2
        lz1_0, lz2_0, rz1_0, rz2_0 = lpf_l._z1, lpf_l._z2, lpf_r._z1, lpf_r._z2
        lz1, lz2, rz1, rz2 = lz1_0, lz2_0, rz1_0, rz2_0
        gain, tanh, bound = self._config.haptics_gain, math.tanh, _FINITE_BOUND

        vcm_out: list[tuple[float, float]] = []
        append_v = vcm_out.append
        for (raw_l, raw_r), (rum_l, rum_r) in zip(stereo_frames, rumble_frames, strict=True):
            in_l = raw_l if -bound < raw_l < bound else 0.0
            in_r = raw_r if -bound < raw_r < bound else 0.0
            yl = b0 * in_l + lz1
            lz1 = b1 * in_l - a1 * yl + lz2
            lz2 = b2 * in_l - a2 * yl
            yr = b0 * in_r + rz1
            rz1 = b1 * in_r - a1 * yr + rz2
            rz2 = b2 * in_r - a2 * yr
            append_v((tanh(yl * gain + rum_l), tanh(yr * gain + rum_r)))

        sb = _STATE_SAFE_BOUND
        if not (-sb < lz1 < sb and -sb < lz2 < sb and -sb < rz1 < sb and -sb < rz2 < sb):
            lpf_l._z1, lpf_l._z2, lpf_r._z1, lpf_r._z2 = lz1_0, lz2_0, rz1_0, rz2_0
            return [
                (
                    tanh(lpf_l.process_sample(rl) * gain + rum_l),
                    tanh(lpf_r.process_sample(rr) * gain + rum_r),
                )
                for (rl, rr), (rum_l, rum_r) in zip(stereo_frames, rumble_frames, strict=True)
            ]
        lpf_l._z1, lpf_l._z2, lpf_r._z1, lpf_r._z2 = lz1, lz2, rz1, rz2
        return vcm_out

    def process_to_vcm_stereo(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> list[tuple[float, float]]:
        """Extract VCM L/R float frames from stereo audio plus optional Rumble-to-VCM mix."""
        n = len(stereo_frames)
        if n == 0:
            return []
        has_rumble = self._config.rumble_to_vcm_enabled and (rumble_left > 0 or rumble_right > 0)
        if not self._config.audio_to_haptics_enabled:
            if not has_rumble:
                return [(0.0, 0.0)] * n
            rumble_frames = self._rumble_synth.synthesize(
                n, rumble_left, rumble_right, self._config.rumble_vcm_gain
            )
            tanh = math.tanh
            return [(tanh(rl), tanh(rr)) for rl, rr in rumble_frames]
        if not has_rumble:
            return self._process_audio_only(stereo_frames)
        rumble_frames = self._rumble_synth.synthesize(
            n, rumble_left, rumble_right, self._config.rumble_vcm_gain
        )
        return self._process_audio_with_rumble(stereo_frames, rumble_frames)

    def process_to_vcm_and_4ch_pcm16(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> tuple[list[tuple[float, float]], bytes]:
        """Single-pass Audio-to-Haptics returning both VCM stereo floats and 4-ch 0x0033 PCM16."""
        vcm_frames = self.process_to_vcm_stereo(
            stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
        )
        pcm = pack_4ch_pcm16(stereo_frames, vcm_frames, self._config.speaker_passthrough_gain)
        return vcm_frames, pcm

    def process_to_4ch_pcm16(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> bytes:
        """Produce 4-ch interleaved 16-bit PCM (FL, FR, VCM_L, VCM_R; mask 0x0033)."""
        _, pcm = self.process_to_vcm_and_4ch_pcm16(
            stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
        )
        return pcm


def _pack_i16_channel(
    frames: Sequence[tuple[float, float]], idx: int, gain: float
) -> array.array[int]:
    bound = _FINITE_BOUND
    rnd = round
    if gain == 1.0:
        return array.array(
            "h",
            (
                rnd((1.0 if s > 1.0 else (-1.0 if s < -1.0 else s)) * 32767.0)
                if -bound < s < bound
                else 0
                for s in (f[idx] for f in frames)
            ),
        )
    return array.array(
        "h",
        (
            rnd((1.0 if v > 1.0 else (-1.0 if v < -1.0 else v)) * 32767.0)
            if -bound < v < bound
            else 0
            for v in (f[idx] * gain if -bound < f[idx] < bound else 0.0 for f in frames)
        ),
    )


def pack_4ch_pcm16(
    stereo_frames: Sequence[tuple[float, float]],
    vcm_frames: Sequence[tuple[float, float]],
    speaker_passthrough_gain: float = 1.0,
) -> bytes:
    """Interleave speaker stereo and VCM stereo float frames into 4-ch 16-bit PCM (0x0033)."""
    n = len(stereo_frames)
    if n != len(vcm_frames):
        raise ValueError(
            f"stereo_frames ({n}) and vcm_frames ({len(vcm_frames)}) must have equal length"
        )
    if n == 0:
        return b""
    b = _FINITE_BOUND
    gain = speaker_passthrough_gain if -b < speaker_passthrough_gain < b else 0.0
    out_h = array.array("h")
    out_h.frombytes(b"\x00" * (n * 8))
    if gain != 0.0:
        out_h[0::4] = _pack_i16_channel(stereo_frames, 0, gain)
        out_h[1::4] = _pack_i16_channel(stereo_frames, 1, gain)
    out_h[2::4] = _pack_i16_channel(vcm_frames, 0, 1.0)
    out_h[3::4] = _pack_i16_channel(vcm_frames, 1, 1.0)
    if sys.byteorder != "little":
        out_h.byteswap()
    return out_h.tobytes()


def encode_bt_haptics_tlv(vcm_stereo_48k: Sequence[tuple[float, float]]) -> bytes:
    """Decimate 512 stereo 48 kHz frames (16:1) into 64-byte BT TLV 0x12 (32 stereo int8 @ 3kHz)."""
    expected_frames = BT_HAPTICS_DECIMATION * BT_HAPTICS_STEREO_SAMPLES  # 512
    if len(vcm_stereo_48k) != expected_frames:
        raise ValueError(
            f"encode_bt_haptics_tlv expects exactly {expected_frames} stereo frames, "
            f"got {len(vcm_stereo_48k)}"
        )
    vals: list[int] = []
    append_v = vals.append
    bound = _FINITE_BOUND
    rnd = round
    inv_dec = 1.0 / BT_HAPTICS_DECIMATION
    for start in range(0, expected_frames, BT_HAPTICS_DECIMATION):
        sum_l = 0.0
        sum_r = 0.0
        for lv, rv in vcm_stereo_48k[start : start + BT_HAPTICS_DECIMATION]:
            sum_l += lv
            sum_r += rv
        avg_l = sum_l * inv_dec
        avg_r = sum_r * inv_dec
        if -bound < avg_l < bound:
            cl_l = 1.0 if avg_l > 1.0 else (-1.0 if avg_l < -1.0 else avg_l)
            append_v(rnd(cl_l * 127.0))
        else:
            append_v(0)
        if -bound < avg_r < bound:
            cl_r = 1.0 if avg_r > 1.0 else (-1.0 if avg_r < -1.0 else avg_r)
            append_v(rnd(cl_r * 127.0))
        else:
            append_v(0)
    return _BT_TLV_STRUCT.pack(*vals)


def _clamp_unit_sample(value: float) -> float:
    if not (-_FINITE_BOUND < value < _FINITE_BOUND):
        return 0.0
    return 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)


def resample_16_to_15(
    stereo_512: Sequence[tuple[float, float]],
) -> list[tuple[float, float]]:
    """Linearly resample 512 stereo frames to 480 stereo frames (exact 16:15 = 512/480 grid)."""
    if len(stereo_512) != 512:
        raise ValueError(f"resample_16_to_15 expects exactly 512 frames, got {len(stereo_512)}")
    bound = _FINITE_BOUND
    clean_l = [
        (1.0 if lv > 1.0 else (-1.0 if lv < -1.0 else lv)) if -bound < lv < bound else 0.0
        for lv, _ in stereo_512
    ]
    clean_r = [
        (1.0 if rv > 1.0 else (-1.0 if rv < -1.0 else rv)) if -bound < rv < bound else 0.0
        for _, rv in stereo_512
    ]
    return [
        (
            clean_l[lo] + (clean_l[hi] - clean_l[lo]) * frac,
            clean_r[lo] + (clean_r[hi] - clean_r[lo]) * frac,
        )
        for lo, hi, frac in _RESAMPLE_16_TO_15_TABLE
    ]
