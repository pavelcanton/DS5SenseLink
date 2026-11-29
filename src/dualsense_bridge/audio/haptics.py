"""Audio-to-Haptics crossover (4-ch 0x0033), Rumble-to-VCM 60/160Hz, and BT 3kHz TLV-0x12."""

from __future__ import annotations

import array
import math
import struct
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from dualsense_bridge.audio.dsp import BiquadFilter
from dualsense_bridge.protocol.constants import (
    USB_AUDIO_SAMPLE_RATE,
)

HapticsMode = Literal["standard", "transient_center_duck"]
_VALID_HAPTICS_MODES: frozenset[str] = frozenset({"standard", "transient_center_duck"})
_TRANSIENT_FAST_TAU_S: float = 0.002  # 2 ms fast attack envelope
_TRANSIENT_SLOW_TAU_S: float = 0.045  # 45 ms baseline envelope

HEAVY_RUMBLE_HZ: float = 60.0
LIGHT_RUMBLE_HZ: float = 160.0
BT_HAPTICS_DECIMATION: int = 16  # 48 kHz -> 3 kHz
BT_HAPTICS_STEREO_SAMPLES: int = 32  # 32 stereo int8 = 64 bytes per TLV 0x12

_STATE_SAFE_BOUND: float = 1e100
_DENORMAL_FLUSH: float = 1e-30
_MIN_HAPTICS_SAMPLE_RATE: int = 321  # > 2 * LIGHT_RUMBLE_HZ (160 Hz) to prevent aliasing
_MAX_HAPTICS_SAMPLE_RATE: int = 768_000
_MAX_HAPTICS_AUX_GAIN: float = 16.0
_MAX_RUMBLE_GAIN: float = 1e100
_BT_TLV_STRUCT = struct.Struct("<64b")


def _build_resample_16_to_15_table() -> tuple[tuple[int, int, float], ...]:
    rows: list[tuple[int, int, float]] = []
    for idx in range(480):
        lo, rem = divmod(idx * 16, 15)
        rows.append((lo, min(lo + 1, 511), rem / 15.0))
    return tuple(rows)


_RESAMPLE_16_TO_15_TABLE: tuple[tuple[int, int, float], ...] = _build_resample_16_to_15_table()


def _clamp_int16(value: float) -> int:
    if not math.isfinite(value):
        return 0
    clamped = 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    scaled = round(clamped * 32767.0)
    return 32767 if scaled > 32767 else (-32768 if scaled < -32768 else scaled)


def _clamp_int8(value: float) -> int:
    if not math.isfinite(value):
        return 0
    clamped = 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    scaled = round(clamped * 127.0)
    return 127 if scaled > 127 else (-128 if scaled < -128 else scaled)


def _validate_range_float(
    name: str, value: object, lo: float, hi: float | None = None
) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(fval) or fval < lo or (hi is not None and fval > hi):
        bound = f"[{lo}, {hi}]" if hi is not None else f">= {lo}"
        raise ValueError(f"{name} must be finite {bound}, got {value!r}")


def _sanitize_rumble_gain(gain: object) -> float:
    if isinstance(gain, bool) or not isinstance(gain, (int, float)):
        raise ValueError(f"gain must be numeric, got {type(gain).__name__}")
    try:
        gain_f = float(gain)
    except OverflowError as exc:
        raise ValueError("gain numeric value exceeds float range") from exc
    return min(gain_f, _MAX_RUMBLE_GAIN) if (math.isfinite(gain_f) and gain_f > 0.0) else 0.0


def _sanitize_motor(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(fval) or fval <= 0.0:
        return 0.0
    return 255.0 if fval >= 255.0 else fval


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
    haptics_mode: HapticsMode = "standard"
    center_duck_strength: float = 0.65
    transient_boost: float = 0.50

    def __post_init__(self) -> None:
        if (
            isinstance(self.sample_rate, bool)
            or not isinstance(self.sample_rate, int)
            or not _MIN_HAPTICS_SAMPLE_RATE <= self.sample_rate <= _MAX_HAPTICS_SAMPLE_RATE
        ):
            raise ValueError(
                f"sample_rate must be an integer in "
                f"[{_MIN_HAPTICS_SAMPLE_RATE}, {_MAX_HAPTICS_SAMPLE_RATE}], got {self.sample_rate}"
            )
        _validate_range_float("crossover_hz", self.crossover_hz, 40.0, 500.0)
        if self.crossover_hz >= self.sample_rate / 2.0:
            raise ValueError(
                f"crossover_hz ({self.crossover_hz}) must be < Nyquist ({self.sample_rate / 2.0})"
            )
        BiquadFilter.butterworth_coeffs(self.crossover_hz, self.sample_rate, highpass=False)
        _validate_range_float("haptics_gain", self.haptics_gain, 0.0, 4.0)
        _validate_range_float(
            "speaker_passthrough_gain", self.speaker_passthrough_gain, 0.0, _MAX_HAPTICS_AUX_GAIN
        )
        _validate_range_float(
            "rumble_vcm_gain", self.rumble_vcm_gain, 0.0, _MAX_HAPTICS_AUX_GAIN
        )
        if not isinstance(self.audio_to_haptics_enabled, bool):
            raise ValueError(
                f"audio_to_haptics_enabled must be bool, got "
                f"{type(self.audio_to_haptics_enabled).__name__}"
            )
        if not isinstance(self.rumble_to_vcm_enabled, bool):
            raise ValueError(
                f"rumble_to_vcm_enabled must be bool, got "
                f"{type(self.rumble_to_vcm_enabled).__name__}"
            )
        if not isinstance(self.haptics_mode, str) or self.haptics_mode not in _VALID_HAPTICS_MODES:
            raise ValueError(
                f"haptics_mode must be one of {sorted(_VALID_HAPTICS_MODES)}, "
                f"got {self.haptics_mode!r}"
            )
        _validate_range_float("center_duck_strength", self.center_duck_strength, 0.0, 1.0)
        _validate_range_float("transient_boost", self.transient_boost, 0.0, 2.0)


class RumbleToVcmSynthesizer:
    """Synthesizes smooth 60 Hz (heavy) + 160 Hz (light) dual-band VCM audio from rumble."""

    def __init__(self, sample_rate: int = USB_AUDIO_SAMPLE_RATE) -> None:
        if (
            isinstance(sample_rate, bool)
            or not isinstance(sample_rate, int)
            or not _MIN_HAPTICS_SAMPLE_RATE <= sample_rate <= _MAX_HAPTICS_SAMPLE_RATE
        ):
            raise ValueError(
                f"sample_rate must be an integer in "
                f"[{_MIN_HAPTICS_SAMPLE_RATE}, {_MAX_HAPTICS_SAMPLE_RATE}], got {sample_rate}"
            )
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
        *,
        soft_clip: bool = True,
    ) -> list[tuple[float, float]]:
        """Generate stereo VCM float frames for (left_heavy, right_light)."""
        if isinstance(num_frames, bool) or not isinstance(num_frames, int):
            raise ValueError(f"num_frames must be an int, got {type(num_frames).__name__}")
        if num_frames <= 0:
            return []
        safe_gain = _sanitize_rumble_gain(gain)
        amp_heavy = (_sanitize_motor("left_motor", left_motor) / 255.0) * safe_gain
        amp_light = (_sanitize_motor("right_motor", right_motor) / 255.0) * safe_gain
        two_pi = 2.0 * math.pi
        inc_h = two_pi * HEAVY_RUMBLE_HZ / self._sample_rate
        inc_l = two_pi * LIGHT_RUMBLE_HZ / self._sample_rate
        ph_h, ph_l = self._phase_heavy, self._phase_light
        self._phase_heavy = (ph_h + num_frames * inc_h) % two_pi
        self._phase_light = (ph_l + num_frames * inc_l) % two_pi
        if amp_heavy == 0.0 and amp_light == 0.0:
            return [(0.0, 0.0)] * num_frames

        sh, ch = math.sin(ph_h), math.cos(ph_h)
        sl, cl = math.sin(ph_l), math.cos(ph_l)
        dsh, dch = math.sin(inc_h), math.cos(inc_h)
        dsl, dcl = math.sin(inc_l), math.cos(inc_l)
        tanh, df = math.tanh, _DENORMAL_FLUSH

        frames: list[tuple[float, float]] = []
        append_f = frames.append
        for _ in range(num_frames):
            heavy = sh * amp_heavy
            light = sl * amp_light
            lv = heavy * 0.90 + light * 0.25
            rv = heavy * 0.35 + light * 0.90
            if soft_clip:
                lv, rv = tanh(lv), tanh(rv)
            append_f((0.0 if -df < lv < df else lv, 0.0 if -df < rv < df else rv))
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
        sr = float(self._config.sample_rate)
        self._alpha_fast: float = 1.0 - math.exp(-1.0 / (sr * _TRANSIENT_FAST_TAU_S))
        self._alpha_slow: float = 1.0 - math.exp(-1.0 / (sr * _TRANSIENT_SLOW_TAU_S))
        self._env_fast: float = 0.0
        self._env_slow: float = 0.0

    @property
    def config(self) -> HapticsConfig:
        """Return immutable haptics configuration."""
        return self._config

    def reset(self) -> None:
        """Reset crossover filters, transient envelopes, and VCM oscillators."""
        self._lpf_left.reset()
        self._lpf_right.reset()
        self._rumble_synth.reset()
        self._env_fast = 0.0
        self._env_slow = 0.0

    def _duck_and_envelope(
        self, stereo_frames: Sequence[tuple[float, float]]
    ) -> tuple[list[tuple[float, float]], list[float]]:
        ef, es, af, as_ = self._env_fast, self._env_slow, self._alpha_fast, self._alpha_slow
        dk = 1.0 - self._config.center_duck_strength
        boost, gain = self._config.transient_boost, self._config.haptics_gain
        isf, sb, df = math.isfinite, _STATE_SAFE_BOUND, _DENORMAL_FLUSH
        ducked: list[tuple[float, float]] = []
        gains: list[float] = []
        append_d, append_g = ducked.append, gains.append
        for rl, rr in stereo_frames:
            il = (1.0 if rl > 1.0 else -1.0 if rl < -1.0 else rl) if isf(rl) else 0.0
            ir = (1.0 if rr > 1.0 else -1.0 if rr < -1.0 else rr) if isf(rr) else 0.0
            dm, side = 0.5 * (il + ir) * dk, 0.5 * (il - ir)
            dl, dr = dm + side, dm - side
            al, ar = (-dl if dl < 0.0 else dl), (-dr if dr < 0.0 else dr)
            energy = al if al >= ar else ar
            ef, es = ef + af * (energy - ef), es + as_ * (energy - es)
            if not (-sb < ef < sb and -sb < es < sb):
                ef = es = 0.0
            ef, es = (0.0 if -df < ef < df else ef), (0.0 if -df < es < df else es)
            tr = ef - es
            t4 = tr * 4.0
            append_d((dl, dr))
            append_g(gain * (1.0 + boost * (2.0 if t4 > 2.0 else t4)) if tr > 0.0 else gain)
        self._env_fast, self._env_slow = ef, es
        return ducked, gains

    def _saturate_const_gain(
        self,
        filtered: list[tuple[float, float]],
        rumble_frames: list[tuple[float, float]] | None,
    ) -> list[tuple[float, float]]:
        gain, tanh, df = self._config.haptics_gain, math.tanh, _DENORMAL_FLUSH
        if rumble_frames is None:
            return [
                (
                    0.0 if -df < (vl := tanh(yl * gain)) < df else vl,
                    0.0 if -df < (vr := tanh(yr * gain)) < df else vr,
                )
                for yl, yr in filtered
            ]
        return [
            (
                0.0 if -df < (vl := tanh(yl * gain + rl)) < df else vl,
                0.0 if -df < (vr := tanh(yr * gain + rr)) < df else vr,
            )
            for (yl, yr), (rl, rr) in zip(filtered, rumble_frames, strict=True)
        ]

    @staticmethod
    def _saturate_var_gain(
        filtered: list[tuple[float, float]],
        gains: list[float],
        rumble_frames: list[tuple[float, float]] | None,
    ) -> list[tuple[float, float]]:
        tanh, df = math.tanh, _DENORMAL_FLUSH
        if rumble_frames is None:
            return [
                (
                    0.0 if -df < (vl := tanh(yl * eg)) < df else vl,
                    0.0 if -df < (vr := tanh(yr * eg)) < df else vr,
                )
                for (yl, yr), eg in zip(filtered, gains, strict=True)
            ]
        return [
            (
                0.0 if -df < (vl := tanh(yl * eg + rl)) < df else vl,
                0.0 if -df < (vr := tanh(yr * eg + rr)) < df else vr,
            )
            for (yl, yr), eg, (rl, rr) in zip(filtered, gains, rumble_frames, strict=True)
        ]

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
        l_mot = _sanitize_motor("rumble_left", rumble_left)
        r_mot = _sanitize_motor("rumble_right", rumble_right)
        has_rumble = self._config.rumble_to_vcm_enabled and (l_mot > 0.0 or r_mot > 0.0)
        if not self._config.audio_to_haptics_enabled:
            if not has_rumble:
                return [(0.0, 0.0)] * n
            return self._rumble_synth.synthesize(
                n, rumble_left, rumble_right, self._config.rumble_vcm_gain
            )
        rumble_frames = (
            self._rumble_synth.synthesize(
                n, rumble_left, rumble_right, self._config.rumble_vcm_gain, soft_clip=False
            )
            if has_rumble
            else None
        )
        if self._config.haptics_mode == "transient_center_duck":
            ducked, gains = self._duck_and_envelope(stereo_frames)
            filtered = BiquadFilter.filter_stereo_pair(self._lpf_left, self._lpf_right, ducked)
            return self._saturate_var_gain(filtered, gains, rumble_frames)
        filtered = BiquadFilter.filter_stereo_pair(self._lpf_left, self._lpf_right, stereo_frames)
        return self._saturate_const_gain(filtered, rumble_frames)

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
    isfinite = math.isfinite
    rnd = round
    if gain == 1.0:
        return array.array(
            "h",
            (
                rnd((1.0 if s > 1.0 else (-1.0 if s < -1.0 else s)) * 32767.0)
                if isfinite(s)
                else 0
                for s in (f[idx] for f in frames)
            ),
        )
    return array.array(
        "h",
        (
            rnd((1.0 if v > 1.0 else (-1.0 if v < -1.0 else v)) * 32767.0)
            for v in (
                (s * gain) if isfinite(s) else 0.0
                for s in (f[idx] for f in frames)
            )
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
    if isinstance(speaker_passthrough_gain, bool) or not isinstance(
        speaker_passthrough_gain, (int, float)
    ):
        raise ValueError(
            "speaker_passthrough_gain must be a number, "
            f"got {type(speaker_passthrough_gain).__name__}"
        )
    try:
        gain_f = float(speaker_passthrough_gain)
    except OverflowError as exc:
        raise ValueError("speaker_passthrough_gain out of float range") from exc
    if n == 0:
        return b""
    gain = gain_f if math.isfinite(gain_f) and gain_f > 0.0 else 0.0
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
    isfinite = math.isfinite
    rnd = round
    inv_dec = 1.0 / BT_HAPTICS_DECIMATION
    for start in range(0, expected_frames, BT_HAPTICS_DECIMATION):
        sum_l = 0.0
        sum_r = 0.0
        for lv, rv in vcm_stereo_48k[start : start + BT_HAPTICS_DECIMATION]:
            sum_l += (1.0 if lv > 1.0 else (-1.0 if lv < -1.0 else lv)) if isfinite(lv) else 0.0
            sum_r += (1.0 if rv > 1.0 else (-1.0 if rv < -1.0 else rv)) if isfinite(rv) else 0.0
        append_v(rnd(sum_l * inv_dec * 127.0))
        append_v(rnd(sum_r * inv_dec * 127.0))
    return _BT_TLV_STRUCT.pack(*vals)


def _compute_rms_peak(frames: Sequence[tuple[float, float]]) -> tuple[float, float, float, float]:
    n = len(frames)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    sum_l = sum_r = peak_l = peak_r = 0.0
    isfinite = math.isfinite
    for raw_l, raw_r in frames:
        lv = (1.0 if raw_l > 1.0 else (-1.0 if raw_l < -1.0 else raw_l)) if isfinite(raw_l) else 0.0
        rv = (1.0 if raw_r > 1.0 else (-1.0 if raw_r < -1.0 else raw_r)) if isfinite(raw_r) else 0.0
        al = -lv if lv < 0.0 else lv
        ar = -rv if rv < 0.0 else rv
        sum_l += lv * lv
        sum_r += rv * rv
        if al > peak_l:
            peak_l = al
        if ar > peak_r:
            peak_r = ar
    return (
        round(math.sqrt(sum_l / n), 4),
        round(math.sqrt(sum_r / n), 4),
        round(peak_l, 4),
        round(peak_r, 4),
    )


def _clamp_unit_sample(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)


def resample_16_to_15(
    stereo_512: Sequence[tuple[float, float]],
) -> list[tuple[float, float]]:
    """Linearly resample 512 stereo frames to 480 stereo frames (exact 16:15 = 512/480 grid)."""
    if len(stereo_512) != 512:
        raise ValueError(f"resample_16_to_15 expects exactly 512 frames, got {len(stereo_512)}")
    isfinite = math.isfinite
    clean_l = [
        (1.0 if lv > 1.0 else (-1.0 if lv < -1.0 else lv)) if isfinite(lv) else 0.0
        for lv, _ in stereo_512
    ]
    clean_r = [
        (1.0 if rv > 1.0 else (-1.0 if rv < -1.0 else rv)) if isfinite(rv) else 0.0
        for _, rv in stereo_512
    ]
    return [
        (
            clean_l[lo] + (clean_l[hi] - clean_l[lo]) * frac,
            clean_r[lo] + (clean_r[hi] - clean_r[lo]) * frac,
        )
        for lo, hi, frac in _RESAMPLE_16_TO_15_TABLE
    ]
