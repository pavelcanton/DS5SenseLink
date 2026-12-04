"""Audio-to-Haptics crossover (4-ch 0x0033), Rumble-to-VCM 60/160Hz, and BT 3kHz TLV-0x12."""

from __future__ import annotations

import array
import logging
import math
import operator
import struct
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal, TypeVar, cast

from dualsense_bridge.audio.dsp import BiquadFilter
from dualsense_bridge.protocol.constants import (
    USB_AUDIO_SAMPLE_RATE,
)

logger = logging.getLogger(__name__)
_Stereo = list[tuple[float, float]]
_VcmPostMixer = Callable[[_Stereo], _Stereo]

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
_PACK_512X4_I16 = struct.Struct("<2048h")
_RumbleOsc = tuple[float, float, float, float, float, float, float, float, float, float]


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

    def _prepare_osc(
        self, num_frames: int, left_motor: int, right_motor: int, gain: float
    ) -> _RumbleOsc | None:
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
            return None
        return (
            amp_heavy,
            amp_light,
            math.sin(ph_h),
            math.cos(ph_h),
            math.sin(inc_h),
            math.cos(inc_h),
            math.sin(ph_l),
            math.cos(ph_l),
            math.sin(inc_l),
            math.cos(inc_l),
        )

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
        osc = self._prepare_osc(num_frames, left_motor, right_motor, gain)
        if osc is None:
            return [(0.0, 0.0)] * num_frames
        amp_heavy, amp_light, sh, ch, dsh, dch, sl, cl, dsl, dcl = osc
        tanh, df = math.tanh, _DENORMAL_FLUSH
        frames: list[tuple[float, float]] = []
        append_f = frames.append
        for _ in range(num_frames):
            heavy, light = sh * amp_heavy, sl * amp_light
            lv, rv = heavy * 0.90 + light * 0.25, heavy * 0.35 + light * 0.90
            if soft_clip:
                lv, rv = tanh(lv), tanh(rv)
            append_f((0.0 if -df < lv < df else lv, 0.0 if -df < rv < df else rv))
            sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
            sl, cl = sl * dcl + cl * dsl, cl * dcl - sl * dsl
        return frames


def _guard_biquad_ovf(
    yl: float, lz1: float, lz2: float, yr: float, rz1: float, rz2: float, sb: float
) -> tuple[float, float, float, float, float, float, bool]:
    if not (-sb < yl < sb and -sb < lz1 < sb and -sb < lz2 < sb):
        yl = lz1 = lz2 = 0.0
    if not (-sb < yr < sb and -sb < rz1 < sb and -sb < rz2 < sb):
        yr = rz1 = rz2 = 0.0
    still = not (-1e50 < lz1 < 1e50 and -1e50 < lz2 < 1e50
                 and -1e50 < rz1 < 1e50 and -1e50 < rz2 < 1e50)
    return yl, lz1, lz2, yr, rz1, rz2, still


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

    def _run_fused_planar(
        self, in_l: Sequence[float], in_r: Sequence[float], osc: _RumbleOsc | None
    ) -> tuple[list[float], list[float]]:
        cfg = self._config
        is_duck, has_osc = cfg.haptics_mode == "transient_center_duck", osc is not None
        dk, boost, gain = 1.0 - cfg.center_duck_strength, cfg.transient_boost, cfg.haptics_gain
        ef, es, af, as_ = self._env_fast, self._env_slow, self._alpha_fast, self._alpha_slow
        lb0, lb1, lb2, la1, la2 = self._lpf_left.coefficients
        rb0, rb1, rb2, ra1, ra2 = self._lpf_right.coefficients
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        chk_ovf = not (-1e50 < lz1 < 1e50 and -1e50 < lz2 < 1e50
                       and -1e50 < rz1 < 1e50 and -1e50 < rz2 < 1e50)
        amp_h, amp_l, sh, ch, dsh, dch, sl, cl, dsl, dcl = osc if osc is not None else (0.0,) * 10
        sb, df, eg = _STATE_SAFE_BOUND, _DENORMAL_FLUSH, gain
        pre_l, pre_r = list[float](), list[float]()
        app_l, app_r = pre_l.append, pre_r.append
        for rl, rr in zip(in_l, in_r, strict=False):
            if not (-1.0 <= rl <= 1.0):
                rl = _clamp_unit_sample(rl)
            if not (-1.0 <= rr <= 1.0):
                rr = _clamp_unit_sample(rr)
            if is_duck:
                dm, side = 0.5 * (rl + rr) * dk, 0.5 * (rl - rr)
                rl, rr = dm + side, dm - side
                al, ar = (-rl if rl < 0.0 else rl), (-rr if rr < 0.0 else rr)
                en = al if al >= ar else ar
                ef, es = ef + af * (en - ef), es + as_ * (en - es)
                if not (-sb < ef < sb and -sb < es < sb):
                    ef = es = 0.0
                tr = (ef - es) * 4.0
                eg = gain * (1.0 + boost * (2.0 if tr > 2.0 else tr)) if tr > 0.0 else gain
            yl, yr = lb0 * rl + lz1, rb0 * rr + rz1
            lz1, lz2 = lb1 * rl - la1 * yl + lz2, lb2 * rl - la2 * yl
            rz1, rz2 = rb1 * rr - ra1 * yr + rz2, rb2 * rr - ra2 * yr
            if chk_ovf:
                yl, lz1, lz2, yr, rz1, rz2, chk_ovf = _guard_biquad_ovf(
                    yl, lz1, lz2, yr, rz1, rz2, sb
                )
            if has_osc:
                hv, lt = sh * amp_h, sl * amp_l
                vl, vr = yl * eg + hv * 0.9 + lt * 0.25, yr * eg + hv * 0.35 + lt * 0.9
                sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
                sl, cl = sl * dcl + cl * dsl, cl * dcl - sl * dsl
            else:
                vl, vr = yl * eg, yr * eg
            app_l(0.0 if -df < vl < df else vl)
            app_r(0.0 if -df < vr < df else vr)
        self._commit_fused_state(lz1, lz2, rz1, rz2, ef, es)
        return list(map(math.tanh, pre_l)), list(map(math.tanh, pre_r))

    def _commit_fused_state(
        self, lz1: float, lz2: float, rz1: float, rz2: float, ef: float, es: float
    ) -> None:
        df = _DENORMAL_FLUSH
        self._lpf_left.set_state(0.0 if -df < lz1 < df else lz1, 0.0 if -df < lz2 < df else lz2)
        self._lpf_right.set_state(0.0 if -df < rz1 < df else rz1, 0.0 if -df < rz2 < df else rz2)
        self._env_fast = 0.0 if -df < ef < df else ef
        self._env_slow = 0.0 if -df < es < df else es

    def process_to_vcm_planar(
        self,
        in_l: Sequence[float],
        in_r: Sequence[float],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> tuple[list[float], list[float]]:
        """Extract planar VCM (left, right) float lists from planar stereo audio + rumble."""
        n = len(in_l)
        if n != len(in_r):
            raise ValueError(f"in_l ({n}) and in_r ({len(in_r)}) must have equal length")
        if n == 0:
            return [], []
        l_mot = _sanitize_motor("rumble_left", rumble_left)
        r_mot = _sanitize_motor("rumble_right", rumble_right)
        has_rumble = self._config.rumble_to_vcm_enabled and (l_mot > 0.0 or r_mot > 0.0)
        if not self._config.audio_to_haptics_enabled:
            if not has_rumble:
                return [0.0] * n, [0.0] * n
            pairs = self._rumble_synth.synthesize(
                n, rumble_left, rumble_right, self._config.rumble_vcm_gain
            )
            return [p[0] for p in pairs], [p[1] for p in pairs]
        osc = (
            self._rumble_synth._prepare_osc(
                n, rumble_left, rumble_right, self._config.rumble_vcm_gain
            )
            if has_rumble
            else None
        )
        return self._run_fused_planar(in_l, in_r, osc)

    def process_to_vcm_stereo(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> list[tuple[float, float]]:
        """Extract VCM L/R float frames from stereo audio plus optional Rumble-to-VCM mix."""
        if not stereo_frames:
            return []
        in_l, in_r = zip(*stereo_frames, strict=True)
        out_l, out_r = self.process_to_vcm_planar(
            in_l, in_r, rumble_left=rumble_left, rumble_right=rumble_right
        )
        return list(zip(out_l, out_r, strict=True))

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


def _safe_float_or_zero(value: float) -> float:
    if type(value) is float:
        return value if math.isfinite(value) else 0.0
    try:
        fv = float(value)
    except OverflowError:
        return 0.0
    return fv if math.isfinite(fv) else 0.0


def _fill_4ch_pcm16_samples(
    stereo_frames: Sequence[tuple[float, float]],
    vcm_frames: Sequence[tuple[float, float]],
    buf: list[int],
    gain: float,
) -> None:
    rnd = round
    if gain == 0.0:
        idx = 2
        for vl, vr in vcm_frames:
            if not (-1.0 <= vl <= 1.0):
                vl = _clamp_unit_sample(vl)
            if not (-1.0 <= vr <= 1.0):
                vr = _clamp_unit_sample(vr)
            buf[idx], buf[idx + 1] = rnd(vl * 32767.0), rnd(vr * 32767.0)
            idx += 4
        return
    idx = 0
    for (sl, sr), (vl, vr) in zip(stereo_frames, vcm_frames, strict=True):
        if type(sl) is not float:
            sl = _safe_float_or_zero(sl)
        if type(sr) is not float:
            sr = _safe_float_or_zero(sr)
        ul, ur = sl * gain, sr * gain
        if not (-1.0 <= ul <= 1.0):
            ul = (1.0 if ul > 1.0 else -1.0) if math.isfinite(sl) else 0.0
        if not (-1.0 <= ur <= 1.0):
            ur = (1.0 if ur > 1.0 else -1.0) if math.isfinite(sr) else 0.0
        if not (-1.0 <= vl <= 1.0):
            vl = _clamp_unit_sample(vl)
        if not (-1.0 <= vr <= 1.0):
            vr = _clamp_unit_sample(vr)
        buf[idx], buf[idx + 1] = rnd(ul * 32767.0), rnd(ur * 32767.0)
        buf[idx + 2], buf[idx + 3] = rnd(vl * 32767.0), rnd(vr * 32767.0)
        idx += 4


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
    buf = [0] * (n * 4)
    _fill_4ch_pcm16_samples(stereo_frames, vcm_frames, buf, gain)
    if n == 512:
        return _PACK_512X4_I16.pack(*buf)
    out_h = array.array("h", buf)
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
    rnd = round
    scale = 127.0 / BT_HAPTICS_DECIMATION
    for start in range(0, expected_frames, BT_HAPTICS_DECIMATION):
        sum_l = 0.0
        sum_r = 0.0
        for lv, rv in vcm_stereo_48k[start : start + BT_HAPTICS_DECIMATION]:
            if not (-1.0 <= lv <= 1.0):
                lv = _clamp_unit_sample(lv)
            if not (-1.0 <= rv <= 1.0):
                rv = _clamp_unit_sample(rv)
            sum_l += lv
            sum_r += rv
        append_v(rnd(sum_l * scale))
        append_v(rnd(sum_r * scale))
    return _BT_TLV_STRUCT.pack(*vals)


def _compute_rms_peak(frames: Sequence[tuple[float, float]]) -> tuple[float, float, float, float]:
    n = len(frames)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    sum_l = sum_r = max_l2 = max_r2 = 0.0
    for lv, rv in frames:
        if not (-1.0 <= lv <= 1.0):
            lv = _clamp_unit_sample(lv)
        if not (-1.0 <= rv <= 1.0):
            rv = _clamp_unit_sample(rv)
        l2 = lv * lv
        r2 = rv * rv
        sum_l += l2
        sum_r += r2
        if l2 > max_l2:
            max_l2 = l2
        if r2 > max_r2:
            max_r2 = r2
    sqrt = math.sqrt
    return (
        round(sqrt(sum_l / n), 4),
        round(sqrt(sum_r / n), 4),
        round(sqrt(max_l2), 4),
        round(sqrt(max_r2), 4),
    )


def _compute_rms_peak_planar(
    left: Sequence[float], right: Sequence[float]
) -> tuple[float, float, float, float]:
    n = len(left)
    if n != len(right):
        raise ValueError(f"left ({n}) and right ({len(right)}) must have equal length")
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    mul = operator.mul
    lo_l, hi_l = min(left), max(left)
    lo_r, hi_r = min(right), max(right)
    if lo_l >= -1.0 and hi_l <= 1.0 and lo_r >= -1.0 and hi_r <= 1.0:
        sum_l = sum(map(mul, left, left))
        sum_r = sum(map(mul, right, right))
        peak_l = hi_l if hi_l >= -lo_l else -lo_l
        peak_r = hi_r if hi_r >= -lo_r else -lo_r
        if math.isfinite(sum_l) and math.isfinite(sum_r):
            return (
                round(math.sqrt(sum_l / n), 4),
                round(math.sqrt(sum_r / n), 4),
                round(peak_l, 4),
                round(peak_r, 4),
            )
    return _compute_rms_peak(list(zip(left, right, strict=True)))


def _clamp_unit_sample(value: float) -> float:
    if type(value) is float:
        if not math.isfinite(value):
            return 0.0
        return 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    try:
        fv = float(value)
    except OverflowError:
        return 0.0
    if not math.isfinite(fv):
        return 0.0
    return 1.0 if fv > 1.0 else (-1.0 if fv < -1.0 else fv)


def resample_16_to_15(
    stereo_512: Sequence[tuple[float, float]],
) -> list[tuple[float, float]]:
    """Linearly resample 512 stereo frames to 480 stereo frames (exact 16:15 = 512/480 grid)."""
    if len(stereo_512) != 512:
        raise ValueError(f"resample_16_to_15 expects exactly 512 frames, got {len(stereo_512)}")
    clean_l: list[float] = []
    clean_r: list[float] = []
    app_l, app_r = clean_l.append, clean_r.append
    for lv, rv in stereo_512:
        if not (-1.0 <= lv <= 1.0):
            lv = _clamp_unit_sample(lv)
        if not (-1.0 <= rv <= 1.0):
            rv = _clamp_unit_sample(rv)
        app_l(lv)
        app_r(rv)
    return [
        (
            clean_l[lo] + (clean_l[hi] - clean_l[lo]) * frac,
            clean_r[lo] + (clean_r[hi] - clean_r[lo]) * frac,
        )
        for lo, hi, frac in _RESAMPLE_16_TO_15_TABLE
    ]


class MockLoopbackCapture:
    """Deterministic synthetic low-frequency game audio generator for hardware-free testing."""

    def __init__(self, *, frame_count: int = 512) -> None:
        self._frame_count, self._phase, self._open = frame_count, 0.0, False

    @property
    def endpoint_name(self) -> str:
        return "Mock System Loopback (48 kHz Stereo)"

    def open(self) -> None:
        self._open = True

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        if not self._open:
            return []
        time.sleep(max(0.002, min(0.012, timeout_ms / 1000.0)))
        out: list[tuple[float, float]] = []
        inc_l, ratio, sin = 2.0 * math.pi * 68.0 / 48_000.0, 104.0 / 68.0, math.sin
        ph, wrap, append_f = self._phase, 2.0 * math.pi * 1000.0, out.append
        for _ in range(self._frame_count):
            env = 0.35 + 0.25 * sin(ph * 0.05)
            append_f((env * sin(ph), env * sin(ph * ratio)))
            ph = (ph + inc_l) % wrap
        self._phase = ph
        return out

    def close(self) -> None:
        self._open = False


_PlanarRead = Callable[..., tuple[list[float], list[float]]]
_PlanarWrite = Callable[[list[float], list[float]], int]


def _resolve_planar_usb_io(
    cap: object, usb_render: object
) -> tuple[_PlanarRead, _PlanarWrite] | None:
    read_pl = getattr(cap, "read_stereo_planar", None)
    write_pl = getattr(usb_render, "write_frames_planar", None)
    fmt = getattr(usb_render, "render_format", None)
    if (
        callable(read_pl)
        and callable(write_pl)
        and fmt is not None
        and getattr(fmt, "sample_format", None) == "float32"
        and getattr(fmt, "sample_rate", 0) == 48_000
    ):
        return read_pl, write_pl
    return None


def _validate_live_haptics_config(config: HapticsConfig) -> HapticsConfig:
    if not isinstance(config, HapticsConfig):
        raise TypeError(f"config must be HapticsConfig, got {type(config).__name__}")
    if config.sample_rate != USB_AUDIO_SAMPLE_RATE:
        raise ValueError(
            f"LiveAudioHapticsWorker requires HapticsConfig.sample_rate == "
            f"{USB_AUDIO_SAMPLE_RATE} Hz, got {config.sample_rate}"
        )
    return config


def _validate_vcm_mixers(post_mixer: object, planar_mixer: object) -> None:
    if post_mixer is not None and not callable(post_mixer):
        raise TypeError("vcm_post_mixer must be callable or None")
    if planar_mixer is not None and not callable(planar_mixer):
        raise TypeError("vcm_planar_mixer must be callable or None")


def _should_wait_hw(
    req_mode: str, active_mode: str, has_usb_factory: bool,
    conn_mode: str, transport_connected: bool, has_bt_sink: bool,
) -> bool:
    if req_mode == "mock":
        return False
    usb_wait = active_mode == "usb_4ch" and not has_usb_factory and conn_mode != "usb"
    return not transport_connected or usb_wait or (active_mode == "bt_0x32" and not has_bt_sink)


def _is_float_convertible_num(v: object) -> bool:
    if type(v) is float:
        return True
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        float(v)
    except OverflowError:
        return False
    return True


def _is_valid_planar_channel(ch: object, expected_len: int) -> bool:
    if not isinstance(ch, list) or len(ch) != expected_len:
        return False
    for v in ch:
        if type(v) is float:
            continue
        if not _is_float_convertible_num(v):
            return False
    return True


def _apply_vcm_planar_mixer(
    pl_mix: Callable[[list[float], list[float]], tuple[list[float], list[float]]] | None,
    vl: list[float],
    vr: list[float],
) -> tuple[list[float], list[float]]:
    if pl_mix is None:
        return vl, vr
    expected_len = len(vl)
    try:
        mixed = pl_mix(list(vl), list(vr))
    except Exception as exc:
        logger.debug("VCM planar mixer failed: %s", type(exc).__name__)
        return vl, vr
    if (
        not isinstance(mixed, tuple)
        or len(mixed) != 2
        or not _is_valid_planar_channel(mixed[0], expected_len)
        or not _is_valid_planar_channel(mixed[1], expected_len)
    ):
        return vl, vr
    return mixed[0], mixed[1]


def _run_planar_dsp_and_meters(
    proc: AudioToHapticsProcessor,
    in_l: Sequence[float],
    in_r: Sequence[float],
    pl_mix: Callable[[list[float], list[float]], tuple[list[float], list[float]]] | None,
) -> tuple[list[float], list[float], float, float, float, float]:
    vl, vr = proc.process_to_vcm_planar(in_l, in_r)
    if pl_mix is not None:
        vl, vr = _apply_vcm_planar_mixer(pl_mix, vl, vr)
    rms_l, rms_r, peak_l, peak_r = _compute_rms_peak_planar(vl, vr)
    return vl, vr, rms_l, rms_r, peak_l, peak_r


def _apply_vcm_post_mixer(
    post_mix: _VcmPostMixer | None, vcm: _Stereo, *, trusted: bool = False
) -> _Stereo:
    if post_mix is None:
        return vcm
    try:
        mixed = post_mix(vcm if trusted else list(vcm))
    except Exception as exc:
        logger.debug("VCM post-mixer failed: %s", type(exc).__name__)
        return vcm
    if trusted and mixed is vcm:
        return vcm
    if not isinstance(mixed, list) or len(mixed) != len(vcm):
        return vcm
    for x in mixed:
        if type(x) is tuple and len(x) == 2 and type(x[0]) is float and type(x[1]) is float:
            continue
        if not (
            isinstance(x, tuple)
            and len(x) == 2
            and _is_float_convertible_num(x[0])
            and _is_float_convertible_num(x[1])
        ):
            return vcm
    return mixed


def _extend_bounded(buf: _Stereo, items: _Stereo, max_len: int) -> None:
    buf.extend(items)
    if len(buf) > max_len:
        del buf[: len(buf) - max_len]


def _next_bt_pacing_tick(prev_tick: float, now: float, cadence_s: float) -> float:
    nxt = prev_tick + cadence_s
    return now + cadence_s if now - nxt > cadence_s * 3.0 else nxt


def _drive_usb_write_loop(
    usb_render: Any, stereo: _Stereo, vcm: _Stereo, speaker_gain: float,
    should_abort: Callable[[], bool], max_retries: int, sleep_fn: Callable[[float], None],
) -> int:
    total, offset, stalls = min(len(stereo), len(vcm)), 0, 0
    while offset < total and not should_abort():
        wrote = int(usb_render.write_frames(
            stereo[offset:total], vcm[offset:total], speaker_gain=speaker_gain
        ))
        if wrote > 0:
            offset, stalls = offset + min(wrote, total - offset), 0
        else:
            stalls += 1
            if getattr(usb_render, "event_driven", False) or stalls >= max_retries:
                break
            sleep_fn(0.002)
    return offset


def _zip_planar_tail(
    in_l: list[float], in_r: list[float], vl: list[float], vr: list[float], offset: int, total: int
) -> tuple[_Stereo, _Stereo]:
    return (
        list(zip(in_l[offset:total], in_r[offset:total], strict=True)),
        list(zip(vl[offset:total], vr[offset:total], strict=True)),
    )


_StatusT = TypeVar("_StatusT")


def _set_stage(stage: list[str] | None, value: str) -> None:
    if stage is not None:
        stage[0] = value


def _resolve_live_sink_mode(
    requested: str, connection_mode: str, has_usb_factory: bool, has_bt_sink: bool,
    enum_endpoints: Callable[[], Sequence[Any]],
) -> Literal["usb_4ch", "bt_0x32", "mock"]:
    if requested == "usb_4ch":
        return "usb_4ch"
    if requested == "bt_0x32":
        return "bt_0x32"
    if requested == "mock":
        return "mock"
    if connection_mode == "usb":
        return "usb_4ch"
    return "bt_0x32" if (connection_mode == "bluetooth" and has_bt_sink) else "mock"


def _status_wait_paused(
    st: _StatusT, *, paused: bool, pause_reason: str, reconnecting: bool,
    mode: str, mmcss_active: bool,
) -> _StatusT:
    cur: Any = st
    yld = mode == "usb_4ch" and pause_reason == "native_usb_yield"
    lbl = "DualSense 4-ch WASAPI (Yielded)" if yld else cur.render_endpoint
    return _status_zeroed(
        st, running=True, paused=paused, pause_reason=pause_reason,
        reconnecting=reconnecting, mode=mode, mmcss_active=mmcss_active,
        last_error=cur.last_error, render_endpoint=lbl,
    )


def _classify_live_error(
    exc: BaseException, custom_src: bool, from_capture: bool,
    is_access_denied: Callable[[BaseException], bool],
    is_recoverable: Callable[[BaseException], bool],
    reconnecting: bool, hw_disc: bool,
) -> Literal["ppl", "custom", "recover", "fatal"]:
    is_custom = from_capture and custom_src
    if is_custom and is_access_denied(exc):
        return "ppl"
    if is_recoverable(exc) or reconnecting or hw_disc:
        return "recover"
    return "custom" if is_custom else "fatal"


def _status_batch(
    st: _StatusT, *, paused: bool, pause_reason: str, reconnecting: bool, mode: str,
    rms_l: float, rms_r: float, peak_l: float, peak_r: float, frames_delta: int, bt_delta: int,
) -> _StatusT:
    cur: Any = st
    return cast(
        _StatusT,
        replace(
            cur, paused=paused, pause_reason=pause_reason, reconnecting=reconnecting,
            sink_mode=mode, rms_left=0.0 if paused else rms_l, rms_right=0.0 if paused else rms_r,
            peak_left=0.0 if paused else peak_l, peak_right=0.0 if paused else peak_r,
            frames_processed=cur.frames_processed + frames_delta,
            bt_packets_sent=cur.bt_packets_sent + bt_delta,
            last_error=cur.last_error if reconnecting else None,
        ),
    )


def _status_zeroed(
    st: _StatusT, *, running: bool, paused: bool, pause_reason: str, reconnecting: bool,
    mode: str, mmcss_active: bool, last_error: str | None, render_endpoint: str | None = None,
) -> _StatusT:
    cur: Any = st
    lbl = cur.render_endpoint if render_endpoint is None else render_endpoint
    return cast(
        _StatusT,
        replace(
            cur, running=running, paused=paused, pause_reason=pause_reason,
            reconnecting=reconnecting, sink_mode=mode, render_endpoint=lbl,
            mmcss_active=mmcss_active, last_error=last_error,
            rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0,
        ),
    )


def _status_session_active(
    st: _StatusT, *, paused: bool, pause_reason: str, mode: str,
    capture_ep: str, render_ep: str, mmcss_active: bool,
) -> _StatusT:
    cur: Any = st
    return cast(
        _StatusT,
        replace(
            cur, running=True, paused=paused, pause_reason=pause_reason, reconnecting=False,
            sink_mode=mode, capture_endpoint=capture_ep, render_endpoint=render_ep,
            mmcss_active=mmcss_active, last_error=None,
        ),
    )


def _status_stopped(
    cls: Callable[..., _StatusT], st: Any, paused: bool, pause_reason: str
) -> _StatusT:
    return cls(
        running=False, paused=paused, pause_reason=pause_reason, sink_mode=st.sink_mode,
        frames_processed=st.frames_processed, bt_packets_sent=st.bt_packets_sent,
        last_error=st.last_error,
    )


def _status_started(
    cls: Callable[..., _StatusT], paused: bool, pause_reason: str,
    reconnecting: bool, mode: str,
) -> _StatusT:
    return cls(
        running=True, paused=paused, pause_reason=pause_reason,
        reconnecting=reconnecting, sink_mode=mode,
    )


def _compute_planar_offset(
    total: int, spk_gain: float, usb_render: Any, win32_cls: type[Any],
    write_fn: Callable[[], int],
) -> int:
    if spk_gain > 0.0 and not isinstance(usb_render, win32_cls):
        return 0
    return max(0, min(total, int(write_fn())))
