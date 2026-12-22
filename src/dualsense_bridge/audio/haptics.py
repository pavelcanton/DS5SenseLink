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
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.audio.dsp import (
    BiquadFilter,
    _all_unit_seq,
    _clamp_unit_sample,
    _fill_4ch_pcm16_samples,
    _finish_fused_4ch,
    _guard_biquad_ovf,
    _is_biquad_ovf_risk,
    _is_sym_butterworth_lpf,
    _pack_4ch_from_vcm_planar,
    _run_fused_4ch_duck_osc_fast,
    _run_fused_4ch_std_fast,
    _run_planar_duck_fast,
    _run_planar_duck_osc_fast,
    _scale_speaker_pair,
)
from dualsense_bridge.audio.dsp import _safe_float_or_zero as _safe_float_or_zero
from dualsense_bridge.protocol.constants import USB_AUDIO_SAMPLE_RATE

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
MAX_RUMBLE_SYNTH_FRAMES: int = _MAX_HAPTICS_SAMPLE_RATE
_MAX_HAPTICS_AUX_GAIN: float = 16.0
_MAX_RUMBLE_GAIN: float = 1e100
_BT_TLV_STRUCT = struct.Struct("<64b")
_PACK_480X4_I16 = struct.Struct("<1920h")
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
        if (
            isinstance(num_frames, bool)
            or not isinstance(num_frames, int)
            or num_frames < 0
            or num_frames > MAX_RUMBLE_SYNTH_FRAMES
        ):
            raise ValueError(
                f"num_frames must be an int in [0, {MAX_RUMBLE_SYNTH_FRAMES}], got {num_frames!r}"
            )
        safe_gain = _sanitize_rumble_gain(gain)
        amp_heavy = (_sanitize_motor("left_motor", left_motor) / 255.0) * safe_gain
        amp_light = (_sanitize_motor("right_motor", right_motor) / 255.0) * safe_gain
        two_pi = 2.0 * math.pi
        inc_h = two_pi * HEAVY_RUMBLE_HZ / self._sample_rate
        inc_l = two_pi * LIGHT_RUMBLE_HZ / self._sample_rate
        ph_h, ph_l = self._phase_heavy, self._phase_light
        next_h = (ph_h + num_frames * inc_h) % two_pi
        next_l = (ph_l + num_frames * inc_l) % two_pi
        if not (math.isfinite(next_h) and math.isfinite(next_l)):
            raise ValueError("num_frames causes non-finite oscillator phase")
        osc: _RumbleOsc | None = None
        if amp_heavy != 0.0 or amp_light != 0.0:
            osc = (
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
        self._phase_heavy, self._phase_light = next_h, next_l
        return osc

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
        if num_frames > MAX_RUMBLE_SYNTH_FRAMES:
            raise ValueError(
                f"num_frames must be <= {MAX_RUMBLE_SYNTH_FRAMES}, got {num_frames}"
            )
        if not isinstance(soft_clip, bool):
            raise ValueError(f"soft_clip must be bool, got {type(soft_clip).__name__}")
        if num_frames <= 0:
            return []
        osc = self._prepare_osc(num_frames, left_motor, right_motor, gain)
        if osc is None:
            return [(0.0, 0.0)] * num_frames
        amp_heavy, amp_light, sh, ch, dsh, dch, sl, cl, dsl, dcl = osc
        tanh, df = math.tanh, _DENORMAL_FLUSH
        frames: list[tuple[float, float]] = [(0.0, 0.0)] * num_frames
        for idx in range(num_frames):
            heavy, light = sh * amp_heavy, sl * amp_light
            lv, rv = heavy * 0.90 + light * 0.25, heavy * 0.35 + light * 0.90
            if soft_clip:
                lv, rv = tanh(lv), tanh(rv)
            frames[idx] = (0.0 if -df < lv < df else lv, 0.0 if -df < rv < df else rv)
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

    def _run_planar_std_fast(
        self, in_l: Sequence[float], in_r: Sequence[float], osc: _RumbleOsc | None
    ) -> tuple[list[float], list[float], float, float, float, float]:
        b0, _, _, a1, a2 = self._lpf_left.coefficients
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        hgain, has_osc = self._config.haptics_gain, osc is not None
        df, clamp = _DENORMAL_FLUSH, _clamp_unit_sample
        ah, al, sh, ch, dsh, dch, slo, cl, dsl, dcl = osc if osc is not None else (0.0,) * 10
        sh, ch, slo, cl = sh * ah, ch * ah, slo * al, cl * al
        n, pre_l, pre_r = len(in_l), [0.0] * len(in_l), [0.0] * len(in_l)
        for i in range(n):
            rl = rl if -1.0 <= (rl := in_l[i]) <= 1.0 else clamp(rl)
            rr = rr if -1.0 <= (rr := in_r[i]) <= 1.0 else clamp(rr)
            bx = b0 * rl
            yl = bx + lz1
            lz1, lz2 = bx + bx - a1 * yl + lz2, bx - a2 * yl
            bx = b0 * rr
            yr = bx + rz1
            rz1, rz2 = bx + bx - a1 * yr + rz2, bx - a2 * yr
            if has_osc:
                vl, vr = yl * hgain + sh * 0.9 + slo * 0.25, yr * hgain + sh * 0.35 + slo * 0.9
                sh, ch, slo, cl = (
                    sh * dch + ch * dsh, ch * dch - sh * dsh,
                    slo * dcl + cl * dsl, cl * dcl - slo * dsl,
                )
            else:
                vl, vr = yl * hgain, yr * hgain
            pre_l[i] = 0.0 if -df < vl < df else vl
            pre_r[i] = 0.0 if -df < vr < df else vr
        return list(map(math.tanh, pre_l)), list(map(math.tanh, pre_r)), lz1, lz2, rz1, rz2

    def _run_fused_planar_fast(
        self, in_l: Sequence[float], in_r: Sequence[float], osc: _RumbleOsc | None
    ) -> tuple[list[float], list[float]]:
        cfg, l_c = self._config, self._lpf_left.coefficients
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        ef, es = self._env_fast, self._env_slow
        ec = (
            0.5 * cfg.center_duck_strength, cfg.transient_boost, cfg.haptics_gain,
            self._alpha_fast, self._alpha_slow,
        )
        if cfg.haptics_mode != "transient_center_duck":
            out_l, out_r, lz1, lz2, rz1, rz2 = self._run_planar_std_fast(in_l, in_r, osc)
        elif osc is None:
            out_l, out_r, lz1, lz2, rz1, rz2, ef, es = _run_planar_duck_fast(
                in_l, in_r, l_c, (lz1, lz2, rz1, rz2, ef, es), ec
            )
        else:
            out_l, out_r, lz1, lz2, rz1, rz2, ef, es = _run_planar_duck_osc_fast(
                in_l, in_r, l_c, (lz1, lz2, rz1, rz2, ef, es), ec, osc
            )
        self._commit_fused_state(lz1, lz2, rz1, rz2, ef, es)
        return out_l, out_r

    def _run_fused_planar(
        self, in_l: Sequence[float], in_r: Sequence[float], osc: _RumbleOsc | None
    ) -> tuple[list[float], list[float]]:
        cfg, sb = self._config, _STATE_SAFE_BOUND
        l_c, r_c = self._lpf_left.coefficients, self._lpf_right.coefficients
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        ef, es = self._env_fast, self._env_slow
        chk_ovf = _is_biquad_ovf_risk(lz1, lz2, rz1, rz2)
        if not chk_ovf and -sb < ef < sb and -sb < es < sb and _is_sym_butterworth_lpf(l_c, r_c):
            return self._run_fused_planar_fast(in_l, in_r, osc)
        is_duck, has_osc = cfg.haptics_mode == "transient_center_duck", osc is not None
        hdk, boost, gain = 0.5 * cfg.center_duck_strength, cfg.transient_boost, cfg.haptics_gain
        af, as_ = self._alpha_fast, self._alpha_slow
        omaf, omas, b4, max_g = 1.0 - af, 1.0 - as_, gain * boost * 4.0, gain * (1.0 + boost * 2.0)
        lb0, lb1, lb2, la1, la2, rb0, rb1, rb2, ra1, ra2 = *l_c, *r_c
        ah, al, sh, ch, dsh, dch, sl, cl, dsl, dcl = osc if osc is not None else (0.0,) * 10
        sh, ch, sl, cl = sh * ah, ch * ah, sl * al, cl * al
        df, eg, clamp = _DENORMAL_FLUSH, gain, _clamp_unit_sample
        pre_l, pre_r = list[float](), list[float]()
        for rl, rr in zip(in_l, in_r, strict=False):
            rl = rl if -1.0 <= rl <= 1.0 else clamp(rl)
            rr = rr if -1.0 <= rr <= 1.0 else clamp(rr)
            if is_duck:
                rl, rr = rl - (d := hdk * (rl + rr)), rr - d
                en = max(-rl if rl < 0.0 else rl, -rr if rr < 0.0 else rr)
                ef, es = ef * omaf + af * en, es * omas + as_ * en
                if not (-sb < ef < sb and -sb < es < sb):
                    ef = es = 0.0
                eg = (max_g if ef - es > 0.5 else gain + b4 * (ef - es)) if ef > es else gain
            yl, yr = lb0 * rl + lz1, rb0 * rr + rz1
            lz1, lz2 = lb1 * rl - la1 * yl + lz2, lb2 * rl - la2 * yl
            rz1, rz2 = rb1 * rr - ra1 * yr + rz2, rb2 * rr - ra2 * yr
            if chk_ovf:
                yl, lz1, lz2, yr, rz1, rz2, chk_ovf = _guard_biquad_ovf(
                    yl, lz1, lz2, yr, rz1, rz2, sb
                )
            if has_osc:
                vl, vr = yl * eg + sh * 0.9 + sl * 0.25, yr * eg + sh * 0.35 + sl * 0.9
                sh, ch, sl, cl = (
                    sh * dch + ch * dsh, ch * dch - sh * dsh,
                    sl * dcl + cl * dsl, cl * dcl - sl * dsl,
                )
            else:
                vl, vr = yl * eg, yr * eg
            pre_l.append(0.0 if -df < vl < df else vl)
            pre_r.append(0.0 if -df < vr < df else vr)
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

    def _run_fused_4ch_unit(
        self, frames: Sequence[tuple[float, float]], osc: _RumbleOsc | None, gain: float,
        *, want_vcm: bool,
    ) -> tuple[list[tuple[float, float]] | None, list[int]]:
        cfg = self._config
        l_c = self._lpf_left.coefficients
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        ef, es = self._env_fast, self._env_slow
        is_duck = cfg.haptics_mode == "transient_center_duck"
        if not is_duck and osc is None:
            vcm, buf, lz1, lz2, rz1, rz2 = _run_fused_4ch_std_fast(
                frames, l_c, lz1, lz2, rz1, rz2, cfg.haptics_gain, gain, want_vcm=want_vcm
            )
        elif is_duck and osc is not None:
            vcm, buf, lz1, lz2, rz1, rz2, ef, es = _run_fused_4ch_duck_osc_fast(
                frames, l_c, (lz1, lz2, rz1, rz2, ef, es),
                (0.5 * cfg.center_duck_strength, cfg.transient_boost, cfg.haptics_gain,
                 self._alpha_fast, self._alpha_slow),
                osc, gain, want_vcm=want_vcm,
            )
        else:
            in_l, in_r = zip(*frames, strict=True)
            if is_duck:
                vl, vr, lz1, lz2, rz1, rz2, ef, es = _run_planar_duck_fast(
                    in_l, in_r, l_c, (lz1, lz2, rz1, rz2, ef, es),
                    (0.5 * cfg.center_duck_strength, cfg.transient_boost, cfg.haptics_gain,
                     self._alpha_fast, self._alpha_slow),
                )
            else:
                vl, vr, lz1, lz2, rz1, rz2 = self._run_planar_std_fast(in_l, in_r, osc)
            vcm, buf = _pack_4ch_from_vcm_planar(frames, vl, vr, gain, want_vcm=want_vcm)
        self._commit_fused_state(lz1, lz2, rz1, rz2, ef, es)
        return vcm, buf

    def _run_fused_4ch_general(
        self, frames: Sequence[tuple[float, float]], osc: _RumbleOsc | None, gain: float,
        *, want_vcm: bool,
    ) -> tuple[list[tuple[float, float]] | None, list[int]]:
        cfg, has_osc = self._config, osc is not None
        is_duck = cfg.haptics_mode == "transient_center_duck"
        hdk, boost, hgain = 0.5 * cfg.center_duck_strength, cfg.transient_boost, cfg.haptics_gain
        ef, es, af, as_ = self._env_fast, self._env_slow, self._alpha_fast, self._alpha_slow
        omaf, omas, b4, max_g = 1.0 - af, 1.0 - as_, hgain * boost * 4.0, hgain * (1.0 + boost * 2)
        lb0, lb1, lb2, la1, la2, rb0, rb1, rb2, ra1, ra2 = (
            *self._lpf_left.coefficients, *self._lpf_right.coefficients
        )
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        chk_ovf = _is_biquad_ovf_risk(lz1, lz2, rz1, rz2)
        ah, al, sh, ch, dsh, dch, slo, cl, dsl, dcl = osc if osc is not None else (0.0,) * 10
        sh, ch, slo, cl = sh * ah, ch * ah, slo * al, cl * al
        n, sb, df, eg = len(frames), _STATE_SAFE_BOUND, _DENORMAL_FLUSH, hgain
        buf, pre_l, pre_r = [0] * (n * 4), [0.0] * n, [0.0] * n
        sp_l, sp_r = ([0.0] * n, [0.0] * n) if gain == 1.0 else (None, None)
        gp, clamp, sc, gd = gain > 0.0, _clamp_unit_sample, _scale_speaker_pair, _guard_biquad_ovf
        for i, (sl, sr) in enumerate(frames):
            rl = sl if -1.0 <= sl <= 1.0 else clamp(sl)
            rr = sr if -1.0 <= sr <= 1.0 else clamp(sr)
            if sp_l is not None and sp_r is not None:
                sp_l[i], sp_r[i] = rl, rr
            elif gp:
                buf[i << 2], buf[(i << 2) + 1] = sc(sl, sr, gain)
            if is_duck:
                rl, rr = rl - (d := hdk * (rl + rr)), rr - d
                en = max(-rl if rl < 0.0 else rl, -rr if rr < 0.0 else rr)
                ef, es = ef * omaf + af * en, es * omas + as_ * en
                if not (-sb < ef < sb and -sb < es < sb):
                    ef = es = 0.0
                eg = (max_g if ef - es > 0.5 else hgain + b4 * (ef - es)) if ef > es else hgain
            yl, yr = lb0 * rl + lz1, rb0 * rr + rz1
            lz1, lz2 = lb1 * rl - la1 * yl + lz2, lb2 * rl - la2 * yl
            rz1, rz2 = rb1 * rr - ra1 * yr + rz2, rb2 * rr - ra2 * yr
            if chk_ovf:
                yl, lz1, lz2, yr, rz1, rz2, chk_ovf = gd(yl, lz1, lz2, yr, rz1, rz2, sb)
            if has_osc:
                vl, vr = yl * eg + sh * 0.9 + slo * 0.25, yr * eg + sh * 0.35 + slo * 0.9
                sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
                slo, cl = slo * dcl + cl * dsl, cl * dcl - slo * dsl
            else:
                vl, vr = yl * eg, yr * eg
            pre_l[i], pre_r[i] = (0.0 if -df < vl < df else vl), (0.0 if -df < vr < df else vr)
        self._commit_fused_state(lz1, lz2, rz1, rz2, ef, es)
        return _finish_fused_4ch(pre_l, pre_r, buf, sp_l, sp_r, want_vcm=want_vcm)

    def _run_fused_4ch_core(
        self, frames: Sequence[tuple[float, float]], osc: _RumbleOsc | None, gain: float,
        *, want_vcm: bool,
    ) -> tuple[list[tuple[float, float]] | None, list[int]]:
        sb = _STATE_SAFE_BOUND
        lz1, lz2, rz1, rz2 = *self._lpf_left.state, *self._lpf_right.state
        hgain = self._config.haptics_gain
        if (
            0.0 <= gain <= 1.0
            and (hgain == 0.0 or hgain >= 1e-20)
            and not _is_biquad_ovf_risk(lz1, lz2, rz1, rz2)
            and -sb < self._env_fast < sb
            and -sb < self._env_slow < sb
            and _is_sym_butterworth_lpf(self._lpf_left.coefficients, self._lpf_right.coefficients)
        ):
            return self._run_fused_4ch_unit(frames, osc, gain, want_vcm=want_vcm)
        return self._run_fused_4ch_general(frames, osc, gain, want_vcm=want_vcm)

    def _run_fused_4ch_buf(
        self, frames: Sequence[tuple[float, float]], osc: _RumbleOsc | None, gain: float
    ) -> list[int]:
        return self._run_fused_4ch_core(frames, osc, gain, want_vcm=False)[1]

    def _prepare_4ch_osc_and_gain(
        self, n: int, rumble_left: int, rumble_right: int
    ) -> tuple[_RumbleOsc | None, float]:
        l_mot = _sanitize_motor("rumble_left", rumble_left)
        r_mot = _sanitize_motor("rumble_right", rumble_right)
        has_rumble = self._config.rumble_to_vcm_enabled and (l_mot > 0.0 or r_mot > 0.0)
        osc = (
            self._rumble_synth._prepare_osc(
                n, rumble_left, rumble_right, self._config.rumble_vcm_gain
            )
            if has_rumble
            else None
        )
        return osc, _validate_passthrough_gain(self._config.speaker_passthrough_gain)

    def process_to_vcm_and_4ch_pcm16(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> tuple[list[tuple[float, float]], bytes]:
        """Single-pass Audio-to-Haptics returning both VCM stereo floats and 4-ch 0x0033 PCM16."""
        n = len(stereo_frames)
        if n == 0:
            return [], b""
        if not self._config.audio_to_haptics_enabled:
            vcm_frames = self.process_to_vcm_stereo(
                stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
            )
            return vcm_frames, pack_4ch_pcm16(
                stereo_frames, vcm_frames, self._config.speaker_passthrough_gain
            )
        osc, gain = self._prepare_4ch_osc_and_gain(n, rumble_left, rumble_right)
        vcm, buf = self._run_fused_4ch_core(stereo_frames, osc, gain, want_vcm=True)
        return ([] if vcm is None else vcm), _pack_i16_buf(buf, n)

    def process_to_4ch_pcm16(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> bytes:
        """Produce 4-ch interleaved 16-bit PCM (FL, FR, VCM_L, VCM_R; mask 0x0033)."""
        n = len(stereo_frames)
        if n == 0:
            return b""
        if not self._config.audio_to_haptics_enabled:
            _, pcm = self.process_to_vcm_and_4ch_pcm16(
                stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
            )
            return pcm
        osc, gain = self._prepare_4ch_osc_and_gain(n, rumble_left, rumble_right)
        return _pack_i16_buf(self._run_fused_4ch_buf(stereo_frames, osc, gain), n)


def _validate_passthrough_gain(speaker_passthrough_gain: float) -> float:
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
    return gain_f if math.isfinite(gain_f) and gain_f > 0.0 else 0.0


def _pack_i16_buf(buf: list[int], n: int) -> bytes:
    if n == 480:
        return _PACK_480X4_I16.pack(*buf)
    if n == 512:
        return _PACK_512X4_I16.pack(*buf)
    out_h = array.array("h", buf)
    if sys.byteorder != "little":
        out_h.byteswap()
    return out_h.tobytes()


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
    gain = _validate_passthrough_gain(speaker_passthrough_gain)
    if n == 0:
        return b""
    buf = [0] * (n * 4)
    _fill_4ch_pcm16_samples(stereo_frames, vcm_frames, buf, gain)
    return _pack_i16_buf(buf, n)


def encode_bt_haptics_tlv(vcm_stereo_48k: Sequence[tuple[float, float]]) -> bytes:
    """Decimate 512 stereo 48 kHz frames (16:1) into 64-byte BT TLV 0x12 (32 stereo int8 @ 3kHz)."""
    expected_frames = BT_HAPTICS_DECIMATION * BT_HAPTICS_STEREO_SAMPLES  # 512
    if len(vcm_stereo_48k) != expected_frames:
        raise ValueError(
            f"encode_bt_haptics_tlv expects exactly {expected_frames} stereo frames, "
            f"got {len(vcm_stereo_48k)}"
        )
    vals = [0] * 64
    fround, scale = float.__round__, 127.0 / BT_HAPTICS_DECIMATION
    vl, vr = zip(*vcm_stereo_48k, strict=True)
    if _all_unit_seq(vl) and _all_unit_seq(vr):
        idx = 0
        for start in range(0, expected_frames, BT_HAPTICS_DECIMATION):
            end = start + BT_HAPTICS_DECIMATION
            vals[idx] = fround(sum(vl[start:end]) * scale)
            vals[idx + 1] = fround(sum(vr[start:end]) * scale)
            idx += 2
        return _BT_TLV_STRUCT.pack(*vals)
    idx, clamp = 0, _clamp_unit_sample
    for start in range(0, expected_frames, BT_HAPTICS_DECIMATION):
        sum_l = sum_r = 0.0
        for lv, rv in vcm_stereo_48k[start : start + BT_HAPTICS_DECIMATION]:
            sum_l += lv if -1.0 <= lv <= 1.0 else clamp(lv)
            sum_r += rv if -1.0 <= rv <= 1.0 else clamp(rv)
        vals[idx], vals[idx + 1] = fround(sum_l * scale), fround(sum_r * scale)
        idx += 2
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


def resample_16_to_15(
    stereo_512: Sequence[tuple[float, float]],
) -> list[tuple[float, float]]:
    """Linearly resample 512 stereo frames to 480 stereo frames (exact 16:15 = 512/480 grid)."""
    if len(stereo_512) != 512:
        raise ValueError(f"resample_16_to_15 expects exactly 512 frames, got {len(stereo_512)}")
    clean_l, clean_r, clamp = [0.0] * 512, [0.0] * 512, _clamp_unit_sample
    for i, (lv, rv) in enumerate(stereo_512):
        clean_l[i] = lv if -1.0 <= lv <= 1.0 else clamp(lv)
        clean_r[i] = rv if -1.0 <= rv <= 1.0 else clamp(rv)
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
        return math.isfinite(v)
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        fv = float(v)
    except OverflowError:
        return False
    return math.isfinite(fv)


def _is_valid_planar_channel(ch: object, expected_len: int) -> bool:
    if not isinstance(ch, list) or len(ch) != expected_len:
        return False
    isf = math.isfinite
    for v in ch:
        if type(v) is float and isf(v):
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
    isf = math.isfinite
    for x in mixed:
        if (
            type(x) is tuple
            and len(x) == 2
            and type(x[0]) is float
            and type(x[1]) is float
            and isf(x[0])
            and isf(x[1])
        ):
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


def _set_stage(stage: list[str] | None, value: str) -> None:
    if stage is not None:
        stage[0] = value
