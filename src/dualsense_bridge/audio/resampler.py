"""Exact-rational streaming and one-shot stereo linear resamplers (Layer 1)."""

from __future__ import annotations

import math
from collections.abc import Sequence

_MAX_RESAMPLE_RATE: int = 768_000
_MAX_UPSAMPLE_RATIO: int = 1024


def _clamp_sample(v: float) -> float:
    if -1.0 <= v <= 1.0:
        return v
    if type(v) is float:
        return (1.0 if v > 1.0 else -1.0) if math.isfinite(v) else 0.0
    try:
        fv = float(v)
    except OverflowError:
        return 0.0
    return (1.0 if fv > 1.0 else -1.0) if math.isfinite(fv) else 0.0


def _sanitize_stereo(
    frames: Sequence[tuple[float, float]],
) -> tuple[list[float], list[float]]:
    clean_l = [lv if (-1.0 <= lv <= 1.0) else _clamp_sample(lv) for lv, _ in frames]
    clean_r = [rv if (-1.0 <= rv <= 1.0) else _clamp_sample(rv) for _, rv in frames]
    return clean_l, clean_r


class StereoLinearResampler:
    """Zero-drift stateful streaming stereo linear resampler with exact rational phase."""

    __slots__ = (
        "_has_prev",
        "_inv_den",
        "_phase_num",
        "_prev_l",
        "_prev_r",
        "_step_den",
        "_step_num",
        "dst_rate",
        "src_rate",
    )

    def __init__(self, src_rate: int, dst_rate: int) -> None:
        if (
            isinstance(src_rate, bool)
            or isinstance(dst_rate, bool)
            or not isinstance(src_rate, int)
            or not isinstance(dst_rate, int)
            or not 0 < src_rate <= _MAX_RESAMPLE_RATE
            or not 0 < dst_rate <= _MAX_RESAMPLE_RATE
        ):
            raise ValueError(
                f"src_rate and dst_rate must be integers in (0, {_MAX_RESAMPLE_RATE}], "
                f"got ({src_rate!r}, {dst_rate!r})"
            )
        if dst_rate > src_rate * _MAX_UPSAMPLE_RATIO:
            raise ValueError(
                f"Upsampling ratio dst_rate/src_rate exceeds max {_MAX_UPSAMPLE_RATIO}x: "
                f"({src_rate} -> {dst_rate})"
            )
        self.src_rate = src_rate
        self.dst_rate = dst_rate
        g = math.gcd(src_rate, dst_rate)
        self._step_num = src_rate // g
        self._step_den = dst_rate // g
        self._inv_den = 1.0 / self._step_den
        self._phase_num = 0
        self._prev_l = 0.0
        self._prev_r = 0.0
        self._has_prev = False

    def reset(self) -> None:
        """Clear fractional phase and boundary carryover sample."""
        self._phase_num = 0
        self._prev_l = 0.0
        self._prev_r = 0.0
        self._has_prev = False

    def process(self, frames: Sequence[tuple[float, float]]) -> list[tuple[float, float]]:
        """Resample a streaming chunk with exact rational phase and boundary carryover."""
        n_in = len(frames)
        if n_in == 0:
            return []
        clean_l, clean_r = _sanitize_stereo(frames)
        step_num, step_den, inv_den = self._step_num, self._step_den, self._inv_den
        pos_num = self._phase_num
        max_num = (n_in - 1) * step_den
        out: list[tuple[float, float]] = []
        append_f = out.append
        if self._has_prev:
            prev_l, prev_r = self._prev_l, self._prev_r
            l_first, r_first = clean_l[0], clean_r[0]
            while pos_num < 0:
                frac = (pos_num + step_den) * inv_den
                append_f((prev_l + (l_first - prev_l) * frac, prev_r + (r_first - prev_r) * frac))
                pos_num += step_num
        while pos_num <= max_num:
            lo, rem = divmod(pos_num, step_den)
            l0, r0 = clean_l[lo], clean_r[lo]
            if rem == 0:
                append_f((l0, r0))
            else:
                frac = rem * inv_den
                append_f((l0 + (clean_l[lo + 1] - l0) * frac, r0 + (clean_r[lo + 1] - r0) * frac))
            pos_num += step_num
        self._phase_num = pos_num - n_in * step_den
        self._prev_l = clean_l[-1]
        self._prev_r = clean_r[-1]
        self._has_prev = True
        return out

    def flush(self) -> list[tuple[float, float]]:
        """Emit remaining held tail frame(s) at end-of-stream and reset state."""
        out: list[tuple[float, float]] = []
        if self._has_prev:
            pos_num, step_num = self._phase_num, self._step_num
            tail = (self._prev_l, self._prev_r)
            while pos_num < 0:
                out.append(tail)
                pos_num += step_num
        self.reset()
        return out


def resample_stereo_linear(
    frames: Sequence[tuple[float, float]], src_rate: int, dst_rate: int
) -> list[tuple[float, float]]:
    """Linearly resample stereo float frames when render endpoint rate differs from 48 kHz."""
    if (
        isinstance(src_rate, bool)
        or isinstance(dst_rate, bool)
        or not isinstance(src_rate, int)
        or not isinstance(dst_rate, int)
    ):
        raise ValueError(
            f"src_rate and dst_rate must be integers, got ({src_rate!r}, {dst_rate!r})"
        )
    if not frames:
        return []
    if src_rate <= 0 or dst_rate <= 0 or src_rate == dst_rate:
        clean_l, clean_r = _sanitize_stereo(frames)
        return list(zip(clean_l, clean_r, strict=True))
    resampler = StereoLinearResampler(src_rate, dst_rate)
    out = resampler.process(frames)
    out.extend(resampler.flush())
    return out
