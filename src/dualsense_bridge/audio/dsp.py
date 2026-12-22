"""Click-proof DualSense microphone DSP (DualPulse-inspired pipeline).

Pipeline stages (@ 48 kHz mono):
1. 100 Hz 2nd-order Butterworth high-pass biquad filter (removes rumble/DC/handling thumps).
2. 5 ms hop (240 samples) RMS noise gate with 30 ms look-ahead (1440 samples),
   20 ms smooth open ramp (960 samples), smooth release ramp, and -30 dB closed floor.
3. +12 dB soft-clip boost (tanh saturation below +/-1.0 to prevent harsh digital clipping).
"""

from __future__ import annotations

import itertools
import math
import operator
from collections.abc import Sequence
from dataclasses import dataclass

from dualsense_bridge.protocol.constants import USB_AUDIO_SAMPLE_RATE

EPSILON: float = 1e-9
_STATE_SAFE_BOUND: float = 1e100
_DENORMAL_FLUSH: float = 1e-30
_MAX_SAMPLE_RATE: int = 768_000


def db_to_linear(db: float) -> float:
    """Convert decibels to linear amplitude gain (non-finite -> 0.0, safely clamped)."""
    try:
        fval = float(db)
    except OverflowError:
        return 1e300 if db > 0 else 0.0
    if not math.isfinite(fval):
        return 0.0
    clamped = 6000.0 if fval > 6000.0 else (-6500.0 if fval < -6500.0 else fval)
    val = float(10.0 ** (clamped / 20.0))
    return 0.0 if val < _DENORMAL_FLUSH else val


def linear_to_db(amplitude: float) -> float:
    """Convert linear amplitude to decibels (clamped at -120 dBFS)."""
    try:
        fval = float(amplitude)
    except OverflowError:
        return -120.0
    if not math.isfinite(fval):
        return -120.0
    return 20.0 * math.log10(max(abs(fval), 1e-6))


def _require_finite_mic_float(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return fval


@dataclass(frozen=True, slots=True)
class MicDspConfig:
    """Immutable configuration for the click-proof microphone DSP chain."""

    sample_rate: int = USB_AUDIO_SAMPLE_RATE
    hpf_cutoff_hz: float = 100.0
    hop_ms: float = 5.0
    lookahead_ms: float = 30.0
    attack_open_ms: float = 20.0
    release_ms: float = 100.0
    open_threshold_db: float = -38.0
    close_threshold_db: float = -44.0
    closed_floor_db: float = -30.0
    boost_db: float = 12.0
    enabled: bool = True

    def __post_init__(self) -> None:
        if (
            isinstance(self.sample_rate, bool)
            or not isinstance(self.sample_rate, int)
            or not 0 < self.sample_rate <= _MAX_SAMPLE_RATE
        ):
            raise ValueError(
                f"sample_rate must be an integer in (0, {_MAX_SAMPLE_RATE}], got {self.sample_rate}"
            )
        if not isinstance(self.enabled, bool):
            raise ValueError(f"enabled must be a bool, got {type(self.enabled).__name__}")
        for name, val in (
            ("hpf_cutoff_hz", self.hpf_cutoff_hz),
            ("hop_ms", self.hop_ms),
            ("lookahead_ms", self.lookahead_ms),
            ("attack_open_ms", self.attack_open_ms),
            ("release_ms", self.release_ms),
            ("open_threshold_db", self.open_threshold_db),
            ("close_threshold_db", self.close_threshold_db),
            ("closed_floor_db", self.closed_floor_db),
            ("boost_db", self.boost_db),
        ):
            _require_finite_mic_float(name, val)
        if not 10.0 <= self.hpf_cutoff_hz < self.sample_rate / 2.0:
            raise ValueError(f"hpf_cutoff_hz out of range: {self.hpf_cutoff_hz}")
        BiquadFilter.butterworth_coeffs(self.hpf_cutoff_hz, self.sample_rate, highpass=True)
        if (
            not 0.0 < self.hop_ms <= 1000.0
            or not 0.0 <= self.lookahead_ms <= 1000.0
            or not 0.0 < self.attack_open_ms <= 10_000.0
            or not 0.0 < self.release_ms <= 60_000.0
        ):
            raise ValueError("Timing parameters out of safe bounds")
        if self.closed_floor_db > 0.0:
            raise ValueError(f"closed_floor_db must be <= 0.0 dB, got {self.closed_floor_db}")
        if self.open_threshold_db > 120.0 or self.close_threshold_db > 120.0:
            raise ValueError("Gate thresholds must be <= 120.0 dB")
        if self.close_threshold_db > self.open_threshold_db:
            raise ValueError("close_threshold_db must be <= open_threshold_db (hysteresis)")
        if not -120.0 <= self.boost_db <= 120.0:
            raise ValueError(f"boost_db must be in [-120.0, 120.0], got {self.boost_db}")


@dataclass(frozen=True, slots=True)
class MicDspTelemetry:
    """Immutable telemetry snapshot for a processed microphone block."""

    input_rms_db: float
    output_rms_db: float
    gate_gain_db: float
    gate_open: bool
    peak_level: float


class BiquadFilter:
    """Direct-Form II Transposed 2nd-order IIR biquad filter."""

    __slots__ = ("_a1", "_a2", "_b0", "_b1", "_b2", "_z1", "_z2")

    def __init__(self, b0: float, b1: float, b2: float, a1: float, a2: float) -> None:
        self._b0 = b0
        self._b1 = b1
        self._b2 = b2
        self._a1 = a1
        self._a2 = a2
        self._z1 = 0.0
        self._z2 = 0.0

    @staticmethod
    def _validate_butterworth(cutoff_hz: float, sample_rate: int) -> float:
        if (
            isinstance(sample_rate, bool)
            or not isinstance(sample_rate, int)
            or not 0 < sample_rate <= _MAX_SAMPLE_RATE
        ):
            raise ValueError(
                f"sample_rate must be an integer in (0, {_MAX_SAMPLE_RATE}], got {sample_rate}"
            )
        cf = _require_finite_mic_float("cutoff_hz", cutoff_hz)
        if not 0.0 < cf < sample_rate / 2.0:
            raise ValueError(
                f"cutoff_hz must be finite and in (0, {sample_rate / 2.0}), got {cutoff_hz}"
            )
        return cf

    @classmethod
    def butterworth_coeffs(
        cls, cutoff_hz: float, sample_rate: int, *, highpass: bool
    ) -> tuple[float, float, float, float, float]:
        """Compute validated 2nd-order Butterworth DF-II-T (b0, b1, b2, a1, a2) coefficients."""
        cf = cls._validate_butterworth(cutoff_hz, sample_rate)
        ratio = cf / sample_rate
        s = math.sin(math.pi * ratio)
        c = math.sin(math.pi * (0.5 - ratio))
        alpha = math.sqrt(2.0) * s * c
        a0 = 1.0 + alpha
        a1 = (-2.0 * (c * c - s * s)) / a0
        a2 = (1.0 - alpha) / a0
        b0 = ((c * c) if highpass else (s * s)) / a0
        b1 = (-2.0 * b0) if highpass else (2.0 * b0)
        b2 = b0
        if not (
            b0 > 0.0
            and s * s >= 1e-11
            and c * c >= 1e-11
            and (1.0 + a1 + a2) > 0.0
            and (1.0 - a1 + a2) > 0.0
            and abs(a2) < 1.0
        ):
            raise ValueError(
                f"Butterworth cutoff_hz={cutoff_hz} at sample_rate={sample_rate} is singular"
            )
        return b0, b1, b2, a1, a2

    _butterworth_coeffs = butterworth_coeffs

    @classmethod
    def butterworth_highpass(cls, cutoff_hz: float, sample_rate: int) -> BiquadFilter:
        """Design a 2nd-order Butterworth HPF (Q = 1/sqrt(2)) via half-angle bilinear form."""
        return cls(*cls.butterworth_coeffs(cutoff_hz, sample_rate, highpass=True))

    @classmethod
    def butterworth_lowpass(cls, cutoff_hz: float, sample_rate: int) -> BiquadFilter:
        """Design a 2nd-order Butterworth LPF (Q = 1/sqrt(2)) via half-angle bilinear form."""
        return cls(*cls.butterworth_coeffs(cutoff_hz, sample_rate, highpass=False))

    @property
    def coefficients(self) -> tuple[float, float, float, float, float]:
        """Return immutable (b0, b1, b2, a1, a2) filter coefficients."""
        return (self._b0, self._b1, self._b2, self._a1, self._a2)

    @property
    def state(self) -> tuple[float, float]:
        """Return immutable (z1, z2) delay register snapshot."""
        return (self._z1, self._z2)

    def set_state(self, z1: float, z2: float) -> None:
        """Update filter delay registers."""
        self._z1 = z1
        self._z2 = z2

    def reset(self) -> None:
        """Clear filter delay registers."""
        self._z1 = 0.0
        self._z2 = 0.0

    def process_sample(self, x: float) -> float:
        """Filter a single sample (sanitizing non-finite input and flushing denormals)."""
        fx = _safe_finite_float(x)
        x = 0.0 if fx is None else fx
        y = self._b0 * x + self._z1
        z1 = self._b1 * x - self._a1 * y + self._z2
        z2 = self._b2 * x - self._a2 * y
        sb = _STATE_SAFE_BOUND
        if not (-sb < y < sb and -sb < z1 < sb and -sb < z2 < sb):
            self._z1 = 0.0
            self._z2 = 0.0
            return 0.0
        df = _DENORMAL_FLUSH
        self._z1 = 0.0 if -df < z1 < df else z1
        self._z2 = 0.0 if -df < z2 < df else z2
        return 0.0 if -df < y < df else y

    @staticmethod
    def filter_stereo_pair(
        left: BiquadFilter,
        right: BiquadFilter,
        frames: Sequence[tuple[float, float]],
    ) -> list[tuple[float, float]]:
        """Filter a stereo block through two biquads with clamping, overflow & denormal guards."""
        lb0, lb1, lb2, la1, la2 = left._b0, left._b1, left._b2, left._a1, left._a2
        rb0, rb1, rb2, ra1, ra2 = right._b0, right._b1, right._b2, right._a1, right._a2
        lz1, lz2, rz1, rz2 = left._z1, left._z2, right._z1, right._z2
        sb, df = _STATE_SAFE_BOUND, _DENORMAL_FLUSH
        out: list[tuple[float, float]] = [(0.0, 0.0)] * len(frames)
        for idx, (rl, rr) in enumerate(frames):
            if not (-1.0 <= rl <= 1.0):
                rl = _clamp_unit_sample(rl)
            if not (-1.0 <= rr <= 1.0):
                rr = _clamp_unit_sample(rr)
            yl = lb0 * rl + lz1
            lz1, lz2 = lb1 * rl - la1 * yl + lz2, lb2 * rl - la2 * yl
            if not (-sb < yl < sb and -sb < lz1 < sb and -sb < lz2 < sb):
                yl = lz1 = lz2 = 0.0
            if -df < yl < df:
                yl = 0.0
            if -df < lz1 < df:
                lz1 = 0.0
            if -df < lz2 < df:
                lz2 = 0.0
            yr = rb0 * rr + rz1
            rz1, rz2 = rb1 * rr - ra1 * yr + rz2, rb2 * rr - ra2 * yr
            if not (-sb < yr < sb and -sb < rz1 < sb and -sb < rz2 < sb):
                yr = rz1 = rz2 = 0.0
            if -df < yr < df:
                yr = 0.0
            if -df < rz1 < df:
                rz1 = 0.0
            if -df < rz2 < df:
                rz2 = 0.0
            out[idx] = (yl, yr)
        left._z1, left._z2, right._z1, right._z2 = lz1, lz2, rz1, rz2
        return out


def _safe_finite_float(value: float) -> float | None:
    if type(value) is float:
        return value if math.isfinite(value) else None
    try:
        fv = float(value)
    except OverflowError:
        return None
    return fv if math.isfinite(fv) else None


def _clamp_unit_sample(value: float) -> float:
    if type(value) is float and -1.0 <= value <= 1.0:
        return value
    fv = _safe_finite_float(value)
    if fv is None:
        return 0.0
    return 1.0 if fv > 1.0 else (-1.0 if fv < -1.0 else fv)


def soft_clip_boost(sample: float, boost_linear: float) -> float:
    """Apply linear boost followed by smooth tanh soft clipping bounded to [-1.0, 1.0]."""
    fs = _safe_finite_float(sample)
    fb = _safe_finite_float(boost_linear)
    if fs is None or fb is None:
        return 0.0
    return math.tanh(fs * fb)


class ClickProofMicDsp:
    """Stateful click-proof microphone DSP processor."""

    def __init__(self, config: MicDspConfig | None = None) -> None:
        self._config = config or MicDspConfig()
        self._hpf = BiquadFilter.butterworth_highpass(
            self._config.hpf_cutoff_hz, self._config.sample_rate
        )
        self._hop_samples = max(1, round(self._config.sample_rate * self._config.hop_ms / 1000.0))
        self._lookahead_samples = round(
            self._config.sample_rate * self._config.lookahead_ms / 1000.0
        )
        self._closed_gain = db_to_linear(self._config.closed_floor_db)
        self._boost_linear = db_to_linear(self._config.boost_db)

        open_steps = max(1, round(self._config.sample_rate * self._config.attack_open_ms / 1000.0))
        close_steps = max(1, round(self._config.sample_rate * self._config.release_ms / 1000.0))
        self._open_step = (1.0 - self._closed_gain) / open_steps
        self._close_step = (1.0 - self._closed_gain) / close_steps

        # Precompute squared hop RMS thresholds to avoid per-hop sqrt/log10 and list allocs
        self._open_hop_sq = (
            -1.0
            if self._config.open_threshold_db <= -120.0
            else (10.0 ** (self._config.open_threshold_db / 10.0)) * self._hop_samples
        )
        self._close_hop_sq = (
            -1.0
            if self._config.close_threshold_db <= -120.0
            else (10.0 ** (self._config.close_threshold_db / 10.0)) * self._hop_samples
        )

        self._delay_buf: list[float] = [0.0] * self._lookahead_samples
        self._delay_idx: int = 0
        self._hop_sq: float = 0.0
        self._hop_count: int = 0
        self._gate_open: bool = False
        self._current_gain: float = self._closed_gain
        self._hold_remaining: int = 0

    @property
    def config(self) -> MicDspConfig:
        """Return immutable DSP configuration."""
        return self._config

    @property
    def lookahead_samples(self) -> int:
        """Return exact look-ahead latency in samples."""
        return self._lookahead_samples

    def reset(self) -> None:
        """Reset filter memory, look-ahead buffer, and gate envelope."""
        self._hpf.reset()
        self._delay_buf = [0.0] * self._lookahead_samples
        self._delay_idx = 0
        self._hop_sq = 0.0
        self._hop_count = 0
        self._gate_open = False
        self._current_gain = self._closed_gain
        self._hold_remaining = 0

    def process(self, samples: Sequence[float]) -> tuple[list[float], MicDspTelemetry]:
        """Process a block of mono float samples in [-1.0, 1.0]."""
        if not samples:
            if not self._config.enabled:
                return [], MicDspTelemetry(-120.0, -120.0, 0.0, True, 0.0)
            return [], MicDspTelemetry(
                -120.0, -120.0, linear_to_db(self._current_gain), self._gate_open, 0.0
            )
        if not self._config.enabled:
            clean = [_clamp_unit_sample(s) for s in samples]
            in_rms = math.sqrt(sum(s * s for s in clean) / len(clean))
            peak = max(abs(s) for s in clean)
            db = linear_to_db(in_rms)
            return clean, MicDspTelemetry(db, db, 0.0, True, peak)
        return self._process_enabled(samples)

    def _commit_block_state(
        self,
        z1: float,
        z2: float,
        delay_idx: int,
        hop_sq: float,
        hop_count: int,
        gate_open: bool,
        gain: float,
        hold_rem: int,
        in_sq: float,
        out_sq: float,
        peak: float,
        n: int,
    ) -> MicDspTelemetry:
        df = _DENORMAL_FLUSH
        self._hpf.set_state(0.0 if -df < z1 < df else z1, 0.0 if -df < z2 < df else z2)
        self._delay_idx, self._hop_sq, self._hop_count = delay_idx, hop_sq, hop_count
        self._gate_open, self._current_gain, self._hold_remaining = gate_open, gain, hold_rem
        return MicDspTelemetry(
            input_rms_db=round(linear_to_db(math.sqrt(in_sq / n)), 2),
            output_rms_db=round(linear_to_db(math.sqrt(out_sq / n)), 2),
            gate_gain_db=round(linear_to_db(gain), 2),
            gate_open=gate_open,
            peak_level=round(peak, 4),
        )

    def _process_enabled(self, samples: Sequence[float]) -> tuple[list[float], MicDspTelemetry]:
        b0, b1, b2, a1, a2 = self._hpf.coefficients
        z1, z2 = self._hpf.state
        n = len(samples)
        if n >= 16 and b1 == -2.0 * b0 and b2 == b0 and -1e50 < z1 < 1e50 and -1e50 < z2 < 1e50:
            bounds = _unit_seq_bounds(samples)
            if bounds is not None:
                lo_in, hi_in = bounds
                if lo_in == 0.0 and hi_in == 0.0 and z1 == 0.0 and z2 == 0.0:
                    return self._process_enabled_fast(samples, [0.0] * n, 0.0, 0.0, 0.0)
                if lo_in < -1e-28 or hi_in > 1e-28:
                    in_sq = sum(map(operator.mul, samples, samples))
                    filt, z1, z2 = _run_mic_hpf_butterworth(samples, b0, a1, a2, z1, z2)
                    return self._process_enabled_fast(samples, filt, in_sq, z1, z2)
        return self._process_enabled_general(samples)

    def _process_enabled_fast(
        self, samples: Sequence[float], filt: list[float], in_sq: float, z1: float, z2: float
    ) -> tuple[list[float], MicDspTelemetry]:
        n = len(samples)
        delayed, delay_idx = _shift_delay_line(
            self._delay_buf, self._delay_idx, self._lookahead_samples, filt
        )
        output, hop_sq, hop_count, gate_open, gain, hold_rem = _apply_mic_gate_hops(
            filt, delayed, self._hop_samples, self._hop_sq, self._hop_count,
            self._open_hop_sq, self._close_hop_sq, self._lookahead_samples,
            self._gate_open, self._current_gain, self._hold_remaining,
            self._closed_gain, self._open_step, self._close_step, self._boost_linear,
        )
        out_sq = sum(map(operator.mul, output, output))
        lo, hi = min(output), max(output)
        return output, self._commit_block_state(
            z1, z2, delay_idx, hop_sq, hop_count, gate_open, gain, hold_rem,
            in_sq, out_sq, hi if hi >= -lo else -lo, n,
        )

    def _process_enabled_general(
        self, samples: Sequence[float]
    ) -> tuple[list[float], MicDspTelemetry]:
        b0, b1, b2, a1, a2 = self._hpf.coefficients
        z1, z2 = self._hpf.state
        delay_buf, delay_idx, lookahead = self._delay_buf, self._delay_idx, self._lookahead_samples
        hop_n, hop_sq, hop_count = self._hop_samples, self._hop_sq, self._hop_count
        open_sq, close_sq = self._open_hop_sq, self._close_hop_sq
        gate_open, gain, hold_rem = self._gate_open, self._current_gain, self._hold_remaining
        closed_gain, open_step, close_step = self._closed_gain, self._open_step, self._close_step
        boost, sb, df, in_sq, n = (
            self._boost_linear, _STATE_SAFE_BOUND, _DENORMAL_FLUSH, 0.0, len(samples)
        )
        pre, clamp = [0.0] * n, _clamp_unit_sample
        for idx, x in enumerate(samples):
            raw = x if (-1.0 <= x <= 1.0) else clamp(x)
            in_sq += raw * raw
            filtered = b0 * raw + z1
            z1, z2 = b1 * raw - a1 * filtered + z2, b2 * raw - a2 * filtered
            if not (-sb < filtered < sb and -sb < z1 < sb and -sb < z2 < sb):
                filtered = z1 = z2 = 0.0
            filtered = 0.0 if -df < filtered < df else filtered
            z1, z2 = (0.0 if -df < z1 < df else z1), (0.0 if -df < z2 < df else z2)
            hold_rem = hold_rem - 1 if hold_rem > 0 else 0
            hop_sq, hop_count = hop_sq + filtered * filtered, hop_count + 1
            if hop_count >= hop_n:
                if not gate_open and hop_sq >= open_sq:
                    gate_open, hold_rem = True, lookahead
                elif gate_open:
                    hold_rem = lookahead if hop_sq >= close_sq else hold_rem
                    gate_open = hop_sq >= close_sq or hold_rem > 0
                hop_sq, hop_count = 0.0, 0
            if lookahead > 0:
                delayed, delay_buf[delay_idx] = delay_buf[delay_idx], filtered
                delay_idx = 0 if delay_idx + 1 == lookahead else delay_idx + 1
            else:
                delayed = filtered
            g = gain + open_step if gate_open else gain - close_step
            gain = (1.0 if g > 1.0 else g) if gate_open else (closed_gain if g < closed_gain else g)
            drive = delayed * gain * boost
            pre[idx] = 0.0 if -df < drive < df else drive
        output = list(map(math.tanh, pre))
        out_sq, lo, hi = sum(map(operator.mul, output, output)), min(output), max(output)
        return output, self._commit_block_state(
            z1, z2, delay_idx, hop_sq, hop_count, gate_open, gain, hold_rem,
            in_sq, out_sq, hi if hi >= -lo else -lo, n,
        )


def _unit_seq_bounds(seq: Sequence[float]) -> tuple[float, float] | None:
    try:
        if not math.isfinite(sum(seq)):
            return None
        lo, hi = min(seq), max(seq)
    except (TypeError, OverflowError):
        return None
    return (lo, hi) if (lo >= -1.0 and hi <= 1.0) else None


def _run_mic_hpf_chunk(
    samples: Sequence[float], start: int, end: int, b0: float, a1: float, a2: float,
    z1: float, z2: float, out: list[float],
) -> tuple[float, float]:
    ext = out.extend
    full_end = start + ((end - start) & ~3)
    if full_end > start:
        s0, s1 = samples[start:full_end:4], samples[start + 1 : full_end : 4]
        s2, s3 = samples[start + 2 : full_end : 4], samples[start + 3 : full_end : 4]
        for x0, x1, x2, x3 in zip(s0, s1, s2, s3, strict=True):
            bx = b0 * x0
            y0 = bx + z1
            z1, z2 = -bx - bx - a1 * y0 + z2, bx - a2 * y0
            bx = b0 * x1
            y1 = bx + z1
            z1, z2 = -bx - bx - a1 * y1 + z2, bx - a2 * y1
            bx = b0 * x2
            y2 = bx + z1
            z1, z2 = -bx - bx - a1 * y2 + z2, bx - a2 * y2
            bx = b0 * x3
            y3 = bx + z1
            z1, z2 = -bx - bx - a1 * y3 + z2, bx - a2 * y3
            ext((y0, y1, y2, y3))
    for i in range(full_end, end):
        bx = b0 * samples[i]
        y = bx + z1
        z1, z2 = -bx - bx - a1 * y + z2, bx - a2 * y
        out.append(y)
    return z1, z2


def _run_mic_hpf_butterworth(
    samples: Sequence[float], b0: float, a1: float, a2: float, z1: float, z2: float
) -> tuple[list[float], float, float]:
    n, df = len(samples), _DENORMAL_FLUSH
    out: list[float] = []
    if n <= 4096:
        z1, z2 = _run_mic_hpf_chunk(samples, 0, n, b0, a1, a2, z1, z2, out)
        return out, z1, z2
    for pos in range(0, n, 2048):
        z1, z2 = _run_mic_hpf_chunk(samples, pos, min(n, pos + 2048), b0, a1, a2, z1, z2, out)
        if -df < z1 < df:
            z1 = 0.0
        if -df < z2 < df:
            z2 = 0.0
    return out, z1, z2


def _shift_delay_line(
    delay_buf: list[float], delay_idx: int, lookahead: int, filt: list[float]
) -> tuple[list[float], int]:
    if lookahead <= 0:
        return filt, delay_idx
    n = len(filt)
    if n <= lookahead:
        tail = lookahead - delay_idx
        if n <= tail:
            delayed = delay_buf[delay_idx : delay_idx + n]
            delay_buf[delay_idx : delay_idx + n] = filt
            nxt = delay_idx + n
            return delayed, 0 if nxt == lookahead else nxt
        rem = n - tail
        delayed = delay_buf[delay_idx:] + delay_buf[:rem]
        delay_buf[delay_idx:] = filt[:tail]
        delay_buf[:rem] = filt[tail:]
        return delayed, rem
    delayed = delay_buf[delay_idx:] + delay_buf[:delay_idx] + filt[: n - lookahead]
    delay_buf[:] = filt[n - lookahead :]
    return delayed, 0


def _apply_mic_gate_segment(
    out: list[float], seg: list[float], gate_open: bool, gain: float,
    closed_gain: float, open_step: float, close_step: float, boost: float,
) -> float:
    tanh, mul, rep, ext = math.tanh, operator.mul, itertools.repeat, out.extend
    if gate_open:
        if gain >= 1.0:
            ext(map(tanh, map(mul, seg, rep(boost))))
            return 1.0
        k, sl = 0, len(seg)
        while k < sl and gain < 1.0:
            gain = 1.0 if (g := gain + open_step) > 1.0 else g
            out.append(tanh(seg[k] * gain * boost))
            k += 1
        if k < sl:
            ext(map(tanh, map(mul, seg[k:], rep(boost))))
        return gain
    if gain <= closed_gain:
        ext(map(tanh, map(mul, seg, rep(closed_gain * boost))))
        return closed_gain
    k, sl = 0, len(seg)
    while k < sl and gain > closed_gain:
        gain = closed_gain if (g := gain - close_step) < closed_gain else g
        out.append(tanh(seg[k] * gain * boost))
        k += 1
    if k < sl:
        ext(map(tanh, map(mul, seg[k:], rep(closed_gain * boost))))
    return gain


def _apply_mic_gate_hops(
    filt: list[float], delayed: list[float], hop_n: int, hop_sq: float, hop_count: int,
    open_sq: float, close_sq: float, lookahead: int, gate_open: bool, gain: float,
    hold_rem: int, closed_gain: float, open_step: float, close_step: float, boost: float,
) -> tuple[list[float], float, int, bool, float, int]:
    n, pos, mul, tanh = len(filt), 0, operator.mul, math.tanh
    out: list[float] = []
    while pos < n:
        need = hop_n - hop_count
        chunk_len = (n - pos) if (n - pos) < need else need
        end = pos + chunk_len
        f_seg = filt[pos:end]
        hop_sq += sum(map(mul, f_seg, f_seg))
        hop_count += chunk_len
        hit_hop = hop_count >= hop_n
        pre_end = end - 1 if hit_hop else end
        if pre_end > pos:
            gain = _apply_mic_gate_segment(
                out, delayed[pos:pre_end], gate_open, gain,
                closed_gain, open_step, close_step, boost,
            )
        hold_rem = hold_rem - chunk_len if hold_rem > chunk_len else 0
        if hit_hop:
            if not gate_open and hop_sq >= open_sq:
                gate_open, hold_rem = True, lookahead
            elif gate_open:
                hold_rem = lookahead if hop_sq >= close_sq else hold_rem
                gate_open = hop_sq >= close_sq or hold_rem > 0
            hop_sq, hop_count = 0.0, 0
            if gate_open:
                gain = 1.0 if (g := gain + open_step) > 1.0 else g
            else:
                gain = closed_gain if (g := gain - close_step) < closed_gain else g
            out.append(tanh(delayed[pre_end] * gain * boost))
        pos = end
    return out, hop_sq, hop_count, gate_open, gain, hold_rem


def _all_unit_seq(seq: Sequence[float]) -> bool:
    try:
        return math.isfinite(sum(seq)) and min(seq) >= -1.0 and max(seq) <= 1.0
    except (TypeError, OverflowError):
        return False


def _is_biquad_ovf_risk(lz1: float, lz2: float, rz1: float, rz2: float) -> bool:
    return not (-1e50 < lz1 < 1e50 and -1e50 < lz2 < 1e50
                and -1e50 < rz1 < 1e50 and -1e50 < rz2 < 1e50)


def _guard_biquad_ovf(
    yl: float, lz1: float, lz2: float, yr: float, rz1: float, rz2: float, sb: float
) -> tuple[float, float, float, float, float, float, bool]:
    if not (-sb < yl < sb and -sb < lz1 < sb and -sb < lz2 < sb):
        yl = lz1 = lz2 = 0.0
    if not (-sb < yr < sb and -sb < rz1 < sb and -sb < rz2 < sb):
        yr = rz1 = rz2 = 0.0
    return yl, lz1, lz2, yr, rz1, rz2, _is_biquad_ovf_risk(lz1, lz2, rz1, rz2)


def _is_sym_butterworth_lpf(
    l_c: tuple[float, float, float, float, float],
    r_c: tuple[float, float, float, float, float],
) -> bool:
    return l_c == r_c and l_c[1] == 2.0 * l_c[0] and l_c[2] == l_c[0]


def _run_fused_4ch_std_pcm_unit(
    frames: Sequence[tuple[float, float]], b0: float, a1: float, a2: float,
    lz1: float, lz2: float, rz1: float, rz2: float, hgain: float,
) -> tuple[list[int], float, float, float, float]:
    buf = [0] * (len(frames) * 4)
    tanh, fround, clamp, bi = math.tanh, float.__round__, _clamp_unit_sample, 0
    for sl, sr in frames:
        if not (-1.0 <= sl <= 1.0):
            sl = clamp(sl)
        if not (-1.0 <= sr <= 1.0):
            sr = clamp(sr)
        bx = b0 * sl
        yl = bx + lz1
        lz1, lz2 = bx + bx - a1 * yl + lz2, bx - a2 * yl
        bx = b0 * sr
        yr = bx + rz1
        rz1, rz2 = bx + bx - a1 * yr + rz2, bx - a2 * yr
        buf[bi], buf[bi + 1] = fround(sl * 32767.0), fround(sr * 32767.0)
        buf[bi + 2], buf[bi + 3] = (
            fround(tanh(yl * hgain) * 32767.0), fround(tanh(yr * hgain) * 32767.0)
        )
        bi += 4
    return buf, lz1, lz2, rz1, rz2


def _run_fused_4ch_std_fast(
    frames: Sequence[tuple[float, float]],
    coeffs: tuple[float, float, float, float, float],
    lz1: float, lz2: float, rz1: float, rz2: float,
    hgain: float, sp_gain: float, *, want_vcm: bool,
) -> tuple[list[tuple[float, float]] | None, list[int], float, float, float, float]:
    b0, _, _, a1, a2 = coeffs
    if not want_vcm and sp_gain == 1.0:
        buf, lz1, lz2, rz1, rz2 = _run_fused_4ch_std_pcm_unit(
            frames, b0, a1, a2, lz1, lz2, rz1, rz2, hgain
        )
        return None, buf, lz1, lz2, rz1, rz2
    n, df, s32 = len(frames), _DENORMAL_FLUSH, 32767.0
    buf, vcm = [0] * (n * 4), ([(0.0, 0.0)] * n if want_vcm else None)
    tanh, fround, clamp, sfz = math.tanh, float.__round__, _clamp_unit_sample, _safe_float_or_zero
    sp_scale, has_sp, bi = sp_gain * s32, sp_gain > 0.0, 0
    for sl, sr in frames:
        if -1.0 <= sl <= 1.0:
            ul = sl * sp_scale
        else:
            ul, sl = clamp(sfz(sl) * sp_gain) * s32, clamp(sl)
        if -1.0 <= sr <= 1.0:
            ur = sr * sp_scale
        else:
            ur, sr = clamp(sfz(sr) * sp_gain) * s32, clamp(sr)
        bx = b0 * sl
        yl = bx + lz1
        lz1, lz2 = bx + bx - a1 * yl + lz2, bx - a2 * yl
        bx = b0 * sr
        yr = bx + rz1
        rz1, rz2 = bx + bx - a1 * yr + rz2, bx - a2 * yr
        vl, vr = yl * hgain, yr * hgain
        if vcm is not None:
            vl, vr = tanh(0.0 if -df < vl < df else vl), tanh(0.0 if -df < vr < df else vr)
            vcm[bi >> 2] = (vl, vr)
        else:
            vl, vr = tanh(vl), tanh(vr)
        if has_sp:
            buf[bi], buf[bi + 1] = fround(ul), fround(ur)
        buf[bi + 2], buf[bi + 3] = fround(vl * s32), fround(vr * s32)
        bi += 4
    return vcm, buf, lz1, lz2, rz1, rz2


def _run_fused_4ch_duck_osc_pcm_unit(
    frames: Sequence[tuple[float, float]], b0: float, a1: float, a2: float,
    state: tuple[float, float, float, float, float, float],
    env_cfg: tuple[float, float, float, float, float],
    osc: tuple[float, float, float, float, float, float, float, float, float, float],
) -> tuple[list[int], float, float, float, float, float, float]:
    lz1, lz2, rz1, rz2, ef, es = state
    half_dk, boost, hgain, af, as_ = env_cfg
    omaf, omas, b4, max_g = 1.0 - af, 1.0 - as_, hgain * boost * 4.0, hgain * (1.0 + boost * 2.0)
    ah, al, sh, ch, dsh, dch, slo, cl, dsl, dcl = osc
    sh, ch, slo, cl = sh * ah, ch * ah, slo * al, cl * al
    buf = [0] * (len(frames) * 4)
    tanh, fround, clamp, bi = math.tanh, float.__round__, _clamp_unit_sample, 0
    for sl, sr in frames:
        if not (-1.0 <= sl <= 1.0):
            sl = clamp(sl)
        if not (-1.0 <= sr <= 1.0):
            sr = clamp(sr)
        rl, rr = sl - (d := half_dk * (sl + sr)), sr - d
        en = -rl if rl < 0.0 else rl
        ar = -rr if rr < 0.0 else rr
        if ar > en:
            en = ar
        ef, es = ef * omaf + af * en, es * omas + as_ * en
        diff = ef - es
        eg = (max_g if diff > 0.5 else hgain + b4 * diff) if diff > 0.0 else hgain
        bx = b0 * rl
        yl = bx + lz1
        lz1, lz2 = bx + bx - a1 * yl + lz2, bx - a2 * yl
        bx = b0 * rr
        yr = bx + rz1
        rz1, rz2 = bx + bx - a1 * yr + rz2, bx - a2 * yr
        vl, vr = yl * eg + sh * 0.9 + slo * 0.25, yr * eg + sh * 0.35 + slo * 0.9
        sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
        slo, cl = slo * dcl + cl * dsl, cl * dcl - slo * dsl
        buf[bi], buf[bi + 1] = fround(sl * 32767.0), fround(sr * 32767.0)
        buf[bi + 2], buf[bi + 3] = fround(tanh(vl) * 32767.0), fround(tanh(vr) * 32767.0)
        bi += 4
    return buf, lz1, lz2, rz1, rz2, ef, es


def _run_fused_4ch_duck_osc_fast(
    frames: Sequence[tuple[float, float]], coeffs: tuple[float, float, float, float, float],
    state: tuple[float, float, float, float, float, float],
    env_cfg: tuple[float, float, float, float, float],
    osc: tuple[float, float, float, float, float, float, float, float, float, float],
    sp_gain: float, *, want_vcm: bool,
) -> tuple[list[tuple[float, float]] | None, list[int], float, float, float, float, float, float]:
    b0, _, _, a1, a2 = coeffs
    if not want_vcm and sp_gain == 1.0:
        buf, lz1, lz2, rz1, rz2, ef, es = _run_fused_4ch_duck_osc_pcm_unit(
            frames, b0, a1, a2, state, env_cfg, osc
        )
        return None, buf, lz1, lz2, rz1, rz2, ef, es
    in_l, in_r = zip(*frames, strict=True)
    vl, vr, lz1, lz2, rz1, rz2, ef, es = _run_planar_duck_osc_fast(
        in_l, in_r, coeffs, state, env_cfg, osc
    )
    vcm, buf = _pack_4ch_from_vcm_planar(frames, vl, vr, sp_gain, want_vcm=want_vcm)
    return vcm, buf, lz1, lz2, rz1, rz2, ef, es


def _pack_4ch_from_vcm_planar(
    frames: Sequence[tuple[float, float]], vl: list[float], vr: list[float],
    sp_gain: float, *, want_vcm: bool,
) -> tuple[list[tuple[float, float]] | None, list[int]]:
    n, fround, clamp, sfz = len(frames), float.__round__, _clamp_unit_sample, _safe_float_or_zero
    buf = [0] * (n * 4)
    if sp_gain > 0.0:
        sp_scale, bi = sp_gain * 32767.0, 0
        for sl, sr in frames:
            buf[bi] = (
                fround(sl * sp_scale) if -1.0 <= sl <= 1.0
                else fround(clamp(sfz(sl) * sp_gain) * 32767.0)
            )
            buf[bi + 1] = (
                fround(sr * sp_scale) if -1.0 <= sr <= 1.0
                else fround(clamp(sfz(sr) * sp_gain) * 32767.0)
            )
            bi += 4
    buf[2::4] = [fround(x * 32767.0) for x in vl]
    buf[3::4] = [fround(x * 32767.0) for x in vr]
    return (list(zip(vl, vr, strict=True)) if want_vcm else None), buf


def _run_planar_duck_fast(
    in_l: Sequence[float], in_r: Sequence[float],
    coeffs: tuple[float, float, float, float, float],
    state: tuple[float, float, float, float, float, float],
    env_cfg: tuple[float, float, float, float, float],
) -> tuple[list[float], list[float], float, float, float, float, float, float]:
    b0, _, _, a1, a2 = coeffs
    lz1, lz2, rz1, rz2, ef, es = state
    half_dk, boost, hgain, af, as_ = env_cfg
    omaf, omas, b4, max_g = 1.0 - af, 1.0 - as_, hgain * boost * 4.0, hgain * (1.0 + boost * 2.0)
    n, df, clamp = len(in_l), _DENORMAL_FLUSH, _clamp_unit_sample
    pre_l, pre_r = [0.0] * n, [0.0] * n
    for i in range(n):
        rl, rr = in_l[i], in_r[i]
        if not (-1.0 <= rl <= 1.0):
            rl = clamp(rl)
        if not (-1.0 <= rr <= 1.0):
            rr = clamp(rr)
        rl, rr = rl - (d := half_dk * (rl + rr)), rr - d
        en = -rl if rl < 0.0 else rl
        ar = -rr if rr < 0.0 else rr
        if ar > en:
            en = ar
        ef, es = ef * omaf + af * en, es * omas + as_ * en
        diff = ef - es
        eg = (max_g if diff > 0.5 else hgain + b4 * diff) if diff > 0.0 else hgain
        bx = b0 * rl
        yl = bx + lz1
        lz1, lz2 = bx + bx - a1 * yl + lz2, bx - a2 * yl
        bx = b0 * rr
        yr = bx + rz1
        rz1, rz2 = bx + bx - a1 * yr + rz2, bx - a2 * yr
        vl, vr = yl * eg, yr * eg
        pre_l[i] = 0.0 if -df < vl < df else vl
        pre_r[i] = 0.0 if -df < vr < df else vr
    return list(map(math.tanh, pre_l)), list(map(math.tanh, pre_r)), lz1, lz2, rz1, rz2, ef, es


def _run_planar_duck_osc_fast(
    in_l: Sequence[float], in_r: Sequence[float],
    coeffs: tuple[float, float, float, float, float],
    state: tuple[float, float, float, float, float, float],
    env_cfg: tuple[float, float, float, float, float],
    osc: tuple[float, float, float, float, float, float, float, float, float, float],
) -> tuple[list[float], list[float], float, float, float, float, float, float]:
    b0, _, _, a1, a2 = coeffs
    lz1, lz2, rz1, rz2, ef, es = state
    half_dk, boost, hgain, af, as_ = env_cfg
    omaf, omas, b4, max_g = 1.0 - af, 1.0 - as_, hgain * boost * 4.0, hgain * (1.0 + boost * 2.0)
    ah, al, sh, ch, dsh, dch, slo, cl, dsl, dcl = osc
    sh, ch, slo, cl = sh * ah, ch * ah, slo * al, cl * al
    n, df, clamp = len(in_l), _DENORMAL_FLUSH, _clamp_unit_sample
    pre_l, pre_r = [0.0] * n, [0.0] * n
    for i in range(n):
        rl, rr = in_l[i], in_r[i]
        if not (-1.0 <= rl <= 1.0):
            rl = clamp(rl)
        if not (-1.0 <= rr <= 1.0):
            rr = clamp(rr)
        rl, rr = rl - (d := half_dk * (rl + rr)), rr - d
        en = -rl if rl < 0.0 else rl
        ar = -rr if rr < 0.0 else rr
        if ar > en:
            en = ar
        ef, es = ef * omaf + af * en, es * omas + as_ * en
        diff = ef - es
        eg = (max_g if diff > 0.5 else hgain + b4 * diff) if diff > 0.0 else hgain
        bx = b0 * rl
        yl = bx + lz1
        lz1, lz2 = bx + bx - a1 * yl + lz2, bx - a2 * yl
        bx = b0 * rr
        yr = bx + rz1
        rz1, rz2 = bx + bx - a1 * yr + rz2, bx - a2 * yr
        vl, vr = yl * eg + sh * 0.9 + slo * 0.25, yr * eg + sh * 0.35 + slo * 0.9
        sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
        slo, cl = slo * dcl + cl * dsl, cl * dcl - slo * dsl
        pre_l[i] = 0.0 if -df < vl < df else vl
        pre_r[i] = 0.0 if -df < vr < df else vr
    return list(map(math.tanh, pre_l)), list(map(math.tanh, pre_r)), lz1, lz2, rz1, rz2, ef, es


def _finish_fused_4ch(
    pre_l: list[float], pre_r: list[float], buf: list[int],
    sp_l: Sequence[float] | None, sp_r: Sequence[float] | None, *, want_vcm: bool,
    sp_gain: float = 1.0,
) -> tuple[list[tuple[float, float]] | None, list[int]]:
    tanh, fround = math.tanh, float.__round__
    if sp_l is not None and sp_r is not None:
        sp_scale = sp_gain * 32767.0
        buf[0::4] = [fround(x * sp_scale) for x in sp_l]
        buf[1::4] = [fround(x * sp_scale) for x in sp_r]
    if want_vcm:
        vl = list(map(tanh, pre_l))
        vr = list(map(tanh, pre_r))
        buf[2::4] = [fround(x * 32767.0) for x in vl]
        buf[3::4] = [fround(x * 32767.0) for x in vr]
        return list(zip(vl, vr, strict=True)), buf
    buf[2::4] = [fround(tanh(x) * 32767.0) for x in pre_l]
    buf[3::4] = [fround(tanh(x) * 32767.0) for x in pre_r]
    return None, buf


def _safe_float_or_zero(value: float) -> float:
    if type(value) is float:
        return value if math.isfinite(value) else 0.0
    try:
        fv = float(value)
    except OverflowError:
        return 0.0
    return fv if math.isfinite(fv) else 0.0


def _scale_speaker_pair(sl: float, sr: float, gain: float) -> tuple[int, int]:
    if type(sl) is not float:
        sl = _safe_float_or_zero(sl)
    if type(sr) is not float:
        sr = _safe_float_or_zero(sr)
    ul, ur = sl * gain, sr * gain
    if not (-1.0 <= ul <= 1.0):
        ul = (1.0 if ul > 1.0 else -1.0) if math.isfinite(sl) else 0.0
    if not (-1.0 <= ur <= 1.0):
        ur = (1.0 if ur > 1.0 else -1.0) if math.isfinite(sr) else 0.0
    return round(ul * 32767.0), round(ur * 32767.0)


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
