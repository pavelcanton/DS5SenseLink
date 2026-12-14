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
        out: list[tuple[float, float]] = []
        append_f = out.append
        for rl, rr in frames:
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
            append_f((yl, yr))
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
        self._hpf.set_state(z1, z2)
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
                delayed = delay_buf[delay_idx]
                delay_buf[delay_idx] = filtered
                delay_idx = 0 if delay_idx + 1 == lookahead else delay_idx + 1
            else:
                delayed = filtered
            if gate_open:
                gain = 1.0 if (g := gain + open_step) > 1.0 else g
            else:
                gain = closed_gain if (g := gain - close_step) < closed_gain else g
            drive = delayed * gain * boost
            pre[idx] = 0.0 if -df < drive < df else drive
        output = list(map(math.tanh, pre))
        out_sq = sum(map(operator.mul, output, output))
        lo, hi = min(output), max(output)
        return output, self._commit_block_state(
            z1, z2, delay_idx, hop_sq, hop_count, gate_open, gain, hold_rem,
            in_sq, out_sq, hi if hi >= -lo else -lo, n,
        )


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


def _run_unit_std_lpf(
    frames: Sequence[tuple[float, float]],
    l_coeffs: tuple[float, float, float, float, float],
    r_coeffs: tuple[float, float, float, float, float],
    lz1: float, lz2: float, rz1: float, rz2: float, hgain: float,
) -> tuple[list[float], list[float], float, float, float, float]:
    lb0, lb1, lb2, la1, la2 = l_coeffs
    rb0, rb1, rb2, ra1, ra2 = r_coeffs
    df = _DENORMAL_FLUSH
    pre_l, pre_r = list[float](), list[float]()
    app_l, app_r = pre_l.append, pre_r.append
    for rl, rr in frames:
        yl, yr = lb0 * rl + lz1, rb0 * rr + rz1
        lz1, lz2 = lb1 * rl - la1 * yl + lz2, lb2 * rl - la2 * yl
        rz1, rz2 = rb1 * rr - ra1 * yr + rz2, rb2 * rr - ra2 * yr
        vl, vr = yl * hgain, yr * hgain
        app_l(0.0 if -df < vl < df else vl)
        app_r(0.0 if -df < vr < df else vr)
    return pre_l, pre_r, lz1, lz2, rz1, rz2


def _run_unit_mixed_lpf(
    frames: Sequence[tuple[float, float]],
    l_coeffs: tuple[float, float, float, float, float],
    r_coeffs: tuple[float, float, float, float, float],
    state: tuple[float, float, float, float, float, float],
    env_cfg: tuple[bool, float, float, float, float, float],
    osc: tuple[float, float, float, float, float, float, float, float, float, float] | None,
) -> tuple[list[float], list[float], float, float, float, float, float, float]:
    lb0, lb1, lb2, la1, la2 = l_coeffs
    rb0, rb1, rb2, ra1, ra2 = r_coeffs
    lz1, lz2, rz1, rz2, ef, es = state
    is_duck, dk, boost, hgain, af, as_ = env_cfg
    has_osc = osc is not None
    ah, al, sh, ch, dsh, dch, slo, cl, dsl, dcl = osc if osc is not None else (0.0,) * 10
    df, eg = _DENORMAL_FLUSH, hgain
    pre_l, pre_r = list[float](), list[float]()
    app_l, app_r = pre_l.append, pre_r.append
    for rl, rr in frames:
        if is_duck:
            dm, side = 0.5 * (rl + rr) * dk, 0.5 * (rl - rr)
            rl, rr = dm + side, dm - side
            a_l, a_r = (-rl if rl < 0.0 else rl), (-rr if rr < 0.0 else rr)
            en = a_l if a_l >= a_r else a_r
            ef, es = ef + af * (en - ef), es + as_ * (en - es)
            tr = (ef - es) * 4.0
            eg = hgain * (1.0 + boost * (2.0 if tr > 2.0 else tr)) if tr > 0.0 else hgain
        yl, yr = lb0 * rl + lz1, rb0 * rr + rz1
        lz1, lz2 = lb1 * rl - la1 * yl + lz2, lb2 * rl - la2 * yl
        rz1, rz2 = rb1 * rr - ra1 * yr + rz2, rb2 * rr - ra2 * yr
        if has_osc:
            hv, lt = sh * ah, slo * al
            vl, vr = yl * eg + hv * 0.9 + lt * 0.25, yr * eg + hv * 0.35 + lt * 0.9
            sh, ch = sh * dch + ch * dsh, ch * dch - sh * dsh
            slo, cl = slo * dcl + cl * dsl, cl * dcl - slo * dsl
        else:
            vl, vr = yl * eg, yr * eg
        app_l(0.0 if -df < vl < df else vl)
        app_r(0.0 if -df < vr < df else vr)
    return pre_l, pre_r, lz1, lz2, rz1, rz2, ef, es


def _finish_fused_4ch(
    pre_l: list[float], pre_r: list[float], buf: list[int],
    sp_l: Sequence[float] | None, sp_r: Sequence[float] | None, *, want_vcm: bool,
    sp_gain: float = 1.0,
) -> tuple[list[tuple[float, float]] | None, list[int]]:
    vl = list(map(math.tanh, pre_l))
    vr = list(map(math.tanh, pre_r))
    n = len(vl)
    fround, mul, rep = float.__round__, operator.mul, itertools.repeat(32767.0)
    if sp_l is not None and sp_r is not None:
        if sp_gain == 1.0:
            flat = list(map(fround, map(mul, itertools.chain(sp_l, sp_r, vl, vr), rep)))
            n2, n3 = n + n, n * 3
            buf[0::4], buf[1::4] = flat[:n], flat[n:n2]
            buf[2::4], buf[3::4] = flat[n2:n3], flat[n3:]
        else:
            sp_scaled = map(mul, itertools.chain(sp_l, sp_r), itertools.repeat(sp_gain))
            sp_flat = list(map(fround, map(mul, sp_scaled, rep)))
            vcm_flat = list(map(fround, map(mul, itertools.chain(vl, vr), rep)))
            buf[0::4], buf[1::4] = sp_flat[:n], sp_flat[n:]
            buf[2::4], buf[3::4] = vcm_flat[:n], vcm_flat[n:]
    else:
        flat = list(map(fround, map(mul, itertools.chain(vl, vr), rep)))
        buf[2::4], buf[3::4] = flat[:n], flat[n:]
    return (list(zip(vl, vr, strict=True)) if want_vcm else None), buf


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
