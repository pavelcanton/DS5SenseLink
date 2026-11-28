"""Click-proof DualSense microphone DSP (DualPulse-inspired pipeline).

Pipeline stages (@ 48 kHz mono):
1. 100 Hz 2nd-order Butterworth high-pass biquad filter (removes rumble/DC/handling thumps).
2. 5 ms hop (240 samples) RMS noise gate with 30 ms look-ahead (1440 samples),
   20 ms smooth open ramp (960 samples), smooth release ramp, and -30 dB closed floor.
3. +12 dB soft-clip boost (tanh saturation below +/-1.0 to prevent harsh digital clipping).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from dualsense_bridge.protocol.constants import USB_AUDIO_SAMPLE_RATE

EPSILON: float = 1e-9
_STATE_SAFE_BOUND: float = 1e300


def db_to_linear(db: float) -> float:
    """Convert decibels to linear amplitude gain."""
    return float(10.0 ** (db / 20.0))


def linear_to_db(amplitude: float) -> float:
    """Convert linear amplitude to decibels (clamped at -120 dBFS)."""
    if not math.isfinite(amplitude):
        return -120.0
    return 20.0 * math.log10(max(abs(amplitude), 1e-6))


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
        if self.sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {self.sample_rate}")
        float_fields = (
            self.hpf_cutoff_hz,
            self.hop_ms,
            self.lookahead_ms,
            self.attack_open_ms,
            self.release_ms,
            self.open_threshold_db,
            self.close_threshold_db,
            self.closed_floor_db,
            self.boost_db,
        )
        if not all(math.isfinite(v) for v in float_fields):
            raise ValueError("MicDspConfig float parameters must be finite")
        if not 10.0 <= self.hpf_cutoff_hz < self.sample_rate / 2.0:
            raise ValueError(f"hpf_cutoff_hz out of range: {self.hpf_cutoff_hz}")
        if (
            self.hop_ms <= 0
            or self.lookahead_ms < 0
            or self.attack_open_ms <= 0
            or self.release_ms <= 0
        ):
            raise ValueError("Timing parameters must be positive (lookahead >= 0)")
        if self.closed_floor_db > 0.0:
            raise ValueError(f"closed_floor_db must be <= 0.0 dB, got {self.closed_floor_db}")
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
    def _validate_butterworth(cutoff_hz: float, sample_rate: int) -> None:
        if sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {sample_rate}")
        if not math.isfinite(cutoff_hz) or not 0.0 < cutoff_hz < sample_rate / 2.0:
            raise ValueError(
                f"cutoff_hz must be finite and in (0, {sample_rate / 2.0}), got {cutoff_hz}"
            )

    @classmethod
    def butterworth_highpass(cls, cutoff_hz: float, sample_rate: int) -> BiquadFilter:
        """Design a 2nd-order Butterworth HPF (Q = 1/sqrt(2)) via bilinear transform."""
        cls._validate_butterworth(cutoff_hz, sample_rate)
        w0 = 2.0 * math.pi * cutoff_hz / sample_rate
        cos_w0 = math.cos(w0)
        alpha = math.sin(w0) / math.sqrt(2.0)
        a0 = 1.0 + alpha
        return cls(
            b0=((1.0 + cos_w0) / 2.0) / a0,
            b1=(-(1.0 + cos_w0)) / a0,
            b2=((1.0 + cos_w0) / 2.0) / a0,
            a1=(-2.0 * cos_w0) / a0,
            a2=(1.0 - alpha) / a0,
        )

    @classmethod
    def butterworth_lowpass(cls, cutoff_hz: float, sample_rate: int) -> BiquadFilter:
        """Design a 2nd-order Butterworth LPF (Q = 1/sqrt(2)) via bilinear transform."""
        cls._validate_butterworth(cutoff_hz, sample_rate)
        w0 = 2.0 * math.pi * cutoff_hz / sample_rate
        cos_w0 = math.cos(w0)
        alpha = math.sin(w0) / math.sqrt(2.0)
        a0 = 1.0 + alpha
        return cls(
            b0=((1.0 - cos_w0) / 2.0) / a0,
            b1=(1.0 - cos_w0) / a0,
            b2=((1.0 - cos_w0) / 2.0) / a0,
            a1=(-2.0 * cos_w0) / a0,
            a2=(1.0 - alpha) / a0,
        )

    def reset(self) -> None:
        """Clear filter delay registers."""
        self._z1 = 0.0
        self._z2 = 0.0

    def process_sample(self, x: float) -> float:
        """Filter a single sample (sanitizing non-finite input to prevent register poisoning)."""
        isfinite = math.isfinite
        if not isfinite(x):
            x = 0.0
        y = self._b0 * x + self._z1
        z1 = self._b1 * x - self._a1 * y + self._z2
        z2 = self._b2 * x - self._a2 * y
        if not (isfinite(y) and isfinite(z1) and isfinite(z2)):
            self._z1 = 0.0
            self._z2 = 0.0
            return 0.0
        self._z1 = z1
        self._z2 = z2
        return y


def _clamp_unit_sample(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)


def soft_clip_boost(sample: float, boost_linear: float) -> float:
    """Apply linear boost followed by smooth tanh soft clipping bounded to [-1.0, 1.0]."""
    if not math.isfinite(sample) or not math.isfinite(boost_linear):
        return 0.0
    return math.tanh(sample * boost_linear)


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

    def process(self, samples: Sequence[float]) -> tuple[list[float], MicDspTelemetry]:
        """Process a block of mono float samples in [-1.0, 1.0]."""
        if not samples:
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
        in_sq: float,
        out_sq: float,
        peak: float,
        n: int,
    ) -> MicDspTelemetry:
        sb = _STATE_SAFE_BOUND
        if not (-sb < z1 < sb and -sb < z2 < sb):
            z1 = z2 = 0.0
        self._hpf._z1, self._hpf._z2 = z1, z2
        self._delay_idx, self._hop_sq, self._hop_count = delay_idx, hop_sq, hop_count
        self._gate_open, self._current_gain = gate_open, gain
        return MicDspTelemetry(
            input_rms_db=round(linear_to_db(math.sqrt(in_sq / n)), 2),
            output_rms_db=round(linear_to_db(math.sqrt(out_sq / n)), 2),
            gate_gain_db=round(linear_to_db(gain), 2),
            gate_open=gate_open,
            peak_level=round(peak, 4),
        )

    def _process_enabled(self, samples: Sequence[float]) -> tuple[list[float], MicDspTelemetry]:
        hpf = self._hpf
        b0, b1, b2, a1, a2 = hpf._b0, hpf._b1, hpf._b2, hpf._a1, hpf._a2
        z1, z2 = hpf._z1, hpf._z2
        delay_buf, delay_idx, lookahead = self._delay_buf, self._delay_idx, self._lookahead_samples
        hop_n, hop_sq, hop_count = self._hop_samples, self._hop_sq, self._hop_count
        open_sq, close_sq = self._open_hop_sq, self._close_hop_sq
        gate_open, gain = self._gate_open, self._current_gain
        closed_gain, open_step, close_step = self._closed_gain, self._open_step, self._close_step
        boost, tanh, isfinite = self._boost_linear, math.tanh, math.isfinite
        in_sq = out_sq = peak = 0.0
        output: list[float] = []
        out_append = output.append
        for x in samples:
            raw = (1.0 if x > 1.0 else (-1.0 if x < -1.0 else x)) if isfinite(x) else 0.0
            in_sq += raw * raw
            filtered = b0 * raw + z1
            z1 = b1 * raw - a1 * filtered + z2
            z2 = b2 * raw - a2 * filtered
            hop_sq += filtered * filtered
            hop_count += 1
            if hop_count >= hop_n:
                if not gate_open and hop_sq >= open_sq:
                    gate_open = True
                elif gate_open and hop_sq < close_sq:
                    gate_open = False
                hop_sq, hop_count = 0.0, 0
            if lookahead > 0:
                delayed = delay_buf[delay_idx]
                delay_buf[delay_idx] = filtered
                delay_idx = 0 if delay_idx + 1 == lookahead else delay_idx + 1
            else:
                delayed = filtered
            gain = min(1.0, gain + open_step) if gate_open else max(closed_gain, gain - close_step)
            boosted = tanh(delayed * gain * boost)
            out_sq += boosted * boosted
            ab = -boosted if boosted < 0.0 else boosted
            if ab > peak:
                peak = ab
            out_append(boosted)
        return output, self._commit_block_state(
            z1, z2, delay_idx, hop_sq, hop_count, gate_open, gain, in_sq, out_sq, peak, len(samples)
        )
